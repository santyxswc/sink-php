/*
 * @file loop.go
 * @brief Loops that rewrite every element of an array, as foreach ($ids as $k => $id) $ids[$k] = (int)$id; does:
 * after them the array holds what was written and nothing of what it held before.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"

	"github.com/santyxswc/sink-php/internal/ir"
)

// rewriting is a foreach over a variable whose elements the body changes.
type rewriting struct {
	array      ir.Place
	head, exit int
	body       []int     // blocks of the body
	key        ir.Place  // variable that holds the key; its name is empty without one
	value      *ir.Place // variable that is each element by reference, or nil
}

// withLoops returns the function with its rewriting loops made explicit. The
// elements written go to a new array too, and that one replaces the old one
// where the loop ends. The analysis cannot see this by itself: to it, a write
// under a key only known at run time may leave any other element as it was.
//
// Blocks that change are copied; the function given is not modified.
func withLoops(fn *ir.Function) *ir.Function {
	out := fn
	for i := range fn.Blocks {
		l := rewritingAt(out, i)
		if l == nil {
			continue
		}
		if out == fn {
			clone := *fn
			clone.Blocks = slices.Clone(fn.Blocks)
			out = &clone
		}
		l.apply(out)
	}
	return out
}

// rewritingAt recognizes the loop that a block is the head of.
func rewritingAt(fn *ir.Function, head int) *rewriting {
	blk := fn.Blocks[head]
	if blk.Term.Kind != ir.TermBranch || len(blk.Term.Succs) != 2 || len(blk.Instrs) == 0 {
		return nil
	}
	in := &blk.Instrs[len(blk.Instrs)-1]
	if in.Op != ir.OpIter || in.Name != "valid" {
		return nil
	}
	array, ok := in.Args[0].(ir.Place)
	if !ok || array.Root != ir.RootVar || array.Name == "this" || len(array.Path) > 0 {
		return nil
	}
	l := &rewriting{array: array, head: head, exit: blk.Term.Succs[1]}
	inBody := map[int]bool{}
	todo := []int{blk.Term.Succs[0]}
	for len(todo) > 0 {
		at := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if at == head || inBody[at] {
			continue
		}
		inBody[at] = true
		l.body = append(l.body, at)
		if at != l.exit {
			todo = append(todo, fn.Blocks[at].Term.Succs...)
			todo = append(todo, fn.Blocks[at].Handlers...)
		}
	}
	slices.Sort(l.body)

	first := fn.Blocks[blk.Term.Succs[0]]
	for i := range first.Instrs {
		it := &first.Instrs[i]
		if it.Op != ir.OpIter || it.Dst == nil || it.Dst.Root != ir.RootVar || len(it.Dst.Path) > 0 || !isVar(it.Args[0], array.Name) {
			continue
		}
		switch it.Name {
		case "key":
			l.key = *it.Dst
		case "value-ref":
			l.value = it.Dst
		}
	}
	if l.key.Name == "" && l.value == nil || !l.complete(fn, inBody) {
		return nil
	}
	return l
}

// isVar reports whether a value is a variable as a whole.
func isVar(v ir.Value, name string) bool {
	p, ok := v.(ir.Place)
	return ok && p.Root == ir.RootVar && p.Name == name && len(p.Path) == 0
}

// element reports whether a value is the current element of the array.
func (l *rewriting) element(v ir.Value) bool {
	p, ok := v.(ir.Place)
	return ok && l.key.Name != "" && p.Root == ir.RootVar && p.Name == l.array.Name && len(p.Path) == 1 &&
		p.Path[0].Kind == ir.AccIndex && isVar(p.Path[0].Key, l.key.Name)
}

// complete reports whether every iteration writes or removes its element,
// and nothing else changes the array, the key or the way out of the loop.
func (l *rewriting) complete(fn *ir.Function, inBody map[int]bool) bool {
	if inBody[l.exit] {
		return false // a break leaves the rest of the elements as they were
	}
	writes := map[int]bool{}
	some := false
	for _, b := range l.body {
		for i := range fn.Blocks[b].Instrs {
			in := &fn.Blocks[b].Instrs[i]
			if in.Dst != nil && in.Dst.Root == ir.RootVar {
				switch {
				case in.Op == ir.OpIter && isVar(in.Args[0], l.array.Name):
				case l.element(*in.Dst):
					writes[b], some = true, true
				case in.Dst.Name == l.array.Name || in.Dst.Name == l.key.Name:
					return false
				}
			}
			switch in.Op {
			case ir.OpVarWrite, ir.OpInclude:
				return false
			case ir.OpConstruct:
				if in.Name == "unset" && len(in.Args) == 1 && l.element(in.Args[0]) {
					writes[b] = true
					continue
				}
				if in.Name != "unset" {
					continue
				}
			case ir.OpCall, ir.OpAssignRef, ir.OpClosure, ir.OpOpaque:
			default:
				continue
			}
			// What is handed over may be changed through a reference.
			for _, v := range in.Args {
				if p, ok := v.(ir.Place); ok && p.Root == ir.RootVar && (p.Name == l.array.Name || p.Name == l.key.Name && in.Op != ir.OpCall) {
					return false
				}
			}
		}
	}
	if l.value != nil {
		return !some // each element is the variable when the iteration ends
	}
	if !some {
		return false
	}
	// Is there a way around the writes?
	seen := map[int]bool{}
	todo := []int{fn.Blocks[l.head].Term.Succs[0]}
	for len(todo) > 0 {
		b := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if b == l.head {
			return false
		}
		if seen[b] || writes[b] {
			continue
		}
		seen[b] = true
		todo = append(todo, fn.Blocks[b].Term.Succs...)
	}
	return true
}

// apply rewrites the loop in a function whose list of blocks is its own.
func (l *rewriting) apply(fn *ir.Function) {
	fresh := func() ir.Place {
		fn.NumTemps++
		return ir.Place{Root: ir.RootTemp, ID: fn.NumTemps - 1}
	}
	written := fresh()
	at := ir.Accessor{Kind: ir.AccIndex}
	if l.key.Name != "" {
		at.Key = l.key
	}
	target := written.With(at)
	for _, b := range l.body {
		blk := *fn.Blocks[b]
		var instrs []ir.Instr
		for _, in := range blk.Instrs {
			if in.Dst == nil || in.Op == ir.OpIter || !l.element(*in.Dst) {
				instrs = append(instrs, in)
				continue
			}
			element, value := *in.Dst, fresh()
			in.Dst = &value
			instrs = append(instrs, in,
				ir.Instr{Op: ir.OpAssign, Dst: &element, Args: []ir.Value{value}, Span: in.Span},
				ir.Instr{Op: ir.OpAssign, Dst: &target, Args: []ir.Value{value}, Span: in.Span})
		}
		if l.value != nil && slices.Contains(blk.Term.Succs, l.head) {
			instrs = append(instrs, ir.Instr{Op: ir.OpAssign, Dst: &target, Args: []ir.Value{*l.value}, Span: blk.Term.Span})
		}
		blk.Instrs = instrs
		fn.Blocks[b] = &blk
	}
	exit := *fn.Blocks[l.exit]
	array := l.array
	exit.Instrs = append([]ir.Instr{{Op: ir.OpAssign, Dst: &array, Args: []ir.Value{written}, Span: fn.Blocks[l.head].Term.Span}}, exit.Instrs...)
	fn.Blocks[l.exit] = &exit
}
