/*
 * @file loop.go
 * @brief Loops that rewrite every element of an array, as foreach ($ids as $k => $id) $ids[$k] = (int)$id; does, or
 * that remove the ones that do not pass a check: after them the array holds what the iterations left in it and nothing
 * else of what it held before.
 * @author Santiago Caicedo
 */

package taint

import (
	"cmp"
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
	copy       *ir.Place // variable that holds a copy of each element, or nil

	// kept are the ways through the body that leave the element as it was:
	// the block each one leaves and the place of the next among its
	// successors.
	kept [][2]int
}

// withLoops returns the function with its rewriting loops made explicit. The
// elements written go to a new array too, and that one replaces the old one
// where the loop ends. The analysis cannot see this by itself: to it, a write
// under a key only known at run time may leave any other element as it was.
//
// Blocks that change are copied; the function given is not modified.
func (p *program) withLoops(fn *ir.Function) *ir.Function {
	out := fn
	for i := range fn.Blocks { // applying a loop adds blocks at the end
		l := p.rewritingAt(out, i)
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
func (p *program) rewritingAt(fn *ir.Function, head int) *rewriting {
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
		if at != l.exit {
			todo = append(append(todo, fn.Blocks[at].Term.Succs...), fn.Blocks[at].Handlers...)
		}
	}
	if inBody[l.exit] {
		return nil // a break leaves the rest of the elements as they were
	}
	l.body = returning(fn, inBody, head)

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
		case "value":
			l.copy = it.Dst
		}
	}
	if l.key.Name == "" && l.value == nil || !p.complete(l, fn) {
		return nil
	}
	return l
}

// returning gives the blocks of a set from which the head of the loop is
// reached again, in order. The others leave the function or go to a catch
// around the loop, and never see the array that the loop leaves.
func returning(fn *ir.Function, set map[int]bool, head int) []int {
	back := map[int]bool{head: true}
	for grew := true; grew; {
		grew = false
		for b := range set {
			if !back[b] && (slices.ContainsFunc(fn.Blocks[b].Term.Succs, func(s int) bool { return back[s] }) ||
				slices.ContainsFunc(fn.Blocks[b].Handlers, func(h int) bool { return back[h] })) {
				back[b], grew = true, true
			}
		}
	}
	var out []int
	for b := range set {
		if back[b] {
			out = append(out, b)
		}
	}
	slices.Sort(out)
	return out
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
func (p *program) complete(l *rewriting, fn *ir.Function) bool {
	writes := map[int]bool{}
	some, removes, copied := false, false, l.copy != nil && l.copy.Name != l.key.Name && l.copy.Name != l.array.Name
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
				case l.copy != nil && in.Dst.Name == l.copy.Name:
					copied = false // it is no longer the element
				}
			}
			switch in.Op {
			case ir.OpVarWrite, ir.OpInclude:
				return false
			case ir.OpConstruct:
				if in.Name == "unset" && len(in.Args) == 1 && l.element(in.Args[0]) {
					writes[b], removes = true, true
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
			for j, v := range in.Args {
				at, ok := v.(ir.Place)
				if !ok || at.Root != ir.RootVar {
					continue
				}
				if at.Name == l.array.Name || at.Name == l.key.Name && in.Op != ir.OpCall {
					return false
				}
				if l.copy != nil && at.Name == l.copy.Name && (in.Op != ir.OpCall || p.refs.takes(in, j)) {
					copied = false
				}
			}
		}
	}
	if l.value != nil {
		return !some // each element is the variable when the iteration ends
	}
	if !some && !removes {
		return false
	}
	// Is there a way around the writes? A block may be on such a way and
	// also come after a write; what counts is the step into it.
	around, after := map[int]bool{}, map[int]bool{}
	start := fn.Blocks[l.head].Term.Succs[0]
	var todo []int
	for _, b := range l.body {
		if writes[b] {
			todo = append(append(todo, fn.Blocks[b].Term.Succs...), fn.Blocks[b].Handlers...)
		}
	}
	for len(todo) > 0 {
		b := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if after[b] || !slices.Contains(l.body, b) {
			continue
		}
		after[b] = true
		todo = append(append(todo, fn.Blocks[b].Term.Succs...), fn.Blocks[b].Handlers...)
	}
	if after[start] {
		return false // a loop inside this one
	}
	todo = append(todo, start)
	for len(todo) > 0 {
		b := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if around[b] || writes[b] || after[b] || !slices.Contains(l.body, b) {
			continue
		}
		around[b] = true
		for i, next := range fn.Blocks[b].Term.Succs {
			if next == l.head || after[next] {
				l.kept = append(l.kept, [2]int{b, i})
				continue
			}
			todo = append(todo, next)
		}
		for _, h := range fn.Blocks[b].Handlers {
			if after[h] {
				return false // an exception goes there with no step to write at
			}
			todo = append(todo, h)
		}
	}
	slices.SortFunc(l.kept, func(a, b [2]int) int { return cmp.Or(a[0]-b[0], a[1]-b[1]) })
	return len(l.kept) == 0 || copied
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
	// An element that is left as it was goes to the new array at the step
	// where that is certain, so that a check made on the way counts.
	for _, way := range l.kept {
		from := *fn.Blocks[way[0]]
		from.Term.Succs = slices.Clone(from.Term.Succs)
		next := from.Term.Succs[way[1]]
		step := &ir.Block{ID: len(fn.Blocks), Instrs: []ir.Instr{{Op: ir.OpAssign, Dst: &target, Args: []ir.Value{*l.copy}, Span: from.Term.Span}}}
		step.Term = ir.Terminator{Kind: ir.TermJump, Succs: []int{next}, Span: from.Term.Span}
		from.Term.Succs[way[1]] = step.ID
		fn.Blocks[way[0]] = &from
		fn.Blocks = append(fn.Blocks, step)
	}
	exit := *fn.Blocks[l.exit]
	array := l.array
	exit.Instrs = append([]ir.Instr{{Op: ir.OpAssign, Dst: &array, Args: []ir.Value{written}, Span: fn.Blocks[l.head].Term.Span}}, exit.Instrs...)
	fn.Blocks[l.exit] = &exit
}
