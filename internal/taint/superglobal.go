/*
 * @file superglobal.go
 * @brief Reads of the request through $GLOBALS or through a variable named by a property.
 * @author Santiago Caicedo
 */

package taint

import (
	"cmp"
	"maps"
	"slices"

	"github.com/santyxswc/sink-php/internal/ir"
)

// superglobals are the arrays that PHP fills, by name. $GLOBALS holds them
// too: $GLOBALS['_GET'] is $_GET.
var superglobals = map[string]bool{
	"_GET": true, "_POST": true, "_REQUEST": true, "_COOKIE": true,
	"_SERVER": true, "_FILES": true, "_SESSION": true, "_ENV": true,
}

// findNamed collects the properties whose default value names a superglobal,
// as in $sources = ['_POST', '_GET']. They are told apart by name only: what
// they say counts only where one is used to choose a variable.
func (p *program) findNamed(files []*ir.File) {
	p.naming = map[string][]string{}
	for _, file := range files {
		for _, class := range file.Classes {
			for _, prop := range class.Props {
				for _, text := range prop.Texts {
					if superglobals[text] && !slices.Contains(p.naming[prop.Name], text) {
						p.naming[prop.Name] = append(p.naming[prop.Name], text)
					}
				}
			}
		}
	}
}

// likely are the superglobals that come first when a value may name several:
// a report names the first one.
var likely = []string{"_GET", "_POST", "_REQUEST", "_COOKIE"}

// chooser finds which superglobals a value of a function may name.
type chooser struct {
	prog  *program
	fn    *ir.Function
	found map[string]bool
	seen  map[chosen]bool
}

// chosen is something that the chooser has looked at: a variable, for its
// values or for the keys of the array it holds.
type chosen struct {
	id   cellID
	keys bool
}

// named returns the superglobals that a value may name, in order. It goes back
// through what the function does, in no order; what comes from a parameter is
// handled by the copies of the function for constant arguments.
func (p *program) named(fn *ir.Function, v ir.Value) []string {
	c := &chooser{prog: p, fn: fn, found: map[string]bool{}, seen: map[chosen]bool{}}
	c.value(v, false)
	rank := func(name string) int {
		if i := slices.Index(likely, name); i >= 0 {
			return i
		}
		return len(likely)
	}
	return slices.SortedFunc(maps.Keys(c.found), func(a, b string) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a, b))
	})
}

func (c *chooser) value(v ir.Value, keys bool) {
	switch v := v.(type) {
	case ir.Const:
		if v.Kind == ir.ConstString && superglobals[v.Text] {
			c.found[v.Text] = true
		}
	case ir.Place:
		for _, acc := range v.Path {
			if acc.Kind != ir.AccIndex {
				for _, text := range c.prog.naming[acc.Name] {
					c.found[text] = true
				}
				return
			}
		}
		at := chosen{idOf(v), keys}
		if c.seen[at] {
			return
		}
		c.seen[at] = true
		for _, blk := range c.fn.Blocks {
			for i := range blk.Instrs {
				if in := &blk.Instrs[i]; in.Dst != nil && idOf(*in.Dst) == at.id {
					c.result(in, keys)
				}
			}
		}
	}
}

// result looks at what an instruction gives.
func (c *chooser) result(in *ir.Instr, keys bool) {
	switch in.Op {
	case ir.OpAssign, ir.OpAssignRef, ir.OpCast:
	case ir.OpIter:
		keys = in.Name == "key"
	case ir.OpArray:
		if keys {
			for _, k := range in.Keys {
				if k != nil {
					c.value(k, false)
				}
			}
			return
		}
	default:
		return
	}
	for _, v := range in.Args {
		c.value(v, keys)
	}
}

// withSuperglobals returns a function that uses the superglobals by their own
// name: $GLOBALS['_GET']['q'] is written as $_GET['q'], and $GLOBALS[$name]
// as a variable that is one of those that $name may stand for. It is the same
// function when it reaches none in another way.
func (p *program) withSuperglobals(fn *ir.Function) *ir.Function {
	out := fn
	var before []ir.Instr // to run before the instruction that is being looked at
	temp := func(names []string, span ir.Span) ir.Place {
		if out == fn {
			clone := *fn
			clone.Blocks = slices.Clone(fn.Blocks)
			out = &clone
		}
		t := ir.Temp(out.NumTemps)
		out.NumTemps++
		in := ir.Instr{Op: ir.OpVarRead, Name: byNames, Dst: &t, Args: []ir.Value{ir.Null}, Span: span}
		for _, name := range names {
			in.Keys = append(in.Keys, ir.Str(name))
		}
		before = append(before, in)
		return t
	}
	direct := func(v ir.Value, reads bool, span ir.Span) (ir.Value, bool) {
		at, ok := v.(ir.Place)
		if !ok || at.Root != ir.RootVar || at.Name != "GLOBALS" || len(at.Path) == 0 || at.Path[0].Kind != ir.AccIndex {
			return v, false
		}
		var root ir.Place
		if key, ok := at.Path[0].Key.(ir.Const); ok {
			if key.Kind != ir.ConstString || !superglobals[key.Text] {
				return v, false
			}
			root = ir.Var(key.Text)
		} else {
			if at.Path[0].Key == nil || !reads {
				return v, false
			}
			names := p.named(fn, at.Path[0].Key)
			if len(names) == 0 {
				return v, false
			}
			root = temp(names, span)
		}
		root.Path = at.Path[1:]
		return root, true
	}
	for b, blk := range fn.Blocks {
		var instrs []ir.Instr
		changed := false
		for _, in := range blk.Instrs {
			own := false
			for j, v := range in.Args {
				next, ok := direct(v, in.Op != ir.OpConstruct || in.Name != "unset", in.Span)
				if !ok {
					continue
				}
				if !own {
					in.Args, own = slices.Clone(in.Args), true
				}
				in.Args[j], changed = next, true
			}
			if in.Dst != nil {
				if v, ok := direct(*in.Dst, false, in.Span); ok {
					dst := v.(ir.Place)
					in.Dst, changed = &dst, true
				}
			}
			if in.Op == ir.OpVarRead && in.Name == "" && in.Dst != nil && len(in.Args) == 1 {
				// It may be a variable of the function as well.
				if names := p.named(fn, in.Args[0]); len(names) > 0 {
					chosen := temp(names, in.Span)
					other := ir.Temp(out.NumTemps)
					out.NumTemps++
					read := in
					read.Dst = &other
					before = append(before, read)
					in = ir.Instr{Op: ir.OpOpaque, Dst: in.Dst, Args: []ir.Value{chosen, other}, Span: in.Span}
					changed = true
				}
			}
			instrs = append(append(instrs, before...), in)
			before = nil
		}
		term := blk.Term
		for _, v := range []*ir.Value{&term.Cond, &term.Value} {
			if next, ok := direct(*v, true, term.Span); ok {
				*v, changed = next, true
			}
		}
		instrs = append(instrs, before...)
		before = nil
		if !changed {
			continue
		}
		if out == fn {
			clone := *fn
			clone.Blocks = slices.Clone(fn.Blocks)
			out = &clone
		}
		clone := *blk
		clone.Instrs, clone.Term = instrs, term
		out.Blocks[b] = &clone
	}
	return out
}
