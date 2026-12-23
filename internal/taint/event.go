/*
 * @file event.go
 * @brief Variables that go through the listeners of an event: extract($events->trigger('name', compact('a', 'b'))).
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"

	"github.com/santyxswc/sink-php/internal/ir"
)

// withEvents returns a function without the extract() of what a call gives back
// for variables that it got with compact(). That is how an application lets its
// extensions change some variables: they are the same ones, and each is taken to
// hold what it did. Read as any other extract(), it would write the variables
// that are in the call to every variable of the function.
//
// What a listener of the program adds from the request on its own is lost.
func withEvents(fn *ir.Function) *ir.Function {
	out := fn
	for b, blk := range fn.Blocks {
		gone := func(in ir.Instr) bool {
			if in.Op != ir.OpVarWrite || in.Name != "extract" || len(in.Args) != 2 {
				return false
			}
			call := made(blk, in.Args[1])
			return call != nil && call.Op == ir.OpCall && slices.ContainsFunc(call.Args, func(v ir.Value) bool { return compacted(made(blk, v)) })
		}
		if !slices.ContainsFunc(blk.Instrs, gone) {
			continue
		}
		if out == fn {
			clone := *fn
			clone.Blocks = slices.Clone(fn.Blocks)
			out = &clone
		}
		own := *blk
		own.Instrs = slices.DeleteFunc(slices.Clone(blk.Instrs), gone)
		out.Blocks[b] = &own
	}
	return out
}

// made returns the instruction of a block that gives a temporary its value, or
// nil.
func made(blk *ir.Block, v ir.Value) *ir.Instr {
	p, ok := v.(ir.Place)
	if !ok || !p.IsTemp() || len(p.Path) > 0 {
		return nil
	}
	if def := definition(blk, p.ID, len(blk.Instrs)); def >= 0 {
		return &blk.Instrs[def]
	}
	return nil
}

// compacted reports whether an instruction puts variables in an array under
// their own names, as compact() does.
func compacted(in *ir.Instr) bool {
	switch {
	case in == nil:
		return false
	case in.Op == ir.OpVarRead:
		return len(in.Args) > 1 // compact($names)
	case in.Op != ir.OpArray || len(in.Args) == 0 || len(in.Keys) != len(in.Args):
		return false
	}
	for i, v := range in.Args {
		key, isText := in.Keys[i].(ir.Const)
		p, isPlace := v.(ir.Place)
		if !isText || !isPlace || p.Root != ir.RootVar || len(p.Path) > 0 || key.Text != p.Name {
			return false
		}
	}
	return true
}
