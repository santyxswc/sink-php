/*
 * @file temporary.go
 * @brief Temporaries that no other block reads: they are taken out of the state where their block ends, so that the
 * ones that come after do not carry them.
 * @author Santiago Caicedo
 */

package taint

import "github.com/santyxswc/sink-php/internal/ir"

// shortLived returns, for each block, the temporaries that it sets
// and that no other block reads. The way out of the block may still need the
// ones of its last test.
func shortLived(fn *ir.Function) [][]int {
	const unseen, several = -1, -2
	at := make([]int, fn.NumTemps) // the only block where each one appears
	for i := range at {
		at[i] = unseen
	}
	var note func(b int, v ir.Value)
	place := func(b int, p *ir.Place) {
		if p.Root == ir.RootTemp && p.ID < len(at) {
			if at[p.ID] == unseen {
				at[p.ID] = b
			} else if at[p.ID] != b {
				at[p.ID] = several
			}
		}
		for i := range p.Path {
			note(b, p.Path[i].Key)
		}
	}
	note = func(b int, v ir.Value) {
		if p, ok := v.(ir.Place); ok {
			place(b, &p)
		}
	}
	for b, blk := range fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Dst != nil {
				place(b, in.Dst)
			}
			for _, v := range in.Args {
				note(b, v)
			}
			for _, v := range in.Keys {
				note(b, v)
			}
			if in.Call != nil {
				note(b, in.Call.Receiver)
				note(b, in.Call.Callee)
			}
		}
		note(b, blk.Term.Cond)
		note(b, blk.Term.Value)
	}
	out := make([][]int, len(fn.Blocks))
	for id, b := range at {
		if b >= 0 && len(fn.Blocks[b].Term.Succs) > 0 {
			out[b] = append(out[b], id)
		}
	}
	return out
}

// drops returns the keys of the temporaries that the state of each block may
// leave out where the block ends. There are none in a function that runs a
// query: the text of a query is put together again from the variables and the
// temporaries that made it, in any block, and their taint is read where the
// query runs.
func (a *analysis) drops() [][]string {
	out := make([][]string, len(a.fn.Blocks))
	for _, blk := range a.fn.Blocks {
		for i := range blk.Instrs {
			if in := &blk.Instrs[i]; in.Op == ir.OpCall && len(a.queryIndexes(in)) > 0 {
				return out
			}
		}
	}
	for b, ids := range shortLived(a.fn) {
		for _, id := range ids {
			out[b] = append(out[b], a.key(ir.Place{Root: ir.RootTemp, ID: id}))
		}
	}
	return out
}
