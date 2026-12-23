/*
 * @file temporary.go
 * @brief Where the temporaries and the merge locals are read for the last time: they are taken out of the state there,
 * so that the blocks that come after do not carry them.
 * @author Santiago Caicedo
 */

package taint

import (
	"math/bits"

	"github.com/santyxswc/sink-php/internal/ir"
)

// shortLived returns, for each block, the temporaries and the merge locals
// that end with it: the ones that are set or arrive there, and that no block
// that may come after reads. Unlike a variable, they have no other name and
// nothing outside the code of the function can read them.
//
// Most of them are set and read in one block. The others are followed through
// the graph, by a liveness analysis, when the function has more blocks than a
// bound: in a small one there is little to carry, and it costs more than it
// saves.
func shortLived(fn *ir.Function, bound int) [][]cellID {
	merges := 0
	for _, blk := range fn.Blocks {
		locals(blk, func(p *ir.Place, _ bool) {
			if p.Root == ir.RootMerge {
				merges = max(merges, p.ID+1)
			}
		})
	}
	// Each one has a number: the temporaries first, then the merge locals.
	number := func(p *ir.Place) int {
		if p.Root == ir.RootMerge {
			return fn.NumTemps + p.ID
		}
		return p.ID
	}
	const unseen, several = -1, -2
	at := make([]int, fn.NumTemps+merges) // the only block where each one appears
	for i := range at {
		at[i] = unseen
	}
	for b, blk := range fn.Blocks {
		locals(blk, func(p *ir.Place, _ bool) {
			switch n := number(p); at[n] {
			case unseen:
				at[n] = b
			case b:
			default:
				at[n] = several
			}
		})
	}
	l := lives{fn: fn, number: number, order: make([]int, len(at))}
	out := make([][]cellID, len(fn.Blocks))
	for n, b := range at {
		id := cellID{root: ir.RootTemp, id: n}
		if n >= fn.NumTemps {
			id = cellID{root: ir.RootMerge, id: n - fn.NumTemps}
		}
		l.order[n] = -1
		switch {
		case b == several:
			l.order[n] = len(l.ids)
			l.ids = append(l.ids, id)
		case b >= 0 && len(fn.Blocks[b].Term.Succs) > 0:
			out[b] = append(out[b], id)
		}
	}
	if len(l.ids) > 0 && len(fn.Blocks) > bound {
		l.follow(out)
	}
	return out
}

// locals calls a function for each temporary and merge local of a block, in
// the order they are used, and says whether it gets another value there. A
// write to an element of one reads it: the rest of it stays.
func locals(blk *ir.Block, use func(p *ir.Place, set bool)) {
	var read func(v ir.Value)
	read = func(v ir.Value) {
		p, ok := v.(ir.Place)
		if !ok {
			return
		}
		for i := range p.Path {
			read(p.Path[i].Key)
		}
		if p.Root == ir.RootTemp || p.Root == ir.RootMerge {
			use(&p, false)
		}
	}
	for i := range blk.Instrs {
		in := &blk.Instrs[i]
		for _, v := range in.Args {
			read(v)
		}
		for _, v := range in.Keys {
			read(v)
		}
		if in.Call != nil {
			read(in.Call.Receiver)
			read(in.Call.Callee)
		}
		switch {
		case in.Dst == nil:
		case len(in.Dst.Path) > 0:
			read(*in.Dst)
		case in.Dst.Root == ir.RootTemp || in.Dst.Root == ir.RootMerge:
			use(in.Dst, true)
		}
	}
	read(blk.Term.Cond)
	read(blk.Term.Value)
}

// lives follows the ones that appear in several blocks through the graph.
type lives struct {
	fn     *ir.Function
	number func(*ir.Place) int
	ids    []cellID
	order  []int // the place in ids of each number, or -1
}

// follow adds to out the ones that end with each block.
func (l *lives) follow(out [][]cellID) {
	blocks, words := l.fn.Blocks, (len(l.ids)+63)/64
	room := make([]uint64, 6*len(blocks)*words)
	sets := func() [][]uint64 {
		all := make([][]uint64, len(blocks))
		for b := range all {
			all[b], room = room[:words:words], room[words:]
		}
		return all
	}
	// seen are in the block, needs are read there before they get another
	// value, gets are given one, and arrives are live where a block that may
	// come before ends.
	seen, needs, gets, arrives, liveIn, liveOut := sets(), sets(), sets(), sets(), sets(), sets()
	for b, blk := range blocks {
		locals(blk, func(p *ir.Place, set bool) {
			n := l.order[l.number(p)]
			if n < 0 {
				return
			}
			w, bit := n/64, uint64(1)<<(n%64)
			seen[b][w] |= bit
			if set {
				gets[b][w] |= bit
			} else if gets[b][w]&bit == 0 {
				needs[b][w] |= bit
			}
		})
	}
	for changed := true; changed; {
		changed = false
		for b := len(blocks) - 1; b >= 0; b-- {
			for w := range words {
				var after uint64
				for _, s := range blocks[b].Term.Succs {
					after |= liveIn[s][w]
				}
				for _, h := range blocks[b].Handlers {
					after |= liveIn[h][w]
				}
				before := needs[b][w] | after&^gets[b][w]
				if after != liveOut[b][w] || before != liveIn[b][w] {
					liveOut[b][w], liveIn[b][w], changed = after, before, true
				}
			}
		}
	}
	for b, blk := range blocks {
		for w, live := range liveOut[b] {
			for _, s := range blk.Term.Succs {
				arrives[s][w] |= live
			}
			for _, h := range blk.Handlers {
				arrives[h][w] |= live
			}
		}
	}
	for b, blk := range blocks {
		if len(blk.Term.Succs) == 0 {
			continue
		}
		for w := range words {
			for ending := (seen[b][w] | arrives[b][w]) &^ liveOut[b][w]; ending != 0; ending &= ending - 1 {
				out[b] = append(out[b], l.ids[64*w+bits.TrailingZeros64(ending)])
			}
		}
	}
}

// manyBlocks is the number of blocks from which on the states of a function are
// worth making smaller.
const manyBlocks = 100

// drops returns the keys that the state of each block may leave out where the
// block ends. There are none in a function that runs a query: the text of a
// query is put together again from the variables and the temporaries that made
// it, in any block, and their taint is read where the query runs. What a check
// may be about under another name stays as well: whether it is tainted is
// looked up when the other one is checked.
func (a *analysis) drops() [][]string {
	out := make([][]string, len(a.fn.Blocks))
	for _, blk := range a.fn.Blocks {
		for i := range blk.Instrs {
			if in := &blk.Instrs[i]; in.Op == ir.OpCall && len(a.queryIndexes(in)) > 0 {
				return out
			}
		}
	}
	checked := map[cellID]bool{}
	for _, pr := range a.pairs {
		checked[idOf(pr.of)], checked[idOf(pr.from)] = true, true
	}
	for _, f := range a.flags {
		checked[idOf(f.of)], checked[idOf(f.about)] = true, true
	}
	if a.u.ending == nil {
		a.u.ending = shortLived(a.fn, manyBlocks)
	}
	for b, ids := range a.u.ending {
		for _, id := range ids {
			if checked[id] {
				continue
			}
			out[b] = append(out[b], a.key(ir.Place{Root: id.root, ID: id.id, Name: id.name}))
		}
	}
	return out
}
