/*
 * @file temporary_test.go
 * @brief Tests of where the temporaries and the merge locals are read for the last time.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"testing"

	"github.com/santyxswc/sink-php/internal/ir"
)

func TestShortLived(t *testing.T) {
	assign := func(dst ir.Place, v ir.Value) ir.Instr {
		return ir.Instr{Op: ir.OpAssign, Dst: &dst, Args: []ir.Value{v}}
	}
	jump := func(to int) ir.Terminator { return ir.Terminator{Kind: ir.TermJump, Succs: []int{to}} }
	branch := func(v ir.Value, a, b int) ir.Terminator {
		return ir.Terminator{Kind: ir.TermBranch, Cond: v, Succs: []int{a, b}}
	}
	end := ir.Terminator{Kind: ir.TermReturn}
	x, m0, t0, t1 := ir.Var("x"), ir.Merge(0), ir.Temp(0), ir.Temp(1)
	field := ir.Merge(0)
	field.Path = []ir.Accessor{{Kind: ir.AccIndex, Key: ir.Str("k")}}

	for _, tt := range []struct {
		name   string
		blocks []*ir.Block
		want   [][]string // for each block, what ends with it
	}{
		{"used in its block", []*ir.Block{
			{Instrs: []ir.Instr{assign(t0, x), assign(x, t0)}, Term: jump(1)},
			{Term: end},
		}, [][]string{{"t0"}, nil}},
		{"set on two ways and read where they join", []*ir.Block{
			{Term: branch(x, 1, 2)},
			{Instrs: []ir.Instr{assign(m0, x)}, Term: jump(3)},
			{Instrs: []ir.Instr{assign(m0, ir.Null)}, Term: jump(3)},
			{Instrs: []ir.Instr{assign(x, m0)}, Term: jump(4)},
			{Term: end},
		}, [][]string{nil, nil, nil, {"m0"}, nil}},
		{"read on one way only", []*ir.Block{
			{Instrs: []ir.Instr{assign(t0, x)}, Term: branch(x, 1, 2)},
			{Instrs: []ir.Instr{assign(x, t0)}, Term: jump(3)},
			{Term: jump(3)},
			{Term: end},
		}, [][]string{nil, {"t0"}, {"t0"}, nil}},
		{"read again in the next round of a loop", []*ir.Block{
			{Instrs: []ir.Instr{assign(m0, x)}, Term: jump(1)},
			{Instrs: []ir.Instr{assign(x, m0)}, Term: branch(x, 1, 2)},
			{Term: jump(3)},
			{Term: end},
		}, [][]string{nil, nil, {"m0"}, nil}},
		{"set again before it is read", []*ir.Block{
			{Instrs: []ir.Instr{assign(m0, x)}, Term: jump(1)},
			{Instrs: []ir.Instr{assign(m0, ir.Null), assign(x, m0)}, Term: jump(2)},
			{Term: end},
		}, [][]string{{"m0"}, {"m0"}, nil}},
		{"a write to an element keeps the rest", []*ir.Block{
			{Instrs: []ir.Instr{assign(m0, x)}, Term: jump(1)},
			{Instrs: []ir.Instr{assign(field, ir.Null)}, Term: jump(2)},
			{Instrs: []ir.Instr{assign(x, m0)}, Term: end},
		}, [][]string{nil, nil, nil}},
		{"read by a handler", []*ir.Block{
			{Instrs: []ir.Instr{assign(m0, x)}, Term: jump(1)},
			{Instrs: []ir.Instr{assign(x, ir.Null)}, Term: jump(3), Handlers: []int{2}},
			{Instrs: []ir.Instr{assign(x, m0)}, Term: end},
			{Term: end},
		}, [][]string{nil, nil, nil, nil}},
		{"the key of a place", []*ir.Block{
			{Instrs: []ir.Instr{assign(t0, x), assign(t1, x)}, Term: jump(1)},
			{Instrs: []ir.Instr{assign(x, ir.Place{Root: ir.RootVar, Name: "a", Path: []ir.Accessor{{Kind: ir.AccIndex, Key: t1}}})}, Term: jump(2)},
			{Term: end},
		}, [][]string{{"t0"}, {"t1"}, nil}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for i, blk := range tt.blocks {
				blk.ID = i
			}
			got := shortLived(&ir.Function{NumTemps: 2, Blocks: tt.blocks}, 0)
			for b := range tt.blocks {
				var names []string
				for _, id := range got[b] {
					names = append(names, ir.Place{Root: id.root, ID: id.id}.String())
				}
				if !slices.Equal(names, tt.want[b]) {
					t.Errorf("block %d ends %q, want %q", b, names, tt.want[b])
				}
			}
		})
	}
}
