/*
 * @file append.go
 * @brief The functions of PHP that add elements to an array in place, written as what they do: array_push($a, $v) is
 * $a[] = $v.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"

	"github.com/santyxswc/sink-php/internal/ir"
)

// addsFrom tells which argument of a function is the first one that it adds
// to the array of its first argument.
var addsFrom = map[string]int{"array_push": 1, "array_unshift": 1, "array_splice": 3}

// withAppends returns the function with the elements that such calls add
// written out before them. The function given is not modified.
func (p *program) withAppends(fn *ir.Function) *ir.Function {
	adds := func(in *ir.Instr) (first int, ok bool) {
		if first, ok = addsFrom[calledFunction(in)]; !ok || first >= len(in.Args) || in.Call.Partial || !p.builtin(in.Call) {
			return 0, false
		}
		_, ok = in.Args[0].(ir.Place)
		return first, ok && !spread(in.Call, 0)
	}
	clone := fn
	for i, blk := range fn.Blocks {
		if !slices.ContainsFunc(blk.Instrs, func(in ir.Instr) bool { _, ok := adds(&in); return ok }) {
			continue
		}
		if clone == fn {
			own := *fn
			own.Blocks = slices.Clone(fn.Blocks)
			clone = &own
		}
		changed := *blk
		changed.Instrs = make([]ir.Instr, 0, len(blk.Instrs)+4)
		for j := range blk.Instrs {
			in := &blk.Instrs[j]
			if first, ok := adds(in); ok {
				element := in.Args[0].(ir.Place).With(ir.Accessor{Kind: ir.AccAppend})
				for n := first; n < len(in.Args); n++ {
					v := in.Args[n]
					if _, isPlace := v.(ir.Place); isPlace && (spread(in.Call, n) || first > 1) {
						// The elements of an array are added, not the array.
						t := ir.Temp(clone.NumTemps)
						clone.NumTemps++
						changed.Instrs = append(changed.Instrs, ir.Instr{Op: ir.OpIter, Name: "value", Dst: &t, Args: []ir.Value{v}, Span: in.Span})
						v = t
					}
					changed.Instrs = append(changed.Instrs, ir.Instr{Op: ir.OpAssign, Dst: &element, Args: []ir.Value{v}, Span: in.Span})
				}
			}
			changed.Instrs = append(changed.Instrs, *in)
		}
		clone.Blocks[i] = &changed
	}
	return clone
}
