/*
 * @file catch.go
 * @brief Catch blocks that nothing reaches: a wrapper such as try { return htmlspecialchars($v); } catch (Exception $e)
 * { return $v; } never returns the text as it was given.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// withoutIdleCatches returns the function without the ways to a catch of
// Exception from the code that throws none. The functions of PHP that work on
// text only throw an Error, for an argument of another type, which such a
// catch lets pass.
//
// Blocks that change are copied; the function given is not modified.
func (p *program) withoutIdleCatches(fn *ir.Function) *ir.Function {
	idle := map[int]bool{}
	for h, blk := range fn.Blocks {
		idle[h] = onlyExceptions(blk)
	}
	for _, blk := range fn.Blocks {
		if len(blk.Handlers) > 0 && (blk.Term.Kind == ir.TermThrow || slices.ContainsFunc(blk.Instrs, p.mayThrow)) {
			for _, h := range blk.Handlers {
				idle[h] = false
			}
		}
	}
	out := fn
	for b, blk := range fn.Blocks {
		if !slices.ContainsFunc(blk.Handlers, func(h int) bool { return idle[h] }) {
			continue
		}
		if out == fn {
			clone := *fn
			clone.Blocks = slices.Clone(fn.Blocks)
			out = &clone
		}
		own := *blk
		own.Handlers = slices.DeleteFunc(slices.Clone(blk.Handlers), func(h int) bool { return idle[h] })
		out.Blocks[b] = &own
	}
	return out
}

// mayThrow reports whether an instruction may throw an Exception.
func (p *program) mayThrow(in ir.Instr) bool {
	switch in.Op {
	case ir.OpAssign, ir.OpAssignRef, ir.OpConcat, ir.OpBinary, ir.OpUnary, ir.OpCast, ir.OpArray:
		return false
	case ir.OpConstruct:
		return in.Name != "isset" && in.Name != "empty" && in.Name != "unset"
	case ir.OpCall:
		return !textFunctions[calledFunction(&in)] || !p.builtin(in.Call)
	}
	return true
}

// onlyExceptions reports whether a block is a catch of Exception alone.
func onlyExceptions(blk *ir.Block) bool {
	return len(blk.Instrs) > 0 && blk.Instrs[0].Op == ir.OpCatch && strings.EqualFold(strings.TrimPrefix(blk.Instrs[0].Name, "\\"), "exception")
}
