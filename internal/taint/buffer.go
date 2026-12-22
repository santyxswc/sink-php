/*
 * @file buffer.go
 * @brief Output that a function keeps instead of sending it: what is printed between ob_start() and ob_get_clean() is
 * a value of the function, and only reaches the page if it is printed again.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"

	"github.com/santyxswc/sink-php/internal/ir"
)

// maxBuffers bounds how many buffers a function may have open at a time.
const maxBuffers = 8

// withBuffers returns the function with its output buffers made explicit:
// each one is a variable that echo and print add to and that ob_get_clean()
// returns. The function is left as it is when a path ends with a buffer still
// open, since PHP prints it then, or when the open ones depend on the path.
//
// What other functions print while the buffer is open still counts as
// printed. Blocks that change are copied; the function given is not modified.
func (p *program) withBuffers(fn *ir.Function) *ir.Function {
	uses := false
	for _, blk := range fn.Blocks {
		for i := range blk.Instrs {
			uses = uses || calledFunction(&blk.Instrs[i]) == "ob_start"
		}
	}
	if !uses {
		return fn
	}
	open, ok := p.openBuffers(fn)
	if !ok {
		return fn
	}
	out := *fn
	out.Blocks = slices.Clone(fn.Blocks)
	buffers := make([]ir.Place, maxBuffers+1) // buffers[0] is the page
	for n := range buffers {
		buffers[n] = ir.Place{Root: ir.RootTemp, ID: out.NumTemps}
		out.NumTemps++
	}
	for b, blk := range fn.Blocks {
		depth := open[b]
		if depth < 0 {
			continue // nothing reaches it
		}
		own := *blk
		own.Instrs = nil
		for _, in := range blk.Instrs {
			next, instrs := p.buffered(in, depth, buffers)
			own.Instrs = append(own.Instrs, instrs...)
			depth = next
		}
		out.Blocks[b] = &own
	}
	return &out
}

// openBuffers returns how many buffers are open where each block starts, -1
// for the ones that nothing reaches. It reports false when that is not known.
func (p *program) openBuffers(fn *ir.Function) ([]int, bool) {
	open := make([]int, len(fn.Blocks))
	for b := range open {
		open[b] = -1
	}
	open[0] = 0
	for todo := []int{0}; len(todo) > 0; {
		b := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		blk := fn.Blocks[b]
		depth := open[b]
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Op == ir.OpConstruct && in.Name == "exit" && depth > 0 {
				return nil, false
			}
			if calledFunction(in) == "ob_start" && (len(in.Args) > 0 || depth == maxBuffers) {
				return nil, false // a function of the program may change the text
			}
			depth, _ = p.buffered(*in, depth, nil)
		}
		if depth > 0 && len(blk.Term.Succs) == 0 {
			return nil, false
		}
		for i, next := range slices.Concat(blk.Term.Succs, blk.Handlers) {
			at := depth
			if i >= len(blk.Term.Succs) {
				at = open[b]
			}
			switch open[next] {
			case -1:
				open[next] = at
				todo = append(todo, next)
			case at:
			default:
				return nil, false
			}
		}
	}
	return open, true
}

// buffered returns how many buffers are open after an instruction, and what
// it does to them. buffers[n] is the one that is written with n open; without
// buffers only the number is meant.
func (p *program) buffered(in ir.Instr, depth int, buffers []ir.Place) (int, []ir.Instr) {
	same := []ir.Instr{in}
	printed := in.Op == ir.OpConstruct && (in.Name == "echo" || in.Name == "print")
	name := calledFunction(&in)
	if !printed && (name == "" || !p.builtin(in.Call)) {
		return depth, same
	}
	if name == "ob_start" {
		if buffers == nil {
			return depth + 1, nil
		}
		return depth + 1, append(same, empty(buffers[depth+1], in.Span))
	}
	if depth == 0 {
		return 0, same
	}
	after := depth
	switch name {
	case "ob_end_clean", "ob_get_clean", "ob_end_flush", "ob_get_flush":
		after--
	}
	if buffers == nil {
		return after, nil
	}
	buffer := buffers[depth]
	if printed {
		return depth, printedInto(in, buffer)
	}
	var out []ir.Instr
	switch name {
	case "ob_get_contents", "ob_get_clean", "ob_get_flush":
		if in.Dst != nil {
			out = append(out, ir.Instr{Op: ir.OpAssign, Dst: in.Dst, Args: []ir.Value{buffer}, Span: in.Span})
		}
	case "ob_end_clean", "ob_end_flush", "ob_clean", "ob_flush":
	default:
		return depth, same
	}
	switch name {
	case "ob_end_flush", "ob_get_flush", "ob_flush":
		echo := ir.Instr{Op: ir.OpConstruct, Name: "echo", Args: []ir.Value{buffer}, Span: in.Span}
		if depth > 1 {
			out = append(out, printedInto(echo, buffers[depth-1])...)
		} else {
			out = append(out, echo)
		}
	}
	if name != "ob_get_contents" {
		out = append(out, empty(buffer, in.Span))
	}
	if in.Dst != nil && len(out) > 0 && out[0].Dst != in.Dst {
		out = append(out, ir.Instr{Op: ir.OpAssign, Dst: in.Dst, Args: []ir.Value{ir.Const{Kind: ir.ConstBool, Text: "true"}}, Span: in.Span})
	}
	return after, out
}

// printedInto returns what adds the values that an instruction prints to a
// buffer.
func printedInto(in ir.Instr, buffer ir.Place) []ir.Instr {
	args := append([]ir.Value{buffer}, in.Args...)
	out := []ir.Instr{{Op: ir.OpConcat, Dst: &buffer, Args: args, Span: in.Span}}
	if in.Dst != nil { // print is an expression, and its value is 1
		out = append(out, ir.Instr{Op: ir.OpAssign, Dst: in.Dst, Args: []ir.Value{ir.Const{Kind: ir.ConstInt, Text: "1"}}, Span: in.Span})
	}
	return out
}

// empty returns the instruction that empties a buffer.
func empty(buffer ir.Place, span ir.Span) ir.Instr {
	return ir.Instr{Op: ir.OpAssign, Dst: &buffer, Args: []ir.Value{ir.Str("")}, Span: span}
}
