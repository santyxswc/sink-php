/*
 * @file pattern.go
 * @brief Regular expressions kept in a constant, as define('PATTERN_ID', '/^\d+$/'), put where the constant is used.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// findPatterns collects the constants of the program that hold a regular
// expression. The others are left alone: many are settings, and with
// define('DB', 'mysql') written in, the code for the other databases would
// count as code that never runs.
func (p *program) findPatterns() {
	p.patterns = map[string]string{}
	clash := map[string]bool{}
	add := func(name, text string) {
		if old, has := p.patterns[name]; has && old != text {
			clash[name] = true
		}
		p.patterns[name] = text // what is not an expression counts for the clash
	}
	for file := range p.byFile {
		for name, text := range file.Texts {
			add(name, text)
		}
	}
	for _, u := range p.units {
		for _, blk := range u.source.Blocks {
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				if calledFunction(in) != "define" || len(in.Args) < 2 {
					continue
				}
				name, ok := constString(in.Args, 0)
				if !ok {
					continue
				}
				name = name[strings.LastIndexByte(name, '\\')+1:]
				if text, ok := constString(in.Args, 1); ok {
					add(name, text)
				} else {
					clash[name] = true
				}
			}
		}
	}
	for name, text := range p.patterns {
		if clash[name] || !isPattern(text) {
			delete(p.patterns, name)
		}
	}
}

// isPattern reports whether a text is written as a regular expression: with
// the same delimiter at both ends and only flags after it.
func isPattern(text string) bool {
	if len(text) < 3 || !strings.ContainsRune("/#~%!@", rune(text[0])) {
		return false
	}
	end := strings.LastIndexByte(text, text[0])
	return end > 1 && strings.Trim(text[end+1:], "imsxuADSUXJn") == ""
}

// withPatterns returns a function with the regular expressions written where
// it uses their constants, or the same function when it uses none.
func (p *program) withPatterns(fn *ir.Function) *ir.Function {
	if len(p.patterns) == 0 {
		return fn
	}
	out := fn
	for b, blk := range fn.Blocks {
		own := blk
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Op != ir.OpCall && in.Op != ir.OpAssign {
				continue
			}
			var args []ir.Value
			for j, v := range in.Args {
				c, ok := v.(ir.Const)
				if !ok || c.Kind != ir.ConstName {
					continue
				}
				name := c.Text
				if !strings.Contains(name, "::") {
					name = name[strings.LastIndexByte(name, '\\')+1:]
				}
				if text, ok := p.patterns[name]; ok {
					if args == nil {
						args = slices.Clone(in.Args)
					}
					args[j] = ir.Str(text)
				}
			}
			if args == nil {
				continue
			}
			if own == blk {
				clone := *blk
				clone.Instrs = slices.Clone(blk.Instrs)
				own = &clone
			}
			own.Instrs[i].Args = args
		}
		if own != blk {
			if out == fn {
				clone := *fn
				clone.Blocks = slices.Clone(fn.Blocks)
				out = &clone
			}
			out.Blocks[b] = own
		}
	}
	return out
}
