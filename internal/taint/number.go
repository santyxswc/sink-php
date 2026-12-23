/*
 * @file number.go
 * @brief Constants that stand for a number: with their values, a function that compares its argument with
 * FILTER_VALIDATE_INT takes the branch of the filter that it is called with.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// phpNumbers are the constants of PHP that programs compare their own with.
var phpNumbers = map[string]string{
	"FILTER_VALIDATE_INT": "257", "FILTER_VALIDATE_BOOLEAN": "258", "FILTER_VALIDATE_BOOL": "258",
	"FILTER_VALIDATE_FLOAT": "259", "FILTER_VALIDATE_REGEXP": "272", "FILTER_VALIDATE_URL": "273",
	"FILTER_VALIDATE_EMAIL": "274", "FILTER_VALIDATE_IP": "275", "FILTER_VALIDATE_MAC": "276",
	"FILTER_VALIDATE_DOMAIN": "277", "FILTER_SANITIZE_STRING": "513", "FILTER_SANITIZE_STRIPPED": "513",
	"FILTER_SANITIZE_ENCODED": "514", "FILTER_SANITIZE_SPECIAL_CHARS": "515", "FILTER_DEFAULT": "516",
	"FILTER_UNSAFE_RAW": "516", "FILTER_SANITIZE_EMAIL": "517", "FILTER_SANITIZE_URL": "518",
	"FILTER_SANITIZE_NUMBER_INT": "519", "FILTER_SANITIZE_NUMBER_FLOAT": "520",
	"FILTER_SANITIZE_FULL_SPECIAL_CHARS": "522", "FILTER_SANITIZE_ADD_SLASHES": "523", "FILTER_CALLBACK": "1024",
}

// findNumbers collects the constants that the program defines as a number,
// always the same one. Those of a class are kept with its name in lower case,
// as "request::INT".
func (p *program) findNumbers() {
	p.numbers = map[string]string{}
	for name, text := range phpNumbers {
		p.numbers[name] = text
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
				name = lastPart(name)
				text := "" // not a number, or not a known one
				if c, ok := in.Args[1].(ir.Const); ok && c.Kind == ir.ConstInt {
					text = c.Text
				}
				if old, has := p.numbers[name]; has && old != text {
					text = ""
				}
				p.numbers[name] = text
			}
		}
	}
	p.findClassNumbers()
}

// findClassNumbers collects the constants of the classes that hold a number.
// One that a class below gives another value to is left out, since
// static::KIND may be either.
func (p *program) findClassNumbers() {
	own := map[string]string{} // "" when it is not the same everywhere
	for file := range p.byFile {
		for name, text := range file.Numbers {
			class, constant, inClass := strings.Cut(name, "::")
			if !inClass {
				continue
			}
			key := normName(class) + "::" + constant
			if old, has := own[key]; has && old != text {
				text = ""
			}
			own[key] = text
		}
	}
	for key, text := range own {
		if _, has := p.numbers[key]; !has {
			p.numbers[key] = text
		}
		class, constant, _ := strings.Cut(key, "::")
		for _, above := range p.ancestorsOf(class) {
			if other, has := own[above+"::"+constant]; has && other != text {
				p.numbers[above+"::"+constant] = ""
			}
		}
	}
}

// number returns the number that a constant stands for, or "".
func (p *program) number(name string) string {
	class, constant, inClass := strings.Cut(name, "::")
	if !inClass {
		return p.numbers[lastPart(name)]
	}
	class = normName(class)
	for _, c := range append([]string{class}, p.ancestorsOf(class)...) {
		if text, has := p.numbers[c+"::"+constant]; has {
			return text
		}
	}
	return ""
}

// lastPart returns a name without its namespace.
func lastPart(name string) string {
	return name[strings.LastIndexByte(name, '\\')+1:]
}

// withNumbers returns the function with the number of each constant noted next
// to its name. Blocks that change are copied; the function given is not
// modified.
func (p *program) withNumbers(fn *ir.Function) *ir.Function {
	number := func(v ir.Value) (ir.Const, bool) {
		c, ok := v.(ir.Const)
		if !ok || c.Kind != ir.ConstName || c.Alias != "" {
			return c, false
		}
		c.Alias = p.number(c.Text)
		return c, c.Alias != ""
	}
	out := *fn
	changed := false
	for i, param := range fn.Params {
		if param.Default == nil {
			continue
		}
		if c, ok := number(*param.Default); ok {
			if !changed {
				out.Params, changed = slices.Clone(fn.Params), true
			}
			out.Params[i].Default = &c
		}
	}
	copied := false
	for b, blk := range fn.Blocks {
		own := blk
		for i := range blk.Instrs {
			var args []ir.Value
			for j, v := range blk.Instrs[i].Args {
				if c, ok := number(v); ok {
					if args == nil {
						args = slices.Clone(blk.Instrs[i].Args)
					}
					args[j] = c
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
			if !copied {
				out.Blocks, copied = slices.Clone(fn.Blocks), true
			}
			out.Blocks[b] = own
		}
	}
	if !changed && !copied {
		return fn
	}
	return &out
}
