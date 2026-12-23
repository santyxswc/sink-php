/*
 * @file label.go
 * @brief Constants of a class that hold a text, as User::KEY, put where they are the key of an element or the
 * argument of a call: $_SESSION[User::KEY] is one element and not any of them.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// findLabels collects the constants of the classes that hold a text. The ones
// made by define() are left out: many are settings, and code for another value
// of a setting would count as code that never runs. So is a constant that a
// class below gives another value to, since static::KEY may be either.
func (p *program) findLabels() {
	p.labels = map[string]string{}
	clash := map[string]bool{}
	for file := range p.byFile {
		for name, text := range file.Texts {
			if !strings.Contains(name, "::") {
				continue
			}
			if old, has := p.labels[name]; has && old != text {
				clash[name] = true
			}
			p.labels[name] = text
		}
	}
	declared := map[string]string{} // by class in lower case and constant
	key := func(class, constant string) string { return normName(class) + "::" + constant }
	for name := range p.labels {
		class, constant, _ := strings.Cut(name, "::")
		declared[key(class, constant)] = name
	}
	for name, text := range p.labels {
		class, constant, _ := strings.Cut(name, "::")
		for _, above := range p.ancestorsOf(normName(class)) {
			if other, has := declared[key(above, constant)]; has && p.labels[other] != text {
				clash[other] = true
			}
		}
	}
	for name := range clash {
		delete(p.labels, name)
	}
}

// label returns the text of a constant of a class.
func (p *program) label(v ir.Value) (ir.Value, bool) {
	c, ok := v.(ir.Const)
	if !ok || c.Kind != ir.ConstName {
		return v, false
	}
	text, ok := p.labels[c.Text]
	if !ok {
		return v, false
	}
	return ir.Str(text), true
}

// labelled returns a place with the texts of the constants among its keys.
func (p *program) labelled(v ir.Value) (ir.Value, bool) {
	place, ok := v.(ir.Place)
	if !ok {
		return v, false
	}
	changed := false
	for i, acc := range place.Path {
		if acc.Kind != ir.AccIndex {
			continue
		}
		key, ok := p.label(acc.Key)
		if !ok {
			key, ok = p.labelled(acc.Key)
		}
		if !ok {
			continue
		}
		if !changed {
			place.Path, changed = slices.Clone(place.Path), true
		}
		place.Path[i].Key = key
	}
	return place, changed
}

// withLabels returns a function with the texts of the constants of classes
// written where it uses them as a key or as an argument, or the same function
// when it uses none.
func (p *program) withLabels(fn *ir.Function) *ir.Function {
	if len(p.labels) == 0 {
		return fn
	}
	out := fn
	for b, blk := range fn.Blocks {
		own := blk
		for i := range blk.Instrs {
			in := blk.Instrs[i]
			changed := false
			replace := func(values []ir.Value, constants bool) []ir.Value {
				own := values
				for j, v := range values {
					next, ok := p.labelled(v)
					if !ok && constants {
						next, ok = p.label(v)
					}
					if !ok {
						continue
					}
					if &own[0] == &values[0] {
						own = slices.Clone(values)
					}
					own[j], changed = next, true
				}
				return own
			}
			in.Args = replace(in.Args, in.Op == ir.OpCall)
			in.Keys = replace(in.Keys, in.Op == ir.OpArray)
			if in.Dst != nil {
				if v, ok := p.labelled(*in.Dst); ok {
					dst := v.(ir.Place)
					in.Dst, changed = &dst, true
				}
			}
			if !changed {
				continue
			}
			if own == blk {
				clone := *blk
				clone.Instrs = slices.Clone(blk.Instrs)
				own = &clone
			}
			own.Instrs[i] = in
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
