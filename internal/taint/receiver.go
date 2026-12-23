/*
 * @file receiver.go
 * @brief The class of an object whose type is not declared: what a property is given anywhere in the program, and
 * which methods with the right name a call cannot be running.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"

	"github.com/santyxswc/sink-php/internal/ir"
)

// severalClasses marks a property that is given more than one class, or a
// value whose class is not known.
const severalClasses = "?"

// outside stands for the class of an object that is not $this.
const outside = ""

// findPropertyClasses works out, for the properties that a declaration gives
// no class to, the one of the objects they are given: $this->smtp = new
// SMTP(), or a parameter declared with a class. It is kept for each class that
// writes the property, and for the writes on other objects.
func (p *program) findPropertyClasses() {
	p.given = map[string]map[string]string{}
	note := func(owner, name, class string) {
		if class == "" {
			class = severalClasses
		}
		if p.given[name] == nil {
			p.given[name] = map[string]string{}
		}
		if old, has := p.given[name][owner]; has {
			class = p.commonClass(old, class)
		}
		p.given[name][owner] = class
	}
	for _, u := range p.units {
		owner := normName(u.source.Class)
		var made map[int]string // temporaries that hold a new object
		for _, blk := range u.source.Blocks {
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				if in.Op == ir.OpCall && in.Call.Kind == ir.CallNew && in.Dst != nil && in.Dst.IsTemp() {
					if made == nil {
						made = map[int]string{}
					}
					made[in.Dst.ID] = normName(in.Call.Class)
				}
				if in.Dst == nil || len(in.Dst.Path) == 0 {
					continue
				}
				last := in.Dst.Path[len(in.Dst.Path)-1]
				if last.Kind != ir.AccProp || last.Name == "" {
					continue
				}
				from := outside
				if len(in.Dst.Path) == 1 && in.Dst.Root == ir.RootVar && in.Dst.Name == "this" && owner != "" {
					from = owner
				}
				class := ""
				switch {
				case in.Op == ir.OpCall && in.Call.Kind == ir.CallNew:
					class = normName(in.Call.Class)
				case in.Op == ir.OpAssign:
					switch v := in.Args[0].(type) {
					case ir.Const:
						if v.Kind == ir.ConstNull || v.Kind == ir.ConstBool {
							continue // no object at all
						}
					case ir.Place:
						if len(v.Path) > 0 {
							break
						}
						if v.IsTemp() {
							class = made[v.ID]
						} else if v.Root == ir.RootVar {
							class = parameterClass(u.source, v.Name)
						}
					}
				}
				note(from, last.Name, class)
			}
		}
	}
}

// commonClass returns the one of two classes that the other is also of, or
// severalClasses: a parameter declared with an interface, or a new object of a
// class that implements it.
func (p *program) commonClass(a, b string) string {
	switch {
	case a == severalClasses || b == severalClasses:
		return severalClasses
	case p.isSubtype(a, b):
		return b
	case p.isSubtype(b, a):
		return a
	}
	return severalClasses
}

// parameterClass returns the class that a parameter is declared with, when
// the function does not assign it.
func parameterClass(fn *ir.Function, name string) string {
	for _, param := range fn.Params {
		if param.Name != name || param.ByRef || param.Variadic {
			continue
		}
		for _, blk := range fn.Blocks {
			for i := range blk.Instrs {
				if dst := blk.Instrs[i].Dst; dst != nil && isVar(*dst, name) {
					return ""
				}
			}
		}
		return normName(param.Class)
	}
	return ""
}

// givenClass returns the class of what a property of a class is given, or
// nothing when it is not one class.
func (p *program) givenClass(class, name string) string {
	writes := p.given[name]
	if len(writes) == 0 {
		return ""
	}
	out := writes[outside]
	family := append(append([]string{class}, p.ancestorsOf(class)...), p.heirs[class]...)
	for _, c := range family {
		w := writes[c]
		if w == "" {
			continue
		}
		if out == "" {
			out = w
		}
		out = p.commonClass(out, w)
	}
	if out == severalClasses {
		return ""
	}
	return out
}

// possible leaves out of the methods with the name of a call the ones that it
// cannot be running: a static one, or one that takes fewer arguments.
func possible(methods []*unit, in *ir.Instr) []*unit {
	spreads := slices.ContainsFunc(in.Call.ArgInfo, func(i ir.ArgInfo) bool { return i.Spread })
	fits := func(u *unit) bool {
		fn := u.source
		if fn.Static {
			return false
		}
		n := len(fn.Params)
		return spreads || len(in.Args) <= n || n > 0 && fn.Params[n-1].Variadic
	}
	var out []*unit
	for _, u := range methods {
		if fits(u) {
			out = append(out, u)
		}
	}
	return out
}
