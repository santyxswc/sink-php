/*
 * @file spellprop.go
 * @brief What a property of $this may be when it is the key of an element of the session, as in
 * $_SESSION[$this->id]: what the program gives it.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// propWrites are the instructions that write the properties with a name.
type propWrites struct {
	by    []caller
	loose bool // one is changed in a way that is not followed
}

// ownProperty returns the name of the property when a place is one of $this,
// or nothing.
func ownProperty(p ir.Place) string {
	if p.Root == ir.RootVar && p.Name == "this" && len(p.Path) == 1 && p.Path[0].Kind == ir.AccProp && p.Path[0].Key == nil {
		return p.Path[0].Name
	}
	return ""
}

// keyID returns what the spellings of a key are kept under.
func keyID(p ir.Place) cellID {
	id := idOf(p)
	if name := ownProperty(p); name != "" {
		id.name = "this->" + name
	}
	return id
}

// property returns what a property of the objects of a class may be. The
// constructor of the class, or of one it comes from or that comes from it, has
// to give it a value: what it is declared with does not count then.
func (s *speller) property(class, name string) spelling {
	if class == "" || s.eng.prog.opaques[class] {
		return anyText
	}
	w := s.propWrites()[name]
	if w == nil || w.loose {
		return anyText
	}
	here := spot{cell: cellID{name: class + "->" + name}}
	if s.open[here] {
		return spelling{round: true}
	}
	s.open[here] = true
	defer delete(s.open, here)
	var out spelling
	made := false
	for _, c := range w.by {
		if s.ofAnother(c, class) {
			continue
		}
		made = made || strings.HasSuffix(normName(c.from.fn.Name), "::__construct")
		if out.add(s.result(c.from, c.in, nil, nil)); out.unknown {
			return anyText
		}
	}
	if !made {
		return anyText
	}
	return out
}

// ofAnother reports whether a write to a property is on an object that cannot
// be of a class: $this in a class that has nothing to do with it, or a
// variable that only holds objects of one.
func (s *speller) ofAnother(c caller, class string) bool {
	prog, dst := s.eng.prog, *c.in.Dst
	owner := ""
	switch {
	case prog.tests[c.from.file]:
		return true // no request runs it
	case dst.Root != ir.RootVar || len(dst.Path) != 1:
		return false
	case dst.Name == "this":
		owner = normName(c.from.fn.Class)
	default:
		a := &analysis{eng: s.eng, u: c.from, fn: c.from.fn}
		a.inferTypes()
		owner = a.varTypes[dst.Name]
	}
	return prog.hasClass(owner) && !prog.isSubtype(owner, class) && !prog.isSubtype(class, owner) &&
		!slices.ContainsFunc(prog.classes[owner], func(i *classInfo) bool { return i.decl.Kind == ir.ClassTrait })
}

// propWrites indexes the writes to properties. A property that is an array,
// or that is handed over by reference, is not followed.
func (s *speller) propWrites() map[string]*propWrites {
	if s.props != nil {
		return s.props
	}
	s.props = map[string]*propWrites{}
	at := func(name string) *propWrites {
		if s.props[name] == nil {
			s.props[name] = &propWrites{}
		}
		return s.props[name]
	}
	loose := func(v ir.Value) {
		if p, ok := v.(ir.Place); ok {
			for _, acc := range p.Path {
				if acc.Kind == ir.AccProp && acc.Key == nil {
					at(acc.Name).loose = true
				}
			}
		}
	}
	for _, u := range s.eng.prog.units {
		if u.covered {
			continue
		}
		for _, blk := range u.fn.Blocks {
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				switch in.Op {
				case ir.OpAssignRef, ir.OpOpaque:
					for _, v := range in.Args {
						loose(v)
					}
					if in.Dst != nil {
						loose(*in.Dst)
					}
					continue
				case ir.OpIter:
					if in.Name == "value-ref" {
						loose(in.Args[0])
					}
				case ir.OpCall:
					for j, v := range in.Args {
						if s.eng.prog.refs.takes(in, j) {
							loose(v)
						}
					}
				}
				if in.Dst == nil || len(in.Dst.Path) == 0 {
					continue
				}
				last := in.Dst.Path[len(in.Dst.Path)-1]
				if last.Kind != ir.AccProp || last.Key != nil {
					loose(*in.Dst)
					continue
				}
				w := at(last.Name)
				w.by = append(w.by, caller{in, u})
			}
		}
	}
	return s.props
}
