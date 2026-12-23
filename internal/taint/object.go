/*
 * @file object.go
 * @brief Objects seen property by property: what a method reads from each property of $this and what it leaves
 * in each, so that data stored in one property does not come out of another.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// wholeObject is the name, in the tables of a summary, of the object as a
// whole: a property whose name is not known, or all of them.
const wholeObject = ""

// opaque reports whether the properties of a class cannot be told apart
// from outside: reading $o->name or $o['name'] runs a method of the class,
// which may return what another property holds.
func (p *program) opaque(class string) bool {
	return p.opaques[class]
}

// findOpaque works out which classes are opaque, and the properties they
// declare.
func (p *program) findOpaque() {
	for class := range p.classes {
		if len(p.findMethod(class, "__get")) == 0 && len(p.findMethod(class, "offsetget")) == 0 {
			continue
		}
		p.opaques[class] = true
		for _, c := range append([]string{class}, p.ancestorsOf(class)...) {
			for _, info := range p.classes[c] {
				for _, prop := range info.decl.Props {
					p.fixed[prop.Name] = true
				}
			}
		}
	}
}

// anyProperty is the field where an object of an opaque class also keeps
// what is in each of its properties, for the reads that run its code.
const anyProperty = "->*"

// declares reports whether a class or one it inherits from declares a
// property. PHP runs __get() only for the ones that are not declared.
func (p *program) declares(class, name string) bool {
	for _, c := range append([]string{class}, p.ancestorsOf(class)...) {
		for _, info := range p.classes[c] {
			for _, prop := range info.decl.Props {
				if prop.Name == name && !prop.Static {
					return true
				}
			}
		}
	}
	return false
}

// magic returns the field to read besides the one named, when reading it
// may run __get() or offsetGet() of an object: a property that no opaque
// class of the program declares, or an element. It is empty otherwise.
func (p *program) magic(field string) string {
	base, last := "", field
	if b, ok := outer(field); ok {
		base, last = b+nested, field[len(b)+len(nested):]
	}
	name, isProp := strings.CutPrefix(last, "->")
	if isProp && p.fixed[name] {
		return ""
	}
	return base + anyProperty
}

// hides reports whether reading a property of $this inside its class may
// return what another property holds.
func (a *analysis) hides(prop string) bool {
	class := normName(a.fn.Class)
	first := top(prop)
	return a.eng.prog.opaque(class) && !a.eng.prog.declares(class, strings.TrimPrefix(first, "->"))
}

// fieldPath returns the name of the field an access path ends in, as cells
// know it: its first maxDepth steps. The name is empty when the first step is
// a property whose name is not known. exact is false when the path
// goes deeper than the name, or through a key that is not known.
func fieldPath(path []ir.Accessor) (name string, exact bool) {
	if len(path) == 0 {
		return "", true
	}
	name, exact = fieldName(path[0])
	if name == "" {
		return "", false
	}
	for i, acc := range path[1:] {
		inner, fixed := fieldName(acc)
		if inner == "" || i+2 > maxDepth {
			return name, false
		}
		name, exact = name+nested+inner, exact && fixed
	}
	return name, exact
}

// property returns the place of a field of a value.
func property(object ir.Place, field string) ir.Place {
	path := append([]ir.Accessor(nil), object.Path...)
	for _, name := range strings.Split(field, nested) {
		switch {
		case name == anyElement:
			path = append(path, ir.Accessor{Kind: ir.AccIndex})
		case name == anyKey:
			path = append(path, ir.Accessor{Kind: ir.AccIndex, Key: ir.SpreadKey})
		case strings.HasPrefix(name, "["):
			path = append(path, ir.Accessor{Kind: ir.AccIndex, Key: ir.Const{Kind: ir.ConstString, Text: name[1:]}})
		case strings.HasPrefix(name, "::"):
			path = append(path, ir.Accessor{Kind: ir.AccStaticProp, Name: name[2:]})
		default:
			path = append(path, ir.Accessor{Kind: ir.AccProp, Name: strings.TrimPrefix(name, "->")})
		}
	}
	object.Path = path
	return object
}

// propertyFact returns what a property of the receiver of a call holds;
// wholeObject asks for everything reachable from it.
func (a *analysis) propertyFact(e *env, recv ir.Value, flat fact, prop string, span ir.Span) fact {
	p, ok := recv.(ir.Place)
	if !ok || prop == wholeObject {
		return flat
	}
	q := property(p, prop)
	if a.source(p) != nil || a.source(q) != nil {
		if strings.Contains(prop, anyElement) || strings.Contains(prop, anyKey) || a.source(q) == nil {
			return flat
		}
		return a.read(e, q, span)
	}
	if a.objectSource(q) != 0 {
		return flat
	}
	return a.guarded(e, p, a.readRaw(e, q, span, readAll))
}

// driverMethods are methods that the database classes of PHP have too. When
// the class of an object is not known, a call to one of them is more likely
// a read of a result than the method of the program with that name.
var driverMethods = map[string]bool{
	"fetch": true, "fetchall": true, "fetchcolumn": true, "fetchobject": true, "fetcharray": true,
	"fetch_all": true, "fetch_array": true, "fetch_assoc": true, "fetch_column": true, "fetch_object": true, "fetch_row": true,
	"rowcount": true, "columncount": true, "closecursor": true,
}

// writtenTo returns what was stored in one property of an object by name,
// without the taint of the object as a whole. Rows read from a table taint
// a result as a whole; they are not in the properties of the class whose
// method was guessed.
func (a *analysis) writtenTo(e *env, recv ir.Value, prop string) fact {
	p, ok := recv.(ir.Place)
	if !ok || prop == wholeObject || a.source(p) != nil {
		return nil
	}
	name, _ := fieldPath(property(p, prop).Path)
	if name == "" {
		return nil
	}
	var out fact
	for _, ff := range a.cellOf(e, p).fields {
		if within(ff.name, name) {
			out = join(out, ff.f)
		}
	}
	return out
}

// writeProperty adds taint to a property of the receiver of a call.
func (a *analysis) writeProperty(e *env, recv ir.Value, prop string, f fact) {
	if p, ok := recv.(ir.Place); ok && prop != wholeObject && a.source(p) == nil {
		recv = property(p, prop)
	}
	a.weakWrite(e, recv, f)
}

// moveObject copies an object between a variable and a field, an element of
// the session for one, with its properties apart. It reports false when the
// value is not such an object, and has then done nothing.
func (a *analysis) moveObject(e *env, dst, src ir.Place, span ir.Span) bool {
	if a.source(dst) != nil || a.source(src) != nil {
		return false
	}
	if len(src.Path) == 0 && len(dst.Path) > 0 {
		return a.putObject(e, dst, a.cellOf(e, src).mapFacts(func(f fact) fact { return a.guarded(e, src, f) }), span)
	}
	if len(dst.Path) != 0 {
		return false
	}
	out, ok := a.takeObject(e, src, span)
	if !ok {
		return false
	}
	a.unguard(e, dst)
	if named(dst) {
		out = out.mapFacts(func(f fact) fact { return f.step(a.path, span, "assigned to `"+dst.String()+"`") })
	}
	e.set(a.key(dst), out)
	return true
}

// takeObject reads an object or an array out of a field of a variable, with
// its own fields apart. It reports false when none of them is known.
func (a *analysis) takeObject(e *env, src ir.Place, span ir.Span) (cell, bool) {
	if len(src.Path) == 0 || len(src.Path) >= maxDepth || a.source(src) != nil || a.objectSource(src) != 0 {
		return cell{}, false
	}
	base, _ := fieldPath(src.Path)
	if base == "" || depth(base) < len(src.Path) {
		return cell{}, false
	}
	props := map[string]bool{}
	note := func(name string) {
		if related, deeper := overlaps(name, base); related && deeper {
			props[strings.Join(strings.Split(name, nested)[len(src.Path):], nested)] = true
		}
	}
	c := a.cellOf(e, src)
	for _, ff := range c.fields {
		note(ff.name)
	}
	whole, all := c.look(base, false)
	if !all {
		whole = join(a.narrow(src, base, c.whole.under(base)), whole)
	}
	if store := a.eng.stored[src.Name]; store != nil && src.Root == ir.RootVar && a.eng.stores[src.Name] {
		for name := range store.fields {
			note(name)
		}
		a.readsStore = true
		kept := join(store.whole, store.fields[base])
		for in, ok := outer(base); ok; in, ok = outer(in) {
			kept = join(kept, store.fields[in].loosen())
		}
		whole = join(whole, kept.step(a.path, span, "read back from `"+shown(src)+"`, where an earlier request kept it"))
	}
	if len(props) == 0 {
		return cell{}, false
	}
	out := cell{whole: whole}
	for _, prop := range sortedKeys(props) {
		// The keys of an array inside are a field of their own.
		how := readAsText
		if strings.HasSuffix(prop, anyKey) {
			how = readAll
		}
		if f := a.readRaw(e, property(src, prop), span, how); !covers(whole, f) {
			out = out.withField(prop, f, true)
		}
	}
	return out.mapFacts(func(f fact) fact { return a.guarded(e, src, f) }), true
}

// putObject stores an object in a field of a variable with its properties
// apart. It reports false when the value has no properties to tell apart or
// the field is not known, and has then done nothing.
func (a *analysis) putObject(e *env, dst ir.Place, c cell, span ir.Span) bool {
	if name, _ := fieldPath(dst.Path); name == "" || depth(name) < len(dst.Path) || len(dst.Path) >= maxDepth || a.source(dst) != nil {
		return false
	}
	rest := cell{whole: c.whole}
	var props []fieldFact
	steps := maxDepth - len(dst.Path)
	// Keys that are too deep to be told apart are left out. They are not part
	// of the value they would be joined with.
	fields := slices.DeleteFunc(slices.Clone(c.fields), func(ff fieldFact) bool {
		return depth(ff.name) > steps && strings.HasSuffix(ff.name, anyKey)
	})
	for _, ff := range folded(fields, steps) {
		if len(ff.f) > 0 {
			props = append(props, ff)
		}
	}
	if len(props) == 0 {
		return false
	}
	a.write(e, dst, rest.whole, span)
	for _, ff := range props {
		f := ff.f
		if named(dst) {
			f = f.step(a.path, span, "assigned to `"+dst.String()+"`")
		}
		a.weakWrite(e, property(dst, ff.name), f)
	}
	return true
}

// scalar reports whether every declaration of a property of a class gives it
// a type that holds only numbers and booleans.
func (p *program) scalar(class string, acc ir.Accessor) bool {
	if acc.Kind != ir.AccProp || acc.Name == "" {
		return false
	}
	found := false
	for _, c := range append([]string{class}, p.ancestorsOf(class)...) {
		for _, info := range p.classes[c] {
			for _, prop := range info.decl.Props {
				if prop.Name == acc.Name && !prop.Static {
					if !scalarType(prop.Type) {
						return false
					}
					found = true
				}
			}
		}
	}
	return found
}
