/*
 * @file object.go
 * @brief Objects seen property by property: what a method reads from each property of $this and what it leaves
 * in each, so that data stored in one property does not come out of another.
 * @author Santiago Caicedo
 */

package taint

import (
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// wholeObject is the name, in the tables of a summary, of the object as a
// whole: a property whose name is not known, or all of them.
const wholeObject = ""

// objectFlow is what a method does with the object it runs on. Properties
// are named as the fields of a cell are, "->name".
type objectFlow struct {
	toReturn  map[string]Kinds            // kinds of a property that survive to the return value
	fromParam []map[string]Kinds          // kinds of parameter i that end up in a property
	between   map[string]map[string]Kinds // kinds of a property that end up in another one
	source    map[string]fact             // taint the method stores in a property on its own
	sinks     map[string][]sinkReach      // sinks that a property reaches
}

// newObjectFlow returns the flow of a function with some parameters.
func newObjectFlow(params int) objectFlow {
	return objectFlow{
		toReturn:  map[string]Kinds{},
		fromParam: make([]map[string]Kinds, params),
		between:   map[string]map[string]Kinds{},
		source:    map[string]fact{},
		sinks:     map[string][]sinkReach{},
	}
}

// equal reports whether two flows tell callers the same thing.
func (o *objectFlow) equal(p *objectFlow) bool {
	if !sameKinds(o.toReturn, p.toReturn) || len(o.between) != len(p.between) || len(o.source) != len(p.source) ||
		len(o.sinks) != len(p.sinks) || len(o.fromParam) != len(p.fromParam) {
		return false
	}
	for i := range o.fromParam {
		if !sameKinds(o.fromParam[i], p.fromParam[i]) {
			return false
		}
	}
	for from, to := range o.between {
		if !sameKinds(to, p.between[from]) {
			return false
		}
	}
	for prop, f := range o.source {
		if f.kindsOf(labelSource) != p.source[prop].kindsOf(labelSource) {
			return false
		}
	}
	for prop, sinks := range o.sinks {
		if !sameSinks(sinks, p.sinks[prop]) {
			return false
		}
	}
	return true
}

// sameKinds compares two tables of kinds by property.
func sameKinds(a, b map[string]Kinds) bool {
	if len(a) != len(b) {
		return false
	}
	for prop, k := range a {
		if b[prop] != k {
			return false
		}
	}
	return true
}

// addKinds adds kinds to an entry of a table, which it creates if needed.
func addKinds(table *map[string]Kinds, prop string, kinds Kinds) {
	if *table == nil {
		*table = map[string]Kinds{}
	}
	(*table)[prop] |= kinds
}

// labelOf returns the label of what a property of $this holds on entry to
// the function being analyzed. These labels are below zero.
func (eng *Engine) labelOf(prop string) int {
	label, ok := eng.propLabels[prop]
	if !ok {
		eng.props = append(eng.props, prop)
		label = -len(eng.props)
		eng.propLabels[prop] = label
	}
	return label
}

// propertyOf returns the property an object label stands for, and whether
// the label is one.
func (eng *Engine) propertyOf(label int) (string, bool) {
	switch {
	case label == labelThis:
		return wholeObject, true
	case label < 0:
		return eng.props[-label-1], true
	}
	return "", false
}

// opaque reports whether the properties of a class cannot be told apart
// from outside: reading $o->name or $o['name'] runs a method of the class,
// which may return what another property holds.
func (p *program) opaque(class string) bool {
	if class == "" {
		return false
	}
	known, ok := p.opaques[class]
	if !ok {
		known = len(p.findMethod(class, "__get")) > 0 || len(p.findMethod(class, "offsetget")) > 0
		p.opaques[class] = known
	}
	return known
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
	if isProp {
		if p.fixed == nil {
			p.fixed = map[string]bool{}
			for class, infos := range p.classes {
				if !p.opaque(class) {
					continue
				}
				for _, c := range append([]string{class}, p.ancestorsOf(class)...) {
					infos = append(infos[:len(infos):len(infos)], p.classes[c]...)
				}
				for _, info := range infos {
					for _, prop := range info.decl.Props {
						p.fixed[prop.Name] = true
					}
				}
			}
		}
		if p.fixed[name] {
			return ""
		}
	}
	return base + anyProperty
}

// hides reports whether reading a property of $this inside its class may
// return what another property holds.
func (a *analysis) hides(prop string) bool {
	class := normName(a.fn.Class)
	first, _ := outer(prop)
	return a.eng.prog.opaque(class) && !a.eng.prog.declares(class, strings.TrimPrefix(first, "->"))
}

// own narrows the taint of $this as a whole, read through one property, to
// the label of that property.
func (a *analysis) own(p ir.Place, prop string, whole fact) fact {
	if p.Root != ir.RootVar || p.Name != "this" || !strings.HasPrefix(prop, "->") || !a.hasThis() ||
		whole.count(labelThis) == 0 || a.hides(prop) {
		return whole
	}
	out := make(fact, 0, len(whole))
	for _, it := range whole {
		if it.label == labelThis {
			it.label = a.eng.labelOf(prop)
			out = join(out, fact{it})
			continue
		}
		out = join(out, fact{it})
	}
	return out
}

// fieldPath returns the name of the field an access path ends in, as cells
// know it: the first step, and the second when it is a property. The name is
// empty when the first step is not known. exact is false when the path goes
// deeper than the name.
func fieldPath(path []ir.Accessor) (name string, exact bool) {
	if len(path) == 0 {
		return "", true
	}
	name, ok := fieldName(path[0])
	if !ok {
		return "", false
	}
	if len(path) > 1 {
		if prop, ok := fieldName(path[1]); ok && strings.HasPrefix(prop, "->") {
			return name + nested + prop, len(path) == 2
		}
	}
	return name, len(path) == 1
}

// property returns the place of a property of an object.
func property(object ir.Place, prop string) ir.Place {
	path := append([]ir.Accessor(nil), object.Path...)
	for _, name := range strings.Split(prop, nested) {
		path = append(path, ir.Accessor{Kind: ir.AccProp, Name: strings.TrimPrefix(name, "->")})
	}
	object.Path = path
	return object
}

// propertyFact returns what a property of the receiver of a call holds;
// wholeObject asks for everything reachable from it.
func (a *analysis) propertyFact(e *env, recv ir.Value, flat fact, prop string, span ir.Span) fact {
	p, ok := recv.(ir.Place)
	if !ok || prop == wholeObject || a.source(p) != nil {
		return flat
	}
	q := property(p, prop)
	if a.objectSource(q) != 0 {
		return flat
	}
	return a.guarded(e, p, a.readRaw(e, q, span))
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
	if len(src.Path) == 0 && len(dst.Path) == 1 {
		return a.putObject(e, dst, a.cellOf(e, src).mapFacts(func(f fact) fact { return a.guarded(e, src, f) }), span)
	}
	if len(src.Path) != 1 || len(dst.Path) != 0 || a.objectSource(src) != 0 {
		return false
	}
	base, _ := fieldPath(src.Path)
	if base == "" {
		return false
	}
	props := map[string]bool{}
	note := func(name string) {
		if in, ok := outer(name); ok && in == base {
			props[name[len(base)+len(nested):]] = true
		}
	}
	c := a.cellOf(e, src)
	whole := a.own(src, base, c.whole)
	for _, ff := range c.fields {
		note(ff.name)
		if ff.name == base {
			whole = join(whole, ff.f)
		}
	}
	if store := a.eng.stored[src.Name]; store != nil && src.Root == ir.RootVar && a.eng.stores[src.Name] {
		for name := range store.fields {
			note(name)
		}
		a.eng.storeReaders[a.u] = struct{}{}
		kept := join(store.whole, store.fields[base])
		whole = join(whole, kept.step(a.path, span, "read back from `"+shown(src)+"`, where an earlier request kept it"))
	}
	if len(props) == 0 {
		return false
	}
	out := cell{whole: whole}
	for _, prop := range sortedKeys(props) {
		if f := a.readRaw(e, property(src, prop), span); !covers(whole, f) {
			out = out.withField(prop, f, true)
		}
	}
	a.unguard(e, dst)
	out = out.mapFacts(func(f fact) fact {
		f = a.guarded(e, src, f)
		if named(dst) {
			f = f.step(a.path, span, "assigned to `"+dst.String()+"`")
		}
		return f
	})
	e.set(a.key(dst), out)
	return true
}

// putObject stores an object in a field of a variable with its properties
// apart. It reports false when the value has no properties to tell apart or
// the field is not known, and has then done nothing.
func (a *analysis) putObject(e *env, dst ir.Place, c cell, span ir.Span) bool {
	if name, exact := fieldPath(dst.Path); name == "" || !exact || len(dst.Path) != 1 || a.source(dst) != nil {
		return false
	}
	rest := cell{whole: c.whole}
	var props []fieldFact
	for _, ff := range folded(c.fields) {
		if strings.HasPrefix(ff.name, "->") {
			props = append(props, ff)
		} else {
			rest.whole = join(rest.whole, ff.f)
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

// leaveObject records in the summary what the function leaves in $this.
func (a *analysis) leaveObject(e *env) {
	this := ir.Var("this")
	c := a.cellOf(e, this)
	opaque := a.eng.prog.opaque(normName(a.fn.Class))
	var record func(prop string, f fact)
	record = func(prop string, f fact) {
		if opaque && prop != wholeObject && prop != anyProperty {
			record(anyProperty, f)
		}
		if !strings.HasPrefix(prop, "->") {
			prop = wholeObject
		}
		flow := &a.sum.object
		for _, it := range a.guarded(e, this, f) {
			from, own := a.eng.propertyOf(it.label)
			switch {
			case own:
				if from != prop {
					table := flow.between[from]
					addKinds(&table, prop, it.kinds)
					flow.between[from] = table
				}
			case it.label == labelSource:
				flow.source[prop] = join(flow.source[prop], fact{it})
			case it.label-labelParam < len(flow.fromParam):
				addKinds(&flow.fromParam[it.label-labelParam], prop, it.kinds)
			}
		}
	}
	record(wholeObject, c.whole)
	for _, ff := range c.fields {
		record(ff.name, ff.f)
	}
}
