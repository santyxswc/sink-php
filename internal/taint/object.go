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

// own narrows the taint of $this as a whole, read through one property, to
// the label of that property.
func (a *analysis) own(p ir.Place, prop string, whole fact) fact {
	if p.Root != ir.RootVar || p.Name != "this" || !strings.HasPrefix(prop, "->") || !a.hasThis() ||
		whole.count(labelThis) == 0 || a.eng.prog.opaque(normName(a.fn.Class)) {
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

// propertyFact returns what a property of the receiver of a call holds;
// wholeObject asks for everything reachable from it. An object that is
// itself an element or a property is not told apart further.
func (a *analysis) propertyFact(e *env, recv ir.Value, flat fact, prop string) fact {
	p, ok := recv.(ir.Place)
	if !ok || prop == wholeObject || len(p.Path) != 0 || a.source(p) != nil {
		return flat
	}
	c := a.cellOf(e, p)
	return a.guarded(e, p, join(a.own(p, prop, c.whole), c.field(prop)))
}

// writeProperty adds taint to a property of the receiver of a call.
func (a *analysis) writeProperty(e *env, recv ir.Value, prop string, f fact) {
	p, ok := recv.(ir.Place)
	if ok && prop != wholeObject && len(p.Path) == 0 {
		p.Path = []ir.Accessor{{Kind: ir.AccProp, Name: strings.TrimPrefix(prop, "->")}}
		a.weakWrite(e, p, f)
		return
	}
	a.weakWrite(e, recv, f)
}

// leaveObject records in the summary what the function leaves in $this.
func (a *analysis) leaveObject(e *env) {
	this := ir.Var("this")
	c := a.cellOf(e, this)
	opaque := a.eng.prog.opaque(normName(a.fn.Class))
	record := func(prop string, f fact) {
		if opaque || !strings.HasPrefix(prop, "->") {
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
