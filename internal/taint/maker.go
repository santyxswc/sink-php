/*
 * @file maker.go
 * @brief What the constructor of an object takes from the request, for the objects that are not seen being made.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"

	"github.com/santyxswc/sink-php/internal/ir"
)

// findMakers finds the constructor that runs before each method. What it takes
// from the request is in the object whoever made it: a container of services, or
// a router with new $class(), where no caller of the method can tell.
//
// An object that is followed from its new has the same data from the same
// source, so it is not reported twice.
func (eng *Engine) findMakers() {
	for _, u := range eng.prog.units {
		if u.fn.Kind != ir.FuncMethod || u.fn.Static || methodName(u.fn) == construct {
			continue
		}
		u.makers = eng.prog.findMethod(normName(u.fn.Class), construct)
		for _, maker := range u.makers {
			if !slices.Contains(maker.dependents, u) {
				maker.dependents = append(maker.dependents, u)
			}
		}
	}
}

// construct is the name of the constructors.
const construct = "__construct"

// madeWith returns the object that a method runs on with what its constructor
// took from the request.
func (a *analysis) madeWith(object cell) cell {
	for _, maker := range a.u.makers {
		for _, g := range maker.sum.gifts {
			if g.to.value != theObject {
				continue
			}
			f := g.f.step(a.path, a.declaration(), "kept in the object by `"+maker.fn.Class+"::__construct()`, which runs before this method")
			for i := range f {
				f[i].from.born = g.to.field
			}
			if g.to.field == wholeObject {
				object = object.taint(f)
			} else {
				object = object.withField(g.to.field, f, true)
			}
		}
	}
	return object
}

// outgoing returns taint as it goes out of a method in a slot, and whether it
// does: what the constructor had put in a field of the object, and is still
// there, is not something that the method leaves in it.
func outgoing(it item, to slot) (item, bool) {
	if it.from.born == "" {
		return it, true
	}
	if to.value == theObject && (to.field == it.from.born || to.field == anyProperty) {
		return it, false
	}
	it.from.born = ""
	return it, true
}
