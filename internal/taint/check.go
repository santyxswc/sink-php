/*
 * @file check.go
 * @brief Validators written in the program: what the return of a function says about its arguments, whether it
 * answers true or false, or throws for a value it does not accept.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"

	"github.com/santyxswc/sink-php/internal/ir"
)

// answer holds the kinds that may still be in the value given for a parameter
// when the function returns something true, and when it returns something
// false. A validator leaves none on one of the two, and a function that throws
// for a bad value leaves none on both.
type answer struct {
	yes, no Kinds
}

// either returns what may be left whatever the function returns.
func (w answer) either() Kinds { return w.yes | w.no }

// anyForm returns the kinds of a set whether they are plain, escaped or bare.
func anyForm(k Kinds) Kinds {
	return (k | k>>escapedShift | k>>bareShift) & plainKinds
}

// splitReturns returns the function with "return m", where each way into the
// block gives m its value, made one return for each: that is how "return a &&
// b" is lowered, and it keeps the answer next to the check it comes from.
func splitReturns(fn *ir.Function) *ir.Function {
	out := fn
	for r, blk := range fn.Blocks {
		value, ok := blk.Term.Value.(ir.Place)
		if blk.Term.Kind != ir.TermReturn || len(blk.Instrs) > 0 || !ok || value.Root != ir.RootMerge {
			continue
		}
		for i, from := range fn.Blocks {
			if from.Term.Kind != ir.TermJump || from.Term.Succs[0] != r || given(from, value) == nil {
				continue
			}
			if out == fn {
				clone := *fn
				clone.Blocks = slices.Clone(fn.Blocks)
				out = &clone
			}
			own := *from
			own.Term = blk.Term
			out.Blocks[i] = &own
		}
	}
	return out
}

// given returns the last value that a block assigns to a merge local, or nil.
func given(blk *ir.Block, p ir.Place) ir.Value {
	for i := len(blk.Instrs) - 1; i >= 0; i-- {
		in := &blk.Instrs[i]
		if in.Dst == nil || in.Dst.Root != p.Root || in.Dst.ID != p.ID {
			continue
		}
		if in.Op == ir.OpAssign && len(in.Dst.Path) == 0 {
			return in.Args[0]
		}
		return nil
	}
	return nil
}

// behind follows a value back through negations and conversions to boolean,
// inside a block. It returns the index of the instruction that computed it, or
// -1, and whether the value is true when that instruction gives something true.
func behind(blk *ir.Block, temp int) (def int, holds bool) {
	return behindAt(blk, temp, len(blk.Instrs))
}

// behindAt is behind for the value that a temporary has at an index.
func behindAt(blk *ir.Block, temp, end int) (def int, holds bool) {
	holds = true
	def = definition(blk, temp, end)
	for n := 0; def >= 0 && n < maxNegations; n++ {
		in := &blk.Instrs[def]
		negated := in.Op == ir.OpUnary && in.Name == "!"
		if !negated && (in.Op != ir.OpCast || in.Name != "bool") || len(in.Args) != 1 {
			break
		}
		inner, ok := in.Args[0].(ir.Place)
		if !ok || !inner.IsTemp() {
			break
		}
		holds = holds != negated
		def = definition(blk, inner.ID, def)
	}
	return def, holds
}

// answers records what one return says about the parameters.
func (a *analysis) answers(e *env, blk *ir.Block) {
	a.passes(e, a.answered == nil)
	if a.answered == nil {
		a.answered = make([]answer, len(a.fn.Params))
	}
	yes, no := true, true // what the function may be returning
	var checks []refinement
	value := blk.Term.Value
	if p, ok := value.(ir.Place); ok && p.Root == ir.RootMerge {
		value = given(blk, p)
		if value == nil {
			value = p
		}
	}
	switch v := value.(type) {
	case nil:
		yes = false
	case ir.Const:
		if value, known := truth(v); known {
			yes, no = value, !value
		}
	case ir.Place:
		if !v.IsTemp() {
			break
		}
		def, holds := behind(blk, v.ID)
		if def < 0 {
			break
		}
		checks = a.refinements(blk, def, holds)
	}
	a.settles(e, checks, yes, no)
	for i, p := range a.fn.Params {
		left := a.all
		kept := !p.ByRef && !p.Variadic && !a.reassigned[p.Name] && !scalarType(p.Type)
		if kept {
			left = 0
			for _, it := range e.m["$"+p.Name].whole {
				if it.label == labelParam+i {
					left = anyForm(it.kinds)
				}
			}
			left &^= a.elements(e, ir.Var(p.Name))
		}
		w := answer{left, left}
		for _, r := range checks {
			if !kept || !isVar(r.place, p.Name) || !a.trusts(e, &r) {
				continue
			}
			if r.onTrue {
				w.yes &^= r.kinds
			} else {
				w.no &^= r.kinds
			}
		}
		if yes {
			a.answered[i].yes |= w.yes
		}
		if no {
			a.answered[i].no |= w.no
		}
	}
}

// certain returns the functions that a call runs when there is no doubt about
// them, or nil.
func (a *analysis) certain(in *ir.Instr) []*unit {
	if in.Op != ir.OpCall || in.Call.Partial || a.u.guesses[in] {
		return nil
	}
	return a.u.callees[in]
}

// answersFor returns what the functions of a call leave in the value of
// argument j.
func answersFor(targets []*unit, c *ir.Call, j int) answer {
	const everything = plainKinds
	var out answer
	for _, t := range targets {
		params := bind(t.fn, c, j)
		if len(params) != 1 || spread(c, j) || t.fn.Generator {
			return answer{everything, everything}
		}
		// A function that has not been analyzed yet has not returned yet.
		if t.sum.answers != nil {
			w := t.sum.answers[params[0]]
			out.yes |= w.yes
			out.no |= w.no
		}
	}
	return out
}

// accepted returns the checks that a call has made on its arguments once it
// returns, whatever it returns.
func (a *analysis) accepted(in *ir.Instr) []refinement {
	targets := a.certain(in)
	if len(targets) == 0 || in.Call.Kind == ir.CallNew {
		return nil
	}
	var out []refinement
	for _, s := range settledChecks(targets) {
		if kinds := a.all &^ s.left.either(); kinds != 0 {
			out = append(out, refinement{place: s.place, kinds: kinds, given: givenTo(targets, in, s.place), span: in.Span})
		}
	}
	for j, v := range in.Args {
		// What a method does to its object is not ordered against this.
		p, ok := checkable(v)
		if !ok || p.Name == "this" && in.Call.Kind == ir.CallMethod {
			continue
		}
		if kinds := a.all &^ answersFor(targets, in.Call, j).either(); kinds != 0 {
			out = append(out, refinement{place: p, kinds: kinds, span: in.Span})
		}
		out = append(out, passedTo(targets, in, j, p)...)
	}
	return out
}

// passedPlace is an element or a property of a parameter, with the kinds that
// a check has ruled out.
type passedPlace struct {
	param int
	path  []ir.Accessor
	name  string // the path as text
	kinds Kinds
}

// samePassed compares two of them.
func samePassed(a, b passedPlace) bool {
	return a.param == b.param && a.name == b.name && a.kinds == b.kinds
}

// passes keeps, of the elements of the parameters, the ones that one more
// return has seen checked: check('id', $_GET) says something about
// $_GET['id'] when no way through it leaves that out.
func (a *analysis) passes(e *env, first bool) {
	if first {
		for _, key := range sortedKeys(a.checkedPlaces) {
			place := a.checkedPlaces[key]
			for i, p := range a.fn.Params {
				if place.Root == ir.RootVar && place.Name == p.Name && !p.ByRef && !p.Variadic && !a.reassigned[p.Name] {
					a.passedBy = append(a.passedBy, passedPlace{param: i, path: place.Path, name: key, kinds: a.all})
				}
			}
		}
	}
	a.passedBy = slices.DeleteFunc(a.passedBy, func(p passedPlace) bool {
		place := a.checkedPlaces[p.name]
		return a.all&^(guardKinds(e.m[p.name])|a.elements(e, place)) != 0
	})
}

// passedTo returns what a call has checked of the elements of argument j.
func passedTo(targets []*unit, in *ir.Instr, j int, arg ir.Place) (out []refinement) {
	for i, t := range targets {
		params := bind(t.fn, in.Call, j)
		if len(params) != 1 || spread(in.Call, j) || t.fn.Generator {
			return nil
		}
		var own []refinement
		for _, p := range t.sum.passed {
			if p.param == params[0] {
				place := arg
				for _, acc := range p.path {
					place = place.With(acc)
				}
				own = append(own, refinement{place: place, kinds: p.kinds, span: in.Span})
			}
		}
		if i == 0 {
			out = own
			continue
		}
		out = slices.DeleteFunc(out, func(r refinement) bool {
			return !slices.ContainsFunc(own, func(o refinement) bool { return samePlace(o.place, r.place) })
		})
	}
	return out
}
