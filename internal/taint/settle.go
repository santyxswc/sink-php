/*
 * @file settle.go
 * @brief What a function does to the request itself: after check_id(), which stops when $_GET['id'] is not a number,
 * that element is safe to read, here or in another function.
 * @author Santiago Caicedo
 */

package taint

import (
	"maps"
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// settled is an element of the request with what a function leaves in it when
// it returns something true and when it returns something false.
type settled struct {
	place ir.Place
	left  answer
}

// filled is an element of the request that a function always gives the value
// of a parameter to, as function set($v) { $_GET['id'] = $v; } does.
type filled struct {
	place ir.Place
	param int
}

// requests is what the summary of a function says about the request. The
// lists are sorted by place.
type requests struct {
	settles []settled
	fills   []filled
	stirs   []stirred
}

// stirred is an element of the request that may be given data that is not
// clean: always, or only when one of some parameters is not.
type stirred struct {
	place ir.Place
	given uint64 // the parameters, as bits; none when it is whatever they are
}

// equal reports whether two of them tell a caller the same thing.
func (r *requests) equal(o *requests) bool {
	same := func(a, b ir.Place) bool { return a.String() == b.String() }
	return slices.EqualFunc(r.settles, o.settles, func(a, b settled) bool { return a.left == b.left && same(a.place, b.place) }) &&
		slices.EqualFunc(r.fills, o.fills, func(a, b filled) bool { return a.param == b.param && same(a.place, b.place) }) &&
		slices.EqualFunc(r.stirs, o.stirs, func(a, b stirred) bool { return a.given == b.given && same(a.place, b.place) })
}

// changes reports whether the function may write an element of the request.
func (r *requests) changes(p ir.Place) bool {
	name := p.String()
	return slices.ContainsFunc(r.stirs, func(q stirred) bool { return q.place.String() == name }) ||
		slices.ContainsFunc(r.fills, func(f filled) bool { return f.place.String() == name })
}

// settles records what one return says about the elements of the request that
// the function checks. The checks are the ones behind the value it returns.
func (a *analysis) settles(e *env, checks []refinement, yes, no bool) {
	if a.fn.Kind == ir.FuncMain {
		return
	}
	for key, p := range a.checkedPlaces {
		if !sourceElement(a, p) {
			continue
		}
		left := a.all &^ guardKinds(e.m[key])
		w := answer{left, left}
		for i := range checks {
			r := &checks[i]
			if r.falsy && !r.onTrue || r.place.Root != p.Root || r.place.String() != p.String() || !a.trusts(e, r) {
				continue
			}
			if r.onTrue {
				w.yes &^= r.kinds
			} else {
				w.no &^= r.kinds
			}
		}
		if a.settledBy == nil {
			a.settledBy = map[string]answer{}
		}
		old := a.settledBy[key]
		if yes {
			old.yes |= w.yes
		}
		if no {
			old.no |= w.no
		}
		a.settledBy[key] = old
	}
}

// requests returns that part of the summary, once all the function was seen.
func (a *analysis) requests() requests {
	var out requests
	for _, key := range slices.Sorted(maps.Keys(a.settledBy)) {
		if left := a.settledBy[key]; left.yes&a.all != a.all || left.no&a.all != a.all {
			out.settles = append(out.settles, settled{a.checkedPlaces[key], left})
		}
	}
	for _, key := range slices.Sorted(maps.Keys(a.filledBy)) {
		if _, dirty := a.stirredBy[key]; !dirty {
			out.fills = append(out.fills, a.filledBy[key])
		}
	}
	for _, key := range slices.Sorted(maps.Keys(a.stirredBy)) {
		out.stirs = append(out.stirs, a.stirredBy[key])
	}
	return out
}

// putPrefix starts the name under which the state has what the function gave
// to an element of the request.
const putPrefix = "p:"

// puts stores data that is not clean in an element of the request. When it is
// only what parameters gave, the element holds that and nothing of what the
// request sent.
func (a *analysis) puts(e *env, dst ir.Place, f fact) {
	name := dst.String()
	if _, only := a.givers(f); only {
		e.set(guardPrefix+name, guardCell(a.all))
		e.set(putPrefix+name, cell{whole: f})
	} else {
		e.set(guardPrefix+name, cell{})
		a.takeOut(e, dst)
	}
	a.stirs(dst, f)
}

// takeOut forgets what the function gave to an element of the request.
func (a *analysis) takeOut(e *env, p ir.Place) {
	if key := putPrefix + p.String(); len(e.m[key].whole) > 0 {
		e.set(key, cell{})
	}
}

// putThere returns what the function gave to an element of the request.
func (a *analysis) putThere(e *env, p ir.Place) fact {
	if a.guardKeys == nil || !sourceElement(a, p) {
		return nil
	}
	return e.m[putPrefix+p.String()].whole
}

// stirs notes that an element of the request is given data that is not
// clean. When it is a parameter as it came, in the block that every call
// runs, the caller is told which one.
func (a *analysis) stirs(dst ir.Place, f fact) {
	if !a.report || a.fn.Kind == ir.FuncMain {
		return
	}
	key := guardPrefix + dst.String()
	if i := f[0].label - labelParam; a.first && len(f) == 1 && i >= 0 && i < 64 && i < len(a.fn.Params) && f[0].kinds == a.input {
		p := &a.fn.Params[i]
		if old, has := a.filledBy[key]; !p.ByRef && !p.Variadic && (!has || old.param == i) {
			if a.filledBy == nil {
				a.filledBy = map[string]filled{}
			}
			a.filledBy[key] = filled{dst, i}
			return
		}
	}
	given, _ := a.givers(f)
	a.stirredTo(dst, given)
}

// stirredTo joins what one instruction says about an element with the rest.
func (a *analysis) stirredTo(p ir.Place, given uint64) {
	key := guardPrefix + p.String()
	if old, has := a.stirredBy[key]; has {
		if given |= old.given; old.given == 0 {
			given = 0
		}
	}
	if a.stirredBy == nil {
		a.stirredBy = map[string]stirred{}
	}
	a.stirredBy[key] = stirred{p, given}
}

// givers returns the parameters that a fact comes from, and whether it comes
// from nothing else.
func (a *analysis) givers(f fact) (params uint64, only bool) {
	for _, it := range f {
		from, isInput := a.slotOf(it.label)
		if !isInput || from.value <= theObject || from.value > min(len(a.fn.Params), 64) {
			return 0, false
		}
		params |= 1 << (from.value - 1)
	}
	return params, params != 0
}

// itself reports whether all of a fact is what the request sent in one of its
// elements: $_GET['id'] = $_GET['id'] changes nothing.
func itself(dst ir.Place, f fact) bool {
	what := "`" + dst.String() + "`"
	for _, it := range f {
		if it.label != labelSource || !fresh(it.why, what) {
			return false
		}
	}
	return true
}

// fresh reports whether data entered through a place in this request, and was
// not kept by an earlier one.
func fresh(why *Step, what string) bool {
	for ; why != nil; why = why.Prev {
		if strings.HasPrefix(why.Text, "read back from ") {
			return false
		}
		if why.Prev == nil {
			return why.What() == what
		}
	}
	return false
}

// settledChecks returns what the functions of a call leave checked in the
// request.
func settledChecks(targets []*unit) []settled {
	if len(targets) == 0 || targets[0].fn.Generator {
		return nil
	}
	out := slices.Clone(targets[0].sum.requests.settles)
	for _, t := range targets[1:] {
		if t.fn.Generator {
			return nil
		}
		out = slices.DeleteFunc(out, func(s settled) bool {
			name := s.place.String()
			return !slices.ContainsFunc(t.sum.requests.settles, func(o settled) bool { return o.left == s.left && o.place.String() == name })
		})
	}
	return out
}

// givenTo returns the arguments of a call that end up in an element of the
// request.
func givenTo(targets []*unit, in *ir.Instr, p ir.Place) (out []ir.Value) {
	name := p.String()
	for _, t := range targets {
		var params uint64
		for _, s := range t.sum.requests.stirs {
			if s.place.String() == name {
				params |= s.given
			}
		}
		for _, w := range t.sum.requests.fills {
			if w.place.String() == name {
				params |= 1 << w.param
			}
		}
		if params == 0 {
			continue
		}
		for j, v := range in.Args {
			if slices.ContainsFunc(bind(t.fn, in.Call, j), func(i int) bool { return i < 64 && params&(1<<i) != 0 }) {
				out = append(out, v)
			}
		}
	}
	return out
}

// asked returns the part of a fact that a function read from the request and
// that was not checked here before the call.
func (a *analysis) asked(e *env, t *unit, f fact) fact {
	if a.guardKeys == nil {
		return f
	}
	for key, p := range a.checkedPlaces {
		kinds := guardKinds(e.m[key])
		if kinds == 0 || !sourceElement(a, p) || t.sum.requests.changes(p) {
			continue
		}
		what := "`" + p.String() + "`"
		var left fact
		for _, it := range f {
			if it.label == labelSource && fresh(it.why, what) {
				left = append(left, fact{it}.without(kinds)...)
			} else {
				left = append(left, it)
			}
		}
		f = left
	}
	return f
}

// rewrites applies to the request what the functions of a call write in it.
func (a *analysis) rewrites(e *env, in *ir.Instr, targets []*unit, args []fact) {
	sure := len(targets) == 1 && len(a.certain(in)) == 1
	for _, t := range targets {
		for _, s := range t.sum.requests.stirs {
			var f fact
			for j := range args {
				for _, i := range bind(t.fn, in.Call, j) {
					if i < 64 && s.given&(1<<i) != 0 {
						f = join(f, args[j])
						if len(args[j]) == 0 && a.mayHold(in.Args[j]) {
							f = join(f, a.read(e, property(in.Args[j].(ir.Place), anyElement), in.Span))
						}
					}
				}
			}
			if s.given == 0 {
				a.stir(e, s.place, 0)
			} else if len(f) > 0 {
				given, _ := a.givers(f)
				a.stir(e, s.place, given)
			}
		}
		for _, w := range t.sum.requests.fills {
			var f fact
			known := sure
			for j := range args {
				if params := bind(t.fn, in.Call, j); slices.Contains(params, w.param) {
					f = join(f, args[j])
					known = known && len(params) == 1 && !spread(in.Call, j)
				}
			}
			if known {
				a.write(e, w.place, f, in.Span)
			} else {
				a.stir(e, w.place, 0)
			}
		}
	}
}

// stir forgets what was checked of an element of the request.
func (a *analysis) stir(e *env, p ir.Place, given uint64) {
	key := guardPrefix + p.String()
	if _, ok := e.m[key]; ok {
		e.set(key, cell{})
	}
	a.takeOut(e, p)
	if a.report && a.fn.Kind != ir.FuncMain {
		a.stirredTo(p, given)
	}
}
