/*
 * @file fact.go
 * @brief Abstract values of the taint analysis: taint items with their kinds and provenance, facts as sets of
 * items, cells that hold the taint of a variable and of its fields, and the state with its join.
 * @author Santiago Caicedo
 */

package taint

import (
	"sort"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// Step is one link in the path that brought tainted data to a value: where
// it happened and what happened. Steps form a chain back to the source
// through Prev, and a finding prints the chain as its trace.
type Step struct {
	Path string // file the step is in
	Span ir.Span
	Text string
	What string // first step only: the expression the data came from
	Prev *Step

	depth int
}

// maxStepDepth bounds the length of a provenance chain. Loops can extend a
// chain on every iteration; past the bound a value keeps its provenance.
const maxStepDepth = 40

// extend returns a chain with one more step, unless the step is at the same
// place as the last one or the chain is at its bound.
func (s *Step) extend(path string, span ir.Span, text string) *Step {
	if s == nil {
		return &Step{Path: path, Span: span, Text: text}
	}
	if s.depth >= maxStepDepth || (s.Span == span && s.Path == path) {
		return s
	}
	return &Step{Path: path, Span: span, Text: text, Prev: s, depth: s.depth + 1}
}

// Labels say where the taint of an item comes from.
const (
	labelSource = 0 // a source of the model
	labelThis   = 1 // $this on entry to the function being analyzed
	labelParam  = 2 // labelParam+i is parameter i on entry
)

// origin identifies where real taint entered the program: the place of the
// expression that read the source.
type origin struct {
	path string
	span ir.Span

	// via is set while the taint is inside a file that was included: it is
	// the code that included the file and brought the taint in. A file is
	// analyzed once for everything that includes it, and this is what
	// keeps the data of one includer from coming out in another.
	via *unit
}

// item is taint from one origin.
type item struct {
	// label is labelSource for real taint. The other labels mark data that
	// is tainted only if the caller passes tainted data; they exist to
	// build the summary of the function.
	label int

	// from tells real taint from different sources apart, so that a sink
	// several sources reach is reported for each of them. It is the zero
	// value for the other labels.
	from origin

	// kinds are the kinds the data is still tainted for. Sanitizers remove
	// bits.
	kinds Kinds

	why *Step
}

// maxItemsPerLabel bounds how many origins a fact tells apart. Taint from
// further origins is still tracked, but under the first one.
const maxItemsPerLabel = 8

// fact is the taint of one value: a small set of items, at most one for
// each label and origin. A nil fact is clean. Facts are immutable; every
// operation returns a new one.
type fact []item

// kindsOf returns the union of the kinds of the items with a label.
func (f fact) kindsOf(label int) Kinds {
	var k Kinds
	for _, it := range f {
		if it.label == label {
			k |= it.kinds
		}
	}
	return k
}

// count returns how many items have a label.
func (f fact) count(label int) int {
	n := 0
	for _, it := range f {
		if it.label == label {
			n++
		}
	}
	return n
}

// covers reports whether a already holds everything b does: joining b into
// a would change nothing.
func covers(a, b fact) bool {
	for _, in := range b {
		if !a.holds(in) {
			return false
		}
	}
	return true
}

// holds reports whether the fact already accounts for an item.
func (f fact) holds(in item) bool {
	for _, have := range f {
		if have.label == in.label && have.from == in.from {
			return have.kinds.Has(in.kinds)
		}
	}
	// An origin the fact does not tell apart: it is accounted for when the
	// fact has no room for more origins and already carries the kinds.
	return f.count(in.label) >= maxItemsPerLabel && f.kindsOf(in.label).Has(in.kinds)
}

// union returns the join of two facts and whether it holds more than a.
// The order of growth is finite: an item can gain kinds, and a fact can
// gain origins up to a bound.
func union(a, b fact) (fact, bool) {
	if len(b) == 0 {
		return a, false
	}
	if len(a) == 0 {
		return b, true
	}
	if covers(a, b) {
		return a, false
	}

	out := make(fact, len(a), len(a)+len(b))
	copy(out, a)
next:
	for _, in := range b {
		first := -1
		for i := range out {
			if out[i].label != in.label {
				continue
			}
			if out[i].from == in.from {
				// The provenance kept is the one that accounts for more:
				// a path through a sanitizer explains the kinds it left,
				// not the ones a second path brings.
				if in.kinds != out[i].kinds && in.kinds.Has(out[i].kinds) {
					out[i].why = in.why
				}
				out[i].kinds |= in.kinds
				continue next
			}
			if first < 0 {
				first = i
			}
		}
		if first >= 0 && out.count(in.label) >= maxItemsPerLabel {
			out[first].kinds |= in.kinds
			continue
		}
		out = append(out, in)
	}
	return out, true
}

// join is union without the report of growth.
func join(a, b fact) fact {
	out, _ := union(a, b)
	return out
}

// without returns the fact with some kinds removed from every item.
func (f fact) without(kinds Kinds) fact {
	if kinds == 0 || len(f) == 0 {
		return f
	}
	kinds = planes(kinds) // escaped or not, the kind is gone
	var out fact
	for _, it := range f {
		if it.kinds &^= kinds; it.kinds != 0 {
			out = append(out, it)
		}
	}
	return out
}

// sourced returns the items that come from a source of the model, not from
// an input of the function, restricted to some kinds.
func (f fact) sourced(kinds Kinds) fact {
	kinds = planes(kinds)
	var out fact
	for _, it := range f {
		if it.label == labelSource && it.kinds&kinds != 0 {
			it.kinds &= kinds
			out = append(out, it)
		}
	}
	return out
}

// step returns the fact with one more provenance step on every item.
func (f fact) step(path string, span ir.Span, text string) fact {
	if len(f) == 0 {
		return nil
	}
	out := make(fact, len(f))
	for i, it := range f {
		it.why = it.why.extend(path, span, text)
		out[i] = it
	}
	return out
}

// fieldFact is the taint of one field of a cell.
type fieldFact struct {
	name string
	f    fact
}

// maxFields bounds how many fields a cell tracks one by one. Past it the
// fields are folded into the taint of the whole value.
const maxFields = 16

// nested joins the name of a field and that of a property of the object the
// field holds: $this->db->name is the field "->db" + nested + "->name".
const nested = "\x00"

// outer returns the field a nested one is in, and whether it is nested.
func outer(name string) (string, bool) {
	base, _, ok := strings.Cut(name, nested)
	return base, ok
}

// cell is the taint of one variable: of the value as a whole, and of the
// fields that were written one by one, such as $a['id'] or $o->name. The
// analysis is field sensitive one level deep, and two for the properties of
// an object that a field holds; deeper paths fold into the last field told
// apart. Cells are immutable.
type cell struct {
	whole  fact
	fields []fieldFact // sorted by name
}

// empty reports whether nothing in the cell is tainted.
func (c cell) empty() bool { return len(c.whole) == 0 && len(c.fields) == 0 }

// flat returns the taint of everything reachable from the value.
func (c cell) flat() fact {
	out := c.whole
	for _, ff := range c.fields {
		out = join(out, ff.f)
	}
	return out
}

// field returns the taint written to one field, not counting the taint of
// the whole value.
func (c cell) field(name string) fact {
	var out fact
	base, isNested := outer(name)
	for _, ff := range c.fields {
		if within(ff.name, name) || isNested && ff.name == base {
			out = join(out, ff.f)
		}
	}
	return out
}

// within reports whether a field is another one, or is nested in it.
func within(name, field string) bool {
	return name == field || strings.HasPrefix(name, field) && strings.HasPrefix(name[len(field):], nested)
}

// folded returns the fields with the nested ones joined into the field they
// are in, sorted by name.
func folded(fields []fieldFact) []fieldFact {
	var out []fieldFact
	at := map[string]int{}
	for _, ff := range fields {
		base, _ := outer(ff.name)
		if i, ok := at[base]; ok {
			out[i].f = join(out[i].f, ff.f)
			continue
		}
		at[base] = len(out)
		out = append(out, fieldFact{base, ff.f})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// withField returns the cell after a write to one field. A weak write adds
// to what the field held; a strong write replaces it.
func (c cell) withField(name string, f fact, weak bool) cell {
	out := cell{whole: c.whole, fields: make([]fieldFact, 0, len(c.fields)+1)}
	found := false
	for _, ff := range c.fields {
		if ff.name != name {
			if weak || !within(ff.name, name) {
				out.fields = append(out.fields, ff)
			}
			continue
		}
		found = true
		if weak {
			f = join(ff.f, f)
		}
		if len(f) > 0 {
			out.fields = append(out.fields, fieldFact{name, f})
		}
	}
	if !found && len(f) > 0 {
		if len(out.fields) >= maxFields {
			if base, ok := outer(name); ok {
				return cell{whole: out.whole, fields: folded(out.fields)}.withField(base, f, true)
			}
			if out.fields = folded(out.fields); len(out.fields) >= maxFields {
				out.whole = join(out.whole, f)
				return out
			}
		}
		out.fields = append(out.fields, fieldFact{name, f})
		sort.Slice(out.fields, func(i, j int) bool { return out.fields[i].name < out.fields[j].name })
	}
	return out
}

// mapFacts returns the cell with fn applied to every fact in it.
func (c cell) mapFacts(fn func(fact) fact) cell {
	out := cell{whole: fn(c.whole)}
	for _, ff := range c.fields {
		if f := fn(ff.f); len(f) > 0 {
			out.fields = append(out.fields, fieldFact{ff.name, f})
		}
	}
	return out
}

// joinCells merges b into a and reports whether anything grew.
func joinCells(a, b cell) (cell, bool) {
	whole, grew := union(a.whole, b.whole)
	fields, copied := a.fields, false
	own := func() {
		if !copied {
			fields = append(make([]fieldFact, 0, len(a.fields)+len(b.fields)), a.fields...)
			copied = true
		}
	}
	added := false
	for _, bf := range b.fields {
		at := -1
		for i := range fields {
			if fields[i].name == bf.name {
				at = i
				break
			}
		}
		if at < 0 {
			// A field the whole value already accounts for adds nothing.
			// Skipping it is also what keeps the fold below from undoing
			// itself on the next join.
			if covers(whole, bf.f) {
				continue
			}
			if base, ok := outer(bf.name); ok {
				i := sort.Search(len(a.fields), func(i int) bool { return a.fields[i].name >= base })
				if i < len(a.fields) && a.fields[i].name == base && covers(join(whole, a.fields[i].f), bf.f) {
					continue
				}
			}
			own()
			fields = append(fields, bf)
			added, grew = true, true
			continue
		}
		if merged, g := union(fields[at].f, bf.f); g {
			own()
			fields[at].f = merged
			grew = true
		}
	}
	if added {
		if len(fields) > maxFields {
			fields = folded(fields)
		}
		if len(fields) > maxFields {
			out := cell{whole: whole, fields: fields}
			return cell{whole: out.flat()}, true
		}
		sort.Slice(fields, func(i, j int) bool { return fields[i].name < fields[j].name })
	}
	return cell{whole: whole, fields: fields}, grew
}

// state maps variables to their cells. Only tainted variables have an
// entry. A state is immutable once the solver has it.
type state map[string]cell

// joinStates merges incoming into current and reports whether anything
// changed. When nothing did, current itself is returned. Taint is united;
// guards are intersected, as a check must have passed on every path.
func joinStates(current, incoming state) (state, bool) {
	var merged state
	own := func() {
		if merged == nil {
			merged = make(state, len(current)+len(incoming))
			for k, v := range current {
				merged[k] = v
			}
		}
	}
	for key, in := range incoming {
		if isGuardKey(key) {
			continue
		}
		out, grew := joinCells(current[key], in)
		if !grew {
			continue
		}
		own()
		merged[key] = out
	}
	for key, cur := range current {
		if !isGuardKey(key) {
			continue
		}
		has := guardKinds(cur)
		shared := has & guardKinds(incoming[key])
		if shared == has {
			continue
		}
		own()
		if shared == 0 {
			delete(merged, key)
		} else {
			merged[key] = guardCell(shared)
		}
	}
	if merged == nil {
		return current, false
	}
	return merged, true
}

// env is a state being rewritten by a block. It copies the state it started
// from on the first write, so a block that changes nothing costs nothing.
type env struct {
	m     state
	owned bool
}

// set replaces the cell of a variable; an empty cell removes the entry.
func (e *env) set(key string, c cell) {
	if c.empty() {
		if _, ok := e.m[key]; !ok {
			return
		}
	}
	if !e.owned {
		copied := make(state, len(e.m)+4)
		for k, v := range e.m {
			copied[k] = v
		}
		e.m, e.owned = copied, true
	}
	if c.empty() {
		delete(e.m, key)
		return
	}
	e.m[key] = c
}
