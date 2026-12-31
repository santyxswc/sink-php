/*
 * @file fact.go
 * @brief Abstract values of the taint analysis: taint items with their kinds and provenance, facts as sets of
 * items, cells that hold the taint of a variable and of its fields, and the state with its join.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"sort"
	"strings"

	"github.com/santyxswc/sink-php/internal/domain"
	"github.com/santyxswc/sink-php/internal/ir"
)

// Step is one link in the path that brought tainted data to a value: where
// it happened and what happened. Steps form a chain back to the source
// through Prev, and a finding prints the chain as its trace.
type Step struct {
	Path string // file the step is in
	Span ir.Span
	Text string
	Prev *Step

	// through is set on a step where the value came out of a call to a
	// function declared in the program. One is shared by every step that
	// a call adds.
	through *domain.Through

	depth int32

	// what is set on a first step that names the expression the data came
	// from: the offset in Text where that expression starts.
	what int32
}

// What returns the expression the data came from, which a first step may
// name, or "".
func (s *Step) What() string {
	if s.what == 0 {
		return ""
	}
	return s.Text[s.what:]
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

// extendThrough is extend for a step where the value came out of a call to
// fn. When the step is dropped, because the chain already ends at the same
// place or is at its bound, the function is noted on a copy of the last step
// unless that step already has one: the chain reads the same and still says
// which function the value went through. The step that every result of the
// call gets afterwards is at the same place, so it is dropped and the note
// stays.
func (s *Step) extendThrough(path string, span ir.Span, text string, fn *domain.Through) *Step {
	if s == nil {
		return &Step{Path: path, Span: span, Text: text, through: fn}
	}
	if s.depth >= maxStepDepth || (s.Span == span && s.Path == path) {
		if s.through != nil {
			return s
		}
		last := *s
		last.through = fn
		return &last
	}
	return &Step{Path: path, Span: span, Text: text, Prev: s, depth: s.depth + 1, through: fn}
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

	// born is set in the methods of an object for what its constructor put in
	// a field: the name of the field (see maker.go).
	born string

	// column is the column of a table the data was read back from, while
	// it is still in the row (column.go).
	column string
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
			if have.kinds.Has(in.kinds) {
				return true
			}
			break
		}
	}
	// Taint that is read under any name accounts for that of one column.
	// So does the item that takes the origins the fact has no room for.
	full := f.count(in.label) >= maxItemsPerLabel
	for _, have := range f {
		if have.label == in.label && have.from.column == anyColumn(in.label) && have.kinds.Has(in.kinds) && (full || have.from.same(in.from)) {
			return true
		}
	}
	return false
}

// union returns the join of two facts and whether it holds more than a.
// The order of growth is finite: an item can gain kinds and lose its column,
// and a fact can gain origins up to a bound.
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
	for _, in := range b {
		at := out.place(in)
		if at < 0 {
			out = append(out, in)
			continue
		}
		have := &out[at]
		// The provenance kept is the one that accounts for more: a path
		// through a sanitizer explains the kinds it left, not the ones a
		// second path brings.
		if have.from.same(in.from) && in.kinds != have.kinds && in.kinds.Has(have.kinds) {
			have.why = in.why
		}
		have.kinds |= in.kinds
		if have.from.column != in.from.column {
			have.from.column = anyColumn(in.label)
			out = out.absorb(at)
		}
	}
	return out, true
}

// place returns the item that an incoming one is joined into, or -1 when it
// gets a place of its own: the one of the same origin, if the columns are
// the same or either is read under any name, and otherwise, when there is no
// room for more origins, the first that is read under any name.
func (f fact) place(in item) int {
	free, first, n := -1, -1, 0
	for i, have := range f {
		if have.label != in.label {
			continue
		}
		if have.from == in.from {
			return i
		}
		shared := have.from.column == anyColumn(in.label)
		if have.from.same(in.from) && (shared || in.from.column == anyColumn(in.label)) {
			return i
		}
		if first < 0 {
			first = i
		}
		if shared && free < 0 {
			free = i
		}
		n++
	}
	switch {
	case n < maxItemsPerLabel:
		return -1
	case free >= 0:
		return free
	default:
		return first
	}
}

// absorb joins into an item that is read under any name the ones of the
// same origin that are in one column.
func (f fact) absorb(at int) fact {
	out := f[:0:0]
	kinds := f[at].kinds
	for i, it := range f {
		if i != at && it.label == f[at].label && it.from.same(f[at].from) {
			kinds |= it.kinds
		}
	}
	for i, it := range f {
		switch {
		case i == at:
			it.kinds = kinds
			out = append(out, it)
		case it.label == f[at].label && it.from.same(f[at].from):
		default:
			out = append(out, it)
		}
	}
	return out
}

// same reports whether two origins are the same place, in whatever column.
func (o origin) same(p origin) bool {
	o.column, p.column = "", ""
	return o == p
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

// stepThrough is step for a value that came out of a call to fn.
func (f fact) stepThrough(path string, span ir.Span, text string, fn *domain.Through) fact {
	if len(f) == 0 {
		return nil
	}
	out := make(fact, len(f))
	for i, it := range f {
		it.why = it.why.extendThrough(path, span, text, fn)
		out[i] = it
	}
	return out
}

// fieldFact is the taint of one field of a cell.
type fieldFact struct {
	name string
	f    fact

	// own is set when the field was written after the value it is in, so
	// that what taints the value as a whole does not reach the field:
	// after $row = $_POST and $row['n'] = 1, the element n is clean.
	own bool
}

// maxFields bounds how many fields a cell tracks one by one. Past it they
// are folded: first the ones nested in others, then the elements of an
// array into the element whose key is not known, then all of them into the
// taint of the whole value.
const maxFields = 64

// nested joins the name of a field and that of a field of the value it
// holds: $this->db->name is the field "->db" + nested + "->name".
const nested = "\x00"

// Names of the fields that the source does not fix.
const (
	anyElement = "[\x01" // the element of an array under a key only known at run time
	startOnly  = "\x03"  // after the start of a key, when the rest is only known at run time
	anyKey     = "[\x02" // the keys of an array that are only known at run time
)

// plainText returns the text of a key or of a property without the characters
// that the names of fields give a meaning to. PHP code does use them: the
// private properties of an object that is turned into an array are under keys
// such as "\x00*\x00name".
func plainText(s string) string {
	if strings.IndexFunc(s, isMark) < 0 {
		return s
	}
	return strings.Map(func(r rune) rune {
		if isMark(r) {
			return 0x2400 + r // the picture of the character
		}
		return r
	}, s)
}

// isMark reports whether a character has a meaning in the name of a field.
func isMark(r rune) bool { return r <= '\x03' }

// maxDepth is how many steps of a path the analysis tells apart:
// $this->page->options['title'] has three. What is deeper adds to the last.
const maxDepth = 3

// depth returns how many steps the name of a field has.
func depth(name string) int { return strings.Count(name, nested) + 1 }

// outer returns the field a nested one is in, and whether it is nested.
func outer(name string) (string, bool) {
	i := strings.LastIndex(name, nested)
	if i < 0 {
		return name, false
	}
	return name[:i], true
}

// split returns what comes before the last part of a field name, and that
// part.
func split(name string) (prefix, last string) {
	i := strings.LastIndex(name, nested)
	return name[:i+1], name[i+1:]
}

// top returns the first part of a field name.
func top(name string) string {
	first, _, _ := strings.Cut(name, nested)
	return first
}

// cell is the taint of one variable: of the value as a whole, and of the
// fields that were written one by one, such as $a['id'] or $o->name. The
// analysis tells apart maxDepth levels of them; deeper paths fold into the
// last field told apart. The taint of the whole value is also that of every
// field and every key that has no entry. Cells are immutable.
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
		out = join(out, ff.f.loosen()) // the rows are no longer where they were
	}
	return out
}

// withoutKeys returns the cell without the keys of arrays.
func (c cell) withoutKeys() cell {
	isKey := func(ff fieldFact) bool { return strings.HasSuffix(ff.name, anyKey) }
	if slices.ContainsFunc(c.fields, isKey) {
		c.fields = slices.DeleteFunc(slices.Clone(c.fields), isKey)
	}
	return c
}

// withoutElements returns the cell without the elements of the array that a
// field holds, or that the value itself is when the name is empty.
func (c cell) withoutElements(name string) cell {
	isElement := func(ff fieldFact) bool {
		rest := ff.name
		if name != "" {
			if related, deeper := overlaps(ff.name, name); !related || !deeper {
				return false
			}
			rest = below(rest, depth(name))
		}
		return strings.HasPrefix(rest, "[")
	}
	if slices.ContainsFunc(c.fields, isElement) {
		c.fields = slices.DeleteFunc(slices.Clone(c.fields), isElement)
	}
	return c
}

// entry returns the field with a name, or nil.
func (c cell) entry(name string) *fieldFact {
	for i := range c.fields {
		if c.fields[i].name == name {
			return &c.fields[i]
		}
	}
	return nil
}

// field returns the taint a read of one field finds in the fields, and
// whether that is all of it: when it is not, the taint of the whole value
// counts too.
func (c cell) field(name string) (out fact, all bool) { return c.look(name, true) }

// look is field; inside says whether the fields nested in the one read
// count.
func (c cell) look(name string, inside bool) (out fact, all bool) {
	// The innermost value on the path that was written apart from the one
	// it is in holds everything below it: the writes that may have changed
	// it were added to it.
	apart := ""
	for _, ff := range c.fields {
		if ff.own && len(ff.name) > len(apart) && within(name, ff.name) {
			apart = ff.name
		}
	}
	for _, ff := range c.fields {
		if apart != "" && !within(ff.name, apart) {
			continue
		}
		related, deeper := overlaps(ff.name, name)
		switch {
		case !related || deeper && !inside:
		case deeper:
			out = join(out, ff.f.loosen())
		default:
			out = join(out, ff.f.under(below(name, depth(ff.name))))
		}
	}
	return out, apart != ""
}

// inside returns what the fields at a name and in it hold, without what the
// values they are in are tainted with.
func (c cell) inside(name string) fact {
	var out fact
	for _, ff := range c.fields {
		if related, _ := overlaps(ff.name, name); related && depth(ff.name) >= depth(name) {
			out = join(out, ff.f.loosen())
		}
	}
	return out
}

// below returns what is left of a field name after some steps.
func below(name string, steps int) string {
	for ; steps > 0; steps-- {
		_, name, _ = strings.Cut(name, nested)
	}
	return name
}

// overlaps reports whether a read of one field may see what another holds:
// the same one, one it is in, or one inside it, which deeper tells. An
// element under a key that is not known may be any element.
func overlaps(held, read string) (related, deeper bool) {
	switch {
	case within(held, read):
		return true, len(held) > len(read)
	case within(read, held):
		return true, false
	case !strings.Contains(held, anyElement) && !strings.Contains(read, anyElement):
		return false, false
	}
	for {
		h, moreHeld, heldGoesOn := strings.Cut(held, nested)
		r, moreRead, readGoesOn := strings.Cut(read, nested)
		switch {
		case h == r:
		case h == anyKey || r == anyKey:
			return false, false
		case r == anyElement: // or any property of an object that is iterated over
		case h == anyElement && r[0] == '[':
		default:
			return false, false
		}
		if !heldGoesOn || !readGoesOn {
			return true, heldGoesOn
		}
		held, read = moreHeld, moreRead
	}
}

// value returns the taint of a read of one field.
func (c cell) value(name string) fact {
	f, all := c.field(name)
	if all {
		return f
	}
	return join(c.whole.under(name), f)
}

// within reports whether a field is another one, or is nested in it.
func within(name, field string) bool {
	return name == field || strings.HasPrefix(name, field) && strings.HasPrefix(name[len(field):], nested)
}

// reaches reports whether a write that may or may not change one field, or a
// field inside it, may change another.
func reaches(written, field string) bool {
	guessed := false
	for {
		w, moreWritten, writtenGoesOn := strings.Cut(written, nested)
		f, moreField, fieldGoesOn := strings.Cut(field, nested)
		if w != f && (w != anyElement || f[0] != '[' || f == anyKey) {
			return false
		}
		guessed = guessed || w != f
		if !writtenGoesOn {
			return true
		}
		if !fieldGoesOn {
			// The write is inside the field. Along the very same path
			// it leaves an entry there; through a key that is not
			// known the entry is elsewhere.
			return guessed
		}
		written, field = moreWritten, moreField
	}
}

// renamed returns the fields under other names, the ones that get the same
// name joined, sorted.
func renamed(fields []fieldFact, rename func(string) string) []fieldFact {
	var out []fieldFact
	at := map[string]int{}
	for _, ff := range fields {
		name := rename(ff.name)
		i, ok := at[name]
		if !ok {
			i = len(out)
			at[name] = i
			out = append(out, fieldFact{name: name})
		}
		if depth(name) < depth(ff.name) {
			ff.f = ff.f.loosen()
		}
		out[i].f = join(out[i].f, ff.f)
		out[i].own = out[i].own || ff.own && ff.name == name
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// folded returns the fields with the ones deeper than a number of steps
// joined into the field they are in.
func folded(fields []fieldFact, steps int) []fieldFact {
	return renamed(fields, func(name string) string {
		for depth(name) > steps {
			name, _ = outer(name)
		}
		return name
	})
}

// unknownKey returns the name of a field with its last part, when it is an
// element, replaced by the element whose key is not known.
func unknownKey(name string) string {
	if prefix, last := split(name); last[0] == '[' && last != anyKey {
		return prefix + anyElement
	}
	return name
}

// bounded returns a cell with no more fields than the bound.
func bounded(c cell) cell {
	if len(c.fields) <= maxFields {
		return c
	}
	for steps := maxDepth; steps > 0; steps-- {
		c.fields = folded(c.fields, steps)
		if len(c.fields) <= maxFields {
			return c
		}
		c.fields = renamed(c.fields, func(name string) string {
			if depth(name) == steps {
				return unknownKey(name)
			}
			return name
		})
		if len(c.fields) <= maxFields {
			return c
		}
	}
	return cell{whole: c.flat()}
}

// taint returns the cell after a write that may have changed any part of
// the value.
func (c cell) taint(f fact) cell {
	if len(f) == 0 {
		return c
	}
	out := cell{whole: join(c.whole, f), fields: c.fields}
	for i := range c.fields {
		if !c.fields[i].own || covers(c.fields[i].f, f) {
			continue
		}
		if &out.fields[0] == &c.fields[0] {
			out.fields = append([]fieldFact(nil), c.fields...)
		}
		out.fields[i].f = join(out.fields[i].f, f)
	}
	return out
}

// withField returns the cell after a write to one field. A weak write adds
// to what the field held; a strong write replaces it.
func (c cell) withField(name string, f fact, weak bool) cell {
	out := cell{whole: c.whole, fields: make([]fieldFact, 0, len(c.fields)+1)}
	found := false
	for _, ff := range c.fields {
		switch {
		case !weak && within(ff.name, name):
			continue
		case weak && ff.name == name:
			found = true
			ff.f = join(ff.f, f)
		case weak && ff.own && reaches(name, ff.name):
			ff.f = join(ff.f, f)
		}
		out.fields = append(out.fields, ff)
	}
	if found {
		return out
	}
	added := fieldFact{name: name, f: f}
	if !weak {
		// Only a field that would read as tainted needs to say that what
		// it holds is all there is.
		added.own = len(out.value(name)) > 0
	}
	if len(f) == 0 && !added.own {
		return out
	}
	out.fields = append(out.fields, added)
	sort.Slice(out.fields, func(i, j int) bool { return out.fields[i].name < out.fields[j].name })
	return bounded(out)
}

// mapFacts returns the cell with fn applied to every fact in it.
func (c cell) mapFacts(fn func(fact) fact) cell {
	out := cell{whole: fn(c.whole)}
	tainted := len(out.whole) > 0
	for _, ff := range c.fields {
		ff.f = fn(ff.f)
		if len(ff.f) > 0 || ff.own {
			out.fields = append(out.fields, ff)
		}
		tainted = tainted || len(ff.f) > 0
	}
	if !tainted {
		return cell{}
	}
	return out
}

// includes reports whether a cell plainly holds all that another does: the
// same fields with at least the same taint. Most joins are of two copies of
// one cell.
func (c cell) includes(o cell) bool {
	if len(c.fields) != len(o.fields) || !covers(c.whole, o.whole) {
		return false
	}
	if len(c.fields) == 0 || &c.fields[0] == &o.fields[0] {
		return true
	}
	for i := range c.fields {
		x, y := &c.fields[i], &o.fields[i]
		if x.own != y.own || x.name != y.name || !covers(x.f, y.f) {
			return false
		}
	}
	return true
}

// joinCells merges b into a and reports whether anything grew: whether some
// part of the value reads as more than it did in a.
func joinCells(a, b cell) (cell, bool) {
	if a.includes(b) {
		return a, false
	}
	whole, grew := union(a.whole, b.whole)
	if len(a.fields) == 0 && len(b.fields) == 0 {
		return cell{whole: whole}, grew
	}
	fields := make([]fieldFact, 0, len(a.fields)+len(b.fields))
	i, j := 0, 0
	for i < len(a.fields) || j < len(b.fields) {
		var name string
		var x, y *fieldFact
		if i < len(a.fields) {
			x, name = &a.fields[i], a.fields[i].name
		}
		if j < len(b.fields) && (x == nil || b.fields[j].name <= name) {
			if y = &b.fields[j]; y.name != name {
				x, name = nil, y.name
			}
			j++
		}
		if x != nil {
			i++
		}
		before, more := a.value(name), b.value(name)
		if !covers(before, more) {
			grew = true
		}
		if x != nil && x.own || y != nil && y.own {
			// The field stays apart from the whole value only if it is so
			// on both sides. Otherwise it reads the whole value as before,
			// instead of keeping a copy of its taint.
			// The fields inside it have entries of their own.
			f, allBefore := a.look(name, false)
			g, allMore := b.look(name, false)
			if (allBefore || len(a.whole) == 0) && (allMore || len(b.whole) == 0) {
				fields = append(fields, fieldFact{name: name, f: join(f, g), own: true})
				continue
			}
		}
		var f fact
		if x != nil {
			f = x.f
		}
		if y != nil {
			f = join(f, y.f)
		}
		fields = append(fields, fieldFact{name: name, f: f})
	}
	if !grew {
		return a, false
	}
	return bounded(cell{whole: whole, fields: fields}), true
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
