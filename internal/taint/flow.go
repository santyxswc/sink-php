/*
 * @file flow.go
 * @brief Summary of a function: how taint moves from each field of its inputs to each field of what it returns
 * and changes, and which fields reach a sink. Built after the fixpoint of the function, applied at every call.
 * @author Santiago Caicedo
 */

package taint

import (
	"cmp"
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/domain"
	"github.com/santyxswc/sink-php/internal/ir"
)

// The inputs and outputs of a function. Parameter i is both input i+1 and,
// when it is passed by reference, an output.
const (
	theResult = -1 // the value returned: only an output
	theObject = 0  // $this
)

// slot is one place where taint enters or leaves a function: a field of an
// input or of an output. The field is empty for the value as a whole, and is
// named as the fields of a cell are otherwise.
type slot struct {
	value int
	field string
}

// compare orders slots.
func (s slot) compare(o slot) int {
	return cmp.Or(cmp.Compare(s.value, o.value), strings.Compare(s.field, o.field))
}

// move says that taint of an input comes out in an output.
type move struct {
	from, to slot
	kinds    Kinds

	// same is set when the output is the input itself, not something made
	// from it, so that its fields stay where they are.
	same bool

	// loose is set when the rows of the input may have other keys in the
	// output.
	loose bool
}

// gift is taint that a function puts in an output on its own, from a source
// inside it.
type gift struct {
	to slot
	f  fact
}

// drain lists the sinks that an input reaches.
type drain struct {
	from  slot
	sinks []sinkReach
}

// summary is what a caller needs to know about a function. Its lists are
// sorted. Summaries only grow from one analysis of the function to the next,
// which is what makes the fixpoint over the whole program terminate.
type summary struct {
	moves  []move
	gifts  []gift
	drains []drain

	// answers says, for each parameter, what a return tells about it. It is
	// nil when the function was never seen to return.
	answers []answer

	// passed are the elements and properties of the parameters that have
	// passed a check whenever the function returns.
	passed []passedPlace

	requests requests // see settle.go

	// deposits are the inputs that the function keeps for later requests.
	deposits []deposit

	// inert is set when the response always has a type that is not read as
	// HTML once the function returns. resets is set when the function may
	// give it another type at some point, so that what it prints counts
	// whatever type the caller had set.
	inert, resets bool
}

// equal reports whether two summaries tell callers the same thing. Traces
// are not compared: they explain a flow, they do not change it.
func (s *summary) equal(o *summary) bool {
	return slices.Equal(s.moves, o.moves) && slices.Equal(s.answers, o.answers) && slices.EqualFunc(s.passed, o.passed, samePassed) && s.requests.equal(&o.requests) && s.inert == o.inert && s.resets == o.resets &&
		slices.EqualFunc(s.deposits, o.deposits, sameDeposit) &&
		slices.EqualFunc(s.gifts, o.gifts, func(a, b gift) bool { return a.to == b.to && sameTaint(a.f, b.f) }) &&
		slices.EqualFunc(s.drains, o.drains, func(a, b drain) bool { return a.from == b.from && sameSinks(a.sinks, b.sinks) })
}

// draft is a summary being built.
type draft struct {
	inert, resets, returned bool

	moves  map[[2]slot]*move
	gifts  map[slot]fact
	drains map[slot][]sinkReach

	deposits map[deposit]*deposit
}

// add records the taint of one field of an output.
func (a *analysis) add(to slot, f fact, same bool) {
	for _, it := range f {
		from, isInput := a.slotOf(it.label)
		switch {
		case it.label == labelSource:
			it, out := outgoing(it, to)
			if !out {
				continue
			}
			if a.draft.gifts == nil {
				a.draft.gifts = map[slot]fact{}
			}
			a.draft.gifts[to] = join(a.draft.gifts[to], fact{it})
		case isInput && (from != to || to.value != theObject):
			if a.draft.moves == nil {
				a.draft.moves = map[[2]slot]*move{}
			}
			m := a.draft.moves[[2]slot{from, to}]
			if m == nil {
				m = &move{from: from, to: to, same: true}
				a.draft.moves[[2]slot{from, to}] = m
			}
			m.kinds |= it.kinds
			m.loose = m.loose || it.from.column == loose
			m.same = m.same && same && !m.loose
		}
	}
}

// finish turns the draft into a summary.
func (d *draft) finish(coarse bool) *summary {
	if coarse {
		d.coarsen()
	}
	s := &summary{inert: d.inert, resets: d.resets, deposits: d.sortedDeposits()}
	for _, m := range d.moves {
		s.moves = append(s.moves, *m)
	}
	slices.SortFunc(s.moves, func(a, b move) int { return cmp.Or(a.from.compare(b.from), a.to.compare(b.to)) })
	for to, f := range d.gifts {
		s.gifts = append(s.gifts, gift{to, f})
	}
	slices.SortFunc(s.gifts, func(a, b gift) int { return a.to.compare(b.to) })
	for from, sinks := range d.drains {
		s.drains = append(s.drains, drain{from, boundSinks(sinks)})
	}
	slices.SortFunc(s.drains, func(a, b drain) int { return a.from.compare(b.from) })
	return s
}

// maxMoves bounds how many moves between fields a summary keeps. Few
// functions have more than some dozens. For the ones that do, and from then
// on, the summary speaks of the values as a whole.
const maxMoves = 256

// coarsen forgets the fields that taint moves between.
func (d *draft) coarsen() {
	moves := map[[2]slot]*move{}
	for _, m := range d.moves {
		from, to := slot{value: m.from.value}, slot{value: m.to.value}
		c := moves[[2]slot{from, to}]
		if c == nil {
			c = &move{from: from, to: to, loose: true}
			moves[[2]slot{from, to}] = c
		}
		c.kinds |= m.kinds
	}
	d.moves = moves
}

// boundSinks sorts the sinks of an input and keeps the first ones.
func boundSinks(list []sinkReach) []sinkReach {
	slices.SortStableFunc(list, func(x, y sinkReach) int {
		return cmp.Or(
			strings.Compare(x.loc.Path, y.loc.Path),
			cmp.Compare(x.loc.Start.Line, y.loc.Start.Line),
			cmp.Compare(x.loc.Start.Column, y.loc.Start.Column),
			cmp.Compare(x.kind, y.kind),
		)
	})
	return list[:min(len(list), maxSinksPerInput)]
}

// labelOf returns the label of what a slot of an input holds on entry to the
// function being analyzed. The labels of fields are below zero.
func (a *analysis) labelOf(s slot) int {
	if s.field == "" {
		return labelThis + s.value
	}
	label, ok := a.slotLabels[s]
	if !ok {
		if a.slotLabels == nil {
			a.slotLabels = map[slot]int{}
		}
		a.slots = append(a.slots, s)
		label = -len(a.slots)
		a.slotLabels[s] = label
	}
	return label
}

// slotOf returns the slot a label stands for, and whether it stands for one.
func (a *analysis) slotOf(label int) (slot, bool) {
	switch {
	case label < 0:
		return a.slots[-label-1], true
	case label >= labelThis && label-labelThis <= len(a.fn.Params):
		return slot{value: label - labelThis}, true
	}
	return slot{}, false
}

// inputOf returns the input a variable holds all through the function: $this,
// or a parameter that is never assigned as a whole. It is -1 for any other.
func (a *analysis) inputOf(p ir.Place) int {
	if p.Root != ir.RootVar {
		return -1
	}
	if p.Name == "this" {
		if a.hasThis() {
			return theObject
		}
		return -1
	}
	if a.reassigned[p.Name] {
		return -1
	}
	for i := range a.fn.Params {
		if a.fn.Params[i].Name == p.Name {
			return i + 1
		}
	}
	return -1
}

// narrow turns the taint of an input as a whole, read through one field, into
// that of the field: what the caller has elsewhere in the value is not read.
func (a *analysis) narrow(p ir.Place, field string, whole fact) fact {
	if len(whole) == 0 {
		return nil
	}
	input := a.inputOf(p)
	if input < 0 || field == "" || input == theObject && (!strings.HasPrefix(field, "->") || a.hides(field)) {
		return whole
	}
	label := labelThis + input
	if whole.count(label) == 0 {
		return whole
	}
	out := make(fact, 0, len(whole))
	for _, it := range whole {
		if it.label == label {
			it.label = a.labelOf(slot{input, field})
		}
		out = join(out, fact{it})
	}
	return out
}

// returns records a returned or yielded value in the summary, with its
// fields apart when it is a variable.
func (a *analysis) returns(e *env, v ir.Value, span ir.Span) {
	if scalarType(a.fn.Returns) && !a.fn.Generator {
		return // PHP converts the value, or refuses it
	}
	p, ok := v.(ir.Place)
	if ok && !a.fn.Generator && len(p.Path) > 0 {
		if c, apart := a.takeObject(e, p, span); apart {
			a.add(slot{value: theResult}, c.whole, false)
			for _, ff := range c.fields {
				a.add(slot{theResult, ff.name}, ff.f, false)
			}
			return
		}
	}
	if !ok || a.fn.Generator || len(p.Path) > 0 || a.source(p) != nil || p.Root == ir.RootVar && a.eng.stores[p.Name] {
		a.add(slot{value: theResult}, a.read(e, v, span), false)
		return
	}
	a.leaves(e, theResult, p, a.inputOf(p) >= 0)
}

// leaves records in the summary what a variable holds, as one output.
func (a *analysis) leaves(e *env, output int, p ir.Place, same bool) {
	c := a.cellOf(e, p)
	a.add(slot{value: output}, a.guarded(e, p, c.whole), same)
	for _, ff := range c.fields {
		a.add(slot{output, ff.name}, a.guarded(e, p, ff.f), false)
	}
}

// leaveInputs records what the function leaves in $this and in the variables
// passed by reference.
func (a *analysis) leaveInputs(e *env, returning bool) {
	if a.hasThis() {
		a.leaveObject(e)
	}
	if !returning {
		return
	}
	for i, p := range a.fn.Params {
		if p.ByRef && !p.Variadic && a.u.changes[p.Name] {
			v := ir.Var(p.Name)
			a.leaves(e, i+1, v, a.inputOf(v) >= 0)
		}
	}
}

// leaveObject records what the function leaves in $this. Data stored in an
// element or in a place that is not known is in the object as a whole.
func (a *analysis) leaveObject(e *env) {
	this := ir.Var("this")
	c := a.cellOf(e, this)
	opaque := a.eng.prog.opaque(normName(a.fn.Class))
	record := func(field string, f fact) {
		if !strings.HasPrefix(field, "->") {
			field, f = wholeObject, f.loosen()
		}
		a.add(slot{theObject, field}, a.guarded(e, this, f), false)
	}
	record(wholeObject, c.whole)
	for _, ff := range c.fields {
		if opaque && ff.name != anyProperty {
			record(anyProperty, ff.f.loosen())
		}
		record(ff.name, ff.f)
	}
}

// effect is what one call does, joined over the functions it may run.
type effect struct {
	result  cell
	object  cell         // the object, for "new"
	changed map[int]cell // the arguments passed by reference, by index
	reached Kinds        // kinds of the sinks that were reached
}

// site is a call being applied.
type site struct {
	in    *ir.Instr
	args  []fact
	recv  fact     // taint of the receiver, all of it
	on    ir.Value // the receiver; nil when there is none
	class string   // of the receiver, when certain
	desc  string

	// foreign is set when the function was guessed from the name of a
	// method that the database classes of PHP have too.
	foreign bool
}

// apply uses the summary of one function of the program for a call to it.
func (a *analysis) apply(e *env, c *site, t *unit, out *effect) {
	if a.report {
		a.calls++
	}
	given := make([][]int, len(t.fn.Params)+1) // arguments by input
	for j, f := range c.args {
		if len(f) == 0 && !a.mayHold(c.in.Args[j]) {
			continue
		}
		for _, p := range bind(t.fn, c.in.Call, j) {
			given[p+1] = append(given[p+1], j)
		}
	}

	// What a slot of an input holds here.
	read := func(from slot) fact {
		if from.value == theObject {
			if len(c.recv) == 0 {
				return nil
			}
			return a.propertyFact(e, c.on, c.recv, from.field, c.in.Span)
		}
		var f fact
		for _, j := range given[from.value] {
			if arg, ok := c.in.Args[j].(ir.Place); ok && from.field == wholeObject && t.textual != nil && t.textual[from.value-1] && !spread(c.in.Call, j) {
				f = join(f, a.guarded(e, arg, a.readRaw(e, arg, c.in.Span, readNoKeys)))
				continue
			}
			if spread(c.in.Call, j) {
				f = join(f, c.args[j])
			} else {
				f = join(f, a.propertyFact(e, c.in.Args[j], c.args[j], from.field, c.in.Span))
			}
		}
		return f
	}

	// What the declared sanitizers about this function take off its
	// result, by input.
	declaredRemoves := a.declaredRemovesFor(t.fn)

	outputs := map[int]cell{}
	// The function is noted on what it returns of each parameter when it
	// is one that the program declares by name: a closure has no name to
	// test it by. What the function returns that no parameter brought in,
	// such as a cookie it reads itself, did not go through it.
	var through map[int]*domain.Through
	if a.eng.through && t != nil && t.fn != nil && t.file != nil && (t.fn.Kind == ir.FuncNamed || t.fn.Kind == ir.FuncMethod) {
		through = map[int]*domain.Through{}
	}
	// returned adds the step of a result that came in by the input from.
	returned := func(f fact, to, from slot) fact {
		if through == nil || to.value != theResult {
			return f
		}
		fn := through[from.value]
		if fn == nil {
			fn = &domain.Through{Name: t.fn.Name, Path: t.file.Path, StartLine: t.fn.Span.Start.Line, EndLine: t.fn.Span.End.Line, Param: from.value - 1}
			through[from.value] = fn
		}
		return f.stepThrough(a.path, c.in.Span, "returned by `"+c.desc+"`", fn)
	}
	put := func(to slot, f fact) {
		if len(f) == 0 {
			return
		}
		switch to.value {
		case theResult:
			f = f.step(a.path, c.in.Span, "returned by `"+c.desc+"`")
		case theObject:
			f = f.step(a.path, c.in.Span, "stored in the object by `"+c.desc+"`")
		default:
			f = f.step(a.path, c.in.Span, "changed by `"+c.desc+"`")
		}
		o := outputs[to.value]
		if to.field == "" {
			o = o.taint(f)
		} else {
			o = o.withField(to.field, f, true)
			if to.value == theObject && a.eng.prog.opaque(c.class) {
				o = o.withField(anyProperty, f.loosen(), true)
			}
		}
		outputs[to.value] = o
	}
	// What arrives at one place is gathered first and stored once.
	var order []slot
	arrived := map[slot]fact{}
	arrive := func(to slot, f fact) {
		if len(f) == 0 {
			return
		}
		old, seen := arrived[to]
		if !seen {
			order = append(order, to)
		}
		arrived[to] = join(old, f)
	}
	for _, g := range t.sum.gifts {
		arrive(g.to, a.asked(e, t, g.f))
	}
	var last slot // moves are sorted by where they start
	var held fact
	fresh := false
	for _, m := range t.sum.moves {
		if m.same && m.to.field == "" && m.from.field == "" {
			for _, part := range a.whole(e, c, m.from, given) {
				kinds := m.kinds
				if m.to.value == theResult {
					if removes, ok := declaredRemoves[m.from.value]; ok {
						kinds = kinds &^ removes
					}
				}
				if part.whole = keep(part.whole, kinds); m.to.value > theObject {
					// The argument itself, with what was done to it.
					o, _ := joinCells(outputs[m.to.value], part.mapFacts(func(f fact) fact { return keep(f, kinds) }))
					outputs[m.to.value] = o
					continue
				}
				put(m.to, returned(part.whole, m.to, m.from))
				for _, ff := range part.fields {
					put(slot{m.to.value, ff.name}, returned(keep(ff.f, kinds), m.to, m.from))
				}
			}
			continue
		}
		if !fresh || m.from != last {
			last, held, fresh = m.from, read(m.from), true
		}
		f := held
		if c.foreign && m.from.value == theObject && m.to.value != theResult {
			// Rows taint a result as a whole. They come out of it, but
			// a method that was only guessed does not move them around.
			f = a.writtenTo(e, c.on, m.from.field)
		}
		kinds := m.kinds
		if m.to.value == theResult {
			if removes, ok := declaredRemoves[m.from.value]; ok {
				kinds = kinds &^ removes
			}
		}
		if f = keep(f, kinds); m.loose {
			f = f.loosen()
		}
		arrive(m.to, returned(f, m.to, m.from))
	}
	for _, to := range order {
		put(to, arrived[to])
	}
	if !c.foreign {
		a.deposited(c.in.Span, t.sum.deposits, read, c.desc)
	}
	for _, d := range t.sum.drains {
		f := read(d.from)
		if c.foreign && d.from.value == theObject {
			f = a.writtenTo(e, c.on, d.from.field)
		}
		inert := a.inert(e)
		if t.sum.resets {
			inert = 0
		}
		a.through(c.in.Span, f, a.elsewhere(c.in, d.sinks), c.desc, &out.reached, inert)
	}

	if c.in.Call.Kind == ir.CallNew { // the object the constructor filled
		out.object, _ = joinCells(out.object, outputs[theObject])
	} else {
		out.result, _ = joinCells(out.result, outputs[theResult])
		if c.on != nil {
			o := outputs[theObject]
			a.writeProperty(e, c.on, wholeObject, o.whole)
			for _, ff := range o.fields {
				a.writeProperty(e, c.on, ff.name, ff.f)
			}
		}
	}
	for i, p := range t.fn.Params {
		if !p.ByRef || p.Variadic || !t.changes[p.Name] {
			continue
		}
		for j := range c.args {
			if params := bind(t.fn, c.in.Call, j); len(params) != 1 || params[0] != i || spread(c.in.Call, j) {
				continue
			}
			if out.changed == nil {
				out.changed = map[int]cell{}
			}
			out.changed[j], _ = joinCells(out.changed[j], outputs[i+1])
		}
	}
}

// declaredRemovesFor returns, for a function of the program, the kinds that
// the declared sanitizers about it take off what it returns of each input:
// the key is the value of the input slot, theObject for the object and p+1
// for the parameter p. It is nil when no entry is about the function.
func (a *analysis) declaredRemovesFor(fn *ir.Function) map[int]Kinds {
	if len(a.eng.declared) == 0 {
		return nil
	}
	flows := a.eng.declared[normName(fn.Name)]
	if len(flows) == 0 {
		return nil
	}
	removes := make(map[int]Kinds)
	for _, fl := range flows {
		// Only apply to flows that end at the return value.
		if fl.To.Kind != PosReturn {
			continue
		}
		var fromValues []int
		switch fl.From.Kind {
		case PosArg:
			// Parameter N is input value N+1.
			fromValues = []int{fl.From.Index + 1}
		case PosAllArgs:
			// All parameters: 1 through len(fn.Params).
			fromValues = make([]int, len(fn.Params))
			for i := range fn.Params {
				fromValues[i] = i + 1
			}
		case PosReceiver:
			fromValues = []int{theObject}
		}
		for _, v := range fromValues {
			removes[v] |= planes(fl.Removes) // escaped or not, the kind is gone
		}
	}
	return removes
}

// elsewhere leaves out of the sinks of a guessed callee the call itself. A
// wrapper that calls the method of the same name of a database is guessed to
// call itself; the rules report that call, without a turn through the wrapper.
func (a *analysis) elsewhere(in *ir.Instr, sinks []sinkReach) []sinkReach {
	if !a.u.guesses[in] {
		return sinks
	}
	here := a.loc(in.Span)
	at := func(r sinkReach) bool { return r.loc == here }
	if !slices.ContainsFunc(sinks, at) {
		return sinks
	}
	return slices.DeleteFunc(slices.Clone(sinks), at)
}

// spread reports whether argument j of a call is unpacked with "...".
func spread(c *ir.Call, j int) bool { return j < len(c.ArgInfo) && c.ArgInfo[j].Spread }

// mayHold reports whether a value that reads as clean may have an element
// that does not: a source that is one only for some of its keys.
func (a *analysis) mayHold(v ir.Value) bool {
	p, ok := v.(ir.Place)
	return ok && p.Root == ir.RootVar && len(a.eng.sourceVars[p.Name]) > 0
}

// partsOf returns a value with its fields apart when it is a variable, and as
// the taint given for all of it when it is not.
func (a *analysis) partsOf(e *env, v ir.Value, flat fact, span ir.Span) cell {
	p, ok := v.(ir.Place)
	if ok && len(flat) > 0 {
		if c, apart := a.takeObject(e, p, span); apart {
			return c
		}
	}
	if !ok || len(p.Path) > 0 || a.source(p) != nil || p.Root == ir.RootVar && a.eng.stores[p.Name] || a.objectSource(p) != 0 {
		return cell{whole: flat}
	}
	return a.cellOf(e, p).mapFacts(func(f fact) fact { return a.guarded(e, p, f) })
}

// whole returns the values given for an input, with their fields apart where
// they are known.
func (a *analysis) whole(e *env, c *site, from slot, given [][]int) []cell {
	parts := func(v ir.Value, flat fact) cell { return a.partsOf(e, v, flat, c.in.Span) }
	if from.value == theObject {
		if c.on == nil {
			return nil
		}
		return []cell{parts(c.on, c.recv)}
	}
	var out []cell
	for _, j := range given[from.value] {
		if spread(c.in.Call, j) {
			out = append(out, cell{whole: c.args[j]})
		} else {
			out = append(out, parts(c.in.Args[j], c.args[j]))
		}
	}
	return out
}

// passBack stores what a call left in the variables it got by reference. A
// callee that was only guessed may not have run: then the variable may still
// hold what it held.
func (a *analysis) passBack(e *env, in *ir.Instr, changed map[int]cell, sure bool) {
	for j := range in.Args {
		c, ok := changed[j]
		dst, isPlace := in.Args[j].(ir.Place)
		if !ok || !isPlace || a.source(dst) != nil {
			continue
		}
		if len(dst.Path) > 0 {
			if !sure {
				a.weakWrite(e, dst, c.flat())
			} else if !a.putObject(e, dst, c, in.Span) {
				a.write(e, dst, c.flat(), in.Span)
			}
			continue
		}
		a.unguard(e, dst)
		if !sure {
			c, _ = joinCells(e.m[a.key(dst)], c)
		}
		e.set(a.key(dst), c)
	}
}

// scalarTypes are the declared types whose values are numbers and booleans.
var scalarTypes = map[string]bool{
	"int": true, "float": true, "bool": true, "false": true, "true": true, "null": true, "void": true, "never": true,
}

// scalarType reports whether a declared type lets through only numbers and
// booleans. PHP converts a value to the type, or throws.
func scalarType(declared string) bool {
	if declared == "" {
		return false
	}
	for _, part := range strings.Split(strings.TrimPrefix(strings.ToLower(declared), "?"), "|") {
		if !scalarTypes[strings.TrimSpace(part)] {
			return false
		}
	}
	return true
}
