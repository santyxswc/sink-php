/*
 * @file engine.go
 * @brief Driver of the taint analysis: indexes the model, analyzes every function to a fixpoint of summaries so
 * taint is followed across calls, and collects the findings with their traces.
 * @author Santiago Caicedo
 */

package taint

import (
	"context"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/santyxswc/sink-php/internal/domain"
	"github.com/santyxswc/sink-php/internal/ir"
)

// sinkReach says that an input of a function reaches a sink inside it, or
// inside something it calls.
type sinkReach struct {
	kind  Kinds // one bit
	how   Kinds // which of the three bits of the kind arrive at the sink (see quote.go)
	loc   domain.Location
	desc  string // the sink, for messages
	route *route // from the entry of the function to the sink
}

// route is the way from an input of a function to a sink, one function at a
// time. Summaries share the rest of the way with the summaries of the
// functions they call; it becomes a list of steps only for a finding.
type route struct {
	why   *Step            // how the data got to the call or the sink
	step  domain.TraceStep // the call that passes it on, or the sink
	next  *route           // the way inside the function called
	calls int              // calls from here to the sink
}

// steps writes a route out.
func (r *route) steps() []domain.TraceStep {
	out := append(traceOf(r.why), r.step)
	if r.next == nil {
		return out
	}
	for r = r.next; r != nil; r = r.next {
		out = append(append(out, traceOf(r.why)...), r.step)
	}
	if len(out) > maxTraceSteps {
		// Keep both ends: where the data came from and the sink.
		half := maxTraceSteps / 2
		out = append(out[:half:half], out[len(out)-half:]...)
	}
	return out
}

// maxSinksPerInput bounds how many sinks a summary records for one input.
const maxSinksPerInput = 16

// maxTraceSteps bounds the trace of a flow that goes through calls.
const maxTraceSteps = 24

// sameTaint reports whether two facts hold the same kinds from the same
// origins.
func sameTaint(a, b fact) bool { return covers(a, b) && covers(b, a) }

// sameSinks compares two lists of sinks by kind and location.
func sameSinks(a, b []sinkReach) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].kind != b[i].kind || a[i].how != b[i].how || a[i].loc != b[i].loc {
			return false
		}
	}
	return true
}

// finding is a problem found in one unit, before it is turned into the
// form reports use.
type finding struct {
	rule  int
	loc   domain.Location
	msg   string
	from  string // the variable or function the data came from, without keys
	trace []domain.TraceStep

	through []domain.Through // see domain.Finding
}

// matchKey identifies the calls a model entry may apply to.
type matchKey struct {
	kind MatcherKind
	name string
}

// Stats says how much work an analysis did.
type Stats struct {
	Functions   int // functions analyzed
	Analyses    int // analyses run; more than Functions because summaries are iterated
	NotSettled  int // functions whose summary was still changing when the bound was reached
	NotSolved   int // functions whose dataflow did not converge
	SummaryHits int // calls resolved to a function of the program
}

// Engine runs the taint analysis of one program against one model.
type Engine struct {
	ctx   context.Context // a cancelled scan stops between two functions
	model *Model
	prog  *program

	// workers is how many functions are analyzed at the same time. The
	// result does not depend on it.
	workers int
	order   schedule

	// through is Options.Through.
	through bool

	sourceVars  map[string][]*Source // several sources may name one variable, each with its keys
	sourceCalls map[matchKey][]*Source
	sinks       map[matchKey][]*Sink
	flows       map[matchKey][]*Flow
	templates   map[matchKey][]*Template
	guards      map[matchKey][]*Guard
	noReturn    map[string]bool // functions that never return
	queries     Kinds           // the kinds of the texts that a connection to a database runs
	quoting     bool            // the model has a function that escapes for a quoted literal
	withMethods map[string]bool // methods that add data to a rendered template
	classes     map[string]bool // classes the model names

	// declared has the sanitizers that are about functions the program
	// declares (Flow.Declared), by the name of the function as normName
	// writes it: "f" or "class::method".
	declared map[string][]*Flow

	patterns sync.Map // files matching an include pattern: includePattern to []*ir.File

	// globals is what the variables of the global scope may hold when the
	// top-level code of any file ends. It is what "global $x" reads in a
	// function: which script ran before is not known there.
	globals       state
	globalReaders map[*unit]struct{}

	// stored is the request data kept in the variables that outlive a
	// request, by variable name, whichever script kept it. A read of such
	// a variable sees it: which request came before is not known.
	stores       map[string]bool
	stored       map[string]*kept
	shared       map[string]string // the class of the global variables that hold one object (see shared.go)
	storeReaders map[*unit]struct{}

	stats Stats
}

// maxRunsPerUnit bounds how often one function is analyzed again because a
// summary it depends on changed. Summaries only grow, so the bound is a
// defence, not the normal way out. The largest cluster of mutually
// recursive methods met so far, the query builder of the Laravel framework
// with seven kinds of taint, needs between 13 and 24 runs for its busiest
// methods.
const maxRunsPerUnit = 48

// Analyze runs the analysis over the files and returns the findings in a
// stable order: by file, position and rule. It analyzes as many functions
// at a time as workers says; the findings are the same for any number.
func Analyze(ctx context.Context, model *Model, files []*ir.File, workers int) ([]domain.Finding, Stats) {
	return AnalyzeWith(ctx, model, files, workers, Options{})
}

// Options ask the analysis for more than the findings.
type Options struct {
	// Through notes, on the steps of a trace, the functions of the program
	// that the data came out of and where they are declared. It costs
	// memory and is of use only to a report that lists those functions.
	Through bool
}

// AnalyzeWith is Analyze with options. The findings do not depend on them.
func AnalyzeWith(ctx context.Context, model *Model, files []*ir.File, workers int, opts Options) ([]domain.Finding, Stats) {
	eng := newEngine(ctx, model, files, workers)
	eng.through = opts.Through
	eng.run()
	return eng.findings(), eng.stats
}

// newEngine indexes the program and the model.
func newEngine(ctx context.Context, model *Model, files []*ir.File, workers int) *Engine {
	eng := &Engine{
		ctx:         ctx,
		model:       model,
		prog:        newProgram(files, max(workers, 1)),
		workers:     max(workers, 1),
		sourceVars:  map[string][]*Source{},
		sourceCalls: map[matchKey][]*Source{},
		sinks:       map[matchKey][]*Sink{},
		flows:       map[matchKey][]*Flow{},
		templates:   map[matchKey][]*Template{},
		guards:      map[matchKey][]*Guard{},
		noReturn:    map[string]bool{},
		withMethods: map[string]bool{},
		classes:     map[string]bool{},
		declared:    map[string][]*Flow{},

		globalReaders: map[*unit]struct{}{},

		stores:       map[string]bool{},
		stored:       map[string]*kept{},
		storeReaders: map[*unit]struct{}{},
	}
	key := func(m Matcher) matchKey {
		if m.Class != "" {
			eng.classes[m.Class] = true
		}
		return matchKey{m.Kind, m.Name}
	}
	for _, name := range model.NoReturn {
		eng.noReturn[name] = true
	}
	for _, name := range model.Stores {
		eng.stores[name] = true
	}
	for i := range model.Guards {
		g := &model.Guards[i]
		eng.guards[key(g.Matcher)] = append(eng.guards[key(g.Matcher)], g)
	}
	for i := range model.Sources {
		s := &model.Sources[i]
		for _, v := range s.Variables {
			eng.sourceVars[v] = append(eng.sourceVars[v], s)
		}
		if s.Matcher.Kind != 0 {
			eng.sourceCalls[key(s.Matcher)] = append(eng.sourceCalls[key(s.Matcher)], s)
		}
	}
	for i := range model.Sinks {
		s := &model.Sinks[i]
		eng.sinks[key(s.Matcher)] = append(eng.sinks[key(s.Matcher)], s)
	}
	for i := range model.Flows {
		eng.quoting = eng.quoting || model.Flows[i].Quoted != 0
		if f := &model.Flows[i]; eng.runs(f.Matcher.Class, f.Quoted) {
			eng.queries |= f.Quoted
		}
		f := &model.Flows[i]
		eng.flows[key(f.Matcher)] = append(eng.flows[key(f.Matcher)], f)
		if f.Declared {
			name := f.Matcher.Name
			if f.Matcher.Kind == MatchMethod {
				name = f.Matcher.Class + "::" + f.Matcher.Name
			}
			name = normName(name)
			eng.declared[name] = append(eng.declared[name], f)
		}
	}

	for i := range model.Templates {
		t := &model.Templates[i]
		eng.templates[key(t.Matcher)] = append(eng.templates[key(t.Matcher)], t)
		if t.With != "" {
			eng.withMethods[t.With] = true
		}
	}
	for _, e := range model.EntryPoints {
		eng.classes[e.Class] = true
	}
	for _, o := range model.ObjectSources {
		eng.classes[o.Class] = true
	}
	return eng
}

// outcome is what one analysis of a unit found, before it is merged into
// what the engine knows.
type outcome struct {
	sum         *summary
	found       []finding
	closures    map[int]state
	entries     map[*unit]state
	exit        state
	filled      map[string]bool
	kept        map[string]*kept
	calls       int
	notSolved   bool
	coarse      bool
	readsStore  bool
	readsGlobal bool
}

// run analyzes every unit, then again every unit whose callees turned out
// to do more than was known, until nothing changes.
//
// The units are taken in batches, callees before callers (see schedule.go).
// The units of a batch are analyzed at the same time, each against what was
// known before the batch, and what they found is merged one by one in the
// order of the program: the result does not depend on which finished first.
func (eng *Engine) run() {
	eng.stats.Functions = len(eng.prog.units)
	eng.connect()
	eng.findSharedClasses()
	eng.findSwitches()
	eng.resolve()
	eng.findMakers()
	eng.findCovered()
	eng.findDeadEnds()
	eng.findTextual()
	eng.findSpellings()
	eng.order.build(eng.prog)
	eng.liftSources()
	for _, u := range eng.prog.units {
		eng.order.push(u)
	}
	for eng.ctx.Err() == nil {
		batch := eng.order.next()
		if batch == nil {
			break
		}
		ready := batch[:0]
		for _, u := range batch {
			if u.runs >= maxRunsPerUnit {
				eng.stats.NotSettled++
				continue
			}
			u.runs++
			ready = append(ready, u)
		}
		eng.stats.Analyses += len(ready)
		outcomes := make([]outcome, len(ready))
		parallel(eng.workers, len(ready), func(i int) {
			if eng.ctx.Err() == nil {
				outcomes[i] = eng.analyze(ready[i])
			}
		})
		if eng.ctx.Err() != nil {
			return
		}
		// Readers first: a unit of the batch may add to what another one
		// has just read.
		for i, u := range ready {
			if outcomes[i].readsStore {
				eng.storeReaders[u] = struct{}{}
			}
			if outcomes[i].readsGlobal {
				eng.globalReaders[u] = struct{}{}
			}
		}
		for i, u := range ready {
			eng.merge(u, &outcomes[i])
		}
	}
	for _, u := range eng.prog.units {
		if u.base == nil {
			eng.stats.SummaryHits += u.calls
		}
		if u.notSolved {
			eng.stats.NotSolved++
		}
	}
}

// analyze runs the analysis of one unit. A fault of the analyzer costs the
// findings of that function and not those of the whole program; it counts as
// an analysis that was cut short, which the user is told.
func (eng *Engine) analyze(u *unit) (out outcome) {
	defer func() {
		if recover() != nil {
			out = outcome{sum: u.sum, found: u.findings, calls: u.calls, coarse: u.coarse, notSolved: true}
		}
	}()
	out = newAnalysis(eng, u).run()
	if eng.prog.tests[u.file] {
		eng.prog.fromTests(&out)
	}
	return out
}

// parallel runs a function for every index below n, on some goroutines.
func parallel(workers, n int, do func(i int)) {
	workers = min(workers, n)
	if workers <= 1 {
		for i := range n {
			do(i)
		}
		return
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				do(i)
			}
		})
	}
	wg.Wait()
}

// merge adds what an analysis of a unit found to what is known, and queues
// the units that it may change something for.
func (eng *Engine) merge(u *unit, a *outcome) {
	push := eng.order.push
	u.findings, u.calls, u.notSolved = a.found, a.calls, a.notSolved
	u.coarse = a.coarse

	changed := !a.sum.equal(u.sum)
	u.sum = a.sum
	if u.base != nil && !u.base.covered {
		// What a variant hands to other code, the function analyzed for
		// any argument hands over too. Only its summary counts, and what
		// it keeps under a key that is worked out from its own calls.
		if u.base.spelled != nil {
			eng.store(a.kept)
		}
		if changed {
			for _, d := range u.dependents {
				push(d)
			}
		}
		return
	}

	// Closures created here start from what they capture, and files
	// included here from the variables in scope.
	for index, captured := range a.closures {
		if target := eng.prog.byFile[u.file][index]; target != nil {
			a.entries[target], _ = joinStates(a.entries[target], captured)
		}
	}
	for _, target := range sortedUnits(keysOf(a.entries)) {
		if merged, grew := joinStates(target.captured, a.entries[target]); grew {
			target.captured = merged
			push(target)
		}
	}

	eng.store(a.kept)

	if u.fn.Kind == ir.FuncMain {
		if merged, grew := joinStates(u.exit, a.exit); grew {
			u.exit, changed = merged, true
		}
		u.filled = a.filled
		if merged, grew := joinStates(eng.globals, own(a.exit, a.filled)); grew && !eng.prog.tests[u.file] {
			eng.globals = merged
			for _, reader := range sortedUnits(eng.globalReaders) {
				push(reader)
			}
		}
	}
	if changed {
		for _, d := range u.dependents {
			push(d)
		}
	}
}

// store adds what a unit keeps for later requests. It reaches every unit that
// reads the store.
func (eng *Engine) store(found map[string]*kept) {
	more := false
	for _, name := range sortedKeys(found) {
		if eng.stored[name] == nil {
			eng.stored[name] = &kept{}
		}
		if eng.stored[name].merge(found[name]) {
			more = true
		}
	}
	if more {
		for _, reader := range sortedUnits(eng.storeReaders) {
			eng.order.push(reader)
		}
	}
}

// kept is the request data stored in one variable that outlives a
// request: in the variable as a whole, and in each of its elements. Unlike
// a cell it has no bound on the elements it tells apart: an application
// keeps many things in its session, and one of them must not taint the
// others.
type kept struct {
	whole  fact
	fields map[string]fact
	names  []string // of the fields, sorted
}

// add joins a fact into an element, or into the whole when name is empty.
func (k *kept) add(name string, f fact) bool {
	if name == "" {
		whole, grew := union(k.whole, f)
		k.whole = whole
		return grew
	}
	if k.fields == nil {
		k.fields = map[string]fact{}
	}
	if _, has := k.fields[name]; !has {
		at, _ := slices.BinarySearch(k.names, name)
		k.names = slices.Insert(k.names, at, name)
	}
	merged, grew := union(k.fields[name], f)
	k.fields[name] = merged
	return grew
}

// merge joins another store into this one and reports whether it grew.
func (k *kept) merge(o *kept) bool {
	grew := k.add("", o.whole)
	for _, name := range o.names {
		if k.add(name, o.fields[name]) {
			grew = true
		}
	}
	return grew
}

// read returns what a read of an element may see, or of the whole variable
// when the element is not known: then it may be any of them.
func (k *kept) read(name string, known bool) fact {
	if k == nil {
		return nil
	}
	if known {
		out := k.whole.under(name)
		for base, ok := outer(name); ok; base, ok = outer(base) {
			out = join(out, k.fields[base].under(below(name, depth(base))))
		}
		for _, n := range k.names {
			switch {
			case n == name:
				out = join(out, k.fields[n])
			case within(n, name), startsAlike(n, name):
				out = join(out, k.fields[n].loosen())
			}
		}
		return out
	}
	out := k.whole
	for _, n := range k.names {
		out = join(out, k.fields[n].loosen())
	}
	return out
}

// startsAlike reports whether two elements, of which one is known by what its
// key starts with, may be the same one or one inside the other.
func startsAlike(a, b string) bool {
	if !strings.Contains(a, startOnly) && !strings.Contains(b, startOnly) {
		return false
	}
	for {
		x, moreA, goesOnA := strings.Cut(a, nested)
		y, moreB, goesOnB := strings.Cut(b, nested)
		p, startA := strings.CutSuffix(x, startOnly)
		q, startB := strings.CutSuffix(y, startOnly)
		switch {
		case !startA && !startB && x != y,
			startA && !startB && !strings.HasPrefix(y, p),
			startB && !startA && !strings.HasPrefix(x, q),
			startA && startB && !strings.HasPrefix(p, q) && !strings.HasPrefix(q, p):
			return false
		}
		if !goesOnA || !goesOnB {
			return true
		}
		a, b = moreA, moreB
	}
}

// inside returns what is kept at a name and in it, and only there.
func (k *kept) inside(name string) fact {
	if k == nil || name == "" {
		return nil
	}
	var out fact
	for _, n := range k.names {
		if within(n, name) {
			out = join(out, k.fields[n].loosen())
		}
	}
	return out
}

// sortedKeys returns the keys of a map in order.
func sortedKeys[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// keysOf returns the keys of a map of units as a set.
func keysOf(m map[*unit]state) map[*unit]struct{} {
	out := make(map[*unit]struct{}, len(m))
	for u := range m {
		out[u] = struct{}{}
	}
	return out
}

// findings gathers the findings of every unit, drops repeats and sorts.
// A finding is one source reaching one sink: a sink that several sources
// reach, such as the one echo of a page template, is reported once for each
// of them, and the same flow found through several callers only once.
func (eng *Engine) findings() []domain.Finding {
	type key struct {
		loc    domain.Location
		source domain.Location
		from   string // two sources may enter on one line: $_GET and $_POST
		rule   int
	}
	seen := map[key]bool{}
	var out []domain.Finding
	for _, u := range eng.prog.units {
		for _, f := range u.findings {
			k := key{loc: f.loc, from: f.from, rule: f.rule}
			if len(f.trace) > 0 {
				k.source = f.trace[0].Location
			}
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, domain.Finding{
				RuleID:   eng.model.Rules[f.rule].ID,
				Message:  f.msg,
				Location: f.loc,
				Trace:    f.trace,
				Through:  f.through,
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Location.Path != b.Location.Path {
			return a.Location.Path < b.Location.Path
		}
		if a.Location.Start.Line != b.Location.Start.Line {
			return a.Location.Start.Line < b.Location.Start.Line
		}
		if a.Location.Start.Column != b.Location.Start.Column {
			return a.Location.Start.Column < b.Location.Start.Column
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return sourceBefore(a, b)
	})
	return out
}

// sourceBefore orders two findings at the same sink by where their data
// comes from.
func sourceBefore(a, b domain.Finding) bool {
	if len(a.Trace) == 0 || len(b.Trace) == 0 {
		return len(a.Trace) < len(b.Trace)
	}
	x, y := a.Trace[0].Location, b.Trace[0].Location
	if x.Path != y.Path {
		return x.Path < y.Path
	}
	if x.Start.Line != y.Start.Line {
		return x.Start.Line < y.Start.Line
	}
	return x.Start.Column < y.Start.Column
}

// ruleOf returns the rule that reports a kind, or -1.
func (eng *Engine) ruleOf(kind Kinds) int {
	for i := range eng.model.KindNames {
		if kind == 1<<i {
			return eng.model.RuleOfKind[i]
		}
	}
	return -1
}
