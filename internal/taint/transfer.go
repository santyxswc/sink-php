/*
 * @file transfer.go
 * @brief Analysis of one function: the transfer function of every instruction, the handling of calls through
 * summaries and model entries, sink checks, and the construction of the function's own summary.
 * @author Santiago Caicedo
 */

package taint

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/santyxswc/sink-php/internal/dataflow"
	"github.com/santyxswc/sink-php/internal/domain"
	"github.com/santyxswc/sink-php/internal/ir"
)

// wildKey, with the pattern of the names when it is known, is the state entry for data spread into variables whose names
// are not known: extract() and variable variables. Every variable read
// includes it.
const wildKey = "*"

// maxCandidates bounds how many methods of the same name a call on an
// object of unknown type is resolved to. Past it the call is treated as a
// call to unknown code.
const maxCandidates = 3

// analysis is the taint analysis of one function. It implements
// dataflow.Analysis over states.
type analysis struct {
	eng    *Engine
	u      *unit
	fn     *ir.Function
	path   string
	all    Kinds
	input  Kinds // what an input of the function starts with: every kind, escaped or not (see quote.go)
	copied int   // entries of the states copied so far, at joins and at the first write of a block

	// slots are the fields of the inputs that have a label, in the order
	// they were met (see flow.go).
	slots      []slot
	slotLabels map[slot]int
	draft      draft
	first      bool              // the block being reported is the one that every call runs
	settledBy  map[string]answer // what the returns seen so far leave in the elements of the request (see settle.go)
	filledBy   map[string]filled
	stirredBy  map[string]stirred
	passedBy   []passedPlace // the elements of the parameters that every return has seen checked
	answered   []answer      // what the returns say about each parameter

	reassigned map[string]bool // variables that are assigned as a whole

	calls       int // calls to functions of the program
	readsStore  bool
	readsGlobal bool

	varTypes   map[string]string // class of the variables that only ever hold one class
	tempTypes  map[int]string    // class of the temporaries assigned by "new"
	varFuncs   map[string]int    // closure held by the variables that only ever hold one, by index in file.Functions
	tempFuncs  map[int]int       // closure held by the temporaries that create one
	starts     map[int]string    // what the texts put together here start with, by temporary (see keyStart)
	valueKinds map[cellID]string // the type of what only ever holds one
	tempKeys   []string
	shortLived [][]string // for each block, the temporaries and merge locals that are not read after it (see shortLived)
	mergeKeys  []string

	// report is set for the pass that runs after the fixpoint: only then
	// are sinks checked and the summary built.
	report   bool
	found    []finding
	closures map[int]state          // what the closures created here capture, by index in file.Functions
	entries  map[*unit]state        // what the files included here start from
	exit     state                  // top-level code: the variables when it ends
	kept     map[string]*kept       // request data stored in variables that outlive the request
	texts    map[string][]*ir.Instr // what gives each variable a text, for the queries (see store.go)
	textAt   map[*ir.Instr]textPos  // where each instruction stands
	made     map[string][]*ir.Instr // the calls that give each variable its value
	prepared map[string][]*ir.Instr // the calls that prepare the statement each variable holds
	bound    map[string][]*binding  // what is bound by reference to the statement of each variable
	throwers map[string][]*ir.Instr // the queries whose failure each catch variable holds

	concats map[int]*ir.Instr // temporaries built by concatenation, for include paths
	views   map[int][]*unit   // temporaries that hold a rendered template, with the template files
	written map[string]bool   // top-level code: the variables it assigns
	filled  map[string]bool   // those of them that only calls change (see findFilled)

	refine        map[int][]refinement    // what the branch at the end of a block says, by block
	lifts         map[string]Kinds        // what was done to the request variables here (see lift.go)
	flags         []flag                  // the variables that keep the answer of a check (see flag.go)
	flagValues    map[*ir.Instr]flagValue // what the assignments of flags give them
	pairs         []pair                  // the copies that checks may be about (see copy.go)
	loops         map[int][]int           // the pairs of the loop that a block is the head of
	enters        map[int][]int           // the pairs of the loops that a block leads to
	checkedPlaces map[string]ir.Place     // the elements that guards may be about, by key
	guardKeys     map[string][]string     // the guards there may be about each variable
	filters       map[int]*ir.Instr       // the callbacks of array_filter, by the temporary with their answer
}

// newAnalysis prepares the analysis of a unit.
func newAnalysis(eng *Engine, u *unit) *analysis {
	a := &analysis{
		eng: eng, u: u, fn: u.fn, path: u.file.Path, all: eng.model.AllKinds(), input: eng.model.AllKinds() | eng.model.AllKinds()<<escapedShift,
		tempKeys:  make([]string, u.fn.NumTemps),
		mergeKeys: make([]string, u.fn.NumMerge),
		closures:  map[int]state{},
		entries:   map[*unit]state{},
		views:     map[int][]*unit{},
		written:   map[string]bool{},
		filled:    map[string]bool{},
	}
	a.inferTypes()
	a.findChanges()
	if eng.prog.textArrays {
		a.valueKinds = a.kindsOf()
	}
	a.findGuards()
	a.shortLived = a.drops()
	if u.fn.Kind == ir.FuncMain {
		a.findWrites()
	}
	return a
}

// run solves the dataflow problem, then walks the function once more with
// the final states to report sinks and build the summary.
func (a *analysis) run() outcome {
	in, reached, err := dataflow.Solve[state](a.fn, a)
	a.report = true
	for i, blk := range a.fn.Blocks {
		if !reached[i] {
			continue
		}
		e := &env{m: in[i]}
		a.liftedAt(blk)
		a.first = blk.ID == 0
		for j := range blk.Instrs {
			a.instr(e, &blk.Instrs[j])
		}
		a.terminator(e, &blk.Term)
		if blk.Term.Kind == ir.TermReturn && !a.u.deadEnds[blk.ID] {
			a.answers(e, blk)
			a.leavesResponse(e)
		}
	}
	coarse := a.u.coarse || len(a.draft.moves) > maxMoves
	sum := a.draft.finish(coarse)
	sum.passed, sum.requests = a.passedBy, a.requests()
	if sum.answers = a.answered; err != nil {
		sum.passed, sum.requests.settles = nil, nil
		sum.answers = make([]answer, len(a.fn.Params))
		for i := range sum.answers {
			sum.answers[i] = answer{a.all, a.all}
		}
	}
	return outcome{
		sum: sum, coarse: coarse, found: a.found, closures: a.closures, entries: a.entries, exit: a.exit, filled: a.filled, kept: a.kept,
		calls: a.calls, notSolved: err != nil, readsStore: a.readsStore, readsGlobal: a.readsGlobal,
	}
}

// Entry returns the state on entry: parameters and $this carry labels, so
// the analysis learns what the function does with whatever it is given; a
// closure starts from what it captures.
func (a *analysis) Entry() state {
	st := state{}
	switch a.fn.Kind {
	case ir.FuncClosure, ir.FuncArrow, ir.FuncMain:
		for k, c := range a.u.captured {
			st[k] = c
		}
	}
	switch a.fn.Kind {
	case ir.FuncClosure, ir.FuncArrow:
		// A closure is summarized over its parameters like any function,
		// for the calls that are known to reach it.
		for i, p := range a.fn.Params {
			if !scalarType(p.Type) {
				st["$"+p.Name] = cell{whole: fact{{label: labelParam + i, kinds: a.input}}}
			}
		}
	case ir.FuncNamed, ir.FuncMethod:
		entry := a.entryPoint()
		for i, p := range a.fn.Params {
			if scalarType(p.Type) {
				continue // PHP converts the value, or refuses it
			}
			f := fact{{label: labelParam + i, kinds: a.input}}
			if entry != nil && fromRequest(p) {
				// The framework fills this parameter from the request.
				what := "`$" + p.Name + "`"
				f = append(f, item{label: labelSource, from: origin{path: a.path, span: a.fn.Span}, kinds: entry.Kinds, why: &Step{
					Path: a.path, Span: a.declaration(), Text: "request data enters through the parameter " + what, what: int32(len("request data enters through the parameter ")),
				}})
			}
			st["$"+p.Name] = cell{whole: f}
		}
		if a.hasThis() {
			st["$this"] = a.madeWith(cell{whole: fact{{label: labelThis, kinds: a.input}}})
		}
	}
	return st
}

// Join merges two states.
func (a *analysis) Join(current, incoming state) (state, bool) {
	merged, changed := joinStates(current, incoming)
	if changed {
		a.copied += len(merged)
	}
	return merged, changed
}

// maxStateEntries bounds the entries of the states that the solver copies
// while it analyzes one function. Every block has a state with an entry
// for each variable that is live there, so a function with thousands of
// branches over thousands of variables needs room for their product: a
// file of 177 KB could ask for 9 GB. In the programs measured, the function
// that copies most is the top-level code of a page with many includes:
// about 460000 entries in Admidio, 230000 in TorrentPier, 11000 in the
// Laravel framework.
const maxStateEntries = 2 << 20

// Exhausted reports whether the analysis of the function used up its room.
func (a *analysis) Exhausted() bool { return a.copied > maxStateEntries }

// Transfer returns the state after a block.
func (a *analysis) Transfer(block *ir.Block, in state) state {
	e := &env{m: in}
	a.liftedAt(block)
	for i := range block.Instrs {
		a.instr(e, &block.Instrs[i])
	}
	if e.owned {
		// What only this block reads is of no use after it, and every state
		// that comes after would have to carry it.
		for _, key := range a.shortLived[block.ID] {
			delete(e.m, key)
		}
		a.copied += len(e.m)
	}
	return e.m
}

// textTypes are the declared types that can hold text of the request.
var textTypes = map[string]bool{"": true, "string": true, "mixed": true, "array": true, "iterable": true}

// fromRequest reports whether a parameter of an entry point may hold text
// of the request. It may when it is untyped or when its type, or one part
// of its union type, can hold a string or an array: "string|int $id" can
// be text. A parameter declared with a class, which the framework resolves
// to an object, or with numeric types only, cannot.
func fromRequest(p ir.Param) bool {
	if p.Class != "" {
		return false
	}
	for _, part := range strings.Split(strings.TrimPrefix(strings.ToLower(p.Type), "?"), "|") {
		if textTypes[strings.TrimSpace(part)] {
			return true
		}
	}
	return false
}

// entryPoint returns the model entry that makes the parameters of this
// function request data, if any: a method of a class the framework calls.
func (a *analysis) entryPoint() *EntryPoint {
	// The framework routes requests to public instance methods only.
	if a.fn.Kind != ir.FuncMethod || a.fn.Class == "" || a.fn.Static || a.fn.Hidden || strings.HasPrefix(methodName(a.fn), "__") {
		return nil
	}
	class := normName(a.fn.Class)
	for i := range a.eng.model.EntryPoints {
		if e := &a.eng.model.EntryPoints[i]; class != e.Class && a.eng.prog.isSubtype(class, e.Class) {
			return e
		}
	}
	return nil
}

// declaration returns the first line of the function, where its parameters
// are declared.
func (a *analysis) declaration() ir.Span {
	span := a.fn.Span
	if span.End.Line > span.Start.Line {
		span.End = domain.Position{Line: span.Start.Line + 1, Column: 1}
	}
	return span
}

// hasThis reports whether the function runs on an object.
func (a *analysis) hasThis() bool {
	return a.fn.Kind == ir.FuncMethod && !a.fn.Static && a.fn.Class != ""
}

// inferTypes finds the variables whose class is certain without following
// the flow: $this, parameters declared with a class, and variables that
// are only ever assigned "new C" for one C, besides null and false.
func (a *analysis) inferTypes() {
	a.tempTypes, a.varTypes = map[int]string{}, map[string]string{}
	// The class that a method returns is known once that of its object is:
	// each pass finds the types that the one before made certain.
	for range maxTypePasses {
		known := len(a.tempTypes) + len(a.varTypes)
		a.inferTypesOnce()
		if len(a.tempTypes)+len(a.varTypes) == known {
			break
		}
	}
}

// inferTypesOnce works out the types from the ones known so far.
func (a *analysis) inferTypesOnce() {
	tempTypes, varTypes := map[int]string{}, map[string]string{}
	a.tempFuncs = map[int]int{}
	a.varFuncs = map[string]int{}
	notOneFunc := map[string]bool{}
	unsure := map[string]bool{}
	candidate := func(name, class string) {
		if old, ok := varTypes[name]; class == "" || (ok && old != class) {
			unsure[name] = true
		}
		varTypes[name] = class
	}
	for _, p := range a.fn.Params {
		if p.ByRef || p.Variadic {
			candidate(p.Name, "")
		} else {
			candidate(p.Name, normName(p.Class))
		}
		notOneFunc[p.Name] = true // whatever the caller passes
	}
	for _, blk := range a.fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Dst == nil || len(in.Dst.Path) > 0 {
				continue
			}
			class, closure := "", -1
			if in.Dst.Root == ir.RootVar && empties(in) {
				notOneFunc[in.Dst.Name] = true
				continue // no method is called on it
			}
			switch {
			case in.Op == ir.OpGlobal:
				class = a.eng.shared[in.Dst.Name]
			case in.Op == ir.OpCall && in.Call.Kind == ir.CallNew:
				class = normName(in.Call.Class)
			case in.Op == ir.OpCall:
				class = a.resultClass(in)
			case in.Op == ir.OpClosure:
				closure = in.Func
			case in.Op == ir.OpAssign:
				if p, ok := in.Args[0].(ir.Place); ok && p.IsTemp() {
					class = tempTypes[p.ID]
					if f, isFunc := a.tempFuncs[p.ID]; isFunc {
						closure = f
					}
				}
			}
			switch in.Dst.Root {
			case ir.RootTemp:
				if class != "" {
					tempTypes[in.Dst.ID] = class
				}
				if closure >= 0 {
					a.tempFuncs[in.Dst.ID] = closure
				}
			case ir.RootVar:
				candidate(in.Dst.Name, class)
				// A variable that holds one closure and nothing else:
				// a call through it is a call to that closure.
				if old, seen := a.varFuncs[in.Dst.Name]; closure < 0 || (seen && old != closure) {
					notOneFunc[in.Dst.Name] = true
				}
				a.varFuncs[in.Dst.Name] = closure
			}
		}
	}
	for name := range unsure {
		delete(varTypes, name)
	}
	for name := range notOneFunc {
		delete(a.varFuncs, name)
	}
	if a.fn.Kind == ir.FuncMain {
		// What another file of the page has made.
		for name, class := range a.eng.shared {
			if _, assigned := varTypes[name]; !assigned && !unsure[name] {
				varTypes[name] = class
			}
		}
	}
	if a.fn.Class != "" {
		varTypes["this"] = normName(a.fn.Class)
	}
	a.tempTypes, a.varTypes = tempTypes, varTypes
}

// maxTypePasses bounds how long a chain of calls the types are followed
// through: $a = f(); $b = $a->g(); $c = $b->h() takes one pass for each.
const maxTypePasses = 4

// resultClass returns the class of what a call returns when the functions it
// runs are certain and declare it, or "".
func (a *analysis) resultClass(in *ir.Instr) string {
	c := in.Call
	if c.Partial {
		return ""
	}
	if class := a.eng.prog.caseOf(c); class != "" {
		return class
	}
	var targets []*unit
	switch c.Kind {
	case ir.CallFunction:
		if targets = a.targets(c); len(targets) == 0 {
			if class := libraryResults[normName(c.Name)]; class != "" {
				return class
			}
			return a.eng.prog.servedClass(in)
		}
	case ir.CallMethod, ir.CallStatic:
		class := normName(c.Class)
		if c.Kind == ir.CallMethod {
			class = a.declaredType(c.Receiver)
		}
		if class != "" {
			targets = a.eng.prog.findMethod(class, strings.ToLower(c.Name))
		} else if name := strings.ToLower(c.Name); c.Kind == ir.CallMethod && !driverMethods[name] {
			// The object is not known, but every method with this name may
			// say that it returns the same class.
			targets = a.eng.prog.methods[name]
		}
		if len(targets) == 0 && c.Kind == ir.CallMethod && strings.EqualFold(c.Name, "prepare") &&
			(class != "" && !a.eng.prog.hasClass(class) || class == "" && len(a.eng.prog.methods["prepare"]) == 0) {
			return "pdostatement"
		}
		if len(targets) == 0 {
			return a.eng.prog.servedClass(in)
		}
	}
	class := ""
	for i, t := range targets {
		result := normName(t.fn.Result)
		if result == "" || i > 0 && result != class {
			return ""
		}
		class = result
	}
	return class
}

// findChanges finds the variables the function assigns as a whole. A
// parameter that is not one of them holds what the caller passed.
func (a *analysis) findChanges() {
	a.reassigned = map[string]bool{}
	note := func(v ir.Value) {
		if p, ok := v.(ir.Place); ok && p.Root == ir.RootVar && len(p.Path) == 0 {
			a.reassigned[p.Name] = true
		}
	}
	for _, blk := range a.fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Dst != nil {
				note(*in.Dst)
			}
			switch in.Op {
			case ir.OpAssignRef, ir.OpClosure, ir.OpOpaque:
				// The variable may change under another name.
				for _, v := range in.Args {
					note(v)
				}
			case ir.OpVarWrite:
				for _, p := range a.fn.Params {
					note(ir.Var(p.Name))
				}
			case ir.OpConstruct:
				if in.Name == "unset" {
					for _, v := range in.Args {
						note(v)
					}
				}
			case ir.OpCall:
				for _, t := range a.u.callees[in] {
					for j, v := range in.Args {
						for _, p := range bind(t.fn, in.Call, j) {
							if t.fn.Params[p].ByRef {
								note(v)
							}
						}
					}
				}
				k, _ := a.callee(in.Call)
				for _, fl := range a.eng.flows[k] {
					if fl.To.Kind == PosArg {
						for _, j := range argsAt(in, fl.To.Index, "") {
							if j < len(in.Args) {
								note(in.Args[j])
							}
						}
					}
				}
			}
		}
	}
}

// closureOf returns the closure a value holds, when it is certain: the
// value is the temporary that created the closure, or a variable that is
// never assigned anything else.
func (a *analysis) closureOf(v ir.Value) *unit {
	p, ok := v.(ir.Place)
	if !ok || len(p.Path) > 0 {
		return nil
	}
	index, found := -1, false
	switch p.Root {
	case ir.RootTemp:
		index, found = a.tempFuncs[p.ID]
	case ir.RootVar:
		index, found = a.varFuncs[p.Name]
	}
	units := a.eng.prog.byFile[a.u.file]
	if !found || index < 0 || index >= len(units) {
		return nil
	}
	return units[index]
}

// typeOf returns the class of a value when it is certain and the program
// or the model knows the class; otherwise "".
func (a *analysis) typeOf(v ir.Value) string { return a.known(a.declaredType(v)) }

// declaredType returns the class of a value when it is certain, which may be
// one of a library that is not part of the program; otherwise "".
func (a *analysis) declaredType(v ir.Value) string {
	p, ok := v.(ir.Place)
	if !ok {
		return ""
	}
	class := ""
	switch p.Root {
	case ir.RootVar:
		class = a.varTypes[p.Name]
	case ir.RootTemp:
		class = a.tempTypes[p.ID]
	}
	for _, acc := range p.Path {
		if acc.Kind != ir.AccProp || acc.Name == "" || class == "" {
			return ""
		}
		class = a.eng.prog.propertyClass(class, acc.Name)
	}
	return class
}

// known returns the class if the program declares it or the model names
// it, and "" otherwise: a name alone says nothing about what a call does.
func (a *analysis) known(class string) string {
	if class != "" && (a.eng.prog.hasClass(class) || a.eng.classes[class]) {
		return class
	}
	return ""
}

// key returns the state key of the variable a place starts at.
func (a *analysis) key(p ir.Place) string {
	switch p.Root {
	case ir.RootVar:
		return "$" + p.Name
	case ir.RootTemp:
		if p.ID >= len(a.tempKeys) {
			return "t" + strconv.Itoa(p.ID)
		}
		if a.tempKeys[p.ID] == "" {
			a.tempKeys[p.ID] = "t" + strconv.Itoa(p.ID)
		}
		return a.tempKeys[p.ID]
	case ir.RootMerge:
		if p.ID >= len(a.mergeKeys) {
			return "m" + strconv.Itoa(p.ID)
		}
		if a.mergeKeys[p.ID] == "" {
			a.mergeKeys[p.ID] = "m" + strconv.Itoa(p.ID)
		}
		return a.mergeKeys[p.ID]
	default:
		return "c:" + normName(p.Name)
	}
}

// fieldName returns the name of the field an accessor selects, and whether
// the source fixes it: a property name or a constant array key. An element
// under a key that is not known has a name too; a property does not.
func fieldName(acc ir.Accessor) (string, bool) {
	switch acc.Kind {
	case ir.AccProp:
		if acc.Name != "" {
			return "->" + plainText(acc.Name), true
		}
	case ir.AccStaticProp:
		if acc.Name != "" {
			return "::" + plainText(acc.Name), true
		}
	case ir.AccIndex:
		if c, ok := acc.Key.(ir.Const); ok && (c.Kind == ir.ConstString || c.Kind == ir.ConstInt) {
			return "[" + plainText(c.Text), true
		}
		if acc.Key == ir.SpreadKey {
			return anyKey, false
		}
		return anyElement, false
	case ir.AccAppend:
		return anyElement, false
	}
	return "", false
}

// source returns the model source a place reads from, if any.
func (a *analysis) source(p ir.Place) *Source {
	if p.Root != ir.RootVar {
		return nil
	}
	for _, s := range a.eng.sourceVars[p.Name] {
		if len(s.Keys) == 0 {
			return s
		}
		for _, acc := range p.Path {
			c, ok := acc.Key.(ir.Const)
			if acc.Kind != ir.AccIndex || !ok || c.Kind != ir.ConstString {
				continue
			}
			for _, key := range s.Keys {
				if prefix, isPrefix := strings.CutSuffix(key, "*"); c.Text == key || isPrefix && strings.HasPrefix(c.Text, prefix) {
					return s
				}
			}
		}
	}
	return nil
}

// cellOf returns the cell of a bare variable, with the taint of unknown
// variable writes folded in.
func (a *analysis) cellOf(e *env, p ir.Place) cell {
	c := e.m[a.key(p)]
	if p.Root == ir.RootVar {
		if wild, ok := e.m[wildKey]; ok {
			c = c.taint(wild.whole)
		}
		for _, pattern := range a.eng.prog.namePatterns {
			if matches(pattern, p.Name) {
				c = c.taint(e.m[wildKey+pattern].whole)
			}
		}
	}
	return c
}

// read returns the taint of a value: of everything reachable from it, less
// what a check has shown harmless.
func (a *analysis) read(e *env, v ir.Value, span ir.Span) fact {
	p, ok := v.(ir.Place)
	if !ok {
		return nil
	}
	return a.guarded(e, p, a.readRaw(e, v, span, readAll))
}

// readText is read for a value that is turned into text. The text of an array
// is "Array", so its keys do not get there, and its elements do not either
// unless it may be an object that converts itself (see program.textArrays).
func (a *analysis) readText(e *env, v ir.Value, span ir.Span) fact {
	p, ok := v.(ir.Place)
	if !ok {
		return nil
	}
	return a.guarded(e, p, a.readRaw(e, v, span, readAsText))
}

// readRaw is read, or readText, without the guards.
func (a *analysis) readRaw(e *env, v ir.Value, span ir.Span, how reading) fact {
	p, ok := v.(ir.Place)
	if !ok {
		return nil
	}
	if src := a.source(p); src != nil {
		what := "`" + shown(p) + "`"
		return a.lift(p, fact{{label: labelSource, from: origin{path: a.path, span: span}, kinds: src.Kinds, why: &Step{
			Path: a.path, Span: span, Text: "user input enters through " + what, what: int32(len("user input enters through ")),
		}}})
	}
	if p.Root == ir.RootVar && a.eng.stores[p.Name] {
		if each := a.spelledOut(p); each != nil {
			var out fact
			for _, q := range each {
				out = join(out, a.readRaw(e, q, span, how))
			}
			return out
		}
	}
	c := a.cellOf(e, p)
	if how != readAll {
		c = c.withoutKeys()
	}
	if how == readAsText {
		if name, _ := fieldPath(p.Path); !a.eng.prog.textArrays || len(p.Path) == 0 && a.valueKinds[idOf(p)] == "array" {
			if name != "" || len(p.Path) == 0 {
				c = c.withoutElements(name)
			}
		}
	}
	var back fact // read back from a store, already under the name asked for
	if p.Root == ir.RootVar && a.eng.stores[p.Name] {
		// Another request may have filled the store.
		a.readsStore = true
		what := "`" + shown(p) + "`"
		var before fact
		for _, name := range a.storedNames(p.Path) {
			known := name != ""
			before = join(before, a.eng.stored[p.Name].read(name, known))
			if known {
				before = join(before, a.eng.stored[p.Name].inside(a.eng.prog.magic(name)))
			}
		}
		back = before.step(a.path, span, readBack+what+", where an earlier request kept it")
	}
	if kinds := a.objectSource(p); kinds != 0 {
		what := "`" + shown(p) + "`"
		c = c.taint(fact{{label: labelSource, from: origin{path: a.path, span: span}, kinds: kinds, why: &Step{
			Path: a.path, Span: span, Text: "user input enters through " + what, what: int32(len("user input enters through ")),
		}}})
	}
	if len(p.Path) == 0 {
		return join(c.flat(), back)
	}
	if name, _ := fieldPath(p.Path); name != "" {
		if p.Root == ir.RootVar && p.Name == "this" && a.hasThis() && strings.HasPrefix(name, "->") && a.hides(name) {
			return c.flat()
		}
		f, all := c.field(name)
		if !all {
			f = join(a.narrow(p, name, c.whole.under(name)), f)
		}
		if hidden := a.eng.prog.magic(name); hidden != "" {
			f = join(f, c.inside(hidden))
		}
		return join(f, back)
	}
	return join(c.flat(), back)
}

// objectSource returns the kinds a read of a property or an element is
// tainted for because the object is of a class that holds request data.
func (a *analysis) objectSource(p ir.Place) Kinds {
	// Inside the class itself, $this->name is the object's own state, not
	// the magic read of an input value.
	if len(p.Path) == 0 || p.Root != ir.RootVar || p.Name == "this" || len(a.eng.model.ObjectSources) == 0 {
		return 0
	}
	class := a.varTypes[p.Name]
	if class == "" {
		return 0
	}
	var kinds Kinds
	for _, o := range a.eng.model.ObjectSources {
		if a.eng.prog.isSubtype(class, o.Class) {
			kinds |= o.Kinds
		}
	}
	return kinds
}

// readAll returns the joined taint of several values.
func (a *analysis) readAll(e *env, values []ir.Value, span ir.Span) fact {
	var out fact
	for _, v := range values {
		out = join(out, a.read(e, v, span))
	}
	return out
}

// named reports whether a place is something the programmer wrote, as
// opposed to a temporary; only those show up in traces.
func named(p ir.Place) bool { return p.Root == ir.RootVar || p.Root == ir.RootClass }

// write stores a fact in a place. A write to a whole variable or to a field
// named in the source replaces what was there; a write through a computed
// key or a deeper path adds to it.
func (a *analysis) write(e *env, dst ir.Place, f fact, span ir.Span) {
	if a.source(dst) != nil {
		// A source cannot be made dirtier, but a clean value stored in
		// one of its elements replaces what the request sent.
		if sourceElement(a, dst) {
			if len(f) > 0 && itself(dst, f) {
				return
			}
			if len(f) == 0 {
				e.set(guardPrefix+dst.String(), guardCell(a.all))
				a.takeOut(e, dst)
			} else {
				a.puts(e, dst, f)
			}
			a.forget(e, dst)
		}
		return
	}
	a.unguard(e, dst)
	if named(dst) {
		f = f.step(a.path, span, "assigned to `"+dst.String()+"`")
	}
	a.keep(dst, f)
	if a.keptApart(dst) {
		return
	}
	key := a.key(dst)
	if len(dst.Path) == 0 {
		e.set(key, cell{whole: f})
		return
	}
	if dst.Root == ir.RootVar && dst.Name == "this" && len(dst.Path) == 1 && a.eng.prog.scalar(normName(a.fn.Class), dst.Path[0]) {
		f = nil // PHP converts the value to the type of the property
	}
	c := e.m[key]
	name, exact := fieldPath(dst.Path)
	if name == "" || depth(name) < len(dst.Path) || slices.ContainsFunc(dst.Path, func(acc ir.Accessor) bool { return renames(acc.Key) }) {
		f = f.loosen()
	}
	switch {
	case name != "":
		steps := depth(name)
		for _, acc := range dst.Path[steps:] {
			f = join(f, a.read(e, acc.Key, span)) // the keys of the parts not told apart
		}
		c = c.withField(name, f, !exact)
		prefix := ""
		for _, acc := range dst.Path[:steps] {
			part, _ := fieldName(acc)
			if part == anyElement {
				if k := a.read(e, acc.Key, span); len(k) > 0 {
					c = c.withField(prefix+anyKey, k, true)
				}
			}
			prefix += part + nested
		}
	case len(f) == 0:
		return
	default:
		c = c.taint(f)
	}
	e.set(key, c)
}

// storedNames returns the name of an element of a variable that outlives the
// request, up to where the source fixes it. There are several when the key is
// one of some texts.
func (a *analysis) storedNames(path []ir.Accessor) []string {
	name, _ := fieldPath(path)
	names := []string{""}
	put := func(parts ...string) {
		before := names
		names = make([]string, 0, len(before)*len(parts))
		for _, b := range before {
			for _, part := range parts {
				if b != "" {
					part = b + nested + part
				}
				names = append(names, part)
			}
		}
	}
	for i, part := range strings.Split(name, nested) {
		if part != anyElement && part != anyKey {
			put(part)
			continue
		}
		if part == anyKey || path[i].Kind != ir.AccIndex {
			break
		}
		if path[i].Name != "" {
			put("[" + plainText(path[i].Name) + startOnly)
			continue
		}
		spelled := a.spelled(path[i])
		if len(spelled) == 0 || len(names)*len(spelled) > maxSpellings {
			break
		}
		put(spelled...)
	}
	return names
}

// spelled returns the names of the elements that a computed key may select, or
// none when it may be any (see spelling.go).
func (a *analysis) spelled(acc ir.Accessor) []string {
	if key, ok := acc.Key.(ir.Place); ok && acc.Kind == ir.AccIndex && (len(key.Path) == 0 || ownProperty(key) != "") {
		return a.u.spelled[keyID(key)]
	}
	return nil
}

// maxSpelledOut bounds how many elements a read under a computed key is taken
// as a read of each one.
const maxSpelledOut = 32

// spelledOut returns the elements that a place with a computed key may be, or
// nothing when they are not all known in full or are too many.
func (a *analysis) spelledOut(p ir.Place) []ir.Place {
	for i, acc := range p.Path {
		names := a.spelled(acc)
		if len(names) == 0 {
			continue
		}
		if len(names) > maxSpelledOut || slices.ContainsFunc(names, func(n string) bool { return strings.HasSuffix(n, startOnly) }) {
			return nil
		}
		out := make([]ir.Place, len(names))
		for j, name := range names {
			out[j] = p
			out[j].Path = slices.Clone(p.Path)
			out[j].Path[i] = ir.Accessor{Kind: ir.AccIndex, Key: ir.Str(name[1:])}
		}
		return out
	}
	return nil
}

// keptApart reports whether a place is an element of a variable that outlives
// the request, under a key of which only the start is known, or that is one of
// some texts. A read finds it in the store. In the variable itself it would be
// under any key.
func (a *analysis) keptApart(dst ir.Place) bool {
	if dst.Root != ir.RootVar || !a.eng.stores[dst.Name] {
		return false
	}
	names := a.storedNames(dst.Path)
	return len(names) > 1 || strings.Contains(names[0], startOnly) || names[0] != "" && slices.ContainsFunc(dst.Path[:depth(names[0])], func(acc ir.Accessor) bool { return len(a.spelled(acc)) > 0 })
}

// keep records what is written to a variable that outlives the request, for
// the scripts that read it later.
func (a *analysis) keep(dst ir.Place, f fact) {
	if !a.report || len(f) == 0 || dst.Root != ir.RootVar || !a.eng.stores[dst.Name] {
		return
	}
	if f = a.fromElsewhere(dst, f); len(f) == 0 {
		return
	}
	label := "`" + shown(dst) + "`"
	for _, name := range a.storedNames(dst.Path) {
		f := f
		if name == "" || depth(name) < len(dst.Path) {
			f = f.loosen()
		}
		to := shelf{dst.Name, name}
		a.shelve(to, f)
		if name != "" && !slices.ContainsFunc(dst.Path[depth(name):], func(acc ir.Accessor) bool { return acc.Key != nil }) {
			a.deposits(to, f, label)
		}
	}
}

// readBack starts the step of a value that a variable kept between requests.
const readBack = "read back from "

// fromElsewhere returns the taint of what is written to an element of a
// variable that outlives the request, less what was read from that element in
// this function: $s = $_SESSION[$k]; $s['n']++; $_SESSION[$k] = $s; moves
// nothing to another element, whatever $k is.
func (a *analysis) fromElsewhere(dst ir.Place, f fact) fact {
	computed := false
	for _, acc := range dst.Path {
		key, ok := acc.Key.(ir.Place)
		if !ok {
			continue
		}
		if key.Root != ir.RootVar || len(key.Path) > 0 || a.changes(key.Name) {
			return f
		}
		computed = true
	}
	if !computed {
		return f
	}
	own := readBack + "`" + shown(dst)
	return slices.DeleteFunc(slices.Clone(f), func(it item) bool {
		for s := it.why; s != nil; s = s.Prev {
			if rest, found := strings.CutPrefix(s.Text, own); found && s.Path == a.path && inside(s.Span, a.fn.Span) && (rest[0] == '`' || rest[0] == '[') {
				return true
			}
		}
		return false
	})
}

// inside reports whether a piece of a file is in another one.
func inside(s, in ir.Span) bool {
	return s.Start.Line >= in.Start.Line && s.End.Line <= in.End.Line
}

// changes reports whether the function gives a variable a value. Taking it
// from the global scope does not count.
func (a *analysis) changes(name string) bool {
	for _, blk := range a.fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Op != ir.OpGlobal && in.Dst != nil && isVar(*in.Dst, name) {
				return true
			}
		}
	}
	return false
}

// weakWrite adds taint to a place without removing any: used for the
// objects a call may have modified.
func (a *analysis) weakWrite(e *env, v ir.Value, f fact) {
	dst, ok := v.(ir.Place)
	if !ok || len(f) == 0 || a.source(dst) != nil {
		return
	}
	a.unguard(e, dst)
	a.keep(dst, f)
	if a.keptApart(dst) {
		return
	}
	key := a.key(dst)
	c := e.m[key]
	name, _ := fieldPath(dst.Path)
	if len(dst.Path) > 0 && (name == "" || depth(name) < len(dst.Path)) {
		f = f.loosen()
	}
	if name != "" {
		e.set(key, c.withField(name, f, true))
		return
	}
	e.set(key, c.taint(f))
}

// setDst stores the result of an instruction, if it has one.
func (a *analysis) setDst(e *env, in *ir.Instr, f fact) {
	if in.Dst != nil {
		a.write(e, *in.Dst, f, in.Span)
	}
}

// instr applies one instruction to the state.
func (a *analysis) instr(e *env, in *ir.Instr) {
	defer a.liftedAfter(in)
	flags := a.flagged(e, in)
	a.execute(e, in)
	a.noteCopy(e, in)
	for _, key := range sortedKeys(flags) {
		e.set(key, guardCell(flags[key]))
	}
}

// execute stores what one instruction computes.
func (a *analysis) execute(e *env, in *ir.Instr) {
	switch in.Op {
	case ir.OpAssign, ir.OpAssignRef:
		a.assign(e, in)

	case ir.OpConcat:
		a.setDst(e, in, a.concat(e, in))

	case ir.OpOpaque:
		a.setDst(e, in, a.readAll(e, in.Args, in.Span))

	case ir.OpBinary:
		// Arithmetic, comparison and logic give numbers and booleans.
		a.setDst(e, in, nil)

	case ir.OpUnary:
		var f fact
		if in.Name == "@" {
			f = a.readAll(e, in.Args, in.Span)
		}
		a.setDst(e, in, f)

	case ir.OpCast:
		if a.castArray(e, in) {
			return
		}
		var f fact
		switch in.Name {
		case "string", "binary":
			f = joined(a.asText(e, in))
		case "array", "object":
			f = a.readAll(e, in.Args, in.Span)
		}
		a.setDst(e, in, f)

	case ir.OpArray:
		a.array(e, in)

	case ir.OpCall:
		a.call(e, in)

	case ir.OpConstruct:
		a.construct(e, in)

	case ir.OpInclude:
		a.checkSinks(in, matchKey{MatchConstruct, in.Name}, nil, a.facts(e, in), "`"+in.Name+"`", a.inert(e))
		a.include(e, in)
		a.resetResponse(e) // the file may send headers of its own
		a.setDst(e, in, nil)

	case ir.OpGlobal:
		// The variable is the one of the global scope: it holds whatever
		// some script left there.
		if in.Dst != nil {
			a.readsGlobal = true
			e.set(a.key(*in.Dst), a.eng.globals[a.key(*in.Dst)])
		}

	case ir.OpStatic:
		if len(in.Args) > 0 {
			a.setDst(e, in, a.read(e, in.Args[0], in.Span))
		}

	case ir.OpClosure:
		a.closure(e, in)
		a.setDst(e, in, nil)

	case ir.OpIter:
		var f fact
		switch in.Name {
		case "valid":
		case "key":
			f = a.readKeys(e, in.Args[0], in.Span)
		default:
			if array, ok := in.Args[0].(ir.Place); ok && in.Dst != nil && a.moveObject(e, *in.Dst, property(array, anyElement), in.Span) {
				return
			}
			f = a.readElements(e, in.Args[0], in.Span)
		}
		a.setDst(e, in, f)

	case ir.OpYield:
		if a.report && len(in.Args) > 0 {
			a.returns(e, in.Args[0], in.Span)
		}
		a.setDst(e, in, nil)

	case ir.OpCatch:
		a.setDst(e, in, nil)

	case ir.OpVarRead:
		// The variable is not known: it may be any of the ones whose name
		// starts and ends as the one read.
		var f fact
		if names := namesOf(in); names != nil {
			for _, p := range names {
				f = join(f, a.read(e, p, in.Span))
			}
			a.setDst(e, in, f)
			return
		}
		pattern := patternOf(in)
		keys := make([]string, 0, len(e.m))
		for k := range e.m {
			if name, isVar := strings.CutPrefix(k, "$"); isVar && matches(pattern, name) || strings.HasPrefix(k, wildKey) && related(k[len(wildKey):], pattern) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			f = join(f, e.m[k].flat())
		}
		a.setDst(e, in, f)

	case ir.OpVarWrite:
		if len(in.Args) < 2 {
			return
		}
		f := a.read(e, in.Args[1], in.Span).loosen()
		if len(f) == 0 {
			return
		}
		if names := namesOf(in); names != nil {
			for _, p := range names {
				a.weakWrite(e, p, f.step(a.path, in.Span, "assigned to `"+p.String()+"`"))
			}
			return
		}
		text := "written to a variable chosen at run time"
		if in.Name == "extract" {
			text = "spread into variables by `extract()`"
		}
		key := wildKey + patternOf(in)
		e.set(key, e.m[key].taint(f.step(a.path, in.Span, text)))
	}
}

// facts reads every operand of an instruction.
func (a *analysis) facts(e *env, in *ir.Instr) []fact {
	out := make([]fact, len(in.Args))
	for i, v := range in.Args {
		out[i] = a.read(e, v, in.Span)
	}
	return out
}

// asText is facts for operands that are turned into text.
func (a *analysis) asText(e *env, in *ir.Instr) []fact {
	out := make([]fact, len(in.Args))
	for i, v := range in.Args {
		out[i] = a.readText(e, v, in.Span)
	}
	return out
}

// joined returns all the taint of some facts.
func joined(facts []fact) fact {
	var out fact
	for _, f := range facts {
		out = join(out, f)
	}
	return out
}

// textFunctions are functions of PHP that work on text and do not take an
// array: what they are given is turned into text first.
var textFunctions = map[string]bool{
	"trim": true, "ltrim": true, "rtrim": true, "chop": true, "strtolower": true, "strtoupper": true, "ucfirst": true,
	"lcfirst": true, "ucwords": true, "substr": true, "strstr": true, "stristr": true, "strrchr": true, "strrev": true,
	"str_pad": true, "str_repeat": true, "wordwrap": true, "nl2br": true, "strip_tags": true, "stripslashes": true,
	"addslashes": true, "addcslashes": true, "stripcslashes": true, "htmlspecialchars": true, "htmlentities": true,
	"htmlspecialchars_decode": true, "html_entity_decode": true, "urldecode": true, "rawurldecode": true, "urlencode": true,
	"rawurlencode": true, "base64_decode": true, "base64_encode": true, "bin2hex": true, "hex2bin": true, "basename": true,
	"dirname": true, "explode": true, "str_split": true, "preg_split": true, "sprintf": true, "printf": true,
	"mb_strtolower": true, "mb_strtoupper": true, "mb_substr": true, "mb_strimwidth": true, "iconv": true,
	"utf8_encode": true, "utf8_decode": true, "json_decode": true, "unserialize": true,
}

// readKeys returns the taint of the keys of an array. Keys written by the
// program are clean; the keys of data that is tainted as a whole, such as
// $_GET, are not.
func (a *analysis) readKeys(e *env, v ir.Value, span ir.Span) fact {
	p, ok := v.(ir.Place)
	if !ok {
		return nil
	}
	if a.source(p) != nil {
		lifts := a.lifts
		a.lifts = nil // what goes through an array leaves its keys alone
		defer func() { a.lifts = lifts }()
		return a.read(e, v, span)
	}
	if p.Root == ir.RootVar && a.eng.stores[p.Name] {
		if len(p.Path) > 0 {
			return a.read(e, v, span)
		}
		return a.cellOf(e, p).whole
	}
	return a.passing(e, p, a.readRaw(e, property(p, anyKey), span, readAll)) // a loop checks the elements only
}

// readElements returns the taint of the elements of an array, or of the
// properties of an object, without that of the keys.
func (a *analysis) readElements(e *env, v ir.Value, span ir.Span) fact {
	p, ok := v.(ir.Place)
	if !ok || a.source(p) != nil || p.Root == ir.RootVar && a.eng.stores[p.Name] {
		return a.read(e, v, span)
	}
	return a.guarded(e, p, a.readRaw(e, property(p, anyElement), span, readAll))
}

// assign handles a copy. Between whole variables the fields are copied one
// by one; anything else is the taint of the value read.
func (a *analysis) assign(e *env, in *ir.Instr) {
	if in.Dst == nil || len(in.Args) == 0 {
		return
	}
	src, ok := in.Args[0].(ir.Place)
	if ok && a.moveObject(e, *in.Dst, src, in.Span) {
		return
	}
	if !ok || len(src.Path) > 0 || len(in.Dst.Path) > 0 || a.source(src) != nil || a.source(*in.Dst) != nil {
		a.setDst(e, in, a.read(e, in.Args[0], in.Span))
		return
	}
	c := a.cellOf(e, src)
	if a.guardKeys != nil {
		c = c.mapFacts(func(f fact) fact { return a.guarded(e, src, f) })
		a.unguard(e, *in.Dst)
	}
	if named(*in.Dst) && !c.empty() {
		text := "assigned to `" + in.Dst.String() + "`"
		c = c.mapFacts(func(f fact) fact { return f.step(a.path, in.Span, text) })
	}
	e.set(a.key(*in.Dst), c)
}

// array builds the cell of an array literal: elements with constant keys
// become fields, the rest taints the array as a whole.
func (a *analysis) array(e *env, in *ir.Instr) {
	if in.Dst == nil {
		return
	}
	var c cell
	next, numbered := 0, true
	for i, v := range in.Args {
		f := a.read(e, v, in.Span)
		var k ir.Value
		if i < len(in.Keys) {
			k = in.Keys[i]
		}
		switch kc, isConst := k.(ir.Const); {
		case k == nil && numbered:
			c = c.withField("["+strconv.Itoa(next), f, true)
			next++
		case k == ir.SpreadKey:
			numbered = false
			c = c.withField(anyElement, a.readElements(e, v, in.Span), true)
			c = c.withField(anyKey, a.readKeys(e, v, in.Span), true)
		case k == nil:
			c = c.withField(anyElement, f, true)
		case isConst && kc.Kind == ir.ConstString:
			c = c.withField("["+plainText(kc.Text), f, true)
		case isConst && kc.Kind == ir.ConstInt:
			numbered = false // the next positional element follows this key
			c = c.withField("["+plainText(kc.Text), f, true)
		default:
			numbered = false
			if renames(k) {
				f = f.loosen()
			}
			c = c.withField(anyElement, f, true)
			c = c.withField(anyKey, a.read(e, k, in.Span), true)
		}
	}
	if len(in.Dst.Path) == 0 && a.source(*in.Dst) == nil {
		if named(*in.Dst) && !c.empty() {
			text := "assigned to `" + in.Dst.String() + "`"
			c = c.mapFacts(func(f fact) fact { return f.step(a.path, in.Span, text) })
		}
		e.set(a.key(*in.Dst), c)
		return
	}
	a.setDst(e, in, c.flat())
}

// construct handles the language constructs that are not calls.
func (a *analysis) construct(e *env, in *ir.Instr) {
	switch in.Name {
	case "isset", "empty":
		a.setDst(e, in, nil)
	case "unset":
		for _, v := range in.Args {
			p, ok := v.(ir.Place)
			if !ok || a.source(p) != nil {
				continue
			}
			switch len(p.Path) {
			case 0:
				e.set(a.key(p), cell{})
			case 1:
				if name, fixed := fieldName(p.Path[0]); fixed {
					e.set(a.key(p), e.m[a.key(p)].withField(name, nil, false))
				}
			}
		}
	case "clone":
		a.setDst(e, in, a.readAll(e, in.Args, in.Span))
	default: // echo, print, exit, eval, shell_exec
		skip := a.inert(e)
		if skip != 0 && a.namesFunction(in) {
			skip = 0
		}
		args := a.facts(e, in)
		if in.Name == "echo" || in.Name == "print" || in.Name == "exit" {
			args = a.asText(e, in)
		}
		a.checkSinks(in, matchKey{MatchConstruct, in.Name}, nil, args, "`"+in.Name+"`", skip)
		a.setDst(e, in, nil)
	}
}

// closure records what a closure captures at the point that creates it.
// Only real taint is passed on: a closure is analyzed once for all its
// callers, so what depends on the caller's own inputs is left out.
func (a *analysis) closure(e *env, in *ir.Instr) {
	if !a.report || in.Func < 0 || in.Func >= len(a.u.file.Functions) {
		return
	}
	target := a.u.file.Functions[in.Func]
	sourced := func(f fact) fact { return f.sourced(a.all) }
	st := state{}
	names := make([]string, 0, len(target.Captures)+1)
	for _, c := range target.Captures {
		names = append(names, c.Name)
	}
	names = append(names, "this")
	for _, name := range names {
		if c := a.cellOf(e, ir.Var(name)).mapFacts(sourced); !c.empty() {
			st["$"+name] = c
		}
	}
	merged, _ := joinStates(a.closures[in.Func], st)
	a.closures[in.Func] = merged
}

// terminator handles the end of a block in the reporting pass: what the
// function returns and what it leaves in $this go into its summary.
func (a *analysis) terminator(e *env, t *ir.Terminator) {
	if t.Kind != ir.TermReturn && t.Kind != ir.TermThrow {
		return
	}
	if t.Kind == ir.TermReturn && a.fn.Kind == ir.FuncMain {
		a.exit, _ = joinStates(a.exit, a.handBack(e.m))
	}
	if t.Kind == ir.TermReturn && t.Value != nil {
		a.returns(e, t.Value, t.Span)
	}
	a.leaveInputs(e, t.Kind == ir.TermReturn)
}

// loc turns a span of this function's file into a location.
func (a *analysis) loc(span ir.Span) domain.Location {
	return domain.Location{Path: a.path, Start: span.Start, End: span.End}
}

// traceOf turns a provenance chain into trace steps, oldest first.
func traceOf(s *Step) []domain.TraceStep {
	var out []domain.TraceStep
	for ; s != nil; s = s.Prev {
		out = append(out, domain.TraceStep{
			Location: domain.Location{Path: s.Path, Start: s.Span.Start, End: s.Span.End},
			Message:  s.Text,
		})
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// throughOf returns the functions of the program that the data of a route
// came out of, in the order of the trace and each one once, when the scan
// asks for them.
func (a *analysis) throughOf(r *route) []domain.Through {
	if !a.eng.through {
		return nil
	}
	var out []domain.Through
	for ; r != nil; r = r.next {
		at := len(out)
		for s := r.why; s != nil; s = s.Prev {
			if s.through != nil && !slices.Contains(out, *s.through) {
				out = slices.Insert(out, at, *s.through)
			}
		}
	}
	return out
}

// unlooped drops the steps of a trace that repeat an earlier one. Data
// that goes round a recursion passes the same places again and again,
// which tells the reader nothing new.
func unlooped(steps []domain.TraceStep) []domain.TraceStep {
	seen := make(map[domain.TraceStep]bool, len(steps))
	out := steps[:0:0]
	for _, s := range steps {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// computedKey matches a key that is a temporary of the IR, which means
// nothing to the reader of a report.
var computedKey = regexp.MustCompile(`([\[{])[tm]\d+([\]}])`)

// shown returns a place the way a report names it: as the code wrote it,
// with "..." where a key is computed.
func shown(p ir.Place) string {
	return computedKey.ReplaceAllString(p.String(), "${1}...${2}")
}

// sourceOf returns what the first step of a chain says the data came from.
func sourceOf(s *Step) string {
	for s != nil && s.Prev != nil {
		s = s.Prev
	}
	if s == nil {
		return ""
	}
	return s.What()
}

// argsAt returns the indexes of the arguments that may be bound to one
// parameter of a modelled function: the one at the position, the one named
// like the parameter, and any unpacked list that may cover the position.
func argsAt(in *ir.Instr, index int, name string) []int {
	var info []ir.ArgInfo
	if in.Call != nil {
		info = in.Call.ArgInfo
	}
	var out []int
	position := 0
	for j := range in.Args {
		var how ir.ArgInfo
		if j < len(info) {
			how = info[j]
		}
		switch {
		case how.Spread:
			if position <= index {
				out = append(out, j)
			}
		case how.Name != "":
			if name != "" && strings.EqualFold(how.Name, name) {
				out = append(out, j)
			}
		default:
			if position == index {
				out = append(out, j)
			}
			position++
		}
	}
	return out
}

// bind returns the parameters of a function of the program that argument j
// of a call may be bound to.
func bind(fn *ir.Function, c *ir.Call, j int) []int {
	info := func(i int) ir.ArgInfo {
		if i < len(c.ArgInfo) {
			return c.ArgInfo[i]
		}
		return ir.ArgInfo{}
	}
	if name := info(j).Name; name != "" {
		for i, p := range fn.Params {
			if p.Name == name {
				return []int{i}
			}
		}
		return nil
	}
	position, spread := 0, info(j).Spread
	for i := range j {
		switch how := info(i); {
		case how.Spread:
			spread = true
		case how.Name == "":
			position++
		}
	}
	if spread {
		// An unpacked list may fill every parameter from here on.
		var out []int
		for i := position; i < len(fn.Params); i++ {
			out = append(out, i)
		}
		return out
	}
	switch last := len(fn.Params) - 1; {
	case position <= last:
		return []int{position}
	case last >= 0 && fn.Params[last].Variadic:
		return []int{last}
	}
	return nil
}

// checkSinks reports the arguments of an instruction that reach a sink of
// the model. skip holds kinds already reported for this call.
func (a *analysis) checkSinks(in *ir.Instr, k matchKey, match func(*Matcher) bool, args []fact, desc string, skip Kinds) {
	if !a.report {
		return
	}
	for _, s := range a.eng.sinks[k] {
		if s.Kind&skip != 0 || (match != nil && !match(&s.Matcher)) {
			continue
		}
		if s.Unless > 0 && a.isTrue(in, s.Unless-1) {
			continue
		}
		var indexes []int
		if s.Arg.Kind == PosAllArgs {
			for j := range args {
				indexes = append(indexes, j)
			}
		} else {
			indexes = argsAt(in, s.Arg.Index, s.Param)
		}
		for _, j := range indexes {
			f := args[j]
			if !in.Script {
				f = f.outsideScripts(s.Kind & a.eng.model.Response)
			}
			a.hit(in.Span, f, s.Kind, desc)
		}
	}
}

// isTrue reports whether an argument of a call is known to be true.
func (a *analysis) isTrue(in *ir.Instr, index int) bool {
	for _, j := range argsAt(in, index, "return") {
		if c, ok := in.Args[j].(ir.Const); ok && c.Kind == ir.ConstBool && strings.EqualFold(c.Text, "true") {
			return true
		}
	}
	return false
}

// hit records that a value reaches a sink of one kind in this function.
func (a *analysis) hit(span ir.Span, f fact, kind Kinds, desc string) {
	if len(f) == 0 {
		return
	}
	loc := a.loc(span)
	last := domain.TraceStep{Location: loc, Message: "reaches " + desc}
	for _, it := range f {
		if how := it.kinds & planes(kind); how != 0 {
			a.reach(it, sinkReach{kind: kind, how: how, loc: loc, desc: desc, route: &route{why: it.why, step: last}})
		}
	}
}

// reach records that an item reaches a sink: a finding when the item is
// real taint, an entry in the summary when it stands for an input of the
// function.
func (a *analysis) reach(it item, r sinkReach) {
	from, isInput := a.slotOf(it.label)
	switch {
	case isInput:
		if a.draft.drains == nil {
			a.draft.drains = map[slot][]sinkReach{}
		}
		a.draft.drains[from] = addSink(a.draft.drains[from], r)
	case it.label == labelSource:
		// Data that was escaped and never put outside quotes is not a
		// finding. For an input of the function it is still recorded:
		// the caller knows whether what it passes was escaped.
		rule := a.eng.ruleOf(r.kind)
		if rule < 0 || r.how.live() == 0 {
			return
		}
		msg := "Untrusted data reaches " + r.desc
		from := sourceOf(it.why)
		if from != "" {
			msg = fmt.Sprintf("Untrusted data from %s reaches %s", from, r.desc)
		}
		// $_GET['a'] and $_GET['b'] on one line are one finding; $_GET
		// and $_POST are two.
		root, _, _ := strings.Cut(from, "[")
		a.found = append(a.found, finding{rule: rule, loc: r.loc, msg: msg, from: root, trace: unlooped(r.route.steps()), through: a.throughOf(r.route)})
	}
}

// addSink adds a sink to a list unless it is already there.
func addSink(list []sinkReach, r sinkReach) []sinkReach {
	for i, have := range list {
		if have.kind == r.kind && have.loc == r.loc {
			list[i].how |= r.how
			return list
		}
	}
	return append(list, r)
}

// through applies the sinks of a callee's summary to the value passed for
// one of its inputs.
func (a *analysis) through(span ir.Span, f fact, sinks []sinkReach, desc string, reached *Kinds, inert Kinds) {
	if !a.report || len(f) == 0 {
		return
	}
	pass := domain.TraceStep{Location: a.loc(span), Message: "passed to `" + desc + "`", Call: true}
	for _, r := range sinks {
		if r.kind&inert != 0 {
			continue
		}
		for _, it := range f {
			how := carry(it.kinds, r.how) & planes(r.kind)
			if how == 0 {
				continue
			}
			if how.live() != 0 {
				*reached |= r.kind
			}
			next := r.route
			if next.calls >= maxTraceSteps {
				next = next.next // a recursion: the middle of the way is not shown
			}
			a.reach(it, sinkReach{kind: r.kind, how: how, loc: r.loc, desc: r.desc,
				route: &route{why: it.why, step: pass, next: next, calls: next.calls + 1}})
		}
	}
}

// keep returns what is left of a fact that goes through a function whose
// summary says kinds about the way it takes.
func keep(f fact, kinds Kinds) fact {
	if kinds == 0 {
		return nil
	}
	var out fact
	for _, it := range f {
		if it.kinds = carry(it.kinds, kinds); it.kinds != 0 {
			out = append(out, it)
		}
	}
	return out
}

// call handles a call: through the summaries of the functions it may run
// when the program declares them, through the model otherwise, and as
// unknown code when neither knows the callee.
func (a *analysis) call(e *env, in *ir.Instr) {
	// Values bound by reference are read before the call may change them.
	a.bind(e, in)
	a.invoke(e, in)
	a.respond(e, in)
	// The result of a query holds what earlier requests stored in the
	// columns it reads.
	if rows := a.database(e, in); len(rows) > 0 && in.Dst != nil {
		a.weakWrite(e, *in.Dst, rows)
	}
	// The message of the exception of a failed query quotes the query.
	if said := a.thrown(e, in); len(said) > 0 && in.Dst != nil {
		a.weakWrite(e, *in.Dst, said)
	}
}

// invoke is the transfer of a call, without what a query reads back from
// the database.
func (a *analysis) invoke(e *env, in *ir.Instr) {
	c := in.Call
	if c.Partial { // f(...) makes a closure and calls nothing
		a.setDst(e, in, nil)
		return
	}
	args := a.facts(e, in)

	var (
		recv      fact
		recvValue ir.Value
		class     string // of the receiver, when certain
		k         matchKey
		desc      = c.Name + "()"
		targets   = a.u.callees[in]
	)
	k, class = a.callee(c)
	switch c.Kind {
	case ir.CallMethod:
		recvValue = c.Receiver
		recv = a.read(e, c.Receiver, in.Span)
		desc = "->" + c.Name + "()"
	case ir.CallStatic:
		desc = c.Class + "::" + c.Name + "()"
		if c.Relative != "" && a.hasThis() { // parent::method() runs on $this
			recvValue = ir.Var("this")
			recv = a.read(e, recvValue, in.Span)
		}
	case ir.CallNew:
		desc = "new " + c.Class + "()"
	}

	if c.Kind == ir.CallFunction && len(targets) == 0 && textFunctions[k.name] {
		args = a.asText(e, in)
	}

	if len(targets) == 0 && a.eng.prog.caseOf(c) != "" {
		a.setDst(e, in, nil)
		return
	}
	if a.render(e, in, k, class, args) {
		return
	}

	// A callee that is itself computed is unknown code.
	unknown := func() {
		f := join(joined(args), recv)
		if !keepsColumns(k, in) {
			f = f.loosen()
		}
		a.setDst(e, in, f.step(a.path, in.Span, "returned by `"+desc+"`"))
	}
	if c.Kind == ir.CallDynamic && len(targets) > 0 {
		desc = c.Callee.String() + "()"
	}
	if len(targets) == 0 && (c.Kind == ir.CallDynamic || (k.name == "" && c.Kind != ir.CallNew)) {
		desc = "the call"
		unknown()
		return
	}

	if len(targets) == 0 && (a.arrays(e, in, k, desc) || a.keeps(e, in, k, desc)) {
		return
	}
	var out effect
	guessed := a.u.guesses[in]
	at := &site{in: in, args: args, recv: recv, on: recvValue, class: class, desc: desc, foreign: guessed && driverMethods[k.name]}
	for _, t := range targets {
		a.apply(e, at, t, &out)
	}

	// The model applies when the program does not declare the callee, and
	// also when the callee was only guessed from a method name.
	if len(targets) == 0 || guessed {
		modelled, matched := a.model(e, in, k, class, args, recv, recvValue, desc, out.reached)
		if len(targets) == 0 && c.Kind == ir.CallFunction && listFunctions[k.name] {
			out.result = out.result.withField(anyElement, modelled, true)
		} else {
			out.result = out.result.taint(modelled)
		}
		if !matched && len(targets) == 0 {
			if c.Kind == ir.CallNew && class != "" && a.eng.prog.hasClass(class) {
				// A class of the program without a constructor.
				a.setDst(e, in, nil)
				return
			}
			unknown()
			return
		}
	}
	if c.Kind == ir.CallNew {
		a.passBack(e, in, out.changed, true)
		a.setObject(e, in, out.object.taint(out.result.flat()))
		return
	}
	a.passBack(e, in, out.changed, !guessed)
	a.rewrites(e, in, targets, args)
	for _, r := range a.accepted(in) {
		if len(r.given) == 0 || a.trusts(e, &r) {
			a.learn(e, &r)
		}
	}
	a.setObject(e, in, out.result)
}

// setObject stores the value a call makes, with its fields apart when the
// destination is a variable.
func (a *analysis) setObject(e *env, in *ir.Instr, c cell) {
	if in.Dst == nil {
		return
	}
	if len(in.Dst.Path) > 0 || a.source(*in.Dst) != nil || in.Dst.Root == ir.RootVar && a.eng.stores[in.Dst.Name] {
		if !a.putObject(e, *in.Dst, c, in.Span) {
			a.setDst(e, in, c.flat())
		}
		return
	}
	a.unguard(e, *in.Dst)
	if named(*in.Dst) {
		text := "assigned to `" + in.Dst.String() + "`"
		c = c.mapFacts(func(f fact) fact { return f.step(a.path, in.Span, text) })
	}
	e.set(a.key(*in.Dst), c)
}

// model uses the entries of the model for a call the program does not
// declare. matched is false when the model says nothing about the callee.
func (a *analysis) model(e *env, in *ir.Instr, k matchKey, class string, args []fact, recv fact, recvValue ir.Value, desc string, skip Kinds) (out fact, matched bool) {
	match := func(m *Matcher) bool {
		if m.Kind != MatchMethod {
			return true
		}
		if class == "" {
			return m.UnknownReceiver
		}
		return a.eng.prog.isSubtype(class, m.Class)
	}
	a.checkSinks(in, k, match, args, "`"+desc+"`", skip|a.inert(e))
	for _, s := range a.eng.sinks[k] {
		if s.Rows && match(&s.Matcher) {
			matched = true
			out = recv.step(a.path, in.Span, "returned by `"+desc+"`")
			break
		}
	}

	for _, s := range a.eng.sourceCalls[k] {
		if !match(&s.Matcher) {
			continue
		}
		if s.Equals != "" {
			if value, ok := constString(in.Args, s.Arg); !ok || !strings.EqualFold(value, s.Equals) {
				continue
			}
		}
		matched = true
		what := "`" + desc + "`"
		if s.Equals != "" {
			what = "`" + strings.TrimSuffix(desc, "()") + "(\"" + s.Equals + "\")`"
		}
		out = join(out, fact{{label: labelSource, from: origin{path: a.path, span: in.Span}, kinds: s.Kinds, why: &Step{
			Path: a.path, Span: in.Span, Text: "user input is returned by " + what, what: int32(len("user input is returned by ")),
		}}})
	}
	for _, fl := range a.eng.flows[k] {
		if !match(&fl.Matcher) || !fl.When.holds(in.Args) {
			continue
		}
		matched = true
		var from fact
		switch fl.From.Kind {
		case PosAllArgs:
			for _, f := range args {
				from = join(from, f)
			}
		case PosArg:
			for _, j := range argsAt(in, fl.From.Index, "") {
				from = join(from, args[j])
			}
		case PosReceiver:
			from = recv
		}
		gone, quoted := a.replaced(in, k, fl.From)
		if k.kind == MatchFunction && unescapes[k.name] {
			from = from.unescape()
		}
		if fl.Script != 0 && !a.keepsTags(in) {
			quoted |= fl.Script
		}
		from = from.without(fl.Removes | a.filtered(in) | gone).escape(fl.Quoted | quoted)
		if !keepsColumns(k, in) {
			from = from.loosen()
		}
		switch fl.To.Kind {
		case PosReceiver:
			if recvValue != nil {
				a.weakWrite(e, recvValue, from.step(a.path, in.Span, "stored in the object by `"+desc+"`"))
			}
			continue
		case PosArg:
			// preg_match($re, $text, $found) fills $found: the variable
			// passed there holds what the function took from the text.
			for _, j := range argsAt(in, fl.To.Index, "") {
				if j >= len(in.Args) {
					continue
				}
				if dst, ok := in.Args[j].(ir.Place); ok {
					found := from.step(a.path, in.Span, "written to `"+shown(dst)+"` by `"+desc+"`")
					if !a.captured(e, in, k, dst, found) {
						a.write(e, dst, found, in.Span)
					}
				}
			}
			continue
		}
		out = join(out, from.step(a.path, in.Span, "passes through `"+desc+"`"))
	}
	return out, matched
}

// render handles the calls that render a template: the template file is
// analyzed with the keys of the data as its variables. It reports whether
// the call was one of those.
func (a *analysis) render(e *env, in *ir.Instr, k matchKey, class string, args []fact) bool {
	c := in.Call
	var targets []*unit
	data := -1
	handled := false

	if c.Kind == ir.CallMethod && a.eng.withMethods[k.name] {
		// $view->with('key', $value) and $view->with([...]) add data to
		// a template rendered earlier in the same expression.
		if recv, ok := c.Receiver.(ir.Place); ok && recv.IsTemp() && a.views[recv.ID] != nil {
			targets, handled = a.views[recv.ID], true
			if key, ok := constString(in.Args, 0); ok && len(args) > 1 {
				a.handData(targets, state{"$" + key: cell{whole: args[1]}})
			} else if len(in.Args) == 1 {
				data = 0
			}
		}
	}
	if !handled {
		for _, t := range a.eng.templates[k] {
			if t.Matcher.Kind == MatchMethod && (class == "" || !a.eng.prog.isSubtype(class, t.Matcher.Class)) {
				continue
			}
			handled = true
			if name, ok := constString(in.Args, t.NameArg); ok {
				found := a.templateFiles(t, name)
				targets = append(targets, found...)
				if t.Scope {
					a.handData(found, e.m)
				}
			}
			if t.DataArg >= 0 && t.DataArg < len(in.Args) {
				data = t.DataArg
			}
		}
	}
	if !handled {
		return false
	}
	if data >= 0 {
		a.handData(targets, a.variablesOf(e, in.Args[data], args[data]))
	}
	if in.Dst != nil && in.Dst.IsTemp() && len(targets) > 0 {
		a.views[in.Dst.ID] = targets
	}
	a.setDst(e, in, nil)
	return true
}

// constString returns argument i when it is a string literal.
func constString(args []ir.Value, i int) (string, bool) {
	if i < 0 || i >= len(args) {
		return "", false
	}
	c, ok := args[i].(ir.Const)
	return c.Text, ok && c.Kind == ir.ConstString
}

// variablesOf turns an array of template data into the variables the
// template sees: every key written in the source is a variable; taint that
// is not tied to a key may be in any of them.
func (a *analysis) variablesOf(e *env, v ir.Value, flat fact) state {
	st := state{}
	p, ok := v.(ir.Place)
	if !ok {
		return st
	}
	if len(p.Path) > 0 || a.source(p) != nil {
		st[wildKey] = cell{whole: flat.loosen()}
		return st
	}
	c := a.cellOf(e, p)
	for _, ff := range folded(c.fields, 1) {
		if name, isKey := strings.CutPrefix(ff.name, "["); isKey && ff.name != anyElement && ff.name != anyKey {
			st["$"+name] = cell{whole: ff.f}
		}
	}
	whole := c.whole
	if ff := c.entry(anyElement); ff != nil {
		whole = join(whole, ff.f)
	}
	if len(whole) > 0 {
		st[wildKey] = cell{whole: whole.loosen()}
	}
	return st
}

// handData records the variables some template files start with.
func (a *analysis) handData(targets []*unit, vars state) {
	if !a.report {
		return
	}
	vars = a.visible(vars)
	for _, t := range targets {
		a.entries[t], _ = joinStates(a.entries[t], vars)
	}
}

// templateFiles returns the top-level code of the files a template name
// may refer to.
func (a *analysis) templateFiles(t *Template, name string) []*unit {
	if name == "" || strings.Contains(name, "::") || strings.Contains(name, "..") {
		return nil
	}
	rel := strings.ReplaceAll(name, ".", "/")
	prog := a.eng.prog
	var out []*unit
	for _, dir := range append(append([]string{}, t.Dirs...), "") {
		for _, ext := range t.Extensions {
			file := rel + ext
			if dir != "" {
				file = dir + "/" + file
			}
			for _, p := range prog.sortedPaths {
				if p == file || strings.HasSuffix(p, "/"+file) {
					if u := prog.byFile[prog.paths[p]][0]; u != nil && len(out) < maxIncludeTargets {
						out = append(out, u)
					}
				}
			}
		}
		if len(out) > 0 {
			return out // the configured directories win over a bare suffix match
		}
	}
	return out
}
