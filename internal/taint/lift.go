/*
 * @file lift.go
 * @brief Request variables that a program escapes as a whole when it starts, as in
 * array_walk_recursive($_GET, 'escape'), and the code that this reaches.
 * @author Santiago Caicedo
 */

package taint

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/dataflow"
	"github.com/santyxswc/sink-php/internal/ir"
)

// lifted is what is known to have been done to a request variable at a point
// of the program. A kind that is gone has its first two bits (see quote.go),
// and one that was escaped for a quoted literal the second one only, so that
// what holds on two ways is the bits they share.
//
// It depends on what had been done where the function was entered: least is
// what holds when that was nothing, and most when it was everything. What
// holds for an entry x is least | most&x.
type lifted struct{ least, most Kinds }

// lifts is what is known of each request variable, and in the functions that
// change one also of the other values.
type lifts map[string]lifted

// liftedUnit is what the analysis of one unit needs to know.
type liftedUnit struct {
	entry  map[string]Kinds    // where the unit starts
	blocks []lifts             // where each block starts; nil when it is as at the entry
	after  map[*ir.Instr]lifts // after the instructions that change something
	sites  map[*ir.Instr]lifts // where the calls and the includes are
}

// maxLiftDepth bounds the calls that are followed to see what an escaping
// function does.
const maxLiftDepth = 4

// maxLiftBlocks bounds the size of those functions: the ones that escape are
// short.
const maxLiftBlocks = 24

// maxLiftRounds bounds how often the effect of the units is worked out.
const maxLiftRounds = 16

// lifter works out the lifts of a program.
type lifter struct {
	eng   *Engine
	all   Kinds
	most  lifted
	done  map[*unit]lifts  // the effect of the units that have one
	asked map[string]lifts // what a function does to some arguments

	// The unit that is being solved.
	u      *unit
	a      *analysis
	depth  int
	start  lifts
	values bool // whether the values that are no request variables count
	record *liftedUnit
	quoted Kinds // what magic quotes escape
}

// liftSources finds the request variables that the program escapes as a
// whole, and leaves in each unit what is known of them there.
func (eng *Engine) liftSources() {
	l := &lifter{eng: eng, all: eng.model.AllKinds(), done: map[*unit]lifts{}, asked: map[string]lifts{}}
	l.all |= l.all << escapedShift
	l.most = lifted{l.all, l.all}
	for _, f := range eng.flows[matchKey{MatchFunction, "addslashes"}] {
		l.quoted |= f.Quoted << escapedShift
	}
	owners := map[*unit]map[string]struct{}{}
	some := false
	for _, u := range eng.prog.units {
		for _, blk := range u.fn.Blocks {
			for i := range blk.Instrs {
				dst := blk.Instrs[i].Dst
				if dst == nil || !l.request(*dst) {
					continue
				}
				some = some || len(dst.Path) == 0
				if owners[u] == nil {
					owners[u] = map[string]struct{}{}
				}
				owners[u][dst.Name] = struct{}{}
			}
		}
	}
	if !some {
		return
	}
	// A unit counts when it writes one of them itself, or runs one that has
	// an effect. The callees come first: a second round is for the ones that
	// call each other.
	todo := map[*unit]bool{}
	for u := range owners {
		todo[u] = true
	}
	touched := map[*unit]bool{}
	for range maxLiftRounds {
		if len(todo) == 0 {
			break
		}
		units := slices.SortedFunc(maps.Keys(todo), func(a, b *unit) int { return cmp.Or(a.rank-b.rank, a.id-b.id) })
		for _, u := range units {
			if !todo[u] {
				continue
			}
			delete(todo, u)
			touched[u] = true
			exit := l.solve(u, owners[u], nil)
			if maps.Equal(l.done[u], exit) {
				continue
			}
			l.done[u] = exit
			for _, d := range u.dependents {
				todo[d] = true
			}
		}
	}
	for u := range touched {
		u.lift = &liftedUnit{blocks: make([]lifts, len(u.fn.Blocks)), after: map[*ir.Instr]lifts{}, sites: map[*ir.Instr]lifts{}}
		l.solve(u, owners[u], u.lift)
	}
	l.enter()
}

// request reports whether a place is a request variable that may be escaped
// as a whole, or a part of one.
func (l *lifter) request(p ir.Place) bool {
	return p.Root == ir.RootVar && slices.ContainsFunc(l.eng.sourceVars[p.Name], func(s *Source) bool { return len(s.Keys) == 0 })
}

// enter works out what is known where each unit starts: what holds at all the
// calls or includes of it. A unit that nothing is known to call starts with
// nothing, unless it is a function of a file that is included: it cannot run
// before the file is.
func (l *lifter) enter() {
	base := func(u *unit) *unit {
		if u.base != nil {
			return u.base
		}
		return u
	}
	type site struct {
		to *unit
		in *ir.Instr
	}
	sites, called := map[*unit][]site{}, map[*unit]bool{} // by the unit that calls
	add := func(from, to *unit, in *ir.Instr) {
		sites[from] = append(sites[from], site{to, in})
		called[to] = true
	}
	for _, u := range l.eng.prog.units {
		for in, found := range u.callees {
			for _, t := range found {
				add(u, t, in)
				if b := base(t); b != t {
					add(u, b, in)
				}
			}
		}
	}
	for in, found := range l.wide() {
		for _, t := range found.targets {
			add(found.by, t, in)
		}
	}
	var alone []*unit
	for _, u := range l.eng.prog.units {
		if !called[u] {
			alone = append(alone, u)
		}
	}
	// Everything holds until a way in says otherwise. What no way in
	// reaches is given nothing at the end.
	entries, known, waits := map[*unit]map[string]Kinds{}, map[*unit]bool{}, map[*unit]bool{}
	var todo []*unit
	for _, u := range alone {
		if main := l.eng.prog.byFile[u.file][0]; main != nil && main != u {
			add(main, u, nil)
			continue
		}
		known[u] = true
		todo = append(todo, u)
	}
	// What a way in gives only gets less, so each one is taken again when
	// the unit it is in changed, and the others stay as they were.
	for len(todo) > 0 {
		u := todo[0]
		todo = todo[1:]
		waits[u] = false
		at := map[*ir.Instr]map[string]Kinds{}
		for _, s := range sites[u] {
			given, done := at[s.in]
			if !done {
				given = l.at(u, s.in, entries[u])
				at[s.in] = given
			}
			less := !known[s.to]
			if less {
				entries[s.to], known[s.to] = maps.Clone(given), true
			} else {
				entry := entries[s.to]
				for name, k := range entry {
					if shared := k & given[name]; shared == 0 {
						delete(entry, name)
						less = true
					} else if shared != k {
						entry[name] = shared
						less = true
					}
				}
			}
			if less && !waits[s.to] {
				waits[s.to] = true
				todo = append(todo, s.to)
			}
		}
	}
	for _, u := range l.eng.prog.units {
		if len(entries[u]) > 0 && u.lift == nil {
			u.lift = &liftedUnit{}
		}
		if u.lift != nil {
			u.lift.entry = entries[u]
		}
	}
}

// maxWideTargets bounds how many files count for one include here. The
// analysis itself follows fewer.
const maxWideTargets = 512

// wideInclude is an include that may load many files, as the one of a front
// controller: include 'admin/' . $page . '.php'.
type wideInclude struct {
	by      *unit
	targets []*unit
}

// wide returns the includes that the analysis does not follow because they
// may load too many files.
func (l *lifter) wide() map[*ir.Instr]wideInclude {
	out := map[*ir.Instr]wideInclude{}
	for _, u := range l.eng.prog.units {
		a := &analysis{eng: l.eng, u: u, fn: u.fn, path: u.file.Path}
		for _, blk := range u.fn.Blocks {
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				if in.Op != ir.OpInclude || u.callees[in] != nil {
					continue
				}
				if found := a.mayInclude(in, maxWideTargets); len(found) > 0 {
					out[in] = wideInclude{u, found}
				}
			}
		}
	}
	return out
}

// at returns what is known at a call or an include, given what is known where
// its unit starts.
func (l *lifter) at(u *unit, in *ir.Instr, entry map[string]Kinds) map[string]Kinds {
	if u.lift == nil || u.lift.sites[in] == nil {
		return entry
	}
	return u.lift.sites[in].given(entry)
}

// given returns what is known for an entry.
func (s lifts) given(entry map[string]Kinds) map[string]Kinds {
	out := maps.Clone(entry)
	if out == nil {
		out = map[string]Kinds{}
	}
	for name, v := range s {
		if k := v.least | v.most&entry[name]; k != 0 {
			out[name] = k
		} else {
			delete(out, name)
		}
	}
	return out
}

// solve works out a unit, and returns what it does to the request variables.
// With record it leaves what is known at each point there.
func (l *lifter) solve(u *unit, own map[string]struct{}, record *liftedUnit) lifts {
	run := *l
	run.u, run.record, run.values, run.start = u, record, len(own) > 0, lifts{}
	return run.run()
}

// run solves the unit and joins the ways out of it.
func (l *lifter) run() lifts {
	l.a = &analysis{eng: l.eng, u: l.u, fn: l.u.fn, path: l.u.file.Path}
	in, reached, err := dataflow.Solve[lifts](l.u.fn, l)
	if err != nil {
		return nil
	}
	var exit lifts
	first := true
	for i, blk := range l.u.fn.Blocks {
		if !reached[i] {
			continue
		}
		if l.record != nil {
			l.record.blocks[i] = in[i].requests(l.all)
		}
		st := maps.Clone(in[i])
		for j := range blk.Instrs {
			l.step(st, &blk.Instrs[j])
		}
		if blk.Term.Kind != ir.TermReturn || l.u.deadEnds[blk.ID] {
			continue
		}
		if l.depth > 0 {
			st["return"] = l.value(st, blk.Term.Value)
		}
		if first {
			exit, first = st, false
		} else {
			exit, _ = l.Join(exit, st)
		}
	}
	if l.depth > 0 {
		return exit
	}
	return exit.requests(l.all)
}

// requestMark starts the keys of the request variables.
const requestMark = "$$"

// requests returns the part about the request variables that something was
// done to, by name.
func (s lifts) requests(all Kinds) lifts {
	as := lifted{0, all} // as at the entry
	out := lifts{}
	for key, v := range s {
		if name, ok := strings.CutPrefix(key, requestMark); ok && v != as {
			out[name] = v
		}
	}
	return out
}

// Entry implements dataflow.Analysis.
func (l *lifter) Entry() lifts { return maps.Clone(l.start) }

// Stops implements dataflow.Stopper.
func (l *lifter) Stops(blk *ir.Block) bool { return l.u.deadEnds[blk.ID] }

// Join keeps what holds on both ways.
func (l *lifter) Join(cur, in lifts) (lifts, bool) {
	out, changed := maps.Clone(cur), false
	meet := func(key string) {
		a, b := cur.look(key, l.all), in.look(key, l.all)
		both := lifted{a.least & b.least, a.most & b.most}
		if both != a {
			changed = true
		}
		out[key] = both
	}
	for key := range cur {
		meet(key)
	}
	for key := range in {
		if _, has := cur[key]; !has && strings.HasPrefix(key, requestMark) {
			meet(key)
		}
	}
	if !changed {
		return cur, false
	}
	return out, true
}

// look returns what is known under a key. A request variable that nothing was
// done to is as it was at the entry.
func (s lifts) look(key string, all Kinds) lifted {
	v, ok := s[key]
	if !ok && strings.HasPrefix(key, requestMark) {
		return lifted{0, all}
	}
	return v
}

// Transfer implements dataflow.Analysis.
func (l *lifter) Transfer(blk *ir.Block, in lifts) lifts {
	st, record := maps.Clone(in), l.record
	l.record = nil
	for i := range blk.Instrs {
		l.step(st, &blk.Instrs[i])
	}
	l.record = record
	return st
}

// Refine learns from the two tests that go with escaping a request variable:
// nothing is left to escape in one that is no array or is empty, and PHP has
// escaped it already when magic quotes are on.
func (l *lifter) Refine(blk *ir.Block, succ int, out lifts) lifts {
	cond, ok := blk.Term.Cond.(ir.Place)
	if blk.Term.Kind != ir.TermBranch || !ok || l.depth > 0 {
		return out
	}
	yes := succ == 0
	if l.request(cond) && len(cond.Path) == 0 {
		return l.nothing(out, cond, !yes)
	}
	if !cond.IsTemp() {
		return out
	}
	def, holds := behind(blk, cond.ID)
	if def < 0 {
		return out
	}
	in := &blk.Instrs[def]
	yes = yes == holds
	if name := calledFunction(in); name == "get_magic_quotes_gpc" && yes {
		out = maps.Clone(out)
		for _, name := range []string{"_GET", "_POST", "_COOKIE", "_REQUEST"} {
			v := out.look(requestMark+name, l.all)
			out[requestMark+name] = lifted{v.least | l.quoted, v.most | l.quoted}
		}
		return out
	} else if len(in.Args) != 1 {
		return out
	} else if p, isPlace := in.Args[0].(ir.Place); isPlace && l.request(p) && len(p.Path) == 0 {
		switch {
		case name == "is_array", in.Op == ir.OpConstruct && in.Name == "isset":
			return l.nothing(out, p, !yes)
		case in.Op == ir.OpConstruct && in.Name == "empty":
			return l.nothing(out, p, yes)
		}
	}
	return out
}

// nothing notes that a request variable has nothing in it, if so.
func (l *lifter) nothing(st lifts, p ir.Place, so bool) lifts {
	if !so {
		return st
	}
	st = maps.Clone(st)
	st[requestMark+p.Name] = l.most
	return st
}

// key returns the key of the variable of a place.
func (l *lifter) key(p ir.Place) string {
	if l.request(p) {
		return requestMark + p.Name
	}
	p.Path = nil
	return p.String()
}

// value returns what is known of a value.
func (l *lifter) value(st lifts, v ir.Value) lifted {
	switch v := v.(type) {
	case ir.Const:
		return l.most
	case ir.Place:
		if l.depth > 0 && l.request(v) {
			return lifted{} // the caller does not say
		}
		return st.look(l.key(v), l.all)
	}
	return lifted{}
}

// step applies one instruction.
func (l *lifter) step(st lifts, in *ir.Instr) {
	var before lifts
	if l.record != nil {
		before = st.requests(l.all)
	}
	var out lifted
	switch in.Op {
	case ir.OpAssign:
		out = l.value(st, in.Args[0])
	case ir.OpArray:
		out = l.every(st, in.Args)
	case ir.OpConcat:
		if !writesQuotes(in.Args) {
			out = l.every(st, in.Args)
		}
	case ir.OpIter:
		switch in.Name {
		case "value":
			out = l.value(st, in.Args[0])
		case "valid":
			out = l.most
		}
	case ir.OpCast:
		switch in.Name {
		case "int", "float", "bool":
			out = l.most
		case "string", "array":
			out = l.value(st, in.Args[0])
		}
	case ir.OpAssignRef:
		for _, v := range in.Args {
			if p, ok := v.(ir.Place); ok && l.request(p) {
				st[l.key(p)] = lifted{} // it may change under another name
			}
		}
	case ir.OpInclude:
		l.effects(st, in)
	case ir.OpCall:
		out = l.call(st, in)
	}
	if in.Dst != nil && (l.values || l.depth > 0 || l.request(*in.Dst)) {
		key := l.key(*in.Dst)
		if len(in.Dst.Path) > 0 {
			old := st.look(key, l.all)
			out = lifted{out.least & old.least, out.most & old.most}
		}
		st[key] = out
	}
	if l.record != nil {
		if l.u.callees[in] != nil || in.Op == ir.OpInclude {
			l.record.sites[in] = before
		}
		if now := st.requests(l.all); !maps.Equal(before, now) {
			l.record.after[in] = now
		}
	}
}

// every returns what holds for all of some values.
func (l *lifter) every(st lifts, values []ir.Value) lifted {
	out := l.most
	for _, v := range values {
		k := l.value(st, v)
		out = lifted{out.least & k.least, out.most & k.most}
	}
	return out
}

// call applies a call and returns what is known of its result.
func (l *lifter) call(st lifts, in *ir.Instr) lifted {
	targets := l.u.callees[in]
	if len(targets) == 0 {
		return l.builtin(st, in)
	}
	l.effects(st, in)
	if !l.values && l.depth == 0 {
		return lifted{}
	}
	args := make([]lifted, len(in.Args))
	for i, v := range in.Args {
		args[i] = l.value(st, v)
	}
	var out lifted
	changed := map[string]lifted{}
	for n, t := range targets {
		end := l.inside(t, args)
		ret := end["return"]
		for i, v := range in.Args {
			p, ok := v.(ir.Place)
			if !ok || i >= len(t.fn.Params) || !t.fn.Params[i].ByRef {
				continue
			}
			left := end["$"+t.fn.Params[i].Name]
			if old, has := changed[l.key(p)]; has {
				left = lifted{left.least & old.least, left.most & old.most}
			}
			changed[l.key(p)] = left
		}
		if n > 0 {
			ret = lifted{ret.least & out.least, ret.most & out.most}
		}
		out = ret
	}
	for key, v := range changed {
		st[key] = v
	}
	return out
}

// inside returns what is known where a function ends of its parameters and
// its result, given its arguments. A function that calls itself, as the ones
// that go into arrays do, is taken to do inside what it does outside.
func (l *lifter) inside(u *unit, args []lifted) lifts {
	if l.depth > 0 && l.u == u || l.depth == maxLiftDepth {
		out := lifts{}
		if l.u == u {
			out["return"] = l.most
			for _, p := range u.fn.Params {
				out["$"+p.Name] = l.most
			}
		}
		return out
	}
	if len(u.fn.Blocks) > maxLiftBlocks {
		return nil
	}
	asked := fmt.Sprint(u.id, args)
	if out, has := l.asked[asked]; has {
		return out
	}
	run := *l
	run.u, run.record, run.depth, run.start = u, nil, l.depth+1, lifts{}
	for i, p := range u.fn.Params {
		switch {
		case p.Variadic:
		case i < len(args):
			run.start["$"+p.Name] = args[i]
		default:
			run.start["$"+p.Name] = l.most
		}
	}
	out := run.run()
	l.asked[asked] = out
	return out
}

// effects applies what the functions or the files that an instruction may run
// do to the request variables.
func (l *lifter) effects(st lifts, in *ir.Instr) {
	if l.depth > 0 {
		return
	}
	var out lifts
	for n, t := range l.u.callees[in] {
		now := lifts{}
		for name, does := range l.done[t] {
			at := st.look(requestMark+name, l.all)
			now[requestMark+name] = lifted{does.least | does.most&at.least, does.least | does.most&at.most}
		}
		if n == 0 {
			out = now
			if l.u.guesses[in] {
				out = l.meet(out, lifts{}, st)
			}
			continue
		}
		out = l.meet(out, now, st)
	}
	maps.Copy(st, out)
}

// meet keeps what holds after two calls, of which one may leave a variable as
// it was in st.
func (l *lifter) meet(a, b, st lifts) lifts {
	out := lifts{}
	for _, side := range []lifts{a, b} {
		for key := range side {
			x, has := a[key]
			if !has {
				x = st.look(key, l.all)
			}
			y, has := b[key]
			if !has {
				y = st.look(key, l.all)
			}
			out[key] = lifted{x.least & y.least, x.most & y.most}
		}
	}
	return out
}

// builtin applies a function of PHP or of a library.
func (l *lifter) builtin(st lifts, in *ir.Instr) lifted {
	name := calledFunction(in)
	// What it may write to is not known any more, but for what it is known
	// to leave there.
	left := map[string]lifted{}
	for j, v := range in.Args {
		if p, ok := v.(ir.Place); ok && l.eng.prog.refs.takes(in, j) {
			left[l.key(p)] = l.passes(st, in, name, Position{PosArg, j})
		}
	}
	var out lifted
	switch part, isPart := arrayFunctions[name]; {
	case isPart && part.keys:
	case isPart, listFunctions[name], keepers[name].all:
		out = l.every(st, in.Args)
	case keepers[name] != keeper{}:
		out = l.every(st, in.Args[:min(1, len(in.Args))])
	case strings.HasSuffix(name, "replace") && writesQuotes(in.Args): // it may take the escaping away
	default:
		out = l.passes(st, in, name, Position{Kind: PosReturn})
	}
	maps.Copy(st, left)
	return out
}

// writesQuotes reports whether a text among some values has a quote or a
// backslash, which changes what the escaping around it means.
func writesQuotes(values []ir.Value) bool {
	return slices.ContainsFunc(values, func(v ir.Value) bool {
		c, ok := v.(ir.Const)
		return ok && strings.ContainsAny(c.Text, "\\'\"`")
	})
}

// passes returns what holds for what a function of the model puts in a
// position, given its arguments.
func (l *lifter) passes(st lifts, in *ir.Instr, name string, to Position) (out lifted) {
	k, _ := l.a.callee(in.Call)
	first := true
	for _, f := range l.eng.flows[k] {
		if f.To != to || !f.When.holds(in.Args) {
			continue
		}
		var from lifted
		switch {
		case f.From.Kind == PosAllArgs:
			from = l.every(st, in.Args)
		case f.From.Kind == PosArg && f.From.Index < len(in.Args):
			from = l.value(st, in.Args[f.From.Index])
		case f.From.Kind == PosArg:
			continue
		}
		if unescapes[name] {
			from = lifted{onlyGone(from.least), onlyGone(from.most)}
		}
		does := f.Removes | f.Removes<<escapedShift | f.Quoted<<escapedShift
		from = lifted{from.least | does, from.most | does}
		if !first {
			from = lifted{from.least & out.least, from.most & out.most}
		}
		out, first = from, false
	}
	return out
}

// unescapes are the functions that undo the escaping for a quoted literal or
// for a script.
var unescapes = map[string]bool{"stripslashes": true, "stripcslashes": true, "json_decode": true}

// onlyGone leaves out the kinds that are only escaped.
func onlyGone(k Kinds) Kinds { return k&plainKinds | k&plainKinds<<escapedShift }

// liftedAt sets what is known of the request variables at the start of a
// block.
func (a *analysis) liftedAt(blk *ir.Block) {
	if a.u.lift == nil {
		return
	}
	a.lifts = a.u.lift.entry
	if a.u.lift.blocks != nil && len(a.u.lift.blocks[blk.ID]) > 0 {
		a.lifts = a.u.lift.blocks[blk.ID].given(a.u.lift.entry)
	}
}

// liftedAfter updates it after an instruction.
func (a *analysis) liftedAfter(in *ir.Instr) {
	if a.u.lift == nil {
		return
	}
	if now, ok := a.u.lift.after[in]; ok {
		a.lifts = now.given(a.u.lift.entry)
	}
}

// lift applies to what is read from a request variable what the program has
// done to all of it.
func (a *analysis) lift(p ir.Place, f fact) fact {
	k := a.lifts[p.Name]
	if k == 0 {
		return f
	}
	return f.without(k & plainKinds).escape(k >> escapedShift & plainKinds)
}
