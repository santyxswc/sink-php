/*
 * @file guard.go
 * @brief Validation checks: what a branch condition says about a value on the edge where the check passed, kept in
 * the state as guards that reads consult.
 * @author Santiago Caicedo
 */

package taint

import (
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// guardPrefix starts the state keys of guards. The rest of the key is the
// place as written: "g:$id", "g:$octet[0]", "g:$_COOKIE[\"lang\"]".
//
// A guard says that the value of a place is harmless for some kinds on
// every path that reaches this point: a check passed, or a clean value was
// stored in an element of a source. Unlike taint, which holds when any
// path brings it, a guard must hold on all of them, so two states are
// joined by keeping the guards they share.
//
// Guards are kept for the places whose taint cannot simply be removed: an
// element or a property, which also carries the taint of the value it is
// part of, and an element of a source, which is tainted by definition. A
// check on a whole variable removes its taint on that edge instead.
const guardPrefix = "g:"

// labelGuard marks the one item of a guard's cell. It is not a label of
// taint: nothing that filters by label lets it through.
const labelGuard = -1

// maxNegations bounds the chain of "!" followed from a condition.
const maxNegations = 4

// isGuardKey reports whether a state key holds a guard.
func isGuardKey(key string) bool {
	return len(key) > 2 && key[0] == 'g' && key[1] == ':'
}

// guardCell is the cell stored for a guard that covers some kinds.
func guardCell(kinds Kinds) cell {
	if kinds == 0 {
		return cell{}
	}
	return cell{whole: fact{{label: labelGuard, kinds: kinds}}}
}

// guardKinds returns the kinds a guard's cell covers.
func guardKinds(c cell) Kinds {
	if len(c.whole) == 1 && c.whole[0].label == labelGuard {
		return c.whole[0].kinds
	}
	return 0
}

// refinement is what one outcome of a branch says about a place.
type refinement struct {
	onTrue  bool // the outcome: the condition held, or it did not
	place   ir.Place
	kinds   Kinds
	trusted []ir.Value // values that must carry no taint for the check to count
	span    ir.Span
}

// findGuards looks for the branches whose condition checks a value, and for
// the places guards may be about. Most functions have none, and then reads
// and writes skip the guard lookups altogether.
func (a *analysis) findGuards() {
	tested := map[cellID]bool{}
	note := func(p ir.Place) {
		if copyable(p) {
			tested[idOf(p)] = true
		}
		if len(p.Path) > 0 {
			if a.checkedPlaces == nil {
				a.checkedPlaces = map[string]ir.Place{}
			}
			a.checkedPlaces[guardPrefix+p.String()] = p
		}
		if a.guardKeys == nil {
			a.guardKeys = map[string][]string{}
		}
		root, key := a.key(p), guardPrefix+p.String()
		for _, k := range a.guardKeys[root] {
			if k == key {
				return
			}
		}
		a.guardKeys[root] = append(a.guardKeys[root], key)
	}
	for _, blk := range a.fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			// A constant stored in an element of a source, as in
			// $_GET['page'] = 'home', replaces what the request sent.
			if in.Dst != nil && sourceElement(a, *in.Dst) {
				note(*in.Dst)
			}
			for _, r := range a.accepted(in) {
				note(r.place)
			}
		}
		if blk.Term.Kind != ir.TermBranch || len(blk.Term.Succs) != 2 || blk.Term.Succs[0] == blk.Term.Succs[1] {
			continue
		}
		cond, ok := blk.Term.Cond.(ir.Place)
		if ok && !cond.IsTemp() && fixedPlace(cond) {
			// "", "0", 0, null, false and [] do no harm.
			if a.refine == nil {
				a.refine = map[int][]refinement{}
			}
			a.refine[blk.ID] = append(a.refine[blk.ID], refinement{place: cond, kinds: a.all, span: blk.Term.Span})
			note(cond)
		}
		if !ok || !cond.IsTemp() {
			continue
		}
		def, holds := behind(blk, cond.ID)
		if def < 0 {
			continue
		}
		found := a.refinements(blk, def, holds)
		if r, ok := a.neither(blk, def, holds); ok {
			found = append(found, r)
		}
		for _, r := range found {
			if a.refine == nil {
				a.refine = map[int][]refinement{}
			}
			a.refine[blk.ID] = append(a.refine[blk.ID], r)
			note(r.place)
		}
	}
	a.findCopies(tested, note)
}

// sourceElement reports whether a place is one element of a source with a
// key fixed in the code, such as $_GET['page'].
func sourceElement(a *analysis, p ir.Place) bool {
	if len(p.Path) != 1 || a.source(p) == nil {
		return false
	}
	_, fixed := fieldName(p.Path[0])
	return fixed
}

// definition returns the index of the last instruction before index end
// that assigns a temporary, or -1.
func definition(blk *ir.Block, temp, end int) int {
	for i := end - 1; i >= 0; i-- {
		if dst := blk.Instrs[i].Dst; dst != nil && dst.IsTemp() && dst.ID == temp && len(dst.Path) == 0 {
			return i
		}
	}
	return -1
}

// checkable reports whether guards can be kept for a place: a variable, a
// property or an element named in the code, not a temporary.
func checkable(v ir.Value) (ir.Place, bool) {
	p, ok := v.(ir.Place)
	if !ok || !named(p) {
		return p, false
	}
	for _, acc := range p.Path {
		if _, fixed := fieldName(acc); !fixed {
			return p, false
		}
	}
	return p, true
}

// caseFolds are the functions that change only the case of the letters of
// their first argument. A check on their result is a check on the argument:
// strtolower($ext) == 'jpg' says what $ext is, up to case.
var caseFolds = map[string]bool{
	"strtolower": true, "strtoupper": true, "mb_strtolower": true, "mb_strtoupper": true,
	"lcfirst": true, "ucfirst": true,
}

// checked returns the place a condition is about when it tests v: v itself,
// or the argument of the case-folding call that produced v earlier in the
// block, before the instruction at index end.
func checked(blk *ir.Block, end int, v ir.Value) (ir.Place, bool) {
	if p, ok := checkable(v); ok {
		return p, true
	}
	p, ok := v.(ir.Place)
	if !ok || !p.IsTemp() {
		return p, false
	}
	def := definition(blk, p.ID, end)
	if def < 0 {
		return p, false
	}
	in := &blk.Instrs[def]
	if in.Op != ir.OpCall || in.Call.Kind != ir.CallFunction || in.Call.Partial || len(in.Args) == 0 || !caseFolds[normName(in.Call.Name)] {
		return p, false
	}
	// The argument must not have been assigned between the call and the
	// check; within one block and for a temporary result, it was not
	// unless an instruction in between writes it.
	arg, ok := checkable(in.Args[0])
	if !ok {
		return arg, false
	}
	for i := def + 1; i < end; i++ {
		if dst := blk.Instrs[i].Dst; dst != nil && dst.Root == arg.Root && dst.Name == arg.Name {
			return arg, false
		}
	}
	return arg, true
}

// refinements returns what the outcome of the condition computed by the
// instruction at index def says. holds is false when the condition was
// negated on the way to the branch.
func (a *analysis) refinements(blk *ir.Block, def int, holds bool) []refinement {
	in := &blk.Instrs[def]
	switch in.Op {
	case ir.OpUnary, ir.OpCast, ir.OpConstruct:
		// What is empty or not set does no harm.
		empty := in.Op == ir.OpUnary && in.Name == "!" || in.Op == ir.OpConstruct && in.Name == "empty"
		if !empty && (in.Op != ir.OpCast || in.Name != "bool") && (in.Op != ir.OpConstruct || in.Name != "isset") || len(in.Args) != 1 {
			return nil
		}
		if p, ok := checkable(in.Args[0]); ok {
			return []refinement{{onTrue: holds == empty, place: p, kinds: a.all, span: in.Span}}
		}
	case ir.OpBinary:
		// A check compared with the outcome it is asked for.
		if call, same := outcomeOf(blk, def); call >= 0 {
			return a.refinements(blk, call, holds == same)
		}
		// A value equal to a constant of the program is that constant.
		equal := in.Name == "==" || in.Name == "==="
		if !equal && in.Name != "!=" && in.Name != "!==" && in.Name != "<>" {
			return nil
		}
		if len(in.Args) != 2 {
			return nil
		}
		strict := in.Name == "===" || in.Name == "!=="
		for i, v := range in.Args {
			c, isConst := in.Args[1-i].(ir.Const)
			p, ok := checked(blk, def, v)
			if !ok || !isConst || !pins(c, strict) {
				continue
			}
			return []refinement{{onTrue: holds == equal, place: p, kinds: a.all, span: in.Span}}
		}

	case ir.OpCall:
		c := in.Call
		if c.Partial {
			return nil
		}
		var out []refinement
		if targets := a.certain(in); len(targets) > 0 && c.Kind != ir.CallNew {
			for j, v := range in.Args {
				p, ok := checked(blk, def, v)
				if !ok {
					continue
				}
				w := answersFor(targets, c, j)
				if kinds := a.all &^ w.yes; kinds != 0 {
					out = append(out, refinement{onTrue: holds, place: p, kinds: kinds, span: in.Span})
				}
				if kinds := a.all &^ w.no; kinds != 0 {
					out = append(out, refinement{onTrue: !holds, place: p, kinds: kinds, span: in.Span})
				}
			}
			return out
		}
		if c.Kind != ir.CallFunction && c.Kind != ir.CallStatic {
			return nil
		}
		k, _ := a.callee(c)
		for _, g := range a.eng.guards[k] {
			if g.Arg >= len(in.Args) || !g.When.holds(in.Args) ||
				c.Kind == ir.CallStatic && !a.eng.prog.isSubtype(normName(c.Class), g.Matcher.Class) {
				continue
			}
			p, ok := checked(blk, def, in.Args[g.Arg])
			if !ok {
				continue
			}
			if g.Pattern >= 0 {
				if pattern, isConst := constString(in.Args, g.Pattern); !isConst || !harmlessPattern(pattern) {
					continue
				}
			}
			r := refinement{onTrue: holds, place: p, kinds: g.Removes, span: in.Span}
			for _, t := range g.Trusted {
				if t < len(in.Args) {
					r.trusted = append(r.trusted, in.Args[t])
				}
			}
			out = append(out, r)
		}
		return out
	}
	return nil
}

// outcomeOf recognizes the comparison of a call with true, with false or with
// the 1 that preg_match returns. It gives the index of the call, or -1, and
// whether the comparison holds when the call says yes.
func outcomeOf(blk *ir.Block, def int) (call int, same bool) {
	in := &blk.Instrs[def]
	if len(in.Args) != 2 {
		return -1, false
	}
	for i, v := range in.Args {
		c, isConst := in.Args[1-i].(ir.Const)
		p, isPlace := v.(ir.Place)
		if !isConst || !isPlace || !p.IsTemp() || len(p.Path) > 0 {
			continue
		}
		yes := c.Kind == ir.ConstBool && strings.EqualFold(c.Text, "true") || c.Kind == ir.ConstInt && c.Text == "1"
		no := c.Kind == ir.ConstBool && strings.EqualFold(c.Text, "false")
		if !yes && !no {
			return -1, false
		}
		call = definition(blk, p.ID, def)
		if call < 0 || blk.Instrs[call].Op != ir.OpCall {
			return -1, false
		}
		switch in.Name {
		case "==", "===":
			return call, yes
		case "!=", "!==", "<>":
			return call, no
		}
	}
	return -1, false
}

// pins reports whether being equal to a constant fixes the value. A loose
// comparison with a number, a boolean or null does not: "1 OR 1=1" == 1
// held before PHP 8, and any non-empty string == true still does.
func pins(c ir.Const, strict bool) bool {
	switch c.Kind {
	case ir.ConstString:
		return strict || c.Text == "" || !numeric(c.Text)
	case ir.ConstInt, ir.ConstFloat:
		return strict
	case ir.ConstNull:
		return true // only what is empty equals it
	}
	return false
}

// numeric reports whether a string looks like a number to a loose
// comparison. It errs on the side of yes.
func numeric(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return true // "" == null, "" == 0 before PHP 8
	}
	return strings.ContainsAny(s[:1], "0123456789+-.")
}

// Refine returns the state on one edge out of a block: the state after the
// block, plus what taking that edge says about the values the condition
// checked.
func (a *analysis) Refine(block *ir.Block, succ int, out state) state {
	checks := a.refine[block.ID]
	if len(checks) == 0 && a.enters[block.ID] == nil && a.loops[block.ID] == nil {
		return out
	}
	e := &env{m: out}
	a.crossed(e, block, succ)
	for _, r := range checks {
		if r.onTrue != (succ == 0) {
			continue
		}
		if a.trusts(e, &r) {
			a.learn(e, &r)
		}
	}
	return e.m
}

// trusts reports whether a check counts. in_array($x, $list) says nothing when
// the request picks the list too. A list that is a parameter or a property is
// taken as trusted: what it holds is the caller's business, and allow-lists
// are usually kept in exactly those places.
func (a *analysis) trusts(e *env, r *refinement) bool {
	for _, v := range r.trusted {
		if len(a.readRaw(e, v, r.span, false).sourced(a.all)) > 0 {
			return false
		}
	}
	return true
}

// learn records that a place passed a check.
func (a *analysis) learn(e *env, r *refinement) {
	if len(r.place.Path) == 0 && a.source(r.place) == nil {
		// A whole variable: the taint itself goes, so that nothing is
		// left to come back when the guard is lost at a join.
		key := a.key(r.place)
		if c, ok := e.m[key]; ok {
			e.set(key, c.mapFacts(func(f fact) fact { return f.without(r.kinds) }))
		}
	} else {
		key := guardPrefix + r.place.String()
		e.set(key, guardCell(guardKinds(e.m[key])|r.kinds))
	}
	// What holds for the whole holds for its parts, which other ways may
	// check one by one: if (!empty($_POST)) { check($_POST['id']); }
	whole := guardPrefix + r.place.String()
	for _, key := range a.guardKeys[a.key(r.place)] {
		if partOf(key, whole) {
			e.set(key, guardCell(guardKinds(e.m[key])|r.kinds))
		}
	}
	a.spread(e, r)
}

// Stops reports whether control never leaves a block the normal way.
func (a *analysis) Stops(block *ir.Block) bool { return a.u.deadEnds[block.ID] }

// guarded removes from the taint read at a place the kinds a guard covers.
func (a *analysis) guarded(e *env, p ir.Place, f fact) fact {
	f = a.passing(e, p, f)
	if len(f) > 0 {
		f = f.without(a.elements(e, p))
	}
	return f
}

// passing is guarded without what is only known of the elements of an array.
func (a *analysis) passing(e *env, p ir.Place, f fact) fact {
	if len(f) == 0 || a.guardKeys == nil || !named(p) || a.guardKeys[a.key(p)] == nil {
		return f
	}
	if c, ok := e.m[guardPrefix+p.String()]; ok {
		return f.without(guardKinds(c))
	}
	return f
}

// unguard forgets the guards about a place that is being written: the
// checks were about its old value. A write to one element named in the
// code leaves the guards about the other elements alone; a write to the
// whole variable, or through a key that is only known at run time, forgets
// them all.
func (a *analysis) unguard(e *env, dst ir.Place) {
	if a.guardKeys == nil {
		return
	}
	a.forget(e, dst)
	keys := a.guardKeys[a.key(dst)]
	if len(keys) == 0 {
		return
	}
	written := ""
	if _, fixed := checkable(dst); fixed && len(dst.Path) > 0 {
		written = guardPrefix + dst.String()
	}
	for _, key := range keys {
		if written != "" && key != written && !partOf(key, written) && !partOf(written, key) {
			continue
		}
		for _, k := range []string{key, key + elementsOf} {
			if _, ok := e.m[k]; ok {
				e.set(k, cell{})
			}
		}
	}
}

// partOf reports whether the place of guard key inner is an element or a
// property of the place of key outer.
func partOf(inner, outer string) bool {
	rest, ok := strings.CutPrefix(inner, outer)
	return ok && (strings.HasPrefix(rest, "[") || strings.HasPrefix(rest, "->") || strings.HasPrefix(rest, "::"))
}

// harmlessPattern reports whether a regular expression, written with its
// delimiters, matches the whole value and lets through only letters,
// digits, "_", "-" and ".": text that cannot change the meaning of a
// query, a command, a path or a page.
//
// The check is syntactic and strict: anything it does not recognize makes
// the answer no. A "$" also matches before a final line break, which is
// accepted here.
func harmlessPattern(pattern string) bool {
	if len(pattern) < 4 {
		return false
	}
	open := pattern[0]
	shut := open
	switch open {
	case '(':
		shut = ')'
	case '{':
		shut = '}'
	case '[':
		shut = ']'
	case '<':
		shut = '>'
	}
	end := strings.LastIndexByte(pattern, shut)
	if end <= 0 || isBareWord(open) {
		return false
	}
	body, flags := pattern[1:end], pattern[end+1:]
	for _, f := range flags {
		// m makes ^ and $ match at every line; x and s change the syntax.
		if f != 'i' && f != 'D' && f != 'u' && f != 'A' {
			return false
		}
	}
	switch {
	case strings.HasPrefix(body, "^"):
		body = body[1:]
	case strings.HasPrefix(body, `\A`):
		body = body[2:]
	default:
		return false
	}
	switch {
	case strings.HasSuffix(body, `\z`), strings.HasSuffix(body, `\Z`):
		body = body[:len(body)-2]
	case strings.HasSuffix(body, "$") && !strings.HasSuffix(body, `\$`):
		body = body[:len(body)-1]
	default:
		return false
	}

	harmless := func(b byte) bool { return isBareWord(b) || b == '-' || b == '.' }
	for i := 0; i < len(body); i++ {
		switch b := body[i]; {
		case isBareWord(b) || b == '-':
		case b == '+' || b == '*' || b == '?' || b == '(' || b == ')':
			// Quantifiers and plain groups. "(?" starts a construct
			// this check does not follow.
			if b == '(' && i+1 < len(body) && body[i+1] == '?' {
				return false
			}
		case b == '{':
			// {n}, {n,}, {n,m}
			j := i + 1
			for j < len(body) && (body[j] == ',' || body[j] >= '0' && body[j] <= '9') {
				j++
			}
			if j >= len(body) || body[j] != '}' {
				return false
			}
			i = j
		case b == '\\':
			if i++; i >= len(body) {
				return false
			}
			if c := body[i]; c != 'd' && c != 'w' && c != '.' && c != '-' && c != '_' {
				return false
			}
		case b == '[':
			i++
			if i < len(body) && body[i] == '^' {
				return false // a negated class lets everything else through
			}
			first := i
			for ; i < len(body) && body[i] != ']'; i++ {
				c := body[i]
				if c == '\\' {
					if i++; i >= len(body) {
						return false
					}
					if c = body[i]; c != 'd' && c != 'w' && c != '.' && c != '-' && c != '_' {
						return false
					}
					continue
				}
				if !harmless(c) {
					return false
				}
				// A "-" between two characters makes a range, which lets
				// through everything in between: [.-z] includes "<" and
				// "/". Only ranges within the digits or within one case
				// of the letters are accepted.
				if c == '-' && i > first && i+1 < len(body) && body[i+1] != ']' {
					if !sameRange(body[i-1], body[i+1]) || (i >= first+2 && body[i-2] == '\\') {
						return false
					}
				}
			}
			if i >= len(body) {
				return false
			}
		default:
			// "|" would need each branch anchored; "." is any character.
			return false
		}
	}
	return true
}

// sameRange reports whether lo-hi is a range within the digits, the lower
// case letters or the upper case letters.
func sameRange(lo, hi byte) bool {
	switch {
	case lo >= '0' && lo <= '9':
		return hi >= lo && hi <= '9'
	case lo >= 'a' && lo <= 'z':
		return hi >= lo && hi <= 'z'
	case lo >= 'A' && lo <= 'Z':
		return hi >= lo && hi <= 'Z'
	}
	return false
}

// isBareWord reports whether b is an ASCII letter, a digit or "_".
func isBareWord(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}
