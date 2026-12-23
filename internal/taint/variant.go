/*
 * @file variant.go
 * @brief Functions seen through the constants they are called with: a parameter that picks a branch, such as
 * $raw = false, picks the same one in the summary that the call uses.
 * @author Santiago Caicedo
 */

package taint

import (
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// maxVariants bounds how many sets of constants a function is analyzed for
// on its own. Calls with further ones use the summary for any argument.
const maxVariants = 32

// maxNamed bounds the ones that tell the names of elements apart. A program
// gets the parameters of its requests through one small function, and there
// are many of them.
const maxNamed = 256

// choice is a parameter whose value is worth knowing, or only its type.
type choice struct {
	param    int
	typeOnly bool
	keyOnly  bool // it only picks an element of an array
	hollow   bool // whether it is null or an array without elements is all that is worth knowing
	handed   bool // it matters only in a function that gets it from this one
}

// switchesOf returns the parameters of a function whose value is worth knowing:
// it decides a branch, or is the name of a function, of a variable or of a
// type, directly or through what is computed from it. A parameter with a
// literal default that the function passes on counts too, as it may decide a
// branch of the callee (see findSwitches for the others). Of a parameter that is only tested for its type, only
// the type is worth knowing: the many texts a function is called with are one
// case. And of one whose elements decide a branch, as those of $options = [] do,
// whether it has any.
func switchesOf(fn *ir.Function) (switches []choice) {
	if len(fn.Params) == 0 || fn.Kind == ir.FuncMain {
		return nil
	}
	const passedOn, byElement, byType, byKey, byValue = 1, 2, 3, 4, 5
	matters := map[cellID]int{}
	need := func(v ir.Value, level int) bool {
		p, ok := v.(ir.Place)
		if ok && len(p.Path) > 0 && level > passedOn {
			level = byElement
		} else if ok && len(p.Path) > 0 {
			return false
		}
		if !ok || matters[idOf(p)] >= level {
			return false
		}
		matters[idOf(p)] = level
		return true
	}
	shared := sharedArrays(fn)
	for _, p := range fn.Params {
		shared[p.Name] = true // check('id', $_GET)
	}
	keys := func(v ir.Value) {
		if p, ok := v.(ir.Place); ok && (p.Root == ir.RootClass || shared[p.Name] && p.Root == ir.RootVar) {
			for _, acc := range p.Path {
				need(acc.Key, byKey)
			}
		}
	}
	for _, blk := range fn.Blocks {
		if blk.Term.Kind == ir.TermBranch {
			need(blk.Term.Cond, byValue)
		}
		keys(blk.Term.Value)
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			for _, v := range in.Args {
				keys(v)
			}
			if in.Dst != nil {
				keys(*in.Dst)
			}
			switch in.Op {
			case ir.OpVarRead, ir.OpVarWrite:
				if len(in.Args) > 0 && in.Name != "extract" {
					need(in.Args[0], byValue)
				}
			case ir.OpCall:
				if in.Call.Kind == ir.CallDynamic {
					need(in.Call.Callee, byValue)
				}
				if calledFunction(in) == "settype" && len(in.Args) == 2 {
					need(in.Args[1], byValue)
				}
				if name := calledFunction(in); (name == "preg_match" || name == "preg_replace") && len(in.Args) > 0 {
					need(in.Args[0], byValue) // the expression says what is left
				}
				for _, v := range in.Args {
					need(v, passedOn)
				}
			}
		}
	}
	// What those values are computed from.
	for more := true; more; {
		more = false
		for _, blk := range fn.Blocks {
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				if in.Dst == nil || len(in.Dst.Path) > 0 || !foldable(in) {
					continue
				}
				level := matters[idOf(*in.Dst)]
				if name := calledFunction(in); level > passedOn && (name == "gettype" || typeTests[name] != "" || in.Op == ir.OpConstruct) {
					level = min(level, byType)
				}
				for _, v := range in.Args {
					more = need(v, level) || more
				}
			}
		}
	}
	for i, p := range fn.Params {
		level := matters[cellID{root: ir.RootVar, name: p.Name}]
		if level == passedOn && p.Default == nil {
			continue
		}
		if level > 0 && !p.ByRef && !p.Variadic {
			switches = append(switches, choice{param: i, typeOnly: level == byType, keyOnly: level == byKey, hollow: level == byElement})
		}
	}
	return switches
}

// sharedArrays returns the variables of a function that hold more than what
// it was given: $this, the ones it declares global and the ones of PHP that
// are always global. Which element of them it takes is worth knowing, as in
// function conf($key) { global $conf; return $conf[$key]; }.
func sharedArrays(fn *ir.Function) map[string]bool {
	out := map[string]bool{
		"this": true, "GLOBALS": true, "_GET": true, "_POST": true, "_REQUEST": true, "_COOKIE": true, "_SERVER": true,
		"_FILES": true, "_SESSION": true, "_ENV": true,
	}
	for _, blk := range fn.Blocks {
		for i := range blk.Instrs {
			if in := &blk.Instrs[i]; (in.Op == ir.OpGlobal || in.Op == ir.OpStatic) && in.Dst != nil {
				out[in.Dst.Name] = true
			}
		}
	}
	return out
}

// foldable reports whether the result of an instruction may be known when its
// operands are.
func foldable(in *ir.Instr) bool {
	switch in.Op {
	case ir.OpAssign, ir.OpConcat, ir.OpBinary:
		return true
	case ir.OpUnary:
		return in.Name == "!"
	case ir.OpConstruct:
		return in.Name == "isset" || in.Name == "empty"
	case ir.OpCast:
		return in.Name == "string"
	case ir.OpCall:
		name := calledFunction(in)
		return name == "gettype" || name == "strtolower" || name == "strtoupper" || typeTests[name] != ""
	}
	return false
}

// findSwitches works out the parameters worth knowing of every function. One
// that a function only passes on is worth as much as in the function that gets
// it: with function variable($name, $default) { return $this->read($name,
// $default); }, it is read() that looks at the type of $default.
func (eng *Engine) findSwitches() {
	units := eng.prog.units
	parallel(eng.workers, len(units), func(i int) { units[i].switches = switchesOf(units[i].source) })
	// The parameters that go to another function as they are.
	type handed struct {
		by, to       *unit
		param, given int
	}
	passed := make([][]handed, len(units))
	parallel(eng.workers, len(units), func(i int) {
		u := units[i]
		if len(u.source.Params) == 0 || u.source.Kind == ir.FuncMain {
			return
		}
		at := map[string]int{}
		for n, p := range u.source.Params {
			if !p.ByRef && !p.Variadic {
				at[p.Name] = n
			}
		}
		for _, blk := range u.source.Blocks {
			for j := range blk.Instrs {
				in := &blk.Instrs[j]
				if in.Op != ir.OpCall {
					continue
				}
				for n, v := range in.Args {
					p, ok := v.(ir.Place)
					if !ok || p.Root != ir.RootVar || len(p.Path) > 0 || spread(in.Call, n) {
						continue
					}
					param, isParam := at[p.Name]
					if !isParam {
						continue
					}
					for _, t := range eng.prog.likely(in.Call) {
						if given := bind(t.source, in.Call, n); len(given) == 1 {
							passed[i] = append(passed[i], handed{u, t, param, given[0]})
						}
					}
				}
			}
		}
	})
	links := slices.Concat(passed...)
	for more := true; more; {
		more = false
		for _, h := range links {
			to := slices.IndexFunc(h.to.switches, func(s choice) bool { return s.param == h.given })
			if to < 0 {
				continue
			}
			c := h.to.switches[to]
			c.param, c.handed = h.param, true
			own := slices.IndexFunc(h.by.switches, func(s choice) bool { return s.param == h.param })
			switch {
			case own < 0:
				h.by.switches = append(h.by.switches, c)
				slices.SortFunc(h.by.switches, func(a, b choice) int { return a.param - b.param })
			case h.by.switches[own].handed && c.level() > h.by.switches[own].level():
				h.by.switches[own] = c
			default:
				continue
			}
			more = true
		}
	}
}

// level orders what is worth knowing of a parameter, from its type to its
// value.
func (c choice) level() int {
	switch {
	case c.hollow:
		return -1
	case c.typeOnly:
		return 0
	case c.keyOnly:
		return 1
	}
	return 2
}

// likely returns the functions that a call may run, by its name alone.
func (p *program) likely(c *ir.Call) []*unit {
	var found []*unit
	switch c.Kind {
	case ir.CallFunction:
		if found = p.funcs[normName(c.NSName)]; c.NSName == "" || len(found) == 0 {
			found = p.funcs[normName(c.Name)]
		}
	case ir.CallMethod, ir.CallStatic:
		found = p.methods[strings.ToLower(c.Name)]
	}
	if len(found) > maxCandidates {
		return nil
	}
	return found
}

// calledFunction returns the name of the function that an instruction calls,
// when it calls one by its name.
func calledFunction(in *ir.Instr) string {
	if in.Op != ir.OpCall || in.Call.Kind != ir.CallFunction {
		return ""
	}
	return normName(in.Call.Name)
}

// truth returns whether a constant counts as true, and whether that is
// known.
func truth(c ir.Const) (value, known bool) {
	switch c.Kind {
	case ir.ConstBool:
		return strings.EqualFold(c.Text, "true"), true
	case ir.ConstNull:
		return false, true
	case ir.ConstString:
		return c.Text != "" && c.Text != "0", true
	case ir.ConstInt:
		return strings.Trim(c.Text, "0") != "", len(c.Text) == 1 || c.Text[0] != '0'
	}
	return false, false
}

// equal compares two constants as "===" or "==" does, and reports whether
// the result is known.
func equal(a, b ir.Const, strict bool) (value, known bool) {
	simple := func(c ir.Const) bool {
		return c.Kind == ir.ConstString || c.Kind == ir.ConstBool || c.Kind == ir.ConstNull || c.Kind == ir.ConstInt
	}
	switch {
	case !simple(a) || !simple(b):
		return false, false
	case a.Kind != b.Kind:
		if strict {
			return false, true
		}
		return false, false // "==" converts between types
	case a.Kind == ir.ConstBool || a.Kind == ir.ConstNull:
		return strings.EqualFold(a.Text, b.Text), true
	case a.Text == b.Text:
		return true, true
	case a.Kind == ir.ConstInt:
		// Two spellings may be one number: 16 and 0x10.
		plain := func(s string) bool { return s == "0" || strings.Trim(s, "0123456789") == "" && s[0] != '0' }
		return false, plain(a.Text) && plain(b.Text)
	case strict:
		return false, true
	}
	// "==" compares two numeric strings as numbers.
	numeric := func(s string) bool { return s == "" || strings.ContainsAny(s[:1], "0123456789 .+-\t\n\r\v\f") }
	return false, !numeric(a.Text) || !numeric(b.Text)
}

// literal returns what is known of an argument from how it is written: the
// constants of the function are in its code already.
func (a *analysis) literal(v ir.Value) (known, bool) {
	switch v := v.(type) {
	case ir.Const:
		return knownConst(v)
	case ir.Place:
		if len(v.Path) == 0 {
			return ofKind(a.valueKinds[idOf(v)])
		}
	}
	return known{}, false
}

// request is a set of constants a call gives to a function.
type request struct {
	key    string // tells it from other sets
	consts map[string]known

	// general is a set that says less, for when the function is analyzed
	// for too many sets of this sort already.
	general *request
	sort    sortOfRequest
}

// sortOfRequest tells apart the sets of constants by what they say. Each sort
// has its own bound. A function that gets every parameter of a request by its
// name is called with too many names; what else tells its calls apart counts
// for more. And what matters only further on must not take the place of what
// matters in the function itself.
type sortOfRequest int

const (
	plainRequest  sortOfRequest = iota // without the names of elements
	namedRequest                       // with them
	handedRequest                      // with what the function hands to others
	handedNamed                        // with both
	requestSorts                       // how many sorts there are
)

// maxOf bounds how many sets of each sort a function is analyzed for.
var maxOf = [requestSorts]int{maxVariants, maxNamed, maxVariants, maxNamed}

// constants returns the constants a call gives to the parameters of a
// function that decide a branch; the key is empty when there are none.
func (a *analysis) constants(t *unit, in *ir.Instr) request {
	if len(t.switches) == 0 || t.fn.Kind == ir.FuncClosure || t.fn.Kind == ir.FuncArrow {
		return request{}
	}
	given := map[int]ir.Value{}
	for j, v := range in.Args {
		params := bind(t.fn, in.Call, j)
		if len(params) != 1 {
			return request{} // unpacked: it may fill any parameter
		}
		if j < len(in.Call.ArgInfo) && in.Call.ArgInfo[j].Spread {
			return request{}
		}
		given[params[0]] = v
	}
	// From the set that says the least to the one that says the most.
	out := a.given(t, given, plainRequest)
	for sort := plainRequest + 1; sort < requestSorts; sort++ {
		if r := a.given(t, given, sort); r.key != "" && r.key != out.key {
			less := out
			r.general, out = &less, r
		}
	}
	return out
}

// given makes the request of some sort for some arguments.
func (a *analysis) given(t *unit, given map[int]ir.Value, sort sortOfRequest) request {
	names, handed := sort == namedRequest || sort == handedNamed, sort >= handedRequest
	r := request{consts: map[string]known{}, sort: sort}
	var key strings.Builder
	for _, s := range t.switches {
		if s.keyOnly && !names || s.handed && !handed {
			key.WriteString("?\x00")
			continue
		}
		i := s.param
		p := t.fn.Params[i]
		var k known
		ok := false
		if v, has := given[i]; has {
			if k, ok = a.literal(v); s.keyOnly && (!ok || k.detail == starting) {
				if start := a.keyStart(v); start != "" {
					k, ok = known{detail: starting, c: ir.Str(start)}, true
				}
			}
		} else if p.Default != nil {
			k, ok = knownConst(*p.Default)
		} else if p.Hollow {
			k, ok = known{detail: hollow}, true
		}
		if s.hollow && k.detail != hollow && k.typeName() != "NULL" {
			ok = false
		}
		if !ok {
			key.WriteString("?\x00")
			continue
		}
		if s.typeOnly {
			k = k.onlyType()
		}
		r.consts[p.Name] = k
		key.WriteString(strconv.Itoa(int(k.detail)) + strconv.Itoa(int(k.c.Kind)) + k.c.Text + k.kind + "\x00")
	}
	if len(r.consts) == 0 {
		return request{}
	}
	r.key = key.String()
	return r
}

// variant returns the unit whose summary a call uses: the function as the
// constants of the call run it, or as any argument would. A variant that is
// new joins the units of the program.
func (eng *Engine) variant(t *unit, r request) *unit {
	if r.key == "" {
		return t
	}
	if v, ok := t.variants[r.key]; ok {
		return v
	}
	if t.sorts[r.sort] >= maxOf[r.sort] {
		if r.general != nil {
			return eng.variant(t, *r.general)
		}
		return t
	}
	fn := eng.prog.withSuperglobals(eng.prog.fold(t.source, r.consts))
	v := t
	if fn != t.source {
		v = &unit{id: len(eng.prog.units), file: t.file, index: t.index, fn: eng.prog.shaped(t.file, fn), source: fn, sum: &summary{}, base: t}
		eng.prog.units = append(eng.prog.units, v)
		eng.prog.findNamePatterns([]*unit{v})
	}
	if t.variants == nil {
		t.variants = map[string]*unit{}
	}
	t.variants[r.key] = v
	t.sorts[r.sort]++
	return v
}

// findCovered marks the functions that are only called with arguments that
// they are analyzed for. Analyzing them for any argument as well would add
// what no call does: function save($key = 'filter') { $_SESSION[$key] = ...; }
// would write to every element of the session.
//
// A function that may be called in a way that is not seen is left out: when
// its name is in a text of the program, as the callbacks are, when it is a
// method that is called on an object that is not known, or when it is public
// code that nothing calls.
func (eng *Engine) findCovered() {
	var some []*unit
	for _, u := range eng.prog.units {
		if len(u.variants) > 0 && u.base == nil && u.fn.Kind != ir.FuncMain && !strings.HasPrefix(normName(methodName(u.fn)), "__") {
			u.covered = true
			some = append(some, u)
		}
	}
	if len(some) == 0 {
		return
	}
	unseen := eng.unseenCalls()
	for _, u := range some {
		u.covered = !unseen(u)
	}
	// A call from a function that is analyzed for any argument may give any
	// argument too.
	for more := true; more; {
		more = false
		for _, u := range eng.prog.units {
			if u.covered {
				continue
			}
			for _, found := range u.callees {
				for _, t := range found {
					if t.covered {
						t.covered, more = false, true
					}
				}
			}
		}
	}
}

// unseenCalls returns a function that tells whether a function of the program
// may be called in a way that is not seen.
func (eng *Engine) unseenCalls() func(*unit) bool {
	named, dynamic, dispatchers := eng.unseen()
	return func(u *unit) bool {
		if u.base != nil {
			return false // a variant is for the calls that ask for it
		}
		name := normName(methodName(u.fn))
		if u.fn.Kind != ir.FuncMethod {
			name = normName(u.fn.Name)
		}
		if named[name] || u.fn.Kind == ir.FuncMethod && (dynamic[name] || strings.HasPrefix(name, "__")) {
			return true
		}
		if u.fn.Kind != ir.FuncMethod {
			return false
		}
		class := normName(u.fn.Class)
		for by, given := range dispatchers {
			if given >= required(u.fn) && (by == class || slices.Contains(eng.prog.ancestorsOf(by), class) || slices.Contains(eng.prog.ancestorsOf(class), by)) {
				return true
			}
		}
		return false
	}
}

// required returns how many arguments a function cannot be called without.
func required(fn *ir.Function) int {
	n := 0
	for i, p := range fn.Params {
		if !p.Optional && !p.Variadic {
			n = i + 1
		}
	}
	return n
}

// unseen returns the names, of functions and methods, that some text of the
// program has, and those of the methods that are called on objects whose
// methods are not known. The dispatchers are the classes with code that calls
// a method whose name is computed, as $this->$action() does, with the number of
// arguments that they give at most.
func (eng *Engine) unseen() (named, dynamic map[string]bool, dispatchers map[string]int) {
	named, dynamic, dispatchers = map[string]bool{}, map[string]bool{}, map[string]int{}
	note := func(values []ir.Value) {
		for _, v := range values {
			if c, ok := v.(ir.Const); ok && c.Kind == ir.ConstString {
				text := normName(c.Text)
				if i := strings.LastIndex(text, "::"); i >= 0 {
					text = text[i+2:]
				}
				named[text] = true
			}
		}
	}
	for _, u := range eng.prog.units {
		for _, blk := range u.source.Blocks {
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				note(in.Args)
				if in.Op == ir.OpCall && in.Call.Kind != ir.CallFunction && len(u.callees[in]) == 0 {
					if in.Call.Name == "" {
						if in.Call.Kind == ir.CallNew || in.Call.Kind == ir.CallDynamic {
							continue
						}
						given := len(in.Args)
						if slices.ContainsFunc(in.Call.ArgInfo, func(arg ir.ArgInfo) bool { return arg.Spread }) {
							given = math.MaxInt
						}
						class := normName(u.source.Class)
						dispatchers[class] = max(dispatchers[class], given)
					} else {
						dynamic[strings.ToLower(in.Call.Name)] = true
					}
				}
			}
		}
	}
	delete(dispatchers, "")
	return named, dynamic, dispatchers
}

// keyStart returns the text that an argument starts with, when it is put
// together in the call: load('page' . $id).
func (a *analysis) keyStart(v ir.Value) string {
	p, ok := v.(ir.Place)
	if !ok || !p.IsTemp() || len(p.Path) > 0 {
		return ""
	}
	if a.starts == nil {
		a.starts = map[int]string{}
		for _, blk := range a.fn.Blocks {
			for i := range blk.Instrs {
				if in := &blk.Instrs[i]; in.Op == ir.OpConcat && in.Dst != nil && in.Dst.IsTemp() {
					if text, ok := constString(in.Args, 0); ok {
						a.starts[in.Dst.ID] = text
					}
				}
			}
		}
	}
	return a.starts[p.ID]
}
