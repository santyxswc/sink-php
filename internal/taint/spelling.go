/*
 * @file spelling.go
 * @brief What the key of an element of the session may be when it is computed: the texts that the program gives it,
 * found by going back through assignments, loops, arrays of options and the calls of the function.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

const (
	// maxSpellings bounds how many texts a key is followed as one of.
	maxSpellings = 256

	// maxTrail bounds how many places are looked at for one key, and
	// maxCalls how many calls deep.
	maxTrail = 20000
	maxCalls = 12
)

// spelling is what a text may be: one of some texts, each of them all of it
// or only its start.
type spelling struct {
	texts   map[string]bool // the ones that are only a start end in startOnly
	unknown bool            // it may be anything else
	grows   bool            // it is put together in a loop: each text is only a start
	round   bool            // the search came back to where it was
}

// anyText is the spelling of what cannot be followed.
var anyText = spelling{unknown: true}

// spelled returns the spelling of one text.
func spelled(text string) spelling { return spelling{texts: map[string]bool{text: true}} }

// add joins another spelling into this one.
func (s *spelling) add(o spelling) {
	s.unknown = s.unknown || o.unknown
	s.grows = s.grows || o.grows
	s.round = s.round || o.round
	if s.unknown {
		return
	}
	for text := range o.texts {
		if s.texts == nil {
			s.texts = map[string]bool{}
		}
		s.texts[text] = true
	}
	if len(s.texts) > maxSpellings {
		s.unknown = true
	}
}

// then returns the spelling of a text with another one after it.
func (s spelling) then(o spelling) spelling {
	out := spelling{grows: s.grows, round: s.round}
	cut := o.unknown || o.grows || o.round || len(o.texts) == 0 || len(s.texts)*len(o.texts) > maxSpellings
	for text := range s.texts {
		switch {
		case strings.HasSuffix(text, startOnly):
			out.add(spelled(text))
		case cut:
			out.add(spelled(text + startOnly))
		default:
			for more := range o.texts {
				out.add(spelled(text + more))
			}
		}
	}
	return out
}

// names returns the texts in order as names of elements, or none when the key
// may be any.
func (s spelling) names() []string {
	if s.unknown || len(s.texts) == 0 {
		return nil
	}
	var out []string
	for text := range s.texts {
		if s.grows && !strings.HasSuffix(text, startOnly) {
			text += startOnly
		}
		if text == startOnly || strings.Contains(text, nested) {
			return nil
		}
		out = append(out, "["+text)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// anyStep and keyStep are steps from an array to what is asked about: any of
// its elements, and any of its keys. A step that is written out is the key
// after a bracket.
const (
	anyStep = "*"
	keyStep = "k"
)

// frame is a call that the search went into, so that the parameters of the
// function are the arguments of that call and not of every one.
type frame struct {
	in    *ir.Instr
	from  *unit
	above *frame
	depth int
}

// spot is a place that the search is looking at.
type spot struct {
	u    *unit
	cell cellID
	path string
	at   *frame
}

// origins is where the variables of a function get their values.
type origins struct {
	writes map[cellID][]*ir.Instr
	loose  map[cellID]bool // changed in a way that is not followed
	wild   bool            // any variable may be
	named  []*ir.Instr     // the writes by name
	loads  []*ir.Instr     // the files it includes
}

// caller is a call of a function.
type caller struct {
	in   *ir.Instr
	from *unit
}

// speller looks for the texts of keys.
type speller struct {
	eng     *Engine
	origins map[*unit]*origins
	callers map[*unit][]caller
	unseen  func(*unit) bool // whether a function may be called in a way that is not seen
	open    map[spot]bool    // being looked at
	left    int

	globals map[string]bool           // the global variables that functions write
	anyone  bool                      // a function may write any of them
	created map[string]bool           // the classes that the program makes objects of, or names
	wrote   map[*unit]map[string]bool // the variables that a file writes
	with    map[*unit][]*unit         // a file with all that it includes
	named   map[*ir.Instr]*naming     // what the writes by name may write
	props   map[string]*propWrites    // what properties are given, by name; see spellprop.go
}

// findSpellings works out what the computed keys of the session may be, for
// the functions that have one.
func (eng *Engine) findSpellings() {
	var s *speller
	for _, u := range eng.prog.units {
		if u.covered {
			continue
		}
		for _, key := range eng.computedKeys(u.fn) {
			if s == nil {
				s = eng.newSpeller()
			}
			s.left, s.open = maxTrail, map[spot]bool{}
			names := s.value(u, key, nil, nil).names()
			if len(names) == 0 {
				continue
			}
			if u.spelled == nil {
				u.spelled = map[cellID][]string{}
			}
			u.spelled[keyID(key)] = names
		}
	}
}

// computedKeys returns the variables and properties that a function uses as the key of an
// element of the session, when not even the start of it is known.
func (eng *Engine) computedKeys(fn *ir.Function) (keys []ir.Place) {
	look := func(v ir.Value) {
		p, ok := v.(ir.Place)
		if !ok || p.Root != ir.RootVar || !eng.stores[p.Name] {
			return
		}
		for _, acc := range p.Path {
			key, ok := acc.Key.(ir.Place)
			if ok && acc.Kind == ir.AccIndex && acc.Name == "" && (len(key.Path) == 0 || ownProperty(key) != "") &&
				!slices.ContainsFunc(keys, func(k ir.Place) bool { return keyID(k) == keyID(key) }) {
				keys = append(keys, key)
			}
		}
	}
	for _, blk := range fn.Blocks {
		look(blk.Term.Value)
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			for _, v := range in.Args {
				look(v)
			}
			if in.Dst != nil {
				look(*in.Dst)
			}
		}
	}
	return keys
}

// newSpeller indexes the calls of the program.
func (eng *Engine) newSpeller() *speller {
	s := &speller{eng: eng, origins: map[*unit]*origins{}, callers: map[*unit][]caller{}, globals: map[string]bool{}, named: map[*ir.Instr]*naming{},
		wrote: map[*unit]map[string]bool{}, with: map[*unit][]*unit{}}
	s.findCreated()
	for _, u := range eng.prog.units {
		s.findGlobals(u)
		if u.covered || s.idle(u) {
			continue // it never runs, or not as it is
		}
		for _, blk := range u.fn.Blocks {
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				if in.Op != ir.OpCall {
					continue
				}
				for _, t := range u.callees[in] {
					s.callers[t] = append(s.callers[t], caller{in, u})
				}
			}
		}
	}
	s.unseen = eng.unseenCalls()
	return s
}

// findCreated collects the classes that the program names other than to
// declare them.
func (s *speller) findCreated() {
	s.created = map[string]bool{}
	note := func(name string) {
		name, _, _ = strings.Cut(normName(name), "::")
		s.created[name[strings.LastIndexByte(name, '\\')+1:]] = true
	}
	texts := func(values []ir.Value) {
		for _, v := range values {
			if c, ok := v.(ir.Const); ok && (c.Kind == ir.ConstString || c.Kind == ir.ConstName) {
				note(c.Text)
			}
		}
	}
	for _, u := range s.eng.prog.units {
		for _, blk := range u.source.Blocks {
			texts([]ir.Value{blk.Term.Value})
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				texts(in.Args)
				texts(in.Keys)
				if in.Op == ir.OpCall && normName(in.Call.Class) != normName(u.source.Class) {
					note(in.Call.Class)
				}
			}
		}
	}
}

// idle reports whether a function is a method of a class that the program
// never names, nor any class below it: code that is there for others.
func (s *speller) idle(u *unit) bool {
	if u.fn.Kind != ir.FuncMethod || u.fn.Static {
		return false
	}
	named := func(class string) bool { return s.created[class[strings.LastIndexByte(class, '\\')+1:]] }
	class := normName(u.fn.Class)
	return !named(class) && !slices.ContainsFunc(s.eng.prog.heirs[class], named)
}

// findGlobals collects the global variables that a function writes, and not
// only declares or reads.
func (s *speller) findGlobals(u *unit) {
	if u.fn.Kind == ir.FuncMain || s.anyone {
		return
	}
	declared := map[string]bool{}
	for _, blk := range u.fn.Blocks {
		for i := range blk.Instrs {
			if in := &blk.Instrs[i]; in.Op == ir.OpGlobal && in.Dst != nil {
				declared[in.Dst.Name] = true
			}
		}
	}
	written := func(v ir.Value) {
		p, ok := v.(ir.Place)
		if !ok || p.Root != ir.RootVar {
			return
		}
		if p.Name != "GLOBALS" {
			if declared[p.Name] {
				s.globals[p.Name] = true
			}
			return
		}
		if len(p.Path) > 0 {
			if name, exact := fieldName(p.Path[0]); exact {
				s.globals[strings.TrimPrefix(name, "[")] = true
				return
			}
		}
		s.anyone = true
	}
	for _, blk := range u.fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			switch in.Op {
			case ir.OpGlobal:
				continue
			case ir.OpAssignRef, ir.OpClosure, ir.OpOpaque:
				for _, v := range in.Args {
					written(v)
				}
			case ir.OpIter:
				if in.Name == "value-ref" {
					written(in.Args[0])
				}
			case ir.OpVarWrite:
				for name := range declared {
					s.globals[name] = true
				}
			case ir.OpCall:
				for j, v := range in.Args {
					if s.eng.prog.refs.takes(in, j) && !s.passesOn(u, in) {
						written(v)
					}
				}
			}
			if in.Dst != nil {
				written(*in.Dst)
			}
		}
	}
}

// value returns what an operand of a function may be, or what is at the end of
// some steps into it.
func (s *speller) value(u *unit, v ir.Value, steps []string, at *frame) spelling {
	switch v := v.(type) {
	case ir.Const:
		return constSpelling(v, steps)
	case ir.Place:
		if name := ownProperty(v); name != "" && len(steps) == 0 {
			return s.property(normName(u.fn.Class), name)
		}
		for i := len(v.Path) - 1; i >= 0; i-- {
			step, ok := stepOf(v.Path[i])
			if !ok {
				return anyText
			}
			steps = append([]string{step}, steps...)
		}
		return s.cell(u, v, steps, at)
	}
	return anyText
}

// constSpelling is value for a constant.
func constSpelling(c ir.Const, steps []string) spelling {
	switch {
	case c.Kind == ir.ConstName:
		return anyText // it may be an array too
	case len(steps) > 0 || c.Kind == ir.ConstNull:
		return spelling{} // it has no elements, and no text
	case c.Kind == ir.ConstString || c.Kind == ir.ConstInt:
		return spelled(c.Text)
	}
	return anyText
}

// stepOf returns the step that an accessor takes.
func stepOf(acc ir.Accessor) (string, bool) {
	switch acc.Kind {
	case ir.AccAppend:
		return anyStep, true
	case ir.AccIndex:
		if name, exact := fieldName(acc); exact {
			return name, true
		}
		return anyStep, true
	}
	return "", false
}

// meets reports whether two steps may lead to the same element.
func meets(a, b string) bool { return a == b || a == anyStep || b == anyStep }

// cell is value for a variable.
func (s *speller) cell(u *unit, p ir.Place, steps []string, at *frame) spelling {
	id := idOf(p)
	if p.Root == ir.RootClass || p.Root == ir.RootVar && (p.Name == "this" || p.Name == "GLOBALS" || s.eng.stores[p.Name] || s.eng.sourceVars[p.Name] != nil) {
		return anyText
	}
	here := spot{u, id, strings.Join(steps, nested), at}
	if s.open[here] {
		return spelling{round: true}
	}
	if s.left--; s.left < 0 {
		return anyText
	}
	s.open[here] = true
	defer delete(s.open, here)

	from := s.from(u)
	if from.loose[id] || p.Root == ir.RootVar && (from.wild || s.namedHere(u, p.Name, from) || s.shared(u, p.Name, from)) {
		return anyText
	}
	var out spelling
	given := false
	if p.Root == ir.RootVar {
		if i := slices.IndexFunc(u.fn.Params, func(q ir.Param) bool { return q.Name == p.Name }); i >= 0 {
			out.add(s.param(u, i, steps, at))
			given = true
		} else if len(from.writes[id]) == 0 || slices.ContainsFunc(u.fn.Captures, func(c ir.Capture) bool { return c.Name == p.Name }) {
			return anyText // it comes from somewhere else
		}
	}
	for _, in := range from.writes[id] {
		if out.unknown {
			return anyText
		}
		rest, kept := steps, true
		for _, acc := range in.Dst.Path {
			step, ok := stepOf(acc)
			switch {
			case !ok:
				return anyText
			case len(rest) == 0: // it makes an array of it
				kept = false
			case rest[0] == keyStep:
				out.add(s.key(u, acc, at))
				kept = false
			case !meets(step, rest[0]):
				kept = false
			}
			if !kept {
				break
			}
			rest = rest[1:]
		}
		if kept {
			given = true
			out.add(s.result(u, in, rest, at))
		}
	}
	if !given && len(steps) == 0 {
		return anyText
	}
	return out
}

// key returns what the key of an accessor may be.
func (s *speller) key(u *unit, acc ir.Accessor, at *frame) spelling {
	if acc.Kind != ir.AccIndex || acc.Key == nil {
		return anyText // a number
	}
	return s.value(u, acc.Key, nil, at)
}

// shared reports whether the variable of a script may be written by other
// code: a function that declares it global, or a file that is included.
func (s *speller) shared(u *unit, name string, from *origins) bool {
	if u.fn.Kind == ir.FuncMain && (s.anyone || s.globals[name]) {
		return true
	}
	return slices.ContainsFunc(from.loads, func(in *ir.Instr) bool {
		return slices.ContainsFunc(u.callees[in], func(t *unit) bool { return s.assigns(u, t, name) })
	})
}

// assigns reports whether a file that a script includes, or one that it
// includes in turn, may write a variable. What the script writes itself is seen
// already. A write by name counts for the names it may have, as in
// foreach ($defaults as $name => $v) { $$name = $v; }.
func (s *speller) assigns(u, t *unit, name string) bool {
	for _, at := range s.included(t) {
		if at == u {
			continue
		}
		if s.wrote[at] == nil {
			s.wrote[at] = map[string]bool{}
			s.eng.prog.noteAssigned(at.fn, s.wrote[at])
		}
		if s.wrote[at][name] || s.from(at).wild || s.namedHere(at, name, s.from(at)) {
			return true
		}
	}
	return false
}

// included returns a file with all that it includes, in a fixed order.
func (s *speller) included(t *unit) []*unit {
	if s.with[t] == nil {
		s.with[t] = sortedUnits(withIncludes(t))
	}
	return s.with[t]
}

// naming is what a write by name may write.
type naming struct {
	names []string // as names of elements; none when it may be any
	done  bool
	asked []string // the variables asked about while it was looked for
}

// mayName reports whether a write by name may write a variable. A file that
// includes itself through others asks about the write while its names are
// looked for: it is taken not to write that variable, and if it turns out that
// it may, it may write any.
func (s *speller) mayName(u *unit, in *ir.Instr, name string) bool {
	if in.Name == "extract" {
		return true
	}
	if found := namesOf(in); found != nil {
		return slices.ContainsFunc(found, func(p ir.Place) bool { return p.Name == name })
	}
	n := s.named[in]
	if n == nil {
		n = &naming{}
		s.named[in] = n
		open := s.open
		s.open = map[spot]bool{}
		names := s.value(u, in.Args[0], nil, nil).names()
		s.open = open
		if !slices.ContainsFunc(n.asked, func(v string) bool { return isNamed(names, v) }) {
			n.names = names
		}
		n.done = true
	}
	if !n.done {
		n.asked = append(n.asked, name)
		return false
	}
	return len(n.names) == 0 || isNamed(n.names, name)
}

// namedHere reports whether the function writes a variable by its name.
func (s *speller) namedHere(u *unit, name string, from *origins) bool {
	return slices.ContainsFunc(from.named, func(in *ir.Instr) bool { return s.mayName(u, in, name) })
}

// isNamed reports whether a variable is one of some names.
func isNamed(names []string, name string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return n == "["+name || startsAlike(n, "["+name) })
}

// from returns where the variables of a function get their values.
func (s *speller) from(u *unit) *origins {
	if o := s.origins[u]; o != nil {
		return o
	}
	o := &origins{writes: map[cellID][]*ir.Instr{}, loose: map[cellID]bool{}}
	s.origins[u] = o
	loose := func(v ir.Value) {
		if p, ok := v.(ir.Place); ok {
			o.loose[idOf(p)] = true
		}
	}
	for _, p := range u.fn.Params {
		if p.ByRef || p.Variadic {
			loose(ir.Var(p.Name))
		}
	}
	for _, blk := range u.fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			switch in.Op {
			case ir.OpAssignRef, ir.OpGlobal, ir.OpStatic, ir.OpOpaque:
				for _, v := range in.Args {
					loose(v)
				}
				if in.Dst != nil {
					loose(*in.Dst)
				}
				continue
			case ir.OpClosure:
				for _, v := range in.Args {
					loose(v)
				}
			case ir.OpIter:
				if in.Name == "value-ref" {
					loose(in.Args[0])
					loose(*in.Dst)
				}
			case ir.OpVarWrite:
				o.named = append(o.named, in)
			case ir.OpInclude:
				o.loads = append(o.loads, in)
			case ir.OpConstruct:
				o.wild = o.wild || in.Name == "eval"
			case ir.OpCall:
				for j, v := range in.Args {
					if s.eng.prog.refs.takes(in, j) && !s.passesOn(u, in) {
						loose(v)
					}
				}
			}
			if in.Dst != nil {
				id := idOf(*in.Dst)
				o.writes[id] = append(o.writes[id], in)
			}
		}
	}
	return o
}

// param returns what a parameter may be: what the call that the search came
// from gives it, or what any call does.
func (s *speller) param(u *unit, i int, steps []string, at *frame) spelling {
	if at != nil {
		return s.argument(u, i, caller{at.in, at.from}, steps, at.above)
	}
	if u.fn.Kind != ir.FuncNamed && u.fn.Kind != ir.FuncMethod || s.unseen(u) || len(s.callers[u]) == 0 {
		return anyText
	}
	var out spelling
	for _, c := range s.callers[u] {
		if out.add(s.argument(u, i, c, steps, nil)); out.unknown {
			break
		}
	}
	return out
}

// argument returns what one call gives to a parameter.
func (s *speller) argument(u *unit, i int, c caller, steps []string, at *frame) spelling {
	var out spelling
	given := false
	for j, v := range c.in.Args {
		params := bind(u.fn, c.in.Call, j)
		if !slices.Contains(params, i) {
			continue
		}
		if len(params) > 1 || spread(c.in.Call, j) {
			return anyText
		}
		given = true
		out.add(s.value(c.from, v, steps, at))
	}
	if given {
		return out
	}
	if d := u.fn.Params[i].Default; d != nil {
		return constSpelling(*d, steps)
	}
	if u.fn.Params[i].Optional && len(steps) > 0 {
		return spelling{} // an array that is written as the default
	}
	return anyText
}

// passesOn reports whether a call runs code that is not in the program and is
// given a value to change, as the filters of a system of plugins:
// $value = $plugin($value). What the plugin adds is not known, and what is
// asked about is this program: the value counts as the one it was given.
func (s *speller) passesOn(u *unit, in *ir.Instr) bool {
	return in.Call.Kind == ir.CallDynamic && len(in.Args) > 0 && len(u.callees[in]) == 0
}

// mergers are the functions of PHP that return the elements of the arrays
// they are given.
var mergers = map[string]bool{"array_merge": true, "array_replace": true, "array_filter": true, "array_reverse": true}

// listers are the functions of PHP that return a list of texts.
var listers = map[string]bool{"explode": true, "preg_split": true, "str_split": true, "array_keys": true, "file": true}

// settings are the values that PHP has for the settings that name an element
// of the session. PHP writes the progress of an upload under the first one.
var settings = map[string]string{
	"session.upload_progress.prefix": "upload_progress_",
	"session.upload_progress.name":   "PHP_SESSION_UPLOAD_PROGRESS",
}

// result returns what an instruction gives.
func (s *speller) result(u *unit, in *ir.Instr, steps []string, at *frame) spelling {
	switch in.Op {
	case ir.OpAssign:
		return s.value(u, in.Args[0], steps, at)
	case ir.OpConcat:
		if len(steps) > 0 {
			return spelling{}
		}
		out := spelled("")
		for i, v := range in.Args {
			part := s.value(u, v, nil, at)
			if i == 0 && (part.unknown || len(part.texts) == 0 && !part.round) {
				return anyText
			}
			if i == 0 {
				out = part
				out.grows = out.grows || part.round // $key .= "x"
				continue
			}
			out = out.then(part)
		}
		return out
	case ir.OpCast:
		if in.Name == "string" || in.Name == "array" && len(steps) > 0 {
			return s.value(u, in.Args[0], steps, at)
		}
	case ir.OpArray:
		return s.literal(u, in, steps, at)
	case ir.OpIter:
		switch in.Name {
		case "value":
			return s.value(u, in.Args[0], append([]string{anyStep}, steps...), at)
		case "key":
			if len(steps) == 0 {
				return s.value(u, in.Args[0], []string{keyStep}, at)
			}
			return spelling{}
		}
	case ir.OpBinary:
		if in.Name == "+" && len(steps) > 0 {
			return s.all(u, in.Args, steps, at)
		}
	case ir.OpCall:
		return s.call(u, in, steps, at)
	}
	return anyText
}

// all joins what several operands may be.
func (s *speller) all(u *unit, values []ir.Value, steps []string, at *frame) spelling {
	var out spelling
	for _, v := range values {
		out.add(s.value(u, v, steps, at))
	}
	return out
}

// literal is result for an array that is written out.
func (s *speller) literal(u *unit, in *ir.Instr, steps []string, at *frame) spelling {
	var out spelling
	if len(steps) == 0 {
		return out // an array is not a text
	}
	for i, v := range in.Args {
		var key ir.Value
		if i < len(in.Keys) {
			key = in.Keys[i]
		}
		switch {
		case key == ir.SpreadKey:
			out.add(s.value(u, v, steps, at))
		case steps[0] == keyStep && key == nil:
			return anyText // a number
		case steps[0] == keyStep:
			out.add(s.value(u, key, nil, at))
		default:
			step := anyStep
			if key != nil {
				step, _ = stepOf(ir.Accessor{Kind: ir.AccIndex, Key: key})
			} else if strings.Trim(steps[0], "[0123456789") != "" && steps[0] != anyStep {
				continue // it has a number
			}
			if meets(step, steps[0]) {
				out.add(s.value(u, v, steps[1:], at))
			}
		}
	}
	return out
}

// call is result for a call.
func (s *speller) call(u *unit, in *ir.Instr, steps []string, at *frame) spelling {
	targets := u.callees[in]
	if len(targets) == 0 {
		switch {
		case s.passesOn(u, in):
			return s.all(u, in.Args, steps, at)
		case s.eng.prog.builtin(in.Call) && mergers[normName(in.Call.Name)] && len(steps) > 0:
			return s.all(u, in.Args, steps, at)
		case s.eng.prog.builtin(in.Call) && listers[normName(in.Call.Name)] && len(steps) > 1:
			return spelling{} // the texts have no elements
		case s.eng.prog.builtin(in.Call) && normName(in.Call.Name) == "ini_get" && len(steps) == 0:
			name, _ := constString(in.Args, 0)
			if text, ok := settings[name]; ok {
				return spelled(text)
			}
		}
		return anyText
	}
	depth := 1
	if at != nil {
		depth = at.depth + 1
	}
	if depth > maxCalls || u.guesses[in] {
		return anyText
	}
	var out spelling
	inside := &frame{in: in, from: u, above: at, depth: depth}
	for _, t := range targets {
		if t.fn.Generator || t.fn.Kind != ir.FuncNamed && t.fn.Kind != ir.FuncMethod {
			return anyText
		}
		for i, reached := range reachable(t.fn, t.deadEnds) {
			term := t.fn.Blocks[i].Term
			if !reached || term.Kind != ir.TermReturn || term.Value == nil {
				continue
			}
			if out.add(s.value(t, term.Value, steps, inside)); out.unknown {
				return anyText
			}
		}
	}
	return out
}
