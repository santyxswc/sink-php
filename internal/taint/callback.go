/*
 * @file callback.go
 * @brief Functions of PHP that are given another function to call: array_map, usort, call_user_func and the like
 * become the calls that they make, so that the rest of the analysis sees them as any other call.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// callbacks is the pass over one function.
type callbacks struct {
	prog  *program
	file  *ir.File
	fn    *ir.Function
	temps map[int]*ir.Instr    // what makes each temporary
	vars  map[string]*ir.Instr // what assigns each variable that is assigned once
	out   []ir.Instr
}

// takesCallback tells which argument of a function of PHP is the callback.
var takesCallback = map[string]int{
	"array_map": 0, "array_filter": 1, "array_walk": 1, "array_walk_recursive": 1, "array_reduce": 1,
	"usort": 1, "uasort": 1, "uksort": 1, "array_any": 1, "array_all": 1, "array_find": 1, "array_find_key": 1,
	"call_user_func": 0, "call_user_func_array": 0, "forward_static_call": 0, "forward_static_call_array": 0,
	"register_shutdown_function": 0, "preg_replace_callback": 1,
}

// withCallbacks returns the function with the calls that PHP makes on its
// behalf written out. The function given is not modified.
func (p *program) withCallbacks(file *ir.File, fn *ir.Function) *ir.Function {
	some := slices.ContainsFunc(fn.Blocks, func(blk *ir.Block) bool {
		return slices.ContainsFunc(blk.Instrs, func(in ir.Instr) bool { return p.callbackOf(&in) != nil })
	})
	if !some {
		return fn
	}
	clone := *fn
	clone.Blocks = slices.Clone(fn.Blocks)
	c := &callbacks{prog: p, file: file, fn: &clone}
	c.findDefinitions(fn)
	for i, blk := range fn.Blocks {
		c.out = make([]ir.Instr, 0, len(blk.Instrs))
		for j := range blk.Instrs {
			in := &blk.Instrs[j]
			if v := p.callbackOf(in); v == nil || !c.expand(in, v) {
				c.out = append(c.out, *in)
			}
		}
		if len(c.out) != len(blk.Instrs) || !slices.EqualFunc(c.out, blk.Instrs, func(a, b ir.Instr) bool { return a.Call == b.Call }) {
			changed := *blk
			changed.Instrs = c.out
			clone.Blocks[i] = &changed
		}
	}
	return &clone
}

// callbackOf returns the value that a call takes as the function to run, or
// nil when it takes none.
func (p *program) callbackOf(in *ir.Instr) ir.Value {
	if in.Op != ir.OpCall || in.Call.Partial {
		return nil
	}
	if in.Call.Kind == ir.CallDynamic {
		return in.Call.Callee
	}
	j, ok := takesCallback[normName(in.Call.Name)]
	if !ok || !p.builtin(in.Call) || j >= len(in.Args) {
		return nil
	}
	for i := range in.Args {
		if i < len(in.Call.ArgInfo) && (in.Call.ArgInfo[i].Name != "" || in.Call.ArgInfo[i].Spread && (i <= j || !passesOn(in.Call))) {
			return nil
		}
	}
	return in.Args[j]
}

// passesOn reports whether a function calls its callback with the arguments
// that follow it.
func passesOn(c *ir.Call) bool {
	switch normName(c.Name) {
	case "call_user_func", "forward_static_call", "register_shutdown_function":
		return true
	}
	return false
}

// findDefinitions finds what makes the temporaries and the variables that
// may hold a callback.
func (c *callbacks) findDefinitions(fn *ir.Function) {
	c.temps, c.vars = map[int]*ir.Instr{}, map[string]*ir.Instr{}
	for _, p := range fn.Params {
		c.vars[p.Name] = nil
	}
	for _, p := range fn.Captures {
		c.vars[p.Name] = nil
	}
	for _, blk := range fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Dst == nil {
				continue
			}
			switch in.Dst.Root {
			case ir.RootTemp:
				if len(in.Dst.Path) == 0 {
					c.temps[in.Dst.ID] = in
				}
			case ir.RootVar:
				if _, seen := c.vars[in.Dst.Name]; seen || in.Op != ir.OpAssign || len(in.Dst.Path) > 0 {
					c.vars[in.Dst.Name] = nil
					continue
				}
				c.vars[in.Dst.Name] = in
			}
		}
	}
}

// resolve returns the call that a callback stands for, without arguments, or
// nil when the code does not say which it is.
func (c *callbacks) resolve(v ir.Value) *ir.Call {
	if name, ok := v.(ir.Const); ok {
		if name.Kind != ir.ConstString || name.Text == "" {
			return nil
		}
		if class, method, static := strings.Cut(name.Text, "::"); static {
			return c.staticCall(class, method)
		}
		return &ir.Call{Kind: ir.CallFunction, Name: strings.TrimPrefix(name.Text, `\`)}
	}
	p, ok := v.(ir.Place)
	if !ok || len(p.Path) > 0 {
		return nil
	}
	var def *ir.Instr
	switch p.Root {
	case ir.RootTemp:
		def = c.temps[p.ID]
	case ir.RootVar:
		if def = c.vars[p.Name]; def != nil {
			t, isPlace := def.Args[0].(ir.Place)
			if !isPlace || !t.IsTemp() {
				return nil
			}
			p, def = t, c.temps[t.ID]
		}
	}
	if def == nil {
		return nil
	}
	switch {
	case def.Op == ir.OpClosure:
		return &ir.Call{Kind: ir.CallDynamic, Callee: p}
	case def.Op == ir.OpCall && def.Call.Partial:
		call := *def.Call
		call.Partial, call.ArgInfo = false, nil
		return &call
	case def.Op == ir.OpArray && len(def.Args) == 2 && !slices.ContainsFunc(def.Keys, func(k ir.Value) bool { return k != nil }):
		method, isConst := def.Args[1].(ir.Const)
		if !isConst || method.Kind != ir.ConstString || strings.Contains(method.Text, "::") {
			return nil
		}
		switch on := def.Args[0].(type) {
		case ir.Const:
			if on.Kind == ir.ConstString {
				return c.staticCall(on.Text, method.Text)
			}
		case ir.Place:
			return &ir.Call{Kind: ir.CallMethod, Name: method.Text, Receiver: on}
		}
	}
	return nil
}

// staticCall returns the call of a method of a class given by name. A name in
// a text is a full one, whatever the file imports. When the program has no
// class with it, but only one that differs in the namespace, the name is taken
// for an alias of that one.
func (c *callbacks) staticCall(class, method string) *ir.Call {
	switch strings.ToLower(class) {
	case "", "self", "static", "parent":
		return nil // it depends on where PHP makes the call
	}
	if full := c.prog.short[normName(class)]; full != "" && !c.prog.hasClass(normName(class)) {
		class = full
	}
	return &ir.Call{Kind: ir.CallStatic, Class: strings.TrimPrefix(class, `\`), Name: method}
}

// temp returns a new temporary.
func (c *callbacks) temp() ir.Place {
	c.fn.NumTemps++
	return ir.Temp(c.fn.NumTemps - 1)
}

// emit adds an instruction and returns the temporary with its result.
func (c *callbacks) emit(in ir.Instr) ir.Place {
	t := c.temp()
	in.Dst = &t
	c.out = append(c.out, in)
	return t
}

// assign adds an assignment.
func (c *callbacks) assign(dst *ir.Place, v ir.Value, span ir.Span) {
	if dst != nil {
		c.out = append(c.out, ir.Instr{Op: ir.OpAssign, Dst: dst, Args: []ir.Value{v}, Span: span})
	}
}

// expand adds the calls that an instruction makes, and the instruction
// itself when it does more than that. It reports false when the callback is
// not known, and then adds nothing.
func (c *callbacks) expand(in *ir.Instr, v ir.Value) bool {
	call := c.resolve(v)
	if call == nil || in.Call.Kind == ir.CallDynamic && call.Kind == ir.CallDynamic {
		return false
	}
	span := in.Span
	run := func(args ...ir.Value) ir.Place {
		made := *call
		return c.emit(ir.Instr{Op: ir.OpCall, Args: args, Call: &made, Span: span})
	}
	iter := func(what string, array ir.Value) ir.Value {
		if _, ok := array.(ir.Place); !ok {
			return ir.Null
		}
		return c.emit(ir.Instr{Op: ir.OpIter, Name: what, Args: []ir.Value{array}, Span: span})
	}
	// direct makes the call in place of the instruction.
	direct := func(args []ir.Value, info []ir.ArgInfo) bool {
		made := *call
		made.ArgInfo = info
		c.out = append(c.out, ir.Instr{Op: ir.OpCall, Dst: in.Dst, Args: args, Call: &made, Span: span})
		return true
	}
	if in.Call.Kind == ir.CallDynamic {
		return direct(in.Args, in.Call.ArgInfo)
	}

	switch name := normName(in.Call.Name); name {
	case "call_user_func", "forward_static_call", "register_shutdown_function":
		var info []ir.ArgInfo
		if len(in.Call.ArgInfo) > 1 {
			info = in.Call.ArgInfo[1:]
		}
		return direct(in.Args[1:], info)

	case "call_user_func_array", "forward_static_call_array":
		if len(in.Args) != 2 {
			return false
		}
		if p, ok := in.Args[1].(ir.Place); ok && p.IsTemp() {
			list := c.temps[p.ID]
			if list != nil && list.Op == ir.OpArray && !slices.ContainsFunc(list.Keys, func(k ir.Value) bool { return k != nil }) {
				return direct(list.Args, nil)
			}
		}
		return direct(in.Args[1:], []ir.ArgInfo{{Spread: true}})

	case "array_map":
		if len(in.Args) < 2 {
			return false
		}
		list := c.emit(ir.Instr{Op: ir.OpArray, Span: span})
		at := ir.Accessor{Kind: ir.AccAppend}
		if len(in.Args) == 2 { // the keys stay
			at = ir.Accessor{Kind: ir.AccIndex, Key: iter("key", in.Args[1])}
		}
		var args []ir.Value
		for _, array := range in.Args[1:] {
			args = append(args, iter("value", array))
		}
		result := run(args...)
		element := list.With(at)
		c.assign(&element, result, span)
		c.assign(in.Dst, list, span)
		return true

	case "array_walk", "array_walk_recursive":
		array, ok := in.Args[0].(ir.Place)
		if !ok {
			return false
		}
		key, value := iter("key", array), iter("value", array)
		run(append([]ir.Value{value, key}, in.Args[2:]...)...)
		if made := &c.out[len(c.out)-1]; c.changes(made) {
			list := c.emit(ir.Instr{Op: ir.OpArray, Span: span})
			element := list.With(ir.Accessor{Kind: ir.AccIndex, Key: key})
			c.assign(&element, value, span)
			c.assign(&array, list, span)
		}
		c.assign(in.Dst, ir.Const{Kind: ir.ConstBool, Text: "true"}, span)
		return true

	case "array_reduce":
		var carry ir.Value = ir.Null
		if len(in.Args) > 2 {
			carry = in.Args[2]
		}
		value := iter("value", in.Args[0])
		result := run(run(carry, value), value) // the second time with what the first one gave
		c.assign(in.Dst, result, span)
		return true

	case "preg_replace_callback":
		if len(in.Args) < 3 {
			return false
		}
		matches := c.emit(ir.Instr{Op: ir.OpArray, Args: []ir.Value{in.Args[2]}, Keys: []ir.Value{nil}, Span: span})
		result := run(matches)
		if in.Dst != nil { // the text around the matches stays
			c.out = append(c.out, ir.Instr{Op: ir.OpConcat, Dst: in.Dst, Args: []ir.Value{in.Args[2], result}, Span: span})
		}
		return true

	default: // the ones that sort, look for or leave out elements
		value := iter("value", in.Args[0])
		args, byKey := []ir.Value{value}, false
		switch name {
		case "usort", "uasort":
			args = append(args, value)
		case "uksort":
			key := iter("key", in.Args[0])
			args = []ir.Value{key, key}
		case "array_filter":
			if len(in.Args) > 2 {
				mode, _ := in.Args[2].(ir.Const)
				switch key := iter("key", in.Args[0]); strings.TrimPrefix(mode.Text, `\`) {
				case "ARRAY_FILTER_USE_KEY", "2":
					args, byKey = []ir.Value{key}, true
				default:
					args = append(args, key)
				}
			}
		default:
			args = append(args, iter("key", in.Args[0]))
		}
		answer := run(args...)
		original := *in
		if name == "array_filter" && !byKey {
			original.Keys = []ir.Value{answer} // what the elements left passed
		}
		c.out = append(c.out, original)
		return true
	}
}

// changes reports whether a call takes its first argument by reference.
func (c *callbacks) changes(in *ir.Instr) bool {
	if in.Call.Kind != ir.CallDynamic {
		return c.prog.refs.takes(in, 0)
	}
	p, ok := in.Call.Callee.(ir.Place)
	if !ok || c.temps[p.ID] == nil {
		return false
	}
	index := c.temps[p.ID].Func
	if index < 0 || index >= len(c.file.Functions) {
		return false
	}
	params := c.file.Functions[index].Params
	return len(params) > 0 && params[0].ByRef
}

// filtered returns the kinds that the callback of an array_filter() rules out
// for the elements that it lets through.
func (a *analysis) filtered(in *ir.Instr) Kinds {
	if len(in.Keys) != 1 {
		return 0
	}
	answer, ok := in.Keys[0].(ir.Place)
	if !ok {
		return 0
	}
	if a.filters == nil {
		a.filters = map[int]*ir.Instr{}
		for _, blk := range a.fn.Blocks {
			for i := range blk.Instrs {
				if made := &blk.Instrs[i]; made.Op == ir.OpCall && made.Dst != nil && made.Dst.IsTemp() {
					a.filters[made.Dst.ID] = made
				}
			}
		}
	}
	check := a.filters[answer.ID]
	if check == nil {
		return 0
	}
	if targets := a.certain(check); len(targets) > 0 {
		return a.all &^ answersFor(targets, check.Call, 0).yes
	}
	if check.Call.Kind != ir.CallFunction && check.Call.Kind != ir.CallStatic {
		return 0
	}
	var out Kinds
	k, _ := a.callee(check.Call)
	for _, g := range a.eng.guards[k] {
		if g.Arg != 0 || g.Pattern >= 0 || len(g.Trusted) > 0 || !g.When.holds(check.Args) ||
			check.Call.Kind == ir.CallStatic && !a.eng.prog.isSubtype(normName(check.Call.Class), g.Matcher.Class) {
			continue
		}
		out |= g.Removes
	}
	return out
}
