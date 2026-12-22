/*
 * @file variant.go
 * @brief Functions seen through the constants they are called with: a parameter that picks a branch, such as
 * $raw = false, picks the same one in the summary that the call uses.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strconv"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// maxVariants bounds how many sets of constants a function is analyzed for
// on its own. Calls with further ones use the summary for any argument.
const maxVariants = 16

// switchesOf returns the parameters of a function whose value decides a
// branch, and that keep the value they are called with. A parameter with a
// literal default that the function passes on counts too, as it may decide a
// branch of the callee: passed tells these by name.
func switchesOf(fn *ir.Function) (switches []int, passed map[string]bool) {
	if len(fn.Params) == 0 || fn.Kind == ir.FuncMain {
		return nil, nil
	}
	tests := testsOf(fn)
	changed := map[string]bool{}
	used := map[string]bool{}
	passed = map[string]bool{}
	for _, blk := range fn.Blocks {
		if blk.Term.Kind != ir.TermBranch {
			continue
		}
		for _, v := range operands(blk.Term.Cond, tests) {
			if p, ok := v.(ir.Place); ok && p.Root == ir.RootVar && len(p.Path) == 0 {
				used[p.Name] = true
			}
		}
	}
	for _, blk := range fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Op == ir.OpCall {
				if p, ok := in.Call.Callee.(ir.Place); ok && in.Call.Kind == ir.CallDynamic && p.Root == ir.RootVar && len(p.Path) == 0 {
					used[p.Name] = true // the function to call
				}
				for _, v := range in.Args {
					if p, ok := v.(ir.Place); ok && p.Root == ir.RootVar && len(p.Path) == 0 {
						passed[p.Name] = true
					}
				}
			}
			if in.Dst != nil && in.Dst.Root == ir.RootVar {
				changed[in.Dst.Name] = true
			}
			if in.Op == ir.OpAssignRef || in.Op == ir.OpVarWrite || in.Op == ir.OpClosure || in.Op == ir.OpOpaque {
				// The variable may change under another name.
				for _, v := range in.Args {
					if p, ok := v.(ir.Place); ok {
						changed[p.Name] = true
					}
				}
				if in.Op == ir.OpVarWrite {
					return nil, nil
				}
			}
		}
	}
	// A copy of a parameter that is made once, at the start, stands for it.
	for local, param := range copiesOf(fn) {
		used[param] = used[param] || used[local]
		passed[param] = passed[param] || passed[local]
	}
	for i, p := range fn.Params {
		if (used[p.Name] || passed[p.Name] && p.Default != nil) && !changed[p.Name] && !p.ByRef && !p.Variadic {
			switches = append(switches, i)
		}
	}
	return switches, passed
}

// copiesOf returns the variables that hold the value of a parameter, by name:
// the ones that the first block assigns it to and that nothing else writes.
func copiesOf(fn *ir.Function) map[string]string {
	if len(fn.Params) == 0 || len(fn.Blocks) == 0 {
		return nil
	}
	params := map[string]bool{}
	for _, p := range fn.Params {
		params[p.Name] = !p.ByRef && !p.Variadic
	}
	var copies map[string]string
	writes := map[string]int{}
	note := func(v ir.Value) {
		if p, ok := v.(ir.Place); ok && p.Root == ir.RootVar {
			writes[p.Name]++
		}
	}
	for b, blk := range fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Dst != nil {
				note(*in.Dst)
			}
			switch in.Op {
			case ir.OpAssign:
				from, ok := in.Args[0].(ir.Place)
				if b == 0 && ok && from.Root == ir.RootVar && len(from.Path) == 0 && params[from.Name] &&
					in.Dst != nil && in.Dst.Root == ir.RootVar && len(in.Dst.Path) == 0 {
					if copies == nil {
						copies = map[string]string{}
					}
					copies[in.Dst.Name] = from.Name
				}
			case ir.OpAssignRef, ir.OpClosure, ir.OpOpaque:
				for _, v := range in.Args {
					note(v)
				}
			case ir.OpVarWrite:
				return nil
			}
		}
	}
	for local, param := range copies {
		if writes[local] != 1 || writes[param] != 0 {
			delete(copies, local)
		}
	}
	return copies
}

// testsOf returns the comparisons and negations of a function by the
// temporary that holds the result, when only one instruction writes it.
func testsOf(fn *ir.Function) map[int]*ir.Instr {
	tests := map[int]*ir.Instr{}
	for _, blk := range fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Dst == nil || in.Dst.Root != ir.RootTemp || len(in.Dst.Path) != 0 {
				continue
			}
			if _, again := tests[in.Dst.ID]; again || in.Op != ir.OpBinary && in.Op != ir.OpUnary {
				tests[in.Dst.ID] = nil
				continue
			}
			tests[in.Dst.ID] = in
		}
	}
	return tests
}

// operands returns the values a condition looks at: itself, or the ones the
// comparison it holds the result of compares.
func operands(cond ir.Value, tests map[int]*ir.Instr) []ir.Value {
	if p, ok := cond.(ir.Place); ok && p.Root == ir.RootTemp && len(p.Path) == 0 {
		if in := tests[p.ID]; in != nil {
			return in.Args
		}
	}
	return []ir.Value{cond}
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

// decide returns the way a condition goes when some variables hold known
// constants, and whether it is settled.
func decide(cond ir.Value, consts map[string]ir.Const, tests map[int]*ir.Instr) (value, known bool) {
	constant := func(v ir.Value) (ir.Const, bool) {
		switch v := v.(type) {
		case ir.Const:
			return v, true
		case ir.Place:
			if v.Root == ir.RootVar && len(v.Path) == 0 {
				c, ok := consts[v.Name]
				return c, ok
			}
		}
		return ir.Const{}, false
	}
	if p, ok := cond.(ir.Place); ok && p.Root == ir.RootTemp && len(p.Path) == 0 {
		in := tests[p.ID]
		if in == nil {
			return false, false
		}
		if in.Op == ir.OpUnary && in.Name == "!" && len(in.Args) == 1 {
			if c, ok := constant(in.Args[0]); ok {
				value, known = truth(c)
				return !value, known
			}
			return false, false
		}
		if in.Op != ir.OpBinary || len(in.Args) != 2 {
			return false, false
		}
		a, okA := constant(in.Args[0])
		b, okB := constant(in.Args[1])
		if !okA || !okB {
			return false, false
		}
		switch in.Name {
		case "==", "===":
			return equal(a, b, in.Name == "===")
		case "!=", "<>", "!==":
			value, known = equal(a, b, in.Name == "!==")
			return !value, known
		}
		return false, false
	}
	if c, ok := constant(cond); ok {
		return truth(c)
	}
	return false, false
}

// settled returns the function with the branches that the constants decide
// turned into jumps. Blocks are copied, their instructions are shared.
func settled(fn *ir.Function, consts map[string]ir.Const) *ir.Function {
	tests := testsOf(fn)
	out := *fn
	out.Blocks = make([]*ir.Block, len(fn.Blocks))
	for i, blk := range fn.Blocks {
		blk = withNames(blk, consts)
		out.Blocks[i] = blk
		if blk.Term.Kind != ir.TermBranch || len(blk.Term.Succs) != 2 {
			continue
		}
		if value, known := decide(blk.Term.Cond, consts, tests); known {
			taken := *blk
			next := blk.Term.Succs[1]
			if value {
				next = blk.Term.Succs[0]
			}
			taken.Term = ir.Terminator{Kind: ir.TermJump, Succs: []int{next}, Span: blk.Term.Span}
			out.Blocks[i] = &taken
		}
	}
	return &out
}

// withNames returns a block with the calls through a variable that holds the
// name of a function, as $fn = 'intval', made calls to that function.
func withNames(blk *ir.Block, consts map[string]ir.Const) *ir.Block {
	out := blk
	for i := range blk.Instrs {
		in := &blk.Instrs[i]
		if in.Op != ir.OpCall || in.Call.Kind != ir.CallDynamic {
			continue
		}
		p, ok := in.Call.Callee.(ir.Place)
		if !ok || p.Root != ir.RootVar || len(p.Path) > 0 {
			continue
		}
		c, ok := consts[p.Name]
		if !ok || c.Kind != ir.ConstString || c.Text == "" || strings.Contains(c.Text, "::") {
			continue
		}
		if out == blk {
			clone := *blk
			clone.Instrs = slices.Clone(blk.Instrs)
			out = &clone
		}
		call := *in.Call
		call.Kind, call.Name, call.Callee = ir.CallFunction, strings.TrimPrefix(c.Text, `\`), nil
		out.Instrs[i].Call = &call
	}
	return out
}

// constantOf returns the constant a value is in this function: a literal, or
// a parameter that the variant being analyzed fixes.
func (a *analysis) constantOf(v ir.Value) (ir.Const, bool) {
	switch v := v.(type) {
	case ir.Const:
		return v, v.Kind != ir.ConstName && v.Kind != ir.ConstFloat
	case ir.Place:
		if v.Root == ir.RootVar && len(v.Path) == 0 {
			c, ok := a.u.consts[v.Name]
			return c, ok
		}
	}
	return ir.Const{}, false
}

// request is a set of constants a call gives to a function.
type request struct {
	key    string // tells it from other sets
	consts map[string]ir.Const
	handed bool // the function passes one of them to another call
}

// constants returns the constants a call gives to the parameters of a
// function that decide a branch; the key is empty when there are none.
func (a *analysis) constants(t *unit, in *ir.Instr) request {
	t.study.Do(func() { t.switches, t.passed = switchesOf(t.fn) })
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
	r := request{consts: map[string]ir.Const{}}
	var key strings.Builder
	for _, i := range t.switches {
		p := t.fn.Params[i]
		var c ir.Const
		known := false
		if v, ok := given[i]; ok {
			c, known = a.constantOf(v)
		} else if p.Default != nil {
			c, known = *p.Default, true
		}
		if !known {
			key.WriteString("?\x00")
			continue
		}
		r.consts[p.Name] = c
		r.handed = r.handed || t.passed[p.Name]
		key.WriteString(strconv.Itoa(int(c.Kind)) + c.Text + "\x00")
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
	if len(t.variants) >= maxVariants {
		return t
	}
	for local, param := range copiesOf(t.source) {
		if c, ok := r.consts[param]; ok {
			r.consts[local] = c
		}
	}
	fn := settled(t.source, r.consts)
	v := t
	if r.handed || !slices.Equal(fn.Blocks, t.source.Blocks) {
		v = &unit{id: len(eng.prog.units), file: t.file, index: t.index, fn: withLoops(splitReturns(fn)), source: fn, sum: &summary{}, base: t, consts: r.consts}
		eng.prog.units = append(eng.prog.units, v)
	}
	if t.variants == nil {
		t.variants = map[string]*unit{}
	}
	t.variants[r.key] = v
	return v
}
