/*
 * @file constant.go
 * @brief Constant propagation: what is known of the value of each variable without running the program, and the
 * function rewritten with it. Branches that are decided become jumps, and $$name, $fn() and settype() become the
 * plain variable, call or conversion they stand for.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/dataflow"
	"github.com/santyxswc/sink-php/internal/ir"
)

// detail is how much is known of a value.
type detail uint8

const (
	exactly  detail = iota // the constant
	among                  // one of some texts, joined by separator in the constant, in order
	starting               // text that starts with the constant and finishes with end, which may be empty
	listed                 // an array whose elements are among some texts, written the same way
	typed                  // only the type
	hollow                 // an array without elements
)

// separator joins the texts of a value that is one of several.
const separator = "\x00"

// maxAmong bounds how many texts a value is followed as one of.
const maxAmong = 32

// known is what is known of a value. A value nothing is known of has no
// entry in the state.
type known struct {
	detail detail
	c      ir.Const // exactly, among, starting, listed
	kind   string   // typed: as gettype() names it
	end    string   // starting: what the text finishes with
}

// knownConst returns what a literal says.
func knownConst(c ir.Const) (known, bool) {
	if c.Kind == ir.ConstName && c.Alias != "" {
		return known{c: ir.Const{Kind: ir.ConstInt, Text: c.Alias, Alias: c.Text}}, true
	}
	return known{c: c}, c.Kind != ir.ConstName && c.Kind != ir.ConstFloat
}

// typeName returns the type of a value, as gettype() names it.
func (k known) typeName() string {
	switch k.detail {
	case typed:
		return k.kind
	case listed, hollow:
		return "array"
	case starting, among:
		return "string"
	}
	switch k.c.Kind {
	case ir.ConstInt:
		return "integer"
	case ir.ConstBool:
		return "boolean"
	case ir.ConstNull:
		return "NULL"
	}
	return "string"
}

// onlyType returns what is known without the value.
func (k known) onlyType() known {
	if k.detail == hollow {
		return k // nothing more general is worth telling apart
	}
	if kind := k.typeName(); kind != "string" {
		return known{detail: typed, kind: kind}
	}
	return known{detail: starting, c: ir.Str("")}
}

// text returns a value as part of a string, and whether that is all of it.
func (k known) text() (text string, all bool) {
	switch {
	case k.detail == starting:
		return k.c.Text, false
	case k.detail == among:
		return commonStart(strings.Split(k.c.Text, separator)), false
	case k.detail != exactly:
		return "", false
	}
	switch k.c.Kind {
	case ir.ConstString:
		return k.c.Text, true
	case ir.ConstNull:
		return "", true
	case ir.ConstBool:
		if strings.EqualFold(k.c.Text, "true") {
			return "1", true
		}
		return "", true
	case ir.ConstInt:
		if k.c.Text == "0" || k.c.Text[0] != '0' && strings.Trim(k.c.Text, "0123456789") == "" {
			return k.c.Text, true
		}
	}
	return "", false
}

// truth returns whether a value counts as true, and whether that is known.
func (k known) truth() (value, sure bool) {
	switch k.detail {
	case exactly:
		return truth(k.c)
	case hollow:
		return false, true
	}
	return false, k.typeName() == "NULL"
}

// ending returns what the text of a value finishes with, as far as it is known.
func (k known) ending() string {
	switch k.detail {
	case starting:
		return k.end
	case among:
		return commonEnd(k.texts())
	}
	text, _ := k.text()
	return text
}

// meet returns what two values have in common.
func meet(a, b known) (known, bool) {
	if a == b {
		return a, true
	}
	kind := a.typeName()
	if kind != b.typeName() {
		return known{}, false
	}
	if kind != "string" {
		return known{detail: typed, kind: kind}, true
	}
	if a.detail != starting && b.detail != starting {
		return oneOf(append(a.texts(), b.texts()...)), true
	}
	x, _ := a.text()
	y, _ := b.text()
	return known{detail: starting, c: ir.Str(commonStart([]string{x, y})), end: commonEnd([]string{a.ending(), b.ending()})}, true
}

// texts returns the texts a string may be; its detail is exactly or among.
func (k known) texts() []string {
	if k.detail == exactly {
		return []string{k.c.Text}
	}
	return strings.Split(k.c.Text, separator)
}

// oneOf returns what is known of a string that is one of some texts.
func oneOf(texts []string) known {
	slices.Sort(texts)
	texts = slices.Compact(texts)
	if len(texts) == 1 {
		return known{c: ir.Str(texts[0])}
	}
	joined := strings.Join(texts, separator)
	if len(texts) > maxAmong || len(joined) > maxKnownText || strings.Count(joined, separator) != len(texts)-1 {
		return known{detail: starting, c: ir.Str(commonStart(texts)), end: commonEnd(texts)}
	}
	return known{detail: among, c: ir.Str(joined)}
}

// commonStart returns the longest text that some texts start with.
func commonStart(texts []string) string {
	start := texts[0]
	for _, t := range texts[1:] {
		n := 0
		for n < len(start) && n < len(t) && start[n] == t[n] {
			n++
		}
		start = start[:n]
	}
	return start
}

// commonEnd returns the longest text that some texts finish with.
func commonEnd(texts []string) string {
	end := texts[0]
	for _, t := range texts[1:] {
		n := 0
		for n < len(end) && n < len(t) && end[len(end)-1-n] == t[len(t)-1-n] {
			n++
		}
		end = end[len(end)-n:]
	}
	return end
}

// cellID names a variable, a temporary or a merge local.
type cellID struct {
	root ir.RootKind
	id   int
	name string
}

// idOf returns the variable a place is in.
func idOf(p ir.Place) cellID { return cellID{p.Root, p.ID, p.Name} }

// folding is the constant propagation of one function. It implements
// dataflow.Analysis.
type folding struct {
	shortLived [][]cellID // the temporaries and merge locals that end with each block
	prog       *program
	fn         *ir.Function
	entry      map[cellID]known

	// unstable are the variables that may change under another name: they
	// are bound by reference, global or static.
	unstable map[cellID]bool

	// lost are, for each block that handles exceptions, the variables that
	// the code it guards writes: any of the writes may be the last one.
	lost map[int]map[cellID]bool
}

// maxFolds bounds how many times a function is analyzed again after something
// was written into it: a branch that is decided may settle other values.
const maxFolds = 4

// fold returns a function with what is known of its values written into it,
// given what is known of its parameters. The function itself is not changed;
// what it returns is the same function when there is nothing to write.
func (p *program) fold(fn *ir.Function, params map[string]known) *ir.Function {
	if len(params) == 0 && !worthFolding(fn) {
		return fn
	}
	f := &folding{prog: p, fn: fn, entry: map[cellID]known{}}
	f.survey()
	for name, k := range params {
		if id := (cellID{root: ir.RootVar, name: name}); !f.unstable[id] {
			f.entry[id] = k
		}
	}
	for range maxFolds {
		in, reached, err := dataflow.Solve[map[cellID]known](f.fn, f)
		if err != nil {
			return fn
		}
		blocks := slices.Clone(f.fn.Blocks)
		for i, blk := range f.fn.Blocks {
			if !reached[i] {
				continue
			}
			blocks[i] = f.rewrite(blk, in[i])
		}
		same := slices.Equal(blocks, f.fn.Blocks)
		out := *f.fn
		out.Blocks = blocks
		was := f.fn
		f.fn = &out
		if !f.thread(in, reached) && same {
			f.fn = was
			break
		}
	}
	return f.fn
}

// thread sends a block that sets the variable a branch depends on straight to
// where that branch goes, and reports whether there was one: after $again = false; at the end of a loop such as
// while ($again) { ... } comes what is after the loop, not another round.
func (f *folding) thread(in []map[cellID]known, reached []bool) bool {
	ways := map[int]int{}
	for i, blk := range f.fn.Blocks {
		if !reached[i] || blk.Term.Kind != ir.TermJump {
			continue
		}
		branch := f.fn.Blocks[blk.Term.Succs[0]]
		if len(branch.Instrs) > 0 || branch.Term.Kind != ir.TermBranch {
			continue
		}
		st := f.start(blk, in[i])
		for j := range blk.Instrs {
			f.step(st, &blk.Instrs[j])
		}
		if k, ok := value(st, branch.Term.Cond); ok && k.detail == exactly {
			if yes, sure := truth(k.c); sure && yes {
				ways[i] = branch.Term.Succs[0]
			} else if sure {
				ways[i] = branch.Term.Succs[1]
			}
		}
	}
	if len(ways) == 0 {
		return false
	}
	// The edges are other ones, and what is known of them is computed again.
	for i, blk := range f.fn.Blocks {
		own := *blk
		own.Term.Succs = slices.Clone(blk.Term.Succs)
		own.Handlers = slices.Clone(blk.Handlers)
		if to, ok := ways[i]; ok {
			own.Term.Succs[0] = to
		}
		f.fn.Blocks[i] = &own
	}
	f.fn.Finish()
	f.survey()
	return true
}

// worthFolding reports whether a function may have anything to write in: a
// variable that is given a constant or an array, a regular expression put
// together from pieces, or something done by name.
// Most functions have not, and are spared the analysis.
func worthFolding(fn *ir.Function) bool {
	arrays := map[int]bool{}
	for _, blk := range fn.Blocks {
		for i := range blk.Instrs {
			if in := &blk.Instrs[i]; in.Dst != nil && keptUnder(*in.Dst) || slices.ContainsFunc(in.Args, keptUnder) {
				return true
			}
			switch in := &blk.Instrs[i]; in.Op {
			case ir.OpVarRead, ir.OpVarWrite:
				return true
			case ir.OpArray:
				if in.Dst != nil {
					arrays[in.Dst.ID] = true
				}
			case ir.OpAssign:
				if in.Dst == nil || in.Dst.Root != ir.RootVar || len(in.Dst.Path) > 0 {
					continue
				}
				switch v := in.Args[0].(type) {
				case ir.Const:
					return true
				case ir.Place:
					if v.Root == ir.RootMerge || v.IsTemp() && arrays[v.ID] {
						return true
					}
				}
			case ir.OpConcat:
				if startsPattern(in) {
					return true
				}
			case ir.OpCall:
				if calledFunction(in) == "settype" {
					return true
				}
			}
		}
	}
	return false
}

// keptUnder reports whether a value is an element of the session under a key
// that is computed: what it starts with tells it apart from others.
func keptUnder(v ir.Value) bool {
	p, ok := v.(ir.Place)
	return ok && p.Root == ir.RootVar && p.Name == "_SESSION" && slices.ContainsFunc(p.Path, func(acc ir.Accessor) bool {
		_, computed := acc.Key.(ir.Place)
		return computed
	})
}

// survey finds the variables that cannot be followed.
func (f *folding) survey() {
	f.unstable = map[cellID]bool{{root: ir.RootVar, name: "this"}: true, {root: ir.RootVar, name: "GLOBALS"}: true}
	f.lost = map[int]map[cellID]bool{}
	f.shortLived = shortLived(f.fn, manyBlocks)
	unstable := func(v ir.Value) {
		if p, ok := v.(ir.Place); ok {
			f.unstable[idOf(p)] = true
		}
	}
	for _, p := range f.fn.Params {
		if p.ByRef {
			unstable(ir.Var(p.Name))
		}
	}
	for _, c := range f.fn.Captures {
		if c.ByRef {
			unstable(ir.Var(c.Name))
		}
	}
	for _, blk := range f.fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			switch in.Op {
			case ir.OpAssignRef, ir.OpClosure, ir.OpOpaque, ir.OpGlobal, ir.OpStatic:
				for _, v := range in.Args {
					unstable(v)
				}
				if in.Dst != nil && in.Op != ir.OpClosure {
					unstable(*in.Dst)
				}
			case ir.OpIter:
				if in.Name == "value-ref" && in.Dst != nil {
					unstable(*in.Dst)
				}
			}
			for _, h := range blk.Handlers {
				if f.lost[h] == nil {
					f.lost[h] = map[cellID]bool{}
				}
				if in.Dst != nil {
					f.lost[h][idOf(*in.Dst)] = true
				}
			}
		}
	}
}

// Entry implements dataflow.Analysis.
func (f *folding) Entry() map[cellID]known { return f.entry }

// Join implements dataflow.Analysis: only what both paths know stays.
func (f *folding) Join(cur, in map[cellID]known) (map[cellID]known, bool) {
	var out map[cellID]known
	for id, a := range cur {
		m, ok := known{}, false
		if b, has := in[id]; has {
			m, ok = meet(a, b)
		}
		if ok && m == a {
			continue
		}
		if out == nil {
			out = make(map[cellID]known, len(cur))
			for k, v := range cur {
				out[k] = v
			}
		}
		if ok {
			out[id] = m
		} else {
			delete(out, id)
		}
	}
	if out == nil {
		return cur, false
	}
	return out, true
}

// Transfer implements dataflow.Analysis.
func (f *folding) Transfer(blk *ir.Block, in map[cellID]known) map[cellID]known {
	st := f.start(blk, in)
	for i := range blk.Instrs {
		f.step(st, &blk.Instrs[i])
	}
	for _, id := range f.shortLived[blk.ID] {
		delete(st, id)
	}
	return st
}

// start returns the state a block starts from, which is its own.
func (f *folding) start(blk *ir.Block, in map[cellID]known) map[cellID]known {
	st := make(map[cellID]known, len(in)+len(blk.Instrs))
	lost := f.lost[blk.ID]
	for id, k := range in {
		if !lost[id] {
			st[id] = k
		}
	}
	return st
}

// value returns what is known of an operand.
func value(st map[cellID]known, v ir.Value) (known, bool) {
	switch v := v.(type) {
	case ir.Const:
		return knownConst(v)
	case ir.Place:
		if len(v.Path) == 0 {
			k, ok := st[idOf(v)]
			return k, ok
		}
		if root, ok := st[idOf(v)]; ok && (root.detail == hollow || root.typeName() == "NULL") && !slices.ContainsFunc(v.Path, func(acc ir.Accessor) bool { return acc.Kind != ir.AccIndex }) {
			return known{c: ir.Const{Kind: ir.ConstNull}}, true
		}
	}
	return known{}, false
}

// step applies one instruction to a state.
func (f *folding) step(st map[cellID]known, in *ir.Instr) {
	k, ok := f.result(st, in)
	switch in.Op {
	case ir.OpCall:
		for j, v := range in.Args {
			if p, isPlace := v.(ir.Place); isPlace && f.prog.refs.takes(in, j) {
				delete(st, idOf(p))
			}
		}
		if f.fn.Kind == ir.FuncMain && (!f.prog.builtin(in.Call) || !keepsGlobals[normName(in.Call.Name)]) {
			// The function may write the global variables.
			for id := range st {
				if id.root == ir.RootVar && (f.prog.anyGlobal || f.prog.globals[id.name]) {
					delete(st, id)
				}
			}
		}
	case ir.OpInclude, ir.OpVarWrite:
		// The variables that may be written: those whose name is so.
		pattern := ""
		if in.Op == ir.OpVarWrite && in.Name != "extract" {
			if name, has := value(st, in.Args[0]); has && name.typeName() == "string" {
				start, _ := name.text()
				pattern = patternFor(start, name.ending())
			}
		}
		for id := range st {
			if id.root == ir.RootVar && matches(pattern, id.name) {
				delete(st, id)
			}
		}
	case ir.OpConstruct:
		if in.Name == "unset" || in.Name == "eval" {
			for id := range st {
				if id.root == ir.RootVar && (in.Name == "eval" || slices.ContainsFunc(in.Args, func(v ir.Value) bool { return isVar(v, id.name) })) {
					delete(st, id)
				}
			}
		}
	}
	if in.Dst == nil {
		return
	}
	id := idOf(*in.Dst)
	if len(in.Dst.Path) > 0 || !ok || f.unstable[id] {
		delete(st, id)
		return
	}
	st[id] = k
}

// result returns what is known of what an instruction computes.
func (f *folding) result(st map[cellID]known, in *ir.Instr) (known, bool) {
	arg := func(i int) (known, bool) {
		if i >= len(in.Args) {
			return known{}, false
		}
		return value(st, in.Args[i])
	}
	boolean := func(v bool) (known, bool) {
		if v {
			return known{c: ir.Const{Kind: ir.ConstBool, Text: "true"}}, true
		}
		return known{c: ir.Const{Kind: ir.ConstBool, Text: "false"}}, true
	}
	switch in.Op {
	case ir.OpAssign:
		return arg(0)
	case ir.OpArray:
		return f.list(st, in), true
	case ir.OpIter:
		if k, ok := arg(0); ok && in.Name == "value" && k.detail == listed {
			return oneOf(strings.Split(k.c.Text, separator)), true
		}
	case ir.OpConcat:
		out := known{c: ir.Str("")}
		for i := range in.Args {
			k, _ := arg(i)
			if _, isPlace := in.Args[i].(ir.Place); isPlace {
				if _, has := arg(i); !has {
					out.detail = starting
					break
				}
			} else if c := in.Args[i].(ir.Const); c.Kind == ir.ConstName || c.Kind == ir.ConstFloat {
				out.detail = starting
				break
			}
			text, all := k.text()
			out.c.Text += text
			if !all || len(out.c.Text) > maxKnownText {
				out.detail = starting
				break
			}
		}
		for i := len(in.Args) - 1; i >= 0 && out.detail == starting; i-- {
			k, has := arg(i)
			_, all := k.text()
			if end := k.ending(); has && len(end)+len(out.end) <= maxKnownText {
				out.end = end + out.end
			}
			if !has || !all {
				break
			}
		}
		return out, true
	case ir.OpCast:
		switch in.Name {
		case "int", "integer":
			return known{detail: typed, kind: "integer"}, true
		case "bool", "boolean":
			return known{detail: typed, kind: "boolean"}, true
		case "array":
			return known{detail: typed, kind: "array"}, true
		case "string":
			k, _ := arg(0)
			text, all := k.text()
			if _, has := arg(0); has && all {
				return known{c: ir.Str(text)}, true
			}
			return known{detail: starting, c: ir.Str("")}, true
		}
	case ir.OpUnary:
		if k, ok := arg(0); ok && in.Name == "!" {
			if v, sure := k.truth(); sure {
				return boolean(!v)
			}
		}
	case ir.OpConstruct:
		switch in.Name {
		case "isset": // true when all are, and false as soon as one is not
			all := true
			for i := range in.Args {
				switch k, ok := arg(i); {
				case !ok:
					all = false
				case k.typeName() == "NULL":
					return boolean(false)
				}
			}
			if all {
				return boolean(true)
			}
		case "empty":
			if k, ok := arg(0); ok {
				if v, sure := k.truth(); sure {
					return boolean(!v)
				}
			}
		}
	case ir.OpBinary:
		a, okA := arg(0)
		b, okB := arg(1)
		if !okA || !okB {
			break
		}
		strict := len(in.Name) == 3
		var same, sure bool
		switch {
		case a.detail == exactly && b.detail == exactly:
			same, sure = equal(a.c, b.c, strict)
		case strict && a.typeName() == "string" && b.typeName() == "string" && a.detail != starting && b.detail != starting:
			// Different for certain when they have no text in common.
			sure = !slices.ContainsFunc(a.texts(), func(t string) bool { return slices.Contains(b.texts(), t) })
		case strict && a.typeName() != b.typeName():
			sure = true
		}
		if !sure {
			break
		}
		switch in.Name {
		case "==", "===":
			return boolean(same)
		case "!=", "<>", "!==":
			return boolean(!same)
		}
	case ir.OpCall:
		if format, ok := constString(in.Args, 0); ok && calledFunction(in) == "sprintf" && f.prog.builtin(in.Call) {
			start, _, more := strings.Cut(format, "%")
			if more {
				return known{detail: starting, c: ir.Str(start)}, true
			}
			break
		}
		if !f.prog.builtin(in.Call) || len(in.Args) != 1 || in.Call.ArgInfo != nil && in.Call.ArgInfo[0].Spread {
			break
		}
		k, ok := arg(0)
		if !ok {
			break
		}
		name := normName(in.Call.Name)
		if name == "gettype" {
			return known{c: ir.Str(k.typeName())}, true
		}
		if want := typeTests[name]; want != "" {
			return boolean(k.typeName() == want)
		}
		if text, all := k.text(); all && k.typeName() == "string" {
			switch name {
			case "strtolower":
				return known{c: ir.Str(strings.ToLower(text))}, true
			case "strtoupper":
				return known{c: ir.Str(strings.ToUpper(text))}, true
			}
		}
	}
	return known{}, false
}

// list returns what is known of an array literal.
func (f *folding) list(st map[cellID]known, in *ir.Instr) known {
	array := known{detail: typed, kind: "array"}
	var texts []string
	for i, v := range in.Args {
		k, ok := value(st, v)
		if !ok || k.detail > among || k.typeName() != "string" || i < len(in.Keys) && in.Keys[i] == ir.SpreadKey {
			return array
		}
		texts = append(texts, k.texts()...)
	}
	if len(texts) == 0 {
		return known{detail: hollow}
	}
	k := oneOf(texts)
	if k.detail > among {
		return array
	}
	return known{detail: listed, c: k.c}
}

// maxKnownText bounds the text that is followed through concatenations.
const maxKnownText = 1024

// typeTests are the functions of PHP that test for a type.
var typeTests = map[string]string{
	"is_array": "array", "is_string": "string", "is_int": "integer", "is_integer": "integer", "is_long": "integer",
	"is_bool": "boolean", "is_null": "NULL",
}

// conversions are the casts that settype() stands for, by the name of the
// type.
var conversions = map[string]string{
	"int": "int", "integer": "int", "float": "float", "double": "float", "bool": "bool", "boolean": "bool",
	"string": "string", "array": "array",
}

// rewrite returns a block with what is known on entry to it written in: the
// block itself when nothing is.
func (f *folding) rewrite(blk *ir.Block, in map[cellID]known) *ir.Block {
	st := f.start(blk, in)
	out := blk
	for i := range blk.Instrs {
		old := &blk.Instrs[i]
		if next, changed := f.instruction(st, old); changed {
			if out == blk {
				clone := *blk
				clone.Instrs = slices.Clone(blk.Instrs)
				out = &clone
			}
			out.Instrs[i] = next
		}
		f.step(st, old)
	}
	term := blk.Term
	switch term.Kind {
	case ir.TermBranch:
		if k, ok := value(st, term.Cond); ok && len(term.Succs) == 2 {
			if v, sure := k.truth(); sure {
				next := term.Succs[1]
				if v {
					next = term.Succs[0]
				}
				term = ir.Terminator{Kind: ir.TermJump, Succs: []int{next}, Span: term.Span}
			}
		}
	case ir.TermReturn:
		if v, changed := operand(st, term.Value); changed {
			term.Value = v
		}
	}
	if term.Kind != blk.Term.Kind || term.Value != nil && !sameValue(term.Value, blk.Term.Value) {
		if out == blk {
			clone := *blk
			out = &clone
		}
		out.Term = term
	}
	return out
}

// sameValue reports whether an operand was left as it was.
func sameValue(a, b ir.Value) bool {
	_, constA := a.(ir.Const)
	_, constB := b.(ir.Const)
	if constA != constB {
		return false
	}
	if constA {
		return true
	}
	x, y := a.(ir.Place), b.(ir.Place)
	return len(x.Path) == 0 || &x.Path[0] == &y.Path[0]
}

// operand returns an operand with what is known written in: a constant for a
// variable, and constant keys in its path.
func operand(st map[cellID]known, v ir.Value) (ir.Value, bool) {
	p, ok := v.(ir.Place)
	if !ok {
		return v, false
	}
	if k, has := value(st, p); has {
		if k.detail == exactly && k.c.Kind == ir.ConstInt && k.c.Alias != "" {
			return ir.Const{Kind: ir.ConstName, Text: k.c.Alias, Alias: k.c.Text}, true // as it was written
		}
		if k.detail == exactly {
			return k.c, true
		}
		return v, false
	}
	q, changed := constantKeys(st, p)
	return q, changed
}

// constantKeys returns a place with the known keys of its path written in.
func constantKeys(st map[cellID]known, p ir.Place) (ir.Place, bool) {
	changed := false
	for i, acc := range p.Path {
		key, ok := acc.Key.(ir.Place)
		if !ok {
			continue
		}
		k, has := value(st, key)
		if !has {
			continue
		}
		text, all := k.text()
		start := !all && text != "" && acc.Kind == ir.AccIndex && acc.Name != text
		if !start && (!all || k.detail != exactly) {
			continue
		}
		if !changed {
			p.Path = slices.Clone(p.Path)
			changed = true
		}
		switch {
		case start: // the key stays, and what it starts with is noted
			p.Path[i].Name = text
			continue
		case acc.Kind == ir.AccIndex:
			p.Path[i].Name = ""
			p.Path[i].Key = ir.Const{Kind: ir.ConstString, Text: text}
		default:
			p.Path[i].Key, p.Path[i].Name = nil, text
		}
	}
	return p, changed
}

// instruction returns an instruction with what is known written in, and
// whether it is another one.
func (f *folding) instruction(st map[cellID]known, in *ir.Instr) (ir.Instr, bool) {
	out, changed := *in, false
	replace := func(values []ir.Value, skip func(int) bool) []ir.Value {
		var own []ir.Value
		for i, v := range values {
			if skip != nil && skip(i) {
				if p, ok := v.(ir.Place); ok {
					if q, other := constantKeys(st, p); other {
						if own == nil {
							own = slices.Clone(values)
						}
						own[i] = q
					}
				}
				continue
			}
			if next, other := operand(st, v); other {
				if own == nil {
					own = slices.Clone(values)
				}
				own[i] = next
			}
		}
		if own == nil {
			return values
		}
		changed = true
		return own
	}
	all := func(int) bool { return true }
	switch in.Op {
	case ir.OpAssign, ir.OpConcat, ir.OpBinary, ir.OpUnary, ir.OpCast, ir.OpInclude, ir.OpYield:
		out.Args = replace(in.Args, nil)
	case ir.OpArray:
		out.Args, out.Keys = replace(in.Args, nil), replace(in.Keys, nil)
	case ir.OpConstruct:
		if in.Name == "isset" || in.Name == "empty" || in.Name == "unset" {
			out.Args = replace(in.Args, all)
		} else {
			out.Args = replace(in.Args, nil)
		}
	case ir.OpAssignRef, ir.OpIter:
		out.Args = replace(in.Args, all)
	case ir.OpVarRead, ir.OpVarWrite:
		return f.named(st, in)
	case ir.OpCall:
		if next, ok := f.settype(st, in); ok {
			return next, true
		}
		out.Args = replace(in.Args, func(j int) bool { return f.prog.refs.takes(in, j) })
		if call := calledByName(st, in.Call); call != in.Call {
			out.Call, changed = call, true
		}
	}
	if in.Dst != nil {
		if q, other := constantKeys(st, *in.Dst); other {
			out.Dst, changed = &q, true
		}
	}
	return out, changed
}

// calledByName returns a call through a variable that holds the name of a
// function, as $fn = 'intval', made a call to that function.
func calledByName(st map[cellID]known, c *ir.Call) *ir.Call {
	if c.Kind != ir.CallDynamic {
		return c
	}
	k, ok := value(st, c.Callee)
	if !ok || k.detail != exactly || k.c.Kind != ir.ConstString || k.c.Text == "" || strings.Contains(k.c.Text, "::") {
		return c
	}
	call := *c
	call.Kind, call.Name, call.Callee = ir.CallFunction, strings.TrimPrefix(k.c.Text, `\`), nil
	return &call
}

// settype returns settype($x, 'int') as $x = (int) $x.
func (f *folding) settype(st map[cellID]known, in *ir.Instr) (ir.Instr, bool) {
	if !f.prog.builtin(in.Call) || normName(in.Call.Name) != "settype" || len(in.Args) != 2 {
		return ir.Instr{}, false
	}
	p, ok := in.Args[0].(ir.Place)
	k, has := value(st, in.Args[1])
	if !ok || !has || k.detail != exactly {
		return ir.Instr{}, false
	}
	p, _ = constantKeys(st, p)
	name, _ := k.text()
	name = strings.ToLower(name)
	if cast := conversions[name]; cast != "" {
		return ir.Instr{Op: ir.OpCast, Name: cast, Dst: &p, Args: []ir.Value{p}, Span: in.Span}, true
	}
	// "null", or a type that does not exist, which throws.
	return ir.Instr{Op: ir.OpAssign, Dst: &p, Args: []ir.Value{ir.Null}, Span: in.Span}, true
}

// named returns a read or a write of a variable by name as one of the
// variable, when the name is known. When only its start or its end is, the
// instruction keeps both in Keys.
func (f *folding) named(st map[cellID]known, in *ir.Instr) (ir.Instr, bool) {
	if len(in.Args) == 0 || len(in.Keys) > 0 || in.Name == "extract" || in.Op == ir.OpVarRead && len(in.Args) > 1 {
		return *in, false
	}
	k, ok := value(st, in.Args[0])
	if !ok {
		return *in, false
	}
	name, all := k.text()
	out := *in
	switch {
	case k.detail == among:
		for _, t := range k.texts() {
			out.Keys = append(out.Keys, ir.Str(t))
		}
		out.Name = byNames
		return out, true
	case k.typeName() != "string":
		return *in, false
	case !all && (name != "" || k.ending() != ""):
		out.Keys = []ir.Value{ir.Str(name), ir.Str(k.ending())}
		return out, true
	case !all || name == "" || name == "this":
		return *in, false
	case in.Op == ir.OpVarRead:
		return ir.Instr{Op: ir.OpAssign, Dst: in.Dst, Args: []ir.Value{ir.Var(name)}, Span: in.Span}, true
	}
	dst := ir.Var(name)
	return ir.Instr{Op: ir.OpAssign, Dst: &dst, Args: in.Args[1:], Span: in.Span}, true
}

// byNames is the name of a read or a write of one of the variables in Keys.
const byNames = "names"

// namesOf returns the variables one of which an instruction reads or writes,
// when they are known.
func namesOf(in *ir.Instr) []ir.Place {
	if in.Name != byNames {
		return nil
	}
	out := make([]ir.Place, len(in.Keys))
	for i, k := range in.Keys {
		out[i] = ir.Var(k.(ir.Const).Text)
	}
	return out
}

// patternOf returns the pattern of the names an instruction may read or
// write.
func patternOf(in *ir.Instr) string {
	if len(in.Keys) == 2 && in.Name != byNames {
		start, okStart := in.Keys[0].(ir.Const)
		end, okEnd := in.Keys[1].(ir.Const)
		if okStart && okEnd {
			return patternFor(start.Text, end.Text)
		}
	}
	return ""
}

// patternFor returns the pattern of the names with a start and an end: the
// start, and "*" and the end when it is known. The empty one is for any name.
func patternFor(start, end string) string {
	switch {
	case strings.Contains(start+end, "*"):
		return ""
	case end == "":
		return start
	}
	return start + "*" + end
}

// matches reports whether a name may be one of a pattern.
func matches(pattern, name string) bool {
	start, end, _ := strings.Cut(pattern, "*")
	return strings.HasPrefix(name, start) && strings.HasSuffix(name, end)
}

// related reports whether two patterns may be of the same name.
func related(a, b string) bool {
	startA, endA, _ := strings.Cut(a, "*")
	startB, endB, _ := strings.Cut(b, "*")
	return (strings.HasPrefix(startA, startB) || strings.HasPrefix(startB, startA)) &&
		(strings.HasSuffix(endA, endB) || strings.HasSuffix(endB, endA))
}

// references tells which arguments of a call the callee may change, by the
// name of what is called: one bit for each parameter, and the last one for
// the rest of them.
type references struct {
	funcs, methods map[string]uint64
}

// builtinReferences are the functions of PHP that take a variable by
// reference.
var builtinReferences = map[string]uint64{
	"settype": 1, "preg_match": 1 << 2, "preg_match_all": 1 << 2, "preg_replace": 1 << 4, "preg_replace_callback": 1 << 4,
	"str_replace": 1 << 3, "str_ireplace": 1 << 3, "similar_text": 1 << 2, "parse_str": 1 << 1, "mb_parse_str": 1 << 1,
	"sscanf": everyArgument &^ 3, "exec": 1<<1 | 1<<2, "system": 1 << 1, "passthru": 1 << 1, "is_callable": 1 << 2,
	"sort": 1, "rsort": 1, "usort": 1, "uasort": 1, "uksort": 1, "asort": 1, "arsort": 1, "ksort": 1, "krsort": 1,
	"natsort": 1, "natcasesort": 1, "shuffle": 1, "array_multisort": everyArgument, "array_push": 1, "array_pop": 1,
	"array_shift": 1, "array_unshift": 1, "array_splice": 1, "array_walk": 1, "array_walk_recursive": 1,
	"reset": 1, "end": 1, "next": 1, "prev": 1, "each": 1, "mb_convert_variables": everyArgument &^ 3,
	"mysqli_stmt_bind_param": everyArgument &^ 3, "mysqli_stmt_bind_result": everyArgument &^ 1,
	"openssl_sign": 1 << 1, "openssl_seal": 1<<1 | 1<<2 | 1<<5, "openssl_open": 1 << 1, "openssl_encrypt": 1 << 5,
	"openssl_public_encrypt": 1 << 1, "openssl_private_encrypt": 1 << 1, "openssl_public_decrypt": 1 << 1,
	"openssl_private_decrypt": 1 << 1, "openssl_pkey_export": 1 << 1, "openssl_csr_export": 1 << 1,
	"openssl_x509_export": 1 << 1, "openssl_pkcs12_export": 1 << 1, "openssl_pkcs12_read": 1 << 1,
	"openssl_random_pseudo_bytes": 1 << 1, "fsockopen": 1<<2 | 1<<3, "pfsockopen": 1<<2 | 1<<3,
	"stream_socket_client": 1<<1 | 1<<2, "stream_socket_server": 1<<1 | 1<<2, "stream_socket_accept": 1 << 2,
	"stream_select": 7, "socket_select": 7, "socket_recv": 1 << 1, "socket_recvfrom": 1<<1 | 1<<4 | 1<<5,
	"socket_getpeername": 1<<1 | 1<<2, "socket_getsockname": 1<<1 | 1<<2, "getmxrr": 1<<1 | 1<<2, "dns_get_mx": 1<<1 | 1<<2,
	"dns_get_record": 1<<2 | 1<<3, "getimagesize": 1 << 1, "getimagesizefromstring": 1 << 1, "getopt": 1 << 2,
	"headers_sent": 3, "curl_multi_exec": 1 << 1, "curl_multi_info_read": 1 << 1, "pcntl_wait": 1, "pcntl_waitpid": 1 << 1,
	"proc_open": 1 << 2, "flock": 1 << 2, "ldap_get_option": 1 << 2, "ldap_parse_result": everyArgument &^ 3,
	"xml_parse_into_struct": 1<<2 | 1<<3, "msg_receive": everyArgument &^ 3, "oci_bind_by_name": 1 << 2,
	"apcu_fetch": 1 << 1, "apcu_inc": 1 << 2, "apcu_dec": 1 << 2, "apc_fetch": 1 << 1,
}

// everyArgument stands for all the arguments of a call.
const everyArgument = ^uint64(0)

// lastReference is the bit of the parameters after the first 63.
const lastReference = 63

// binders are methods of the database classes of PHP that take a variable by
// reference.
var binders = map[string]bool{"bind_param": true, "bind_result": true, "bindparam": true, "bindcolumn": true}

// note records the parameters by reference of a function.
func note(refs map[string]uint64, name string, fn *ir.Function) {
	var mask uint64
	for i, p := range fn.Params {
		if !p.ByRef {
			continue
		}
		if p.Variadic {
			mask |= everyArgument << min(i, lastReference)
		} else {
			mask |= 1 << min(i, lastReference)
		}
	}
	if mask != 0 {
		refs[name] |= mask
	}
}

// takes reports whether a call may change the variable given for argument j.
func (r *references) takes(in *ir.Instr, j int) bool {
	c := in.Call
	if c.Partial {
		return false
	}
	var mask uint64
	switch c.Kind {
	case ir.CallFunction:
		mask = r.funcs[normName(c.Name)] | builtinReferences[normName(c.Name)]
		if c.NSName != "" {
			mask |= r.funcs[normName(c.NSName)]
		}
	case ir.CallMethod, ir.CallStatic:
		name := strings.ToLower(c.Name)
		mask = r.methods[name]
		if binders[name] || name == "" {
			mask = everyArgument
		}
	case ir.CallNew:
		mask = r.methods["__construct"]
	default:
		return true
	}
	if mask != 0 && j < len(c.ArgInfo) && (c.ArgInfo[j].Name != "" || c.ArgInfo[j].Spread) {
		return true
	}
	return mask>>min(j, lastReference)&1 != 0
}

// keepsGlobals are functions of PHP that run no code of the program, as one that
// is given a callback does. That the __toString() of an object writes a global
// variable is not considered.
var keepsGlobals = map[string]bool{
	"strtolower": true, "strtoupper": true, "ucfirst": true, "lcfirst": true, "ucwords": true, "trim": true, "ltrim": true,
	"rtrim": true, "chop": true, "nl2br": true, "strlen": true, "strpos": true, "stripos": true, "strrpos": true, "substr": true,
	"str_repeat": true, "str_replace": true, "htmlspecialchars": true, "htmlentities": true, "strip_tags": true,
	"addslashes": true, "stripslashes": true, "urlencode": true, "urldecode": true, "rawurlencode": true, "md5": true,
	"sprintf": true, "number_format": true, "date": true, "time": true, "mktime": true, "strtotime": true, "intval": true,
	"count": true, "sizeof": true, "in_array": true, "array_key_exists": true, "array_keys": true, "array_values": true,
	"array_merge": true, "implode": true, "explode": true, "is_array": true, "is_numeric": true, "is_string": true,
	"is_int": true, "is_null": true, "is_object": true, "defined": true, "define": true, "function_exists": true,
	"preg_match": true, "preg_replace": true, "preg_quote": true, "preg_split": true, "ctype_digit": true,
	"ctype_alnum": true, "ctype_alpha": true, "min": true, "max": true, "round": true, "floor": true, "ceil": true,
	"file_exists": true, "is_file": true, "is_dir": true, "dirname": true, "basename": true, "header": true,
}

// builtin reports whether a call runs a function of PHP that the program
// does not declare again.
func (p *program) builtin(c *ir.Call) bool {
	return c.Kind == ir.CallFunction && !c.Partial && len(p.funcs[normName(c.Name)]) == 0 &&
		(c.NSName == "" || len(p.funcs[normName(c.NSName)]) == 0)
}

// prepare works out what every function is analyzed as: with its constants
// written in, its answers apart and its loops made explicit.
func (p *program) prepare(workers int) {
	p.refs = references{funcs: map[string]uint64{}, methods: map[string]uint64{}}
	p.globals = map[string]bool{}
	for _, u := range p.units {
		switch u.source.Kind {
		case ir.FuncNamed:
			note(p.refs.funcs, normName(u.source.Name), u.source)
		case ir.FuncMethod:
			note(p.refs.methods, methodName(u.source), u.source)
		}
		p.noteGlobals(u.source)
	}
	p.findPatterns()
	p.findNumbers()
	p.findLabels()
	parallel(workers, len(p.units), func(i int) {
		u := p.units[i]
		u.source = withEvents(p.withSuperglobals(p.fold(p.withLabels(p.withNumbers(p.withPatterns(u.source))), nil)))
		u.fn = p.shaped(u.file, u.source)
	})
	p.findNamePatterns(p.units)
}

// shaped returns the function that the analysis runs on, with what PHP does
// on its own made explicit: the calls of callbacks, the elements it adds, the answers of a return,
// what a loop leaves in an array and what is printed into a buffer.
func (p *program) shaped(file *ir.File, fn *ir.Function) *ir.Function {
	return p.withLoops(splitReturns(p.withBuffers(p.withoutIdleCatches(p.withCallbacks(file, p.withAppends(fn))))))
}

// noteGlobals records the global variables that a function may write.
func (p *program) noteGlobals(fn *ir.Function) {
	for _, blk := range fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Op == ir.OpGlobal && in.Dst != nil {
				p.globals[in.Dst.Name] = true
			}
			places := in.Args
			if in.Dst != nil {
				places = append([]ir.Value{*in.Dst}, in.Args...)
			}
			for _, v := range places {
				at, ok := v.(ir.Place)
				if !ok || at.Root != ir.RootVar || at.Name != "GLOBALS" {
					continue
				}
				if name, exact := fieldPath(at.Path); exact || strings.HasPrefix(name, "[") && !strings.HasPrefix(name, anyElement) {
					name, _, _ = strings.Cut(strings.TrimPrefix(name, "["), nested)
					p.globals[name] = true
				} else {
					p.anyGlobal = true
				}
			}
		}
	}
}

// findNamePatterns collects the patterns of the names that some units write
// variables by.
func (p *program) findNamePatterns(units []*unit) {
	for _, u := range units {
		for _, blk := range u.fn.Blocks {
			for i := range blk.Instrs {
				if in := &blk.Instrs[i]; in.Op == ir.OpVarWrite {
					if pattern := patternOf(in); pattern != "" && !slices.Contains(p.namePatterns, pattern) {
						p.namePatterns = append(p.namePatterns, pattern)
						slices.Sort(p.namePatterns)
					}
				}
			}
		}
	}
}
