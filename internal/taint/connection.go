/*
 * @file connection.go
 * @brief Functions that escape a text with the connection to the database, and return it as it is when there is no
 * connection. No query runs then, so that branch is left out.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// maxEscapeDepth bounds how many wrappers are followed to see that a method
// escapes with the connection.
const maxEscapeDepth = 3

// connect leaves out the branches of the program that return a text without
// escaping it because there is no connection:
//
//	if (!$this->db) { return $text; }
//	return $this->db->real_escape_string($text);
func (eng *Engine) connect() {
	parallel(eng.workers, len(eng.prog.units), func(i int) {
		u := eng.prog.units[i]
		if fn := eng.connected(u); fn != u.source {
			u.source, u.fn = fn, eng.prog.shaped(u.file, fn)
		}
	})
}

// connected returns the function of a unit without such branches: the same
// one, which is not modified, when it has none.
func (eng *Engine) connected(u *unit) *ir.Function {
	fn := u.source
	if len(fn.Params) == 0 || len(fn.Blocks) < 3 {
		return fn
	}
	made := map[int]*ir.Instr{}
	var escapes []escape
	raw := map[int]string{} // the blocks that return a parameter as it is
	for _, blk := range fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Dst == nil {
				continue
			}
			if in.Dst.Root == ir.RootVar && slices.ContainsFunc(fn.Params, func(p ir.Param) bool { return p.Name == in.Dst.Name }) {
				return fn
			}
			if in.Dst.IsTemp() {
				made[in.Dst.ID] = in
			}
		}
		p, ok := blk.Term.Value.(ir.Place)
		switch {
		case blk.Term.Kind != ir.TermReturn || !ok:
		case p.Root == ir.RootVar && len(p.Path) == 0 && len(blk.Instrs) == 0:
			raw[blk.ID] = p.Name
		case p.IsTemp() && len(blk.Instrs) > 0:
			if in := &blk.Instrs[len(blk.Instrs)-1]; in.Op == ir.OpCall && in.Dst != nil && in.Dst.IsTemp() && in.Dst.ID == p.ID {
				if e, ok := eng.escapeWith(in, []*unit{u}); ok {
					escapes = append(escapes, e)
				}
			}
		}
	}
	if len(raw) == 0 || len(escapes) == 0 {
		return fn
	}
	leave := map[int]int{} // where the branches go that have one way left
	for _, blk := range fn.Blocks {
		if blk.Term.Kind != ir.TermBranch {
			continue
		}
		object, whenTrue := absence(made, blk.Term.Cond)
		if object == "" {
			continue
		}
		gone, stays := blk.Term.Succs[0], blk.Term.Succs[1]
		if !whenTrue {
			gone, stays = stays, gone
		}
		text, returns := raw[gone]
		if returns && slices.ContainsFunc(escapes, func(e escape) bool { return e.text == text && slices.Contains(e.objects, object) }) {
			leave[blk.ID] = stays
		}
	}
	if len(leave) == 0 {
		return fn
	}
	out := *fn
	out.Blocks = make([]*ir.Block, len(fn.Blocks))
	for i, blk := range fn.Blocks {
		own := *blk
		own.Handlers = slices.Clone(blk.Handlers)
		if to, ok := leave[blk.ID]; ok {
			own.Term = ir.Terminator{Kind: ir.TermJump, Succs: []int{to}, Span: blk.Term.Span}
		} else {
			own.Term.Succs = slices.Clone(blk.Term.Succs)
		}
		out.Blocks[i] = &own
	}
	out.Finish()
	return &out
}

// escape is a call that escapes a variable with some objects.
type escape struct {
	text    string
	objects []string
}

// escapeWith tells what a call escapes and what with, if it is one that needs
// a connection: a method of a class that also runs queries, a function that is
// given the connection first, or a method of the program that calls one. The
// methods it is found in are left out: a wrapper often has the name of what it
// calls.
func (eng *Engine) escapeWith(in *ir.Instr, within []*unit) (e escape, ok bool) {
	c := in.Call
	var kind MatcherKind
	switch c.Kind {
	case ir.CallMethod:
		kind = MatchMethod
		if on, isPlace := c.Receiver.(ir.Place); isPlace {
			e.objects = append(e.objects, on.String())
		}
	case ir.CallFunction:
		kind = MatchFunction
	default:
		return e, false
	}
	for _, v := range in.Args {
		p, isPlace := v.(ir.Place)
		if !isPlace {
			continue
		}
		if p.Root == ir.RootVar && len(p.Path) == 0 && e.text == "" && len(e.objects) > 0 {
			e.text = p.Name // the connection comes first
			continue
		}
		e.objects = append(e.objects, p.String())
	}
	if e.text == "" {
		return e, false
	}
	name := normName(c.Name)
	targets := eng.prog.outsideTests(eng.prog.likely(c), within[0].file)
	if len(targets) == 0 {
		return e, slices.ContainsFunc(eng.flows[matchKey{kind, name}], func(f *Flow) bool {
			return f.Removes|f.Quoted != 0 && f.To.Kind == PosReturn &&
				(kind == MatchFunction && f.From.Kind == PosArg && f.From.Index > 0 || kind == MatchMethod && eng.runs(f.Matcher.Class, f.Removes|f.Quoted))
		})
	}
	targets = slices.DeleteFunc(slices.Clone(targets), func(t *unit) bool { return slices.Contains(within, t) })
	if len(targets) == 0 || len(within) > maxEscapeDepth || kind != MatchMethod {
		return e, false
	}
	return e, !slices.ContainsFunc(targets, func(t *unit) bool { return !eng.escapesOnly(t, append(slices.Clone(within), t)) })
}

// escapesOnly reports whether a method returns nothing but what it escapes
// with a connection, or a parameter when there is none.
func (eng *Engine) escapesOnly(t *unit, within []*unit) bool {
	some := false
	for _, blk := range t.source.Blocks {
		if blk.Term.Kind != ir.TermReturn {
			continue
		}
		p, ok := blk.Term.Value.(ir.Place)
		if ok && p.Root == ir.RootVar && len(p.Path) == 0 {
			continue // looked at when that method is
		}
		if !ok || !p.IsTemp() || len(blk.Instrs) == 0 {
			return false
		}
		in := &blk.Instrs[len(blk.Instrs)-1]
		if in.Op != ir.OpCall || in.Dst == nil || in.Dst.ID != p.ID {
			return false
		}
		if _, escapes := eng.escapeWith(in, within); !escapes {
			return false
		}
		some = true
	}
	return some
}

// runs reports whether a class has a method that is a sink for some kinds, as
// mysqli has query() for SQL.
func (eng *Engine) runs(class string, kinds Kinds) bool {
	return class != "" && slices.ContainsFunc(eng.model.Sinks, func(s Sink) bool {
		return s.Matcher.Kind == MatchMethod && s.Matcher.Class == class && s.Kind&kinds != 0
	})
}

// absence returns the place that a condition says is missing, null or false,
// and whether it says so when it is true.
func absence(made map[int]*ir.Instr, cond ir.Value) (object string, whenTrue bool) {
	p, ok := cond.(ir.Place)
	if !ok {
		return "", false
	}
	if !p.IsTemp() {
		return p.String(), false
	}
	in := made[p.ID]
	if in == nil || len(in.Args) == 0 {
		return "", false
	}
	place := func(v ir.Value) string {
		if q, isPlace := v.(ir.Place); isPlace && !q.IsTemp() {
			return q.String()
		}
		return ""
	}
	switch {
	case in.Op == ir.OpUnary && in.Name == "!":
		object, whenTrue = absence(made, in.Args[0])
		return object, !whenTrue
	case in.Op == ir.OpConstruct && in.Name == "isset" && len(in.Args) == 1:
		return place(in.Args[0]), false
	case in.Op == ir.OpConstruct && in.Name == "empty":
		return place(in.Args[0]), true
	case in.Op == ir.OpBinary && len(in.Args) == 2 && strings.Trim(in.Name, "=!") == "":
		for i, v := range in.Args {
			if c, isConst := v.(ir.Const); isConst && (c.Kind == ir.ConstNull || c.Kind == ir.ConstBool && c.Text == "false") {
				return place(in.Args[1-i]), in.Name[0] == '='
			}
		}
	case in.Op == ir.OpCall:
		switch calledFunction(in) {
		case "is_null":
			return place(in.Args[0]), true
		case "is_object", "is_resource":
			return place(in.Args[0]), false
		}
	}
	return "", false
}
