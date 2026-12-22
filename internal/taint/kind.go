/*
 * @file kind.go
 * @brief The PHP type of what a function computes: '/x' . $id is text whatever $id holds, so a call with it does not
 * take the branch for arrays. And what is neither text nor an array carries nothing.
 * @author Santiago Caicedo
 */

package taint

import (
	"github.com/santyxswc/sink-php/internal/ir"
)

// textResults are functions of PHP that return text whatever they are given.
var textResults = map[string]bool{
	"addslashes": true, "base64_encode": true, "basename": true, "bin2hex": true, "date": true, "dirname": true,
	"html_entity_decode": true, "htmlentities": true, "htmlspecialchars": true, "http_build_query": true, "implode": true,
	"join": true, "lcfirst": true, "ltrim": true, "md5": true, "nl2br": true, "number_format": true, "rawurlencode": true,
	"rtrim": true, "serialize": true, "sha1": true, "sprintf": true, "str_pad": true, "str_repeat": true,
	"strip_tags": true, "stripslashes": true, "strtolower": true, "strtoupper": true, "trim": true, "ucfirst": true,
	"ucwords": true, "uniqid": true, "urldecode": true, "urlencode": true, "vsprintf": true,
}

// declaredKinds are the types that a declaration can give, as gettype() names
// them.
var declaredKinds = map[string]string{"string": "string", "array": "array", "int": "integer", "bool": "boolean"}

// noKind marks a variable that may hold more than one type.
const noKind = "?"

// kindsOf returns the type of the temporaries and variables of a function
// that only ever hold one, as gettype() names it.
func (a *analysis) kindsOf() map[cellID]string {
	p, fn := a.eng.prog, a.fn
	kinds := map[cellID]string{}
	for _, param := range fn.Params {
		kind := declaredKinds[normName(param.Type)]
		if kind == "" || param.ByRef || param.Variadic || param.Default != nil && param.Default.Kind == ir.ConstNull {
			kind = noKind
		}
		kinds[cellID{root: ir.RootVar, name: param.Name}] = kind
	}
	for _, c := range fn.Captures {
		kinds[cellID{root: ir.RootVar, name: c.Name}] = noKind
	}
	kinds[cellID{root: ir.RootVar, name: "this"}] = noKind

	for more := true; more; {
		more = false
		set := func(v ir.Value, kind string) {
			place, ok := v.(ir.Place)
			if !ok || kind == "" {
				return
			}
			id := idOf(place)
			switch old := kinds[id]; {
			case old == noKind || old == kind:
				return
			case old != "" || id.root == ir.RootVar && fn.Kind == ir.FuncMain && (p.anyGlobal || p.globals[id.name]):
				kind = noKind
			}
			kinds[id] = kind
			more = true
		}
		for _, blk := range fn.Blocks {
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				switch in.Op {
				case ir.OpAssignRef, ir.OpClosure, ir.OpOpaque, ir.OpGlobal, ir.OpStatic:
					for _, v := range in.Args {
						set(v, noKind)
					}
				case ir.OpInclude:
					names, ok := a.included(in)
					if !ok {
						return temporaries(kinds)
					}
					for name := range names {
						set(ir.Var(name), noKind)
					}
				case ir.OpVarWrite:
					return temporaries(kinds)
				case ir.OpConstruct:
					if in.Name == "eval" {
						return temporaries(kinds)
					}
				case ir.OpCall:
					for j, v := range in.Args {
						if p.refs.takes(in, j) {
							set(v, noKind)
						}
					}
				}
				switch {
				case in.Dst == nil:
				case len(in.Dst.Path) == 0:
					set(*in.Dst, p.kindOf(kinds, in))
				case kinds[idOf(*in.Dst)] != "array":
					set(*in.Dst, noKind) // $x[] = 1 may be what makes $x an array
				}
			}
		}
	}
	return kinds
}

// temporaries leaves only what is known of the temporaries, when something in
// the function may write any variable.
func temporaries(kinds map[cellID]string) map[cellID]string {
	for id := range kinds {
		if id.root != ir.RootTemp {
			delete(kinds, id)
		}
	}
	return kinds
}

// included returns the variables that the files of an include use, which are
// the ones of the code that includes them; ok is false when a file is not
// known or may write any variable.
func (a *analysis) included(in *ir.Instr) (names map[string]bool, ok bool) {
	targets := a.includeTargets(in)
	if len(targets) == 0 {
		return nil, false
	}
	names = map[string]bool{}
	for _, t := range targets {
		t.scope.Do(func() { t.uses, t.usesAny = variablesOf(t.source) })
		if t.usesAny {
			return nil, false
		}
		for name := range t.uses {
			names[name] = true
		}
	}
	return names, true
}

// variablesOf returns the names of the variables of a function, and whether
// it may use others.
func variablesOf(fn *ir.Function) (names map[string]bool, others bool) {
	names = map[string]bool{}
	note := func(v ir.Value) {
		if p, ok := v.(ir.Place); ok && p.Root == ir.RootVar {
			names[p.Name] = true
		}
	}
	for _, blk := range fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Op == ir.OpInclude || in.Op == ir.OpVarWrite || in.Op == ir.OpOpaque || in.Op == ir.OpConstruct && in.Name == "eval" {
				return nil, true
			}
			for _, v := range in.Args {
				note(v)
			}
			if in.Dst != nil {
				note(*in.Dst)
			}
		}
	}
	return names, false
}

// kindOf returns the type of what an instruction computes, noKind when it may
// be any, or nothing when it depends on a value that was not reached yet.
func (p *program) kindOf(kinds map[cellID]string, in *ir.Instr) string {
	switch in.Op {
	case ir.OpConcat:
		return "string"
	case ir.OpArray:
		return "array"
	case ir.OpCast:
		if kind := declaredKinds[conversions[in.Name]]; kind != "" {
			return kind
		}
	case ir.OpAssign:
		switch v := in.Args[0].(type) {
		case ir.Const:
			if k, ok := knownConst(v); ok {
				return k.typeName()
			}
		case ir.Place:
			if len(v.Path) == 0 {
				return kinds[idOf(v)]
			}
		}
	case ir.OpCall:
		if p.builtin(in.Call) && textResults[normName(in.Call.Name)] {
			return "string"
		}
	}
	return noKind
}

// ofKind returns what is known of a value of which only the type is.
func ofKind(kind string) (known, bool) {
	if kind == "" || kind == noKind {
		return known{}, false
	}
	return known{detail: typed, kind: kind}.onlyType(), true
}

// maxTests bounds how many tests before one are looked at.
const maxTests = 8

// neither recognizes the second of two tests that tell what is not text and
// not an array, as the last branch of
//
//	if (is_array($v)) { ... } elseif (is_string($v)) { ... } else { return $v; }
//
// What gets there is a number, a boolean, null or an object, and a request
// sends none of them. def is the index of the test in its block and holds
// whether the branch is taken when it says yes.
func (a *analysis) neither(blk *ir.Block, def int, holds bool) (refinement, bool) {
	test, place := a.typeTest(blk, def)
	other := map[string]string{"is_array": "is_string", "is_string": "is_array"}[test]
	if other == "" {
		return refinement{}, false
	}
	r := refinement{onTrue: !holds, place: place, kinds: a.all, span: blk.Instrs[def].Span}
	for range maxTests {
		if a.writesTo(blk, place) || len(blk.Preds) != 1 {
			return refinement{}, false
		}
		before := a.fn.Blocks[blk.Preds[0]]
		if before.Term.Kind == ir.TermBranch && before.Term.Succs[0] != before.Term.Succs[1] {
			if cond, ok := before.Term.Cond.(ir.Place); ok && cond.IsTemp() {
				if i, yes := behind(before, cond.ID); i >= 0 {
					no := 1 // the way out for a test that fails
					if !yes {
						no = 0
					}
					if name, p := a.typeTest(before, i); name == other && p.String() == place.String() &&
						before.Term.Succs[no] == blk.ID && !a.writesAfter(before, i, place) {
						return r, true
					}
				}
			}
		} else if before.Term.Kind != ir.TermJump && before.Term.Kind != ir.TermBranch {
			return refinement{}, false
		}
		blk = before
	}
	return refinement{}, false
}

// typeTest returns the name and the argument of a call to a function of PHP
// that tests a type.
func (a *analysis) typeTest(blk *ir.Block, i int) (string, ir.Place) {
	in := &blk.Instrs[i]
	name := calledFunction(in)
	if typeTests[name] == "" || len(in.Args) != 1 || !a.eng.prog.builtin(in.Call) {
		return "", ir.Place{}
	}
	p, ok := checkable(in.Args[0])
	if !ok {
		return "", ir.Place{}
	}
	return name, p
}

// writesTo reports whether a block may write the variable of a place.
func (a *analysis) writesTo(blk *ir.Block, p ir.Place) bool { return a.writesAfter(blk, -1, p) }

// writesAfter reports the same for the instructions after an index.
func (a *analysis) writesAfter(blk *ir.Block, i int, p ir.Place) bool {
	for i++; i < len(blk.Instrs); i++ {
		in := &blk.Instrs[i]
		if in.Dst != nil && idOf(*in.Dst) == idOf(p) || in.Op == ir.OpInclude || in.Op == ir.OpVarWrite {
			return true
		}
		if in.Op != ir.OpCall {
			continue
		}
		for j, v := range in.Args {
			if q, ok := v.(ir.Place); ok && idOf(q) == idOf(p) && a.eng.prog.refs.takes(in, j) {
				return true
			}
		}
	}
	return false
}
