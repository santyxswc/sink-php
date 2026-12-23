/*
 * @file textual.go
 * @brief Parameters that a function only turns into text: the keys of an array that is given to one of them do not
 * come out of it.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// reading says what a value is read for.
type reading uint8

const (
	readAll    reading = iota // everything reachable from it
	readAsText                // it is turned into text (see readText)
	readNoKeys                // its elements are joined, or it is turned into text
)

// writesKeys are the functions that put the keys of an array in the text they
// return.
var writesKeys = map[string]bool{"serialize": true, "http_build_query": true}

// takeText are other functions that take a text, or only look at an array.
var takeText = map[string]bool{
	"count": true, "sizeof": true, "in_array": true, "strlen": true, "mb_strlen": true, "strtr": true, "substr": true, "mb_substr": true,
	"strpos": true, "stripos": true, "str_contains": true, "str_starts_with": true, "str_ends_with": true, "strcmp": true, "strcasecmp": true,
	"explode": true, "intval": true, "ctype_digit": true, "mb_strtolower": true, "mb_strtoupper": true, "addcslashes": true,
	"mysqli_real_escape_string": true, "preg_match": true, "preg_quote": true, "gettype": true,
}

// handing is a parameter that a function gives to a parameter of another one.
type handing struct {
	from *unit
	to   *unit
	i, j int
}

// findTextual works out the parameters whose keys do not matter: the function
// puts them in a text, joins their elements, asks for their type, or hands them
// to another function that does no more than that.
//
//	function in_list($ids) { return "('" . implode("', '", $ids) . "')"; }
func (eng *Engine) findTextual() {
	var handed []handing
	for _, u := range eng.prog.units {
		if u.fn.Kind == ir.FuncMain || len(u.fn.Params) == 0 {
			continue
		}
		u.textual = make([]bool, len(u.fn.Params))
		for i, p := range u.fn.Params {
			if p.ByRef || p.Variadic {
				continue
			}
			if scalarType(p.Type) || declaredKinds[strings.TrimPrefix(normName(p.Type), "?")] == "string" {
				u.textual[i] = true // an array is refused
				continue
			}
			to, ok := eng.onlyText(u, p.Name)
			u.textual[i] = ok
			for _, h := range to {
				h.i = i
				handed = append(handed, h)
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, h := range handed {
			if h.from.textual[h.i] && (h.to.textual == nil || !h.to.textual[h.j]) {
				h.from.textual[h.i], changed = false, true
			}
		}
	}
}

// onlyText reports whether a function does nothing with a variable that
// would let the keys of an array out, and which functions it hands it to.
func (eng *Engine) onlyText(u *unit, name string) (to []handing, ok bool) {
	is := func(v ir.Value) bool {
		p, isPlace := v.(ir.Place)
		return isPlace && p.Root == ir.RootVar && p.Name == name
	}
	if slices.ContainsFunc(u.fn.Captures, func(c ir.Capture) bool { return c.Name == name }) {
		return nil, false
	}
	reached := reachable(u.fn, u.deadEnds)
	for b, blk := range u.fn.Blocks {
		if !reached[b] {
			continue
		}
		if blk.Term.Kind != ir.TermBranch && is(blk.Term.Value) {
			return nil, false
		}
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Op == ir.OpVarRead || in.Op == ir.OpInclude || in.Op == ir.OpOpaque {
				return nil, false // it may use any variable
			}
			if in.Dst != nil && len(in.Dst.Path) > 0 && is(*in.Dst) || slices.ContainsFunc(in.Keys, is) {
				return nil, false
			}
			if in.Op == ir.OpCall && in.Call.Receiver != nil && is(in.Call.Receiver) {
				return nil, false
			}
			for j, v := range in.Args {
				if !is(v) {
					continue
				}
				if len(v.(ir.Place).Path) > 0 {
					return nil, false
				}
				if in.Op == ir.OpCall && len(u.callees[in]) > 0 {
					for _, t := range u.callees[in] {
						params := bind(t.fn, in.Call, j)
						if len(params) != 1 || spread(in.Call, j) {
							return nil, false
						}
						to = append(to, handing{from: u, to: t, j: params[0]})
					}
					continue
				}
				if !eng.takesText(in) {
					return nil, false
				}
			}
		}
	}
	return to, true
}

// takesText reports whether an instruction only looks at a value, turns it
// into text, or joins its elements.
func (eng *Engine) takesText(in *ir.Instr) bool {
	switch in.Op {
	case ir.OpConcat:
		return true
	case ir.OpCast:
		return in.Name != "array" && in.Name != "object"
	case ir.OpUnary:
		return true
	case ir.OpBinary:
		return in.Name != "+" && in.Name != "??"
	case ir.OpConstruct:
		return in.Name == "isset" || in.Name == "empty"
	case ir.OpCall:
		name := calledFunction(in)
		if !eng.prog.builtin(in.Call) || writesKeys[name] {
			return false
		}
		return textResults[name] || takeText[name] || strings.HasPrefix(name, "is_") && name != "is_callable"
	}
	return false
}
