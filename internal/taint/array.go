/*
 * @file array.go
 * @brief Array functions of PHP that take apart the keys and the values of an array.
 * @author Santiago Caicedo
 */

package taint

import (
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// arrayFunction says which part of an array a function gives back.
type arrayFunction struct {
	keys bool // the keys; otherwise the values
	list bool // as a new array numbered from 0; otherwise as one value
}

// arrayFunctions are the ones that look at every argument for its keys or
// for its values. A value may be an array itself, and comes back whole.
var arrayFunctions = map[string]arrayFunction{
	"implode":         {},
	"join":            {},
	"array_values":    {list: true},
	"array_pop":       {},
	"array_shift":     {},
	"current":         {},
	"reset":           {},
	"end":             {},
	"next":            {},
	"prev":            {},
	"array_keys":      {keys: true, list: true},
	"array_key_first": {keys: true},
	"array_key_last":  {keys: true},
	"key":             {keys: true},
}

// listFunctions return text cut in pieces, numbered from 0.
var listFunctions = map[string]bool{
	"explode": true, "mb_split": true, "preg_split": true, "str_split": true, "mb_str_split": true,
}

// arrays applies a call to one of arrayFunctions, and reports whether it was
// one. A function that the program or the rules say something about is not
// taken for the one of PHP.
func (a *analysis) arrays(e *env, in *ir.Instr, k matchKey, desc string) bool {
	f, ok := arrayFunctions[k.name]
	if !ok || in.Call.Kind != ir.CallFunction || len(a.eng.sinks[k])+len(a.eng.flows[k])+len(a.eng.sourceCalls[k]) > 0 {
		return false
	}
	var out fact
	for j, v := range in.Args {
		switch {
		case spread(in.Call, j):
			out = join(out, a.read(e, v, in.Span))
		case f.keys:
			out = join(out, a.readKeys(e, v, in.Span))
		default:
			out = join(out, a.readElements(e, v, in.Span))
		}
	}
	out = out.step(a.path, in.Span, "returned by `"+desc+"`")
	if f.list {
		a.setObject(e, in, cell{}.withField(anyElement, out, true))
	} else {
		a.setDst(e, in, out)
	}
	return true
}

// castArray applies "(array) $x" to a variable, and reports whether it did: an
// array comes out as it was, with its elements and its keys apart. The
// properties of an object become elements, so an object is left to the caller.
func (a *analysis) castArray(e *env, in *ir.Instr) bool {
	if in.Name != "array" || in.Dst == nil || len(in.Args) != 1 {
		return false
	}
	src, ok := in.Args[0].(ir.Place)
	if !ok || len(src.Path) > 0 || a.source(src) != nil || src.Root == ir.RootVar && a.eng.stores[src.Name] {
		return false
	}
	c := a.cellOf(e, src)
	for _, ff := range c.fields {
		if !strings.HasPrefix(ff.name, "[") {
			return false
		}
	}
	a.setObject(e, in, c.mapFacts(func(f fact) fact { return a.guarded(e, src, f) }))
	return true
}
