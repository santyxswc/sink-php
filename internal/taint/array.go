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

// keeper says how a function that gives back the elements of its arguments
// under the keys they had treats them.
type keeper struct {
	all     bool // the elements of every argument; otherwise the ones of the first
	numbers bool // keys that are numbers stay too; otherwise they are numbered again
}

// keepers are the functions that give back an array with elements of the ones
// they get.
var keepers = map[string]keeper{
	"array_merge":             {all: true},
	"array_merge_recursive":   {all: true},
	"array_replace":           {all: true, numbers: true},
	"array_replace_recursive": {all: true, numbers: true},
	"array_filter":            {numbers: true},
	"array_unique":            {numbers: true},
	"array_slice":             {},
	"array_reverse":           {},
	"array_diff":              {numbers: true},
	"array_diff_assoc":        {numbers: true},
	"array_diff_key":          {numbers: true},
	"array_intersect":         {numbers: true},
	"array_intersect_assoc":   {numbers: true},
	"array_intersect_key":     {numbers: true},
}

// keeps applies a call to one of keepers, and reports whether it was one: the
// fields of array_merge($page, ['id' => $id]) stay apart. A rule that says
// more of the function than that it passes its input on goes first.
func (a *analysis) keeps(e *env, in *ir.Instr, k matchKey, desc string) bool {
	f, ok := keepers[k.name]
	if !ok || in.Dst == nil || in.Call.Kind != ir.CallFunction || len(in.Args) == 0 || len(a.eng.sinks[k])+len(a.eng.sourceCalls[k]) > 0 {
		return false
	}
	for _, fl := range a.eng.flows[k] {
		if fl.Removes|fl.Quoted != 0 || fl.To.Kind != PosReturn {
			return false
		}
	}
	args := in.Args
	if !f.all {
		args = args[:1]
	}
	var out cell
	for j, v := range args {
		if spread(in.Call, j) {
			out, _ = joinCells(out, cell{whole: a.read(e, v, in.Span)})
			continue
		}
		c := a.partsOf(e, v, a.read(e, v, in.Span), in.Span)
		if !f.numbers {
			c = c.numberedAgain()
		}
		if j == 0 {
			out = c
		} else {
			out, _ = joinCells(out, c)
		}
	}
	text, checked := "returned by `"+desc+"`", a.filtered(in)
	a.setObject(e, in, out.mapFacts(func(f fact) fact { return f.without(checked).step(a.path, in.Span, text) }))
	return true
}

// numberedAgain returns an array whose keys that are numbers may be others.
func (c cell) numberedAgain() cell {
	out, moved := cell{whole: c.whole}, []fieldFact(nil)
	for _, ff := range c.fields {
		first, rest, inside := strings.Cut(ff.name, nested)
		number, isKey := strings.CutPrefix(first, "[")
		if !isKey || number == "" || strings.Trim(number, "0123456789") != "" {
			out.fields = append(out.fields, ff)
			continue
		}
		name := anyElement
		if inside {
			name += nested + rest
		}
		moved = append(moved, fieldFact{name: name, f: ff.f})
	}
	for _, ff := range moved {
		out = out.withField(ff.name, ff.f, true)
	}
	return out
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
