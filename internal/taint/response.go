/*
 * @file response.go
 * @brief The type of the response: what is printed after header('Content-Type: application/json') is not read as HTML.
 * @author Santiago Caicedo
 */

package taint

import (
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// responseKey is the guard that says that the response is of a type that a
// browser does not read as HTML. It is a guard because it must hold on every
// path: a page that is sent as JSON only sometimes is HTML the other times.
const responseKey = guardPrefix + "\x00response"

const typeHeader = "content-type"

// inertTypes are the types whose content a browser never runs, whatever it
// is. XML and SVG are not here: a script in them runs.
var inertTypes = []string{
	"application/json", "application/pdf", "application/octet-stream", "application/zip", "application/vnd.ms-",
	"application/vnd.openxmlformats", "text/plain", "text/csv", "text/calendar", "text/vcard", "text/x-vcard",
	"image/png", "image/jpeg", "image/gif", "image/webp", "audio/", "video/", "font/",
}

// respond applies a call to the guard: header() and header_remove() of PHP,
// and the functions of the program that use them.
func (a *analysis) respond(e *env, in *ir.Instr) {
	c := in.Call
	if a.eng.model.Response == 0 {
		return
	}
	if targets := a.u.callees[in]; len(targets) > 0 {
		inert := !c.Partial && !a.u.guesses[in]
		for _, t := range targets {
			if t.sum.resets {
				a.resetResponse(e)
			}
			inert = inert && t.sum.inert
		}
		if inert {
			e.set(responseKey, guardCell(a.eng.model.Response))
		}
		return
	}
	if c.Kind != ir.CallFunction || c.Partial {
		return
	}
	switch normName(c.Name) {
	case "header":
		if len(in.Args) > 0 {
			a.header(e, in)
		}
	case "header_remove":
		if len(in.Args) > 0 {
			if name, isConst := in.Args[0].(ir.Const); isConst && name.Kind == ir.ConstString && !strings.EqualFold(name.Text, typeHeader) {
				return
			}
		}
		a.resetResponse(e)
	}
}

// resetResponse forgets the type: from here on the response may be HTML.
func (a *analysis) resetResponse(e *env) {
	if a.eng.model.Response == 0 {
		return
	}
	a.draft.resets = true
	e.set(responseKey, cell{})
}

// header applies a call to header() of PHP.
func (a *analysis) header(e *env, in *ir.Instr) {
	text, whole := a.startOf(in.Args[0])
	name, value, found := strings.Cut(strings.ToLower(text), ":")
	switch {
	case found && strings.TrimSpace(name) != typeHeader:
		return
	case !found && (whole || !strings.HasPrefix(typeHeader, strings.TrimSpace(name))):
		return // no header, as in "HTTP/1.1 404 Not Found", or another one
	}
	value = strings.TrimSpace(value)
	for _, t := range inertTypes {
		if strings.HasPrefix(value, t) {
			e.set(responseKey, guardCell(a.eng.model.Response))
			return
		}
	}
	a.resetResponse(e)
}

// startOf returns the text a value starts with, and whether that is all of
// it.
func (a *analysis) startOf(v ir.Value) (text string, whole bool) {
	if c, ok := v.(ir.Const); ok && c.Kind == ir.ConstString {
		return c.Text, true
	}
	p, ok := v.(ir.Place)
	if !ok || !p.IsTemp() {
		return "", false
	}
	if a.texts == nil {
		a.texts = a.findTexts()
	}
	made := a.texts[a.key(p)]
	if len(made) != 1 || made[0].Op != ir.OpConcat || len(made[0].Args) == 0 {
		return "", false
	}
	c, ok := made[0].Args[0].(ir.Const)
	if !ok || c.Kind != ir.ConstString {
		return "", false
	}
	return c.Text, false
}

// inert returns the kinds of the sinks that do nothing here because of the
// type of the response.
func (a *analysis) inert(e *env) Kinds { return guardKinds(e.m[responseKey]) }

// leavesResponse records whether the function always ends with such a type.
func (a *analysis) leavesResponse(e *env) {
	set := a.inert(e) != 0
	a.draft.inert = set && (a.draft.inert || !a.draft.returned)
	a.draft.returned = true
}

// namesFunction reports whether an instruction prints a value followed by an
// opening parenthesis, as in echo $callback . '(' . $json . ')'. That is a
// script whatever its type says: another page loads it with a script tag, and
// the value chooses what it runs.
func (a *analysis) namesFunction(in *ir.Instr) bool {
	parts := in.Args
	if len(parts) == 1 {
		p, ok := parts[0].(ir.Place)
		if !ok || !p.IsTemp() {
			return false
		}
		if a.texts == nil {
			a.texts = a.findTexts()
		}
		made := a.texts[a.key(p)]
		if len(made) != 1 || made[0].Op != ir.OpConcat {
			return false
		}
		parts = made[0].Args
	}
	if len(parts) < 2 {
		return false
	}
	_, isPlace := parts[0].(ir.Place)
	next, isConst := parts[1].(ir.Const)
	return isPlace && isConst && strings.HasPrefix(strings.TrimSpace(next.Text), "(")
}
