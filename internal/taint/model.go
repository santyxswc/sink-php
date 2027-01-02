/*
 * @file model.go
 * @brief Taint model the engine consumes: kinds, finding rules, sources, sinks and flows (sanitizers and
 * propagators), with the matchers that tie them to calls. Loaded from rule files by an adapter (ADR 0003).
 * @author Santiago Caicedo
 */

// Package taint is the taint analysis: a forward dataflow analysis over the
// IR that follows untrusted data from sources to sinks. It knows nothing
// about PHP syntax or about rule files; a Model tells it what the sources,
// sinks, sanitizers and propagators are.
package taint

import (
	"fmt"
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/domain"
	"github.com/santyxswc/sink-php/internal/ir"
)

// MaxKinds is the largest number of taint kinds a model may declare.
const MaxKinds = 16

// Kinds is a set of taint kinds, one bit per kind declared in the model. A
// model uses the lowest MaxKinds bits; the engine keeps two more bits for
// each kind above them (see quote.go).
type Kinds uint64

// Has reports whether the set contains every kind of other.
func (k Kinds) Has(other Kinds) bool { return k&other == other }

// MatcherKind tells what a matcher matches.
type MatcherKind uint8

// Kinds of matchers.
const (
	MatchFunction  MatcherKind = iota + 1 // a global function, by name
	MatchMethod                           // a method, by class and name; static calls and "new" included
	MatchConstruct                        // a language construct: echo, print, exit, eval, include, shell_exec
)

// Matcher selects the calls a model entry applies to. Names are stored the
// way PHP compares them: lower case, without a leading backslash.
type Matcher struct {
	Kind MatcherKind

	// Name is the function, method or construct name, in lower case. The
	// constructor is the method "__construct".
	Name string

	// Class is the class of a method matcher, in lower case. The entry
	// applies to the class and to everything that extends or implements it.
	Class string

	// UnknownReceiver makes a method matcher apply also when the type of
	// the receiver could not be resolved. Findings that depend on it carry
	// lower confidence.
	UnknownReceiver bool
}

// PositionKind tells which part of a call a position refers to.
type PositionKind uint8

// Kinds of positions.
const (
	PosArg      PositionKind = iota + 1 // one argument, by index
	PosAllArgs                          // every argument
	PosReceiver                         // the object a method is called on
	PosReturn                           // the value the call returns
)

// Condition restricts an entry to the calls that pass one of some constants
// in an argument: filter_var($x, FILTER_VALIDATE_INT) checks for a number, and
// with another filter it checks something else. The zero value holds always.
type Condition struct {
	Arg    int
	Values []string // names of constants or texts, in lower case
}

// holds reports whether the arguments of a call meet the condition.
func (c *Condition) holds(args []ir.Value) bool {
	if len(c.Values) == 0 {
		return true
	}
	if c.Arg >= len(args) {
		return false
	}
	v, ok := args[c.Arg].(ir.Const)
	return ok && slices.Contains(c.Values, normName(v.Text))
}

// Position is a part of a call: an argument, all of them, the receiver or
// the return value.
type Position struct {
	Kind  PositionKind
	Index int // PosArg: zero-based
}

// Source says where untrusted data enters: reading a variable, or the
// return value of a call.
type Source struct {
	ID string

	// Variables are variable names without "$", such as "_GET". Reading
	// the variable or any element of it yields tainted data.
	Variables []string

	// Keys, when not empty, limits a variable source to some of its
	// elements: the read is tainted only when a key written in the code
	// is one of these. A key ending in "*" matches by prefix. $_SERVER
	// holds request headers next to values the server sets itself.
	Keys []string

	// Matcher, when its Kind is set, makes the return value of the matched
	// call tainted.
	Matcher Matcher

	// Equals, when not empty, limits a call source to the calls whose
	// argument Arg is this string constant, compared without case:
	// file_get_contents('php://input') reads the body of the request,
	// other paths do not.
	Arg    int
	Equals string

	Kinds Kinds // the kinds the data is tainted for
}

// Sink says that an argument of a call must not receive data tainted for
// one kind.
type Sink struct {
	ID      string
	Matcher Matcher
	Arg     Position // PosArg or PosAllArgs
	Param   string   // parameter name, so a named argument is recognized; may be empty
	Kind    Kinds    // exactly one bit

	// Unless is the argument that, given as a literal true, makes the
	// function return its text instead of printing it, as the second one of
	// print_r. It is counted from 1; 0 means there is none.
	Unless int

	// Rows is set when the function answers with data of its own, the rows
	// of a query, and not with the text it was given.
	Rows bool
}

// Flow says how taint moves through a call: from one position to another,
// losing the kinds in Removes on the way. A sanitizer is a flow that removes
// kinds; a propagator is a flow that removes none.
type Flow struct {
	ID      string
	Matcher Matcher
	From    Position // PosArg, PosAllArgs or PosReceiver
	To      Position // PosReturn, PosReceiver, or PosArg for an argument the function fills by reference
	Removes Kinds

	// Quoted are the kinds the function escapes for a quoted literal, as
	// mysqli_real_escape_string does for SQL: the result is harmless
	// between quotes and as dangerous as before outside them.
	Quoted Kinds

	// Script are the kinds that are harmless in a script of the page and
	// outside quotes, as json_encode leaves a value.
	Script Kinds

	When Condition

	// Declared is set when the entry is about a function or method that
	// the program declares. The engine applies it to the summary of that
	// function: what the function returns of the argument the entry names
	// in From loses the kinds in Removes. Everything else stays as analyzed
	// from the body. A declared entry may not have Within or When.
	Declared bool
}

// Guard says that a function checks one of its arguments: where the call
// returned true, the argument is harmless for some kinds. is_numeric($id)
// is one; in_array($page, $allowed) is another, as long as the list itself
// is not request data.
type Guard struct {
	ID      string
	Matcher Matcher // a function or a static method
	Arg     int     // the argument that is checked
	Removes Kinds

	// Trusted are the arguments that must carry no taint for the check to
	// count: the list of in_array.
	Trusted []int

	// Pattern is the argument that holds a regular expression, or -1. The
	// check counts only when the expression is a constant that matches
	// the whole value and lets through nothing but letters, digits, "_",
	// "-" and ".".
	Pattern int

	When Condition
}

// Template says that a call renders a template file with data: the keys of
// the data become variables of the template.
type Template struct {
	ID      string
	Matcher Matcher

	NameArg int // argument with the template name, such as "users.show"
	DataArg int // argument with the data array; -1 when the call takes none

	// With names a method of the returned object that adds data, such as
	// with('key', $value) or with([...]). Empty when there is none.
	With string

	// Scope says that the template also sees the variables in scope at
	// the call, as a template included from another template does.
	Scope bool

	// Dirs are the directories templates live in, and Extensions the file
	// extensions tried, in order. Dots in a template name are directories.
	Dirs       []string
	Extensions []string
}

// EntryPoint says that the framework calls the methods of the subclasses of
// a class with request data in their parameters: controller actions get the
// segments of the URL. Parameters declared with a class or a numeric type
// are left out.
type EntryPoint struct {
	ID    string
	Class string // lower case
	Kinds Kinds
}

// ObjectSource says that the properties and elements of the objects of a
// class, or of its subclasses, hold untrusted data: $request->name.
type ObjectSource struct {
	ID    string
	Class string // lower case
	Kinds Kinds
}

// Model is everything the engine knows about the APIs of a language and its
// frameworks, plus the rules that turn a tainted sink into a finding.
type Model struct {
	// KindNames[i] is the name of the kind with bit 1<<i.
	KindNames []string

	// Rules are the finding rules. RuleOfKind[i] is the index in Rules of
	// the rule for kind bit 1<<i, or -1.
	Rules      []domain.Rule
	RuleOfKind []int

	Sources []Source
	Sinks   []Sink
	Flows   []Flow
	Guards  []Guard

	// NoReturn names the functions that never return: they throw or end
	// the request, as abort() does in Laravel. Code after a call to one
	// of them is not reached. Names are lower case.
	NoReturn []string

	// Stores names the variables that outlive a request, as $_SESSION
	// does: what one script keeps in an element, any other script may
	// read from it later. Names are without the dollar sign.
	Stores []string

	// Database is the kind of the sinks that run a database query. The
	// text of the query they are given is read: what it writes to a
	// table, a later query may read back. Zero turns this off.
	Database Kinds

	// Response is the kind of the sinks that print to the response. They
	// do nothing when its type is one that a browser does not read as
	// HTML. Zero turns this off.
	Response Kinds

	Templates     []Template
	EntryPoints   []EntryPoint
	ObjectSources []ObjectSource
}

// Kind returns the bit of a kind name, and whether the model declares it.
func (m *Model) Kind(name string) (Kinds, bool) {
	for i, n := range m.KindNames {
		if n == name {
			return 1 << i, true
		}
	}
	return 0, false
}

// AllKinds returns the set of every declared kind.
func (m *Model) AllKinds() Kinds {
	return Kinds(1)<<len(m.KindNames) - 1
}

// KindList returns the names of the kinds in a set, in declaration order.
func (m *Model) KindList(k Kinds) string {
	var names []string
	for i, n := range m.KindNames {
		if k&(1<<i) != 0 {
			names = append(names, n)
		}
	}
	return strings.Join(names, ", ")
}

// Validate checks the internal consistency of a model. Loaders call it
// after building one; the engine relies on what it guarantees.
func (m *Model) Validate() error {
	if len(m.KindNames) == 0 || len(m.KindNames) > MaxKinds {
		return fmt.Errorf("a model declares between 1 and %d kinds, got %d", MaxKinds, len(m.KindNames))
	}
	if len(m.RuleOfKind) != len(m.KindNames) {
		return fmt.Errorf("RuleOfKind has %d entries for %d kinds", len(m.RuleOfKind), len(m.KindNames))
	}
	for i, r := range m.RuleOfKind {
		if r < -1 || r >= len(m.Rules) {
			return fmt.Errorf("kind %q refers to rule %d, which does not exist", m.KindNames[i], r)
		}
	}
	all := m.AllKinds()
	one := func(k Kinds) bool { return k != 0 && k&(k-1) == 0 && all.Has(k) }
	matcher := func(id string, mt Matcher, required bool) error {
		switch mt.Kind {
		case 0:
			if required {
				return fmt.Errorf("%s: no matcher", id)
			}
			return nil
		case MatchFunction, MatchConstruct:
			if mt.Name == "" || mt.Class != "" {
				return fmt.Errorf("%s: a function or construct matcher has a name and no class", id)
			}
		case MatchMethod:
			if mt.Name == "" || mt.Class == "" {
				return fmt.Errorf("%s: a method matcher needs a class and a name", id)
			}
		default:
			return fmt.Errorf("%s: unknown matcher kind %d", id, mt.Kind)
		}
		if mt.Name != strings.ToLower(mt.Name) || mt.Class != strings.ToLower(mt.Class) || strings.HasPrefix(mt.Class, `\`) {
			return fmt.Errorf("%s: matcher names must be lower case without a leading backslash", id)
		}
		return nil
	}
	for _, s := range m.Sources {
		if err := matcher(s.ID, s.Matcher, false); err != nil {
			return err
		}
		if (len(s.Variables) == 0) == (s.Matcher.Kind == 0) {
			return fmt.Errorf("%s: a source names variables or a call, not both and not neither", s.ID)
		}
		if s.Kinds == 0 || !all.Has(s.Kinds) {
			return fmt.Errorf("%s: a source taints for at least one declared kind", s.ID)
		}
	}
	for _, s := range m.Sinks {
		if err := matcher(s.ID, s.Matcher, true); err != nil {
			return err
		}
		if !one(s.Kind) {
			return fmt.Errorf("%s: a sink has exactly one declared kind", s.ID)
		}
		if s.Arg.Kind != PosArg && s.Arg.Kind != PosAllArgs || s.Arg.Index < 0 {
			return fmt.Errorf("%s: a sink is an argument position", s.ID)
		}
	}
	for _, f := range m.Flows {
		if err := matcher(f.ID, f.Matcher, true); err != nil {
			return err
		}
		if f.From.Kind != PosArg && f.From.Kind != PosAllArgs && f.From.Kind != PosReceiver || f.From.Index < 0 {
			return fmt.Errorf("%s: a flow starts at an argument, all arguments or the receiver", f.ID)
		}
		if f.To.Kind != PosReturn && f.To.Kind != PosReceiver && f.To.Kind != PosArg || f.To.Index < 0 {
			return fmt.Errorf("%s: a flow ends at the return value, the receiver or an argument passed by reference", f.ID)
		}
		if !all.Has(f.Removes) || !all.Has(f.Quoted) || !all.Has(f.Script) {
			return fmt.Errorf("%s: a flow removes only declared kinds", f.ID)
		}
	}
	for _, g := range m.Guards {
		if err := matcher(g.ID, g.Matcher, true); err != nil {
			return err
		}
		if g.Matcher.Kind == MatchConstruct || g.Arg < 0 || g.Pattern < -1 || g.Pattern == g.Arg {
			return fmt.Errorf("%s: a guard is a function or a static method that checks one of its arguments", g.ID)
		}
		if g.Removes == 0 || !all.Has(g.Removes) {
			return fmt.Errorf("%s: a guard removes at least one declared kind", g.ID)
		}
		for _, t := range g.Trusted {
			if t < 0 || t == g.Arg {
				return fmt.Errorf("%s: the trusted arguments of a guard are other arguments", g.ID)
			}
		}
	}
	for _, t := range m.Templates {
		if err := matcher(t.ID, t.Matcher, true); err != nil {
			return err
		}
		if t.NameArg < 0 || t.DataArg < -1 || len(t.Extensions) == 0 || t.With != strings.ToLower(t.With) {
			return fmt.Errorf("%s: a template call names its arguments and at least one extension", t.ID)
		}
	}
	class := func(id, name string, kinds Kinds) error {
		if name == "" || name != strings.ToLower(name) || strings.HasPrefix(name, `\`) {
			return fmt.Errorf("%s: class names must be lower case without a leading backslash", id)
		}
		if kinds == 0 || !all.Has(kinds) {
			return fmt.Errorf("%s: taints for at least one declared kind", id)
		}
		return nil
	}
	for _, e := range m.EntryPoints {
		if err := class(e.ID, e.Class, e.Kinds); err != nil {
			return err
		}
	}
	for _, o := range m.ObjectSources {
		if err := class(o.ID, o.Class, o.Kinds); err != nil {
			return err
		}
	}
	return nil
}
