/*
 * @file build.go
 * @brief Semantic layer of the loader: merges parsed rule files, checks kinds, rules, identifiers, matchers and
 * positions against each other, and builds the taint.Model the engine consumes.
 * @author Santiago Caicedo
 */

package rules

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	yaml "go.yaml.in/yaml/v4"

	"github.com/santyxswc/sink-php/internal/domain"
	"github.com/santyxswc/sink-php/internal/taint"
)

// maxErrors bounds how many semantic errors one load reports.
const maxErrors = 20

// maxArgIndex is the largest argument index a position may name.
const maxArgIndex = 255

// maxNameLen bounds identifiers and names, in bytes.
const maxNameLen = 256

var (
	kindIDPattern   = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
	cwePattern      = regexp.MustCompile(`^CWE-([1-9][0-9]{0,5})$`)
	severityPattern = regexp.MustCompile(`^(10(\.0)?|[0-9](\.[0-9])?)$`)
	argPosPattern   = regexp.MustCompile(`^arg\[([0-9]+)\]$`)
	// A PHP name, optionally qualified by a namespace, with an optional
	// leading backslash. Bytes from 0x80 are allowed, as PHP allows them.
	phpNamePattern  = regexp.MustCompile(`^\\?[A-Za-z_\x{80}-\x{10FFFF}][A-Za-z0-9_\x{80}-\x{10FFFF}]*(\\[A-Za-z_\x{80}-\x{10FFFF}][A-Za-z0-9_\x{80}-\x{10FFFF}]*)*$`)
	identPattern    = regexp.MustCompile(`^[A-Za-z_\x{80}-\x{10FFFF}][A-Za-z0-9_\x{80}-\x{10FFFF}]*$`)
	variablePattern = regexp.MustCompile(`^\$[A-Za-z_\x{80}-\x{10FFFF}][A-Za-z0-9_\x{80}-\x{10FFFF}]*$`)
)

// constructs are the language constructs a "construct" matcher may name:
// the ones the frontend lowers to a construct call.
var constructs = map[string]bool{
	"echo": true, "print": true, "exit": true, "eval": true,
	"include": true, "include_once": true, "require": true, "require_once": true,
	"shell_exec": true,
}

// precisions and levels are the accepted values of the rule fields of the
// same names.
var (
	precisions = map[string]bool{"very-high": true, "high": true, "medium": true, "low": true}
	levels     = map[string]domain.Level{"error": domain.LevelError, "warning": domain.LevelWarning, "note": domain.LevelNote}
)

// declared remembers where an identifier was first declared, to report
// duplicates.
type declared struct {
	path string
	line int
}

// builder accumulates the model and the errors found while merging files.
type builder struct {
	m        taint.Model
	kindBits map[string]taint.Kinds
	kindIDs  map[string]declared
	ruleIDs  map[string]declared
	entryIDs map[string]declared // sources, sinks, sanitizers and propagators
	errs     []error

	sinkKinds []sinkKindRef // checked once every rule is known
}

// sinkKindRef is the kind of a sink, kept to check that a rule covers it.
type sinkKindRef struct {
	path string
	node *yaml.Node
	name string
}

// build merges parsed files into a model. Kinds are collected first, then
// rules, then model entries, so a file may use kinds declared in another.
func build(files []*ruleFile) (*taint.Model, error) {
	b := &builder{
		kindBits: map[string]taint.Kinds{},
		kindIDs:  map[string]declared{},
		ruleIDs:  map[string]declared{},
		entryIDs: map[string]declared{},
	}
	for _, f := range files {
		b.section(f, &f.raw.Kinds, "kinds", func(n *yaml.Node) { b.kind(f.path, n) })
	}
	if len(b.errs) > 0 {
		return nil, errors.Join(b.errs...)
	}
	b.m.RuleOfKind = make([]int, len(b.m.KindNames))
	for i := range b.m.RuleOfKind {
		b.m.RuleOfKind[i] = -1
	}
	for _, f := range files {
		b.section(f, &f.raw.Rules, "rules", func(n *yaml.Node) { b.rule(f.path, n) })
	}
	for _, f := range files {
		b.section(f, &f.raw.Sources, "sources", func(n *yaml.Node) { b.source(f.path, n) })
		b.section(f, &f.raw.Sinks, "sinks", func(n *yaml.Node) { b.sink(f.path, n) })
		b.section(f, &f.raw.Sanitizers, "sanitizers", func(n *yaml.Node) { b.sanitizer(f.path, n) })
		b.section(f, &f.raw.Propagators, "propagators", func(n *yaml.Node) { b.propagator(f.path, n) })
		b.section(f, &f.raw.Guards, "guards", func(n *yaml.Node) { b.guard(f.path, n) })
	}
	for _, s := range b.sinkKinds {
		bit, ok := b.kindBits[s.name]
		if ok && b.m.RuleOfKind[bitIndex(bit)] < 0 {
			b.fail(nodeError(s.path, s.node, "kind %q is used by a sink but no rule reports it", s.name))
		}
	}
	if len(b.errs) > 0 {
		return nil, errors.Join(b.errs...)
	}
	if err := b.m.Validate(); err != nil {
		return nil, fmt.Errorf("invalid rule model: %w", err)
	}
	return &b.m, nil
}

// fail records an error, keeping at most maxErrors.
func (b *builder) fail(err error) {
	if len(b.errs) < maxErrors {
		b.errs = append(b.errs, err)
	}
}

// section runs one function per entry of a top-level section, after checking
// that the section is a list of mappings. An absent section is empty.
func (b *builder) section(f *ruleFile, n *yaml.Node, name string, each func(*yaml.Node)) {
	if n.Kind == 0 {
		return
	}
	if n.Kind != yaml.SequenceNode {
		b.fail(nodeError(f.path, n, "%s is a list, found %s", name, describe(n)))
		return
	}
	for _, item := range n.Content {
		if item.Kind != yaml.MappingNode {
			b.fail(nodeError(f.path, item, "each entry of %s is a mapping, found %s", name, describe(item)))
			continue
		}
		each(item)
	}
}

// kind declares one taint kind.
func (b *builder) kind(path string, n *yaml.Node) {
	var r rawKind
	if err := decodeStrict(path, n, &r); err != nil {
		b.fail(err)
		return
	}
	id, err := requiredName(path, n, &r.ID, "id")
	if err != nil {
		b.fail(err)
		return
	}
	if !kindIDPattern.MatchString(id) {
		b.fail(nodeError(path, &r.ID, "kind id %q is lower case letters, digits, '-' and '_', starting with a letter", id))
		return
	}
	if r.Description.Kind != 0 {
		if _, err := text(path, &r.Description, "description"); err != nil {
			b.fail(err)
			return
		}
	}
	if first, dup := b.kindIDs[id]; dup {
		b.fail(nodeError(path, &r.ID, "kind %q is already declared at %s:%d", id, first.path, first.line))
		return
	}
	if len(b.m.KindNames) >= taint.MaxKinds {
		b.fail(nodeError(path, &r.ID, "too many kinds; the limit is %d", taint.MaxKinds))
		return
	}
	b.kindIDs[id] = declared{path, r.ID.Line}
	b.kindBits[id] = 1 << len(b.m.KindNames)
	b.m.KindNames = append(b.m.KindNames, id)
}

// rule declares one finding rule and ties it to its kind.
func (b *builder) rule(path string, n *yaml.Node) {
	var r rawRule
	if err := decodeStrict(path, n, &r); err != nil {
		b.fail(err)
		return
	}
	id, err := requiredName(path, n, &r.ID, "id")
	if err != nil {
		b.fail(err)
		return
	}
	if first, dup := b.ruleIDs[id]; dup {
		b.fail(nodeError(path, &r.ID, "rule %q is already declared at %s:%d", id, first.path, first.line))
		return
	}
	b.ruleIDs[id] = declared{path, r.ID.Line}

	kindName, err := requiredName(path, n, &r.Kind, "kind")
	if err != nil {
		b.fail(err)
		return
	}
	bit, err := b.kindRef(path, &r.Kind, kindName)
	if err != nil {
		b.fail(err)
		return
	}
	if prev := b.m.RuleOfKind[bitIndex(bit)]; prev >= 0 {
		b.fail(nodeError(path, &r.Kind, "kind %q is already reported by rule %q", kindName, b.m.Rules[prev].ID))
		return
	}

	rule := domain.Rule{ID: id, Kind: kindName, Precision: "high", Level: domain.LevelError}
	var errs []error
	collect := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	rule.ShortDescription, err = requiredText(path, n, &r.Message, "message")
	collect(err)
	rule.Help, err = requiredText(path, n, &r.Help, "help")
	collect(err)
	rule.Name, rule.FullDescription = rule.ShortDescription, rule.ShortDescription
	if r.Name.Kind != 0 {
		rule.Name, err = text(path, &r.Name, "name")
		collect(err)
	}
	if r.Description.Kind != 0 {
		rule.FullDescription, err = text(path, &r.Description, "description")
		collect(err)
	}
	rule.CWE, err = cwe(path, n, &r.CWE)
	collect(err)
	rule.SecuritySeverity, err = severity(path, n, &r.SecuritySeverity)
	collect(err)
	if r.Precision.Kind != 0 {
		v, err := name(path, &r.Precision, "precision")
		if err == nil && !precisions[v] {
			err = nodeError(path, &r.Precision, "precision is one of very-high, high, medium, low; found %q", v)
		}
		collect(err)
		rule.Precision = v
	}
	if r.Level.Kind != 0 {
		v, err := name(path, &r.Level, "level")
		if err == nil {
			if lv, ok := levels[v]; ok {
				rule.Level = lv
			} else {
				err = nodeError(path, &r.Level, "level is one of error, warning, note; found %q", v)
			}
		}
		collect(err)
	}
	if len(errs) > 0 {
		for _, e := range errs {
			b.fail(e)
		}
		return
	}
	b.m.RuleOfKind[bitIndex(bit)] = len(b.m.Rules)
	b.m.Rules = append(b.m.Rules, rule)
}

// source adds one source: variables, or a call whose result is tainted.
func (b *builder) source(path string, n *yaml.Node) {
	var r rawSource
	if err := decodeStrict(path, n, &r); err != nil {
		b.fail(err)
		return
	}
	id, ok := b.entryID(path, n, &r.ID)
	if !ok {
		return
	}
	s := taint.Source{ID: id, Kinds: b.m.AllKinds()}
	if r.Variable.Kind != 0 {
		if matcherCount(&r.rawMatcher) > 0 {
			b.fail(nodeError(path, n, "a source names variable or one of function, method, construct, not both"))
			return
		}
		if r.UnknownReceiver.Kind != 0 {
			b.fail(nodeError(path, &r.UnknownReceiver, "unknown-receiver applies only to a method matcher"))
			return
		}
		vars, err := variables(path, &r.Variable)
		if err != nil {
			b.fail(err)
			return
		}
		s.Variables = vars
		if r.Arg.Kind != 0 || r.Equals.Kind != 0 {
			b.fail(nodeError(path, n, "arg and equals apply only to a source that is a call"))
			return
		}
		if r.Keys.Kind != 0 {
			if r.Keys.Kind != yaml.SequenceNode || len(r.Keys.Content) == 0 {
				b.fail(nodeError(path, &r.Keys, "keys is a non-empty list of array keys, found %s", describe(&r.Keys)))
				return
			}
			for _, item := range r.Keys.Content {
				key, err := name(path, item, "keys")
				if err != nil {
					b.fail(err)
					return
				}
				s.Keys = append(s.Keys, key)
			}
		}
	} else {
		m, err := matcher(path, n, &r.rawMatcher, "variable, function, method or construct")
		if err != nil {
			b.fail(err)
			return
		}
		s.Matcher = m
		if r.Keys.Kind != 0 {
			b.fail(nodeError(path, &r.Keys, "keys applies only to a source that is a variable"))
			return
		}
		if (r.Arg.Kind != 0) != (r.Equals.Kind != 0) {
			b.fail(nodeError(path, n, "arg and equals are given together"))
			return
		}
		if r.Equals.Kind != 0 {
			if s.Arg, err = argIndex(path, n, &r.Arg, "arg"); err != nil {
				b.fail(err)
				return
			}
			if s.Equals, err = text(path, &r.Equals, "equals"); err != nil {
				b.fail(err)
				return
			}
		}
	}
	if r.Kinds.Kind != 0 {
		k, err := b.kindSet(path, &r.Kinds, "kinds")
		if err != nil {
			b.fail(err)
			return
		}
		s.Kinds = k
	}
	b.m.Sources = append(b.m.Sources, s)
}

// sink adds one sink: an argument position of a call and its kind.
func (b *builder) sink(path string, n *yaml.Node) {
	var r rawSink
	if err := decodeStrict(path, n, &r); err != nil {
		b.fail(err)
		return
	}
	id, ok := b.entryID(path, n, &r.ID)
	if !ok {
		return
	}
	m, err := matcher(path, n, &r.rawMatcher, "function, method or construct")
	if err != nil {
		b.fail(err)
		return
	}
	arg, err := sinkArg(path, n, &r.Arg)
	if err != nil {
		b.fail(err)
		return
	}
	s := taint.Sink{ID: id, Matcher: m, Arg: arg}
	if r.UnlessTrue.Kind != 0 {
		i, err := argIndex(path, n, &r.UnlessTrue, "unless-true")
		if err != nil {
			b.fail(err)
			return
		}
		s.Unless = i + 1
	}
	if r.Result.Kind != 0 {
		if r.Result.Value != "rows" {
			b.fail(nodeError(path, &r.Result, "result is \"rows\" or absent, found %q", r.Result.Value))
			return
		}
		s.Rows = true
	}
	if r.Param.Kind != 0 {
		p, err := name(path, &r.Param, "param")
		if err == nil && !identPattern.MatchString(p) {
			err = nodeError(path, &r.Param, "param is a parameter name without \"$\", found %q", p)
		}
		if err != nil {
			b.fail(err)
			return
		}
		s.Param = p
	}
	kindName, err := requiredName(path, n, &r.Kind, "kind")
	if err != nil {
		b.fail(err)
		return
	}
	bit, err := b.kindRef(path, &r.Kind, kindName)
	if err != nil {
		b.fail(err)
		return
	}
	s.Kind = bit
	b.sinkKinds = append(b.sinkKinds, sinkKindRef{path, &r.Kind, kindName})
	b.m.Sinks = append(b.m.Sinks, s)
}

// sanitizer adds one flow that removes kinds. It flows from every argument
// to the return value unless from and to say otherwise.
func (b *builder) sanitizer(path string, n *yaml.Node) {
	var r rawSanitizer
	if err := decodeStrict(path, n, &r); err != nil {
		b.fail(err)
		return
	}
	id, ok := b.entryID(path, n, &r.ID)
	if !ok {
		return
	}
	m, err := matcher(path, n, &r.rawMatcher, "function, method or construct")
	if err != nil {
		b.fail(err)
		return
	}
	from, to, err := flowEnds(path, &r.From, &r.To)
	if err != nil {
		b.fail(err)
		return
	}
	if r.Removes.Kind == 0 {
		b.fail(nodeError(path, n, "missing required key \"removes\""))
		return
	}
	removes, err := b.kindSet(path, &r.Removes, "removes")
	if err != nil {
		b.fail(err)
		return
	}
	declared := false
	if r.Declared.Kind != 0 {
		if r.Declared.Kind != yaml.ScalarNode || r.Declared.Tag != "!!bool" {
			b.fail(nodeError(path, &r.Declared, "declared is a boolean, found %s", describe(&r.Declared)))
			return
		}
		declared = r.Declared.Value == "true"
		if declared {
			if r.Within.Kind != 0 {
				b.fail(nodeError(path, &r.Within, "a declared sanitizer may not have within"))
				return
			}
			if r.When.Kind != 0 {
				b.fail(nodeError(path, &r.When, "a declared sanitizer may not have when"))
				return
			}
		}
	}
	flow := taint.Flow{ID: id, Matcher: m, From: from, To: to, Removes: removes, Declared: declared}
	if flow.When, err = condition(path, &r.When); err != nil {
		b.fail(err)
		return
	}
	if r.Within.Kind != 0 {
		// The function escapes for one place: for a quoted literal, or for
		// a script of the page.
		where, err := name(path, &r.Within, "within")
		if err != nil {
			b.fail(err)
			return
		}
		switch where {
		case "quotes":
			flow.Removes, flow.Quoted = 0, removes
		case "script":
			flow.Removes, flow.Script = 0, removes
		default:
			b.fail(nodeError(path, &r.Within, "within is quotes or script, found %q", where))
			return
		}
	}
	b.m.Flows = append(b.m.Flows, flow)
}

// guard adds one validation check: a function that returns true only when
// one of its arguments is harmless for the kinds it removes.
func (b *builder) guard(path string, n *yaml.Node) {
	var r rawGuard
	if err := decodeStrict(path, n, &r); err != nil {
		b.fail(err)
		return
	}
	id, ok := b.entryID(path, n, &r.ID)
	if !ok {
		return
	}
	m, err := matcher(path, n, &r.rawMatcher, "function or method")
	if err != nil {
		b.fail(err)
		return
	}
	if m.Kind == taint.MatchConstruct || m.UnknownReceiver {
		b.fail(nodeError(path, n, "a guard is a function or a static method"))
		return
	}
	arg, err := argIndex(path, n, &r.Arg, "arg")
	if err != nil {
		b.fail(err)
		return
	}
	if r.Removes.Kind == 0 {
		b.fail(nodeError(path, n, "missing required key \"removes\""))
		return
	}
	removes, err := b.kindSet(path, &r.Removes, "removes")
	if err != nil {
		b.fail(err)
		return
	}
	g := taint.Guard{ID: id, Matcher: m, Arg: arg, Removes: removes, Pattern: -1}
	if g.When, err = condition(path, &r.When); err != nil {
		b.fail(err)
		return
	}
	if r.SafePattern.Kind != 0 {
		if g.Pattern, err = argIndex(path, n, &r.SafePattern, "safe-pattern"); err != nil {
			b.fail(err)
			return
		}
		if g.Pattern == arg {
			b.fail(nodeError(path, &r.SafePattern, "safe-pattern is another argument than arg"))
			return
		}
	}
	if r.Trusted.Kind != 0 {
		if r.Trusted.Kind != yaml.SequenceNode || len(r.Trusted.Content) == 0 {
			b.fail(nodeError(path, &r.Trusted, "trusted is a list of argument positions, found %s", describe(&r.Trusted)))
			return
		}
		for _, item := range r.Trusted.Content {
			t, err := argIndex(path, n, item, "trusted")
			if err != nil {
				b.fail(err)
				return
			}
			if t == arg {
				b.fail(nodeError(path, item, "trusted lists other arguments than arg"))
				return
			}
			g.Trusted = append(g.Trusted, t)
		}
	}
	b.m.Guards = append(b.m.Guards, g)
}

// condition reads a "when": an argument and the constants it must be one of.
func condition(path string, n *yaml.Node) (taint.Condition, error) {
	var c taint.Condition
	if n.Kind == 0 {
		return c, nil
	}
	var r rawWhen
	if err := decodeStrict(path, n, &r); err != nil {
		return c, err
	}
	arg, err := argIndex(path, n, &r.Arg, "arg")
	if err != nil {
		return c, err
	}
	if r.Is.Kind != yaml.SequenceNode || len(r.Is.Content) == 0 {
		return c, nodeError(path, n, "is lists the constants the argument may be")
	}
	c.Arg = arg
	for _, item := range r.Is.Content {
		v, err := name(path, item, "is")
		if err != nil {
			return taint.Condition{}, err
		}
		c.Values = append(c.Values, strings.ToLower(v))
	}
	return c, nil
}

// argIndex reads an argument position written as a plain non-negative
// integer.
func argIndex(path string, entry, n *yaml.Node, key string) (int, error) {
	if n.Kind == 0 {
		return 0, nodeError(path, entry, "missing required key %q", key)
	}
	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" || !isDecimal(n.Value) {
		return 0, nodeError(path, n, "%s is a non-negative integer in plain decimal, found %s", key, describe(n))
	}
	i, err := strconv.Atoi(n.Value)
	if err != nil || i > maxArgIndex {
		return 0, nodeError(path, n, "%s %s is larger than %d", key, n.Value, maxArgIndex)
	}
	return i, nil
}

// propagator adds one flow that keeps every kind. "from" is required, as a
// propagator from every argument restates the engine default.
func (b *builder) propagator(path string, n *yaml.Node) {
	var r rawPropagator
	if err := decodeStrict(path, n, &r); err != nil {
		b.fail(err)
		return
	}
	id, ok := b.entryID(path, n, &r.ID)
	if !ok {
		return
	}
	m, err := matcher(path, n, &r.rawMatcher, "function, method or construct")
	if err != nil {
		b.fail(err)
		return
	}
	if r.From.Kind == 0 {
		b.fail(nodeError(path, n, "missing required key \"from\""))
		return
	}
	from, to, err := flowEnds(path, &r.From, &r.To)
	if err != nil {
		b.fail(err)
		return
	}
	b.m.Flows = append(b.m.Flows, taint.Flow{ID: id, Matcher: m, From: from, To: to})
}

// entryID reads the id of a source, sink, sanitizer or propagator and checks
// that no other such entry in the merge uses it.
func (b *builder) entryID(path string, entry, n *yaml.Node) (string, bool) {
	id, err := requiredName(path, entry, n, "id")
	if err != nil {
		b.fail(err)
		return "", false
	}
	if first, dup := b.entryIDs[id]; dup {
		b.fail(nodeError(path, n, "id %q is already used at %s:%d", id, first.path, first.line))
		return "", false
	}
	b.entryIDs[id] = declared{path, n.Line}
	return id, true
}

// kindRef resolves a kind name to its bit.
func (b *builder) kindRef(path string, n *yaml.Node, kindName string) (taint.Kinds, error) {
	bit, ok := b.kindBits[kindName]
	if !ok {
		return 0, nodeError(path, n, "kind %q is not declared", kindName)
	}
	return bit, nil
}

// kindSet reads "all" or a non-empty list of declared kinds.
func (b *builder) kindSet(path string, n *yaml.Node, key string) (taint.Kinds, error) {
	if n.Kind == yaml.ScalarNode {
		v, err := name(path, n, key)
		if err != nil {
			return 0, err
		}
		if v != "all" {
			return 0, nodeError(path, n, "%s is all or a list of kinds, found %q", key, v)
		}
		return b.m.AllKinds(), nil
	}
	if n.Kind != yaml.SequenceNode || len(n.Content) == 0 {
		return 0, nodeError(path, n, "%s is all or a non-empty list of kinds", key)
	}
	var set taint.Kinds
	for _, item := range n.Content {
		v, err := name(path, item, key)
		if err != nil {
			return 0, err
		}
		bit, err := b.kindRef(path, item, v)
		if err != nil {
			return 0, err
		}
		set |= bit
	}
	return set, nil
}

// matcherCount counts the matcher keys present in an entry.
func matcherCount(r *rawMatcher) int {
	n := 0
	for _, k := range []*yaml.Node{&r.Function, &r.Method, &r.Construct} {
		if k.Kind != 0 {
			n++
		}
	}
	return n
}

// matcher reads the one matcher key of an entry, plus unknown-receiver.
func matcher(path string, entry *yaml.Node, r *rawMatcher, expected string) (taint.Matcher, error) {
	if matcherCount(r) != 1 {
		return taint.Matcher{}, nodeError(path, entry, "an entry names exactly one of %s", expected)
	}
	if r.UnknownReceiver.Kind != 0 && r.Method.Kind == 0 {
		return taint.Matcher{}, nodeError(path, &r.UnknownReceiver, "unknown-receiver applies only to a method matcher")
	}
	switch {
	case r.Function.Kind != 0:
		fn, err := phpName(path, &r.Function, "function", true)
		if err != nil {
			return taint.Matcher{}, err
		}
		return taint.Matcher{Kind: taint.MatchFunction, Name: fn}, nil
	case r.Construct.Kind != 0:
		c, err := name(path, &r.Construct, "construct")
		if err != nil {
			return taint.Matcher{}, err
		}
		c = strings.ToLower(c)
		if !constructs[c] {
			return taint.Matcher{}, nodeError(path, &r.Construct,
				"unknown construct %q; expected echo, print, exit, eval, include, include_once, require, require_once or shell_exec", c)
		}
		return taint.Matcher{Kind: taint.MatchConstruct, Name: c}, nil
	}
	var mr rawMethod
	if err := decodeStrict(path, &r.Method, &mr); err != nil {
		return taint.Matcher{}, err
	}
	if mr.Class.Kind == 0 || mr.Name.Kind == 0 {
		return taint.Matcher{}, nodeError(path, &r.Method, "method needs both class and name")
	}
	class, err := phpName(path, &mr.Class, "class", true)
	if err != nil {
		return taint.Matcher{}, err
	}
	method, err := phpName(path, &mr.Name, "method name", false)
	if err != nil {
		return taint.Matcher{}, err
	}
	m := taint.Matcher{Kind: taint.MatchMethod, Class: class, Name: method}
	if r.UnknownReceiver.Kind != 0 {
		v, err := name(path, &r.UnknownReceiver, "unknown-receiver")
		if err != nil {
			return taint.Matcher{}, err
		}
		if v != "match" {
			return taint.Matcher{}, nodeError(path, &r.UnknownReceiver, "unknown-receiver accepts only match, found %q", v)
		}
		m.UnknownReceiver = true
	}
	return m, nil
}

// phpName reads a function, class or method name and returns it the way PHP
// compares it: lower case, without a leading backslash. Namespaces are
// allowed only where qualified is true.
func phpName(path string, n *yaml.Node, key string, qualified bool) (string, error) {
	v, err := name(path, n, key)
	if err != nil {
		return "", err
	}
	ok := identPattern.MatchString(v)
	if qualified {
		ok = phpNamePattern.MatchString(v)
	}
	if !ok {
		return "", nodeError(path, n, "%s %q is not a valid PHP name", key, v)
	}
	return strings.ToLower(strings.TrimPrefix(v, `\`)), nil
}

// variables reads one variable name or a non-empty list of them. Names are
// written with "$" and stored without it.
func variables(path string, n *yaml.Node) ([]string, error) {
	items := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		if len(n.Content) == 0 {
			return nil, nodeError(path, n, "variable is a name or a non-empty list of names")
		}
		items = n.Content
	}
	var out []string
	for _, item := range items {
		v, err := name(path, item, "variable")
		if err != nil {
			return nil, err
		}
		if !variablePattern.MatchString(v) {
			return nil, nodeError(path, item, "variable %q is a PHP variable name starting with \"$\"", v)
		}
		out = append(out, v[1:])
	}
	return out, nil
}

// sinkArg reads the "arg" of a sink: a zero-based index in plain decimal, or
// "all".
func sinkArg(path string, entry, n *yaml.Node) (taint.Position, error) {
	if n.Kind == 0 {
		return taint.Position{}, nodeError(path, entry, "missing required key \"arg\"")
	}
	if n.Kind == yaml.ScalarNode && n.Tag == "!!str" && n.Style == 0 && n.Value == "all" {
		return taint.Position{Kind: taint.PosAllArgs}, nil
	}
	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" || !isDecimal(n.Value) {
		return taint.Position{}, nodeError(path, n, "arg is a non-negative integer in plain decimal or all, found %s", describe(n))
	}
	i, err := strconv.Atoi(n.Value)
	if err != nil || i > maxArgIndex {
		return taint.Position{}, nodeError(path, n, "arg %s is larger than %d", n.Value, maxArgIndex)
	}
	return taint.Position{Kind: taint.PosArg, Index: i}, nil
}

// flowEnds reads "from" and "to" of a flow, applying the defaults arg[*] and
// return when they are absent.
func flowEnds(path string, fromNode, toNode *yaml.Node) (from, to taint.Position, err error) {
	from = taint.Position{Kind: taint.PosAllArgs}
	to = taint.Position{Kind: taint.PosReturn}
	if fromNode.Kind != 0 {
		if from, err = position(path, fromNode, "from"); err != nil {
			return from, to, err
		}
		if from.Kind == taint.PosReturn {
			return from, to, nodeError(path, fromNode, "from is arg[N], arg[*] or receiver")
		}
	}
	if toNode.Kind != 0 {
		if to, err = position(path, toNode, "to"); err != nil {
			return from, to, err
		}
		if to.Kind == taint.PosAllArgs {
			return from, to, nodeError(path, toNode, "to is return, receiver or arg[N]")
		}
	}
	return from, to, nil
}

// position reads arg[N], arg[*], receiver or return.
func position(path string, n *yaml.Node, key string) (taint.Position, error) {
	v, err := name(path, n, key)
	if err != nil {
		return taint.Position{}, err
	}
	switch v {
	case "arg[*]":
		return taint.Position{Kind: taint.PosAllArgs}, nil
	case "receiver":
		return taint.Position{Kind: taint.PosReceiver}, nil
	case "return":
		return taint.Position{Kind: taint.PosReturn}, nil
	}
	if m := argPosPattern.FindStringSubmatch(v); m != nil && isDecimal(m[1]) {
		if i, err := strconv.Atoi(m[1]); err == nil && i <= maxArgIndex {
			return taint.Position{Kind: taint.PosArg, Index: i}, nil
		}
	}
	return taint.Position{}, nodeError(path, n, "%s is arg[N], arg[*], receiver or return, found %q", key, v)
}

// cwe reads "CWE-<n>" into its number.
func cwe(path string, entry, n *yaml.Node) (int, error) {
	if n.Kind == 0 {
		return 0, nodeError(path, entry, "missing required key \"cwe\"")
	}
	v, err := name(path, n, "cwe")
	if err != nil {
		return 0, err
	}
	m := cwePattern.FindStringSubmatch(v)
	if m == nil {
		return 0, nodeError(path, n, "cwe is written CWE-<number>, such as CWE-89; found %q", v)
	}
	return strconv.Atoi(m[1])
}

// severity reads security-severity: a quoted decimal from 0.0 to 10.0.
func severity(path string, entry, n *yaml.Node) (string, error) {
	if n.Kind == 0 {
		return "", nodeError(path, entry, "missing required key \"security-severity\"")
	}
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return "", nodeError(path, n, "security-severity is a quoted decimal such as \"8.8\", found %s", describe(n))
	}
	if !severityPattern.MatchString(n.Value) {
		return "", nodeError(path, n, "security-severity is a decimal from 0.0 to 10.0 with at most one decimal place, found %q", n.Value)
	}
	return n.Value, nil
}

// requiredName reads a required single-line name, reporting its absence at
// the entry.
func requiredName(path string, entry, n *yaml.Node, key string) (string, error) {
	if n.Kind == 0 {
		return "", nodeError(path, entry, "missing required key %q", key)
	}
	return name(path, n, key)
}

// requiredText reads a required prose field.
func requiredText(path string, entry, n *yaml.Node, key string) (string, error) {
	if n.Kind == 0 {
		return "", nodeError(path, entry, "missing required key %q", key)
	}
	return text(path, n, key)
}

// name reads a string scalar used as an identifier or a name: not empty, no
// longer than maxNameLen, valid UTF-8, without whitespace or control
// characters. Numbers, booleans and nulls are refused, so YAML never coerces
// a value behind the author's back.
func name(path string, n *yaml.Node, key string) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return "", nodeError(path, n, "%s is a string, found %s", key, describe(n))
	}
	v := n.Value
	if v == "" || len(v) > maxNameLen || !utf8.ValidString(v) {
		return "", nodeError(path, n, "%s is a non-empty string of at most %d bytes", key, maxNameLen)
	}
	for _, c := range v {
		if unicode.IsControl(c) || unicode.IsSpace(c) {
			return "", nodeError(path, n, "%s %q contains whitespace or a control character", key, v)
		}
	}
	return v, nil
}

// text reads a string scalar holding prose: not blank, valid UTF-8, and free
// of control characters other than newline and tab.
func text(path string, n *yaml.Node, key string) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return "", nodeError(path, n, "%s is a string, found %s", key, describe(n))
	}
	v := n.Value
	if strings.TrimSpace(v) == "" || !utf8.ValidString(v) {
		return "", nodeError(path, n, "%s is a non-empty string", key)
	}
	for _, c := range v {
		if unicode.IsControl(c) && c != '\n' && c != '\t' {
			return "", nodeError(path, n, "%s contains the control character %U", key, c)
		}
	}
	return v, nil
}

// bitIndex returns the index of the single bit set in k.
func bitIndex(k taint.Kinds) int {
	for i := range taint.MaxKinds {
		if k == 1<<i {
			return i
		}
	}
	return -1
}
