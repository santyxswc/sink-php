/*
 * @file parse.go
 * @brief Syntactic layer of the loader: composes one rule file into a YAML node tree, rejects every construct the
 * format forbids (anchors, aliases, merge keys, tags, duplicate keys, deep nesting, extra documents) with its
 * position, and decodes the sections with unknown keys disallowed.
 * @author Santiago Caicedo
 */

package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"

	yaml "go.yaml.in/yaml/v4"
)

// maxDepth bounds the nesting of a rule file. The format needs four levels;
// the margin leaves room for later versions.
const maxDepth = 32

// formatVersion is the only value of the top-level "version" key this loader
// reads.
const formatVersion = "1"

// Error is a problem in a rule file, at a line and column of that file.
type Error struct {
	Path   string // slash-separated
	Line   int    // from 1
	Column int    // from 1, in characters
	Msg    string
}

// Error formats the problem as file:line:column: message.
func (e *Error) Error() string {
	return fmt.Sprintf("%s:%d:%d: %s", e.Path, e.Line, e.Column, e.Msg)
}

// errorAt builds an Error, clamping unknown positions to 1.
func errorAt(path string, line, col int, format string, args ...any) *Error {
	return &Error{Path: path, Line: max(line, 1), Column: max(col, 1), Msg: fmt.Sprintf(format, args...)}
}

// nodeError builds an Error at the position of a node.
func nodeError(path string, n *yaml.Node, format string, args ...any) *Error {
	line, col := 1, 1
	if n != nil {
		line, col = n.Line, n.Column
	}
	return errorAt(path, line, col, format, args...)
}

// ruleFile is one parsed rule file: its sections, still as nodes so that
// semantic errors can point into the file.
type ruleFile struct {
	path string
	root *yaml.Node
	raw  rawFile
}

// rawFile is the top level of a rule file.
type rawFile struct {
	Version     yaml.Node `yaml:"version"`
	Kinds       yaml.Node `yaml:"kinds"`
	Rules       yaml.Node `yaml:"rules"`
	Sources     yaml.Node `yaml:"sources"`
	Sinks       yaml.Node `yaml:"sinks"`
	Sanitizers  yaml.Node `yaml:"sanitizers"`
	Propagators yaml.Node `yaml:"propagators"`
	Guards      yaml.Node `yaml:"guards"`
}

// rawKind is an entry of "kinds".
type rawKind struct {
	ID          yaml.Node `yaml:"id"`
	Description yaml.Node `yaml:"description"`
}

// rawRule is an entry of "rules".
type rawRule struct {
	ID               yaml.Node `yaml:"id"`
	Kind             yaml.Node `yaml:"kind"`
	Name             yaml.Node `yaml:"name"`
	Message          yaml.Node `yaml:"message"`
	Description      yaml.Node `yaml:"description"`
	Help             yaml.Node `yaml:"help"`
	CWE              yaml.Node `yaml:"cwe"`
	SecuritySeverity yaml.Node `yaml:"security-severity"`
	Precision        yaml.Node `yaml:"precision"`
	Level            yaml.Node `yaml:"level"`
}

// rawMatcher holds the keys that select calls, shared by every model entry.
type rawMatcher struct {
	Function        yaml.Node `yaml:"function"`
	Method          yaml.Node `yaml:"method"`
	Construct       yaml.Node `yaml:"construct"`
	UnknownReceiver yaml.Node `yaml:"unknown-receiver"`
}

// rawMethod is the value of a "method" matcher.
type rawMethod struct {
	Class yaml.Node `yaml:"class"`
	Name  yaml.Node `yaml:"name"`
}

// rawSource is an entry of "sources".
type rawSource struct {
	ID         yaml.Node `yaml:"id"`
	Variable   yaml.Node `yaml:"variable"`
	Keys       yaml.Node `yaml:"keys"`
	Arg        yaml.Node `yaml:"arg"`
	Equals     yaml.Node `yaml:"equals"`
	Kinds      yaml.Node `yaml:"kinds"`
	rawMatcher `yaml:",inline"`
}

// rawSink is an entry of "sinks".
type rawSink struct {
	ID         yaml.Node `yaml:"id"`
	Arg        yaml.Node `yaml:"arg"`
	Param      yaml.Node `yaml:"param"`
	Kind       yaml.Node `yaml:"kind"`
	UnlessTrue yaml.Node `yaml:"unless-true"`
	Result     yaml.Node `yaml:"result"`
	rawMatcher `yaml:",inline"`
}

// rawSanitizer is an entry of "sanitizers".
type rawSanitizer struct {
	ID         yaml.Node `yaml:"id"`
	From       yaml.Node `yaml:"from"`
	To         yaml.Node `yaml:"to"`
	Removes    yaml.Node `yaml:"removes"`
	Within     yaml.Node `yaml:"within"`
	When       yaml.Node `yaml:"when"`
	Declared   yaml.Node `yaml:"declared"`
	rawMatcher `yaml:",inline"`
}

// rawGuard is an entry of "guards".
type rawGuard struct {
	ID          yaml.Node `yaml:"id"`
	Arg         yaml.Node `yaml:"arg"`
	Removes     yaml.Node `yaml:"removes"`
	Trusted     yaml.Node `yaml:"trusted"`
	SafePattern yaml.Node `yaml:"safe-pattern"`
	When        yaml.Node `yaml:"when"`
	rawMatcher  `yaml:",inline"`
}

// rawWhen is the value of "when".
type rawWhen struct {
	Arg yaml.Node `yaml:"arg"`
	Is  yaml.Node `yaml:"is"`
}

// rawPropagator is an entry of "propagators".
type rawPropagator struct {
	ID         yaml.Node `yaml:"id"`
	From       yaml.Node `yaml:"from"`
	To         yaml.Node `yaml:"to"`
	rawMatcher `yaml:",inline"`
}

// parseFile turns the bytes of one rule file into a ruleFile, or into an
// error that names the position of the first problem. It never panics: a
// failure inside the YAML library is reported as an error of the file.
func parseFile(path string, data []byte) (f *ruleFile, err error) {
	defer func() {
		if r := recover(); r != nil {
			f, err = nil, errorAt(path, 1, 1, "YAML parser failure: %v", r)
		}
	}()
	if len(data) > MaxFileSize {
		return nil, errorAt(path, 1, 1, "file is larger than the limit of %d bytes", MaxFileSize)
	}
	doc, err := compose(path, data)
	if err != nil {
		return nil, err
	}
	if err := walk(path, doc, 0); err != nil {
		return nil, err
	}
	root := doc
	if doc.Kind == yaml.DocumentNode {
		if len(doc.Content) != 1 {
			return nil, nodeError(path, doc, "a rule file holds one mapping")
		}
		root = doc.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return nil, nodeError(path, root, "the top level of a rule file is a mapping that starts with version: %s", formatVersion)
	}
	if err := checkVersion(path, root); err != nil {
		return nil, err
	}
	f = &ruleFile{path: path, root: root}
	if err := decodeStrict(path, root, &f.raw); err != nil {
		return nil, err
	}
	return f, nil
}

// compose parses exactly one YAML document into a node tree. Tags are
// resolved but nothing is decoded, so aliases are not expanded yet.
func compose(path string, data []byte) (*yaml.Node, error) {
	loader, err := yaml.NewLoader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%s: creating YAML loader: %w", path, err)
	}
	var doc yaml.Node
	if err := loader.Load(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errorAt(path, 1, 1, "empty file; a rule file starts with version: %s", formatVersion)
		}
		return nil, yamlError(path, err)
	}
	var next yaml.Node
	switch err := loader.Load(&next); {
	case errors.Is(err, io.EOF):
	case err != nil:
		return nil, yamlError(path, err)
	default:
		return nil, nodeError(path, &next, "a rule file holds exactly one YAML document")
	}
	return &doc, nil
}

// yamlError converts an error of the YAML library into an Error with the
// position the library reports.
func yamlError(path string, err error) error {
	var le *yaml.LoadError
	if errors.As(err, &le) {
		return errorAt(path, le.Mark.Line, le.Mark.Column, "%s", le.Message)
	}
	var les *yaml.LoadErrors
	if errors.As(err, &les) && len(les.Errors) > 0 {
		e := les.Errors[0]
		return errorAt(path, e.Mark.Line, e.Mark.Column, "%s", e.Message)
	}
	return errorAt(path, 1, 1, "%v", err)
}

// walk rejects, anywhere in the tree, the constructs the format forbids:
// aliases, anchors, explicit tags (including the non-specific "!"), merge
// keys, keys that are not plain scalars, duplicate keys and nesting deeper
// than maxDepth. It runs before any decoding, so an alias bomb is refused
// before it can be expanded.
func walk(path string, n *yaml.Node, depth int) error {
	if depth > maxDepth {
		return nodeError(path, n, "nesting is deeper than %d levels", maxDepth)
	}
	if n.Kind == yaml.AliasNode {
		return nodeError(path, n, "aliases are not allowed in rule files")
	}
	if n.Anchor != "" {
		return nodeError(path, n, "anchors are not allowed in rule files")
	}
	if n.Style&yaml.TaggedStyle != 0 || n.Tag == "!" {
		return nodeError(path, n, "explicit tags are not allowed in rule files")
	}
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			if err := walk(path, c, depth+1); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		if len(n.Content)%2 != 0 {
			return nodeError(path, n, "malformed mapping")
		}
		seen := make(map[string]*yaml.Node, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind == yaml.ScalarNode && (k.Tag == "!!merge" || k.Value == "<<" && k.Style == 0) {
				return nodeError(path, k, "merge keys (<<) are not allowed in rule files")
			}
			if err := walk(path, k, depth+1); err != nil {
				return err
			}
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" {
				return nodeError(path, k, "mapping keys are plain strings")
			}
			if first, dup := seen[k.Value]; dup {
				return nodeError(path, k, "duplicate key %q, first set at line %d", k.Value, first.Line)
			}
			seen[k.Value] = k
			if err := walk(path, v, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkVersion requires the top-level "version: 1", written as a plain
// decimal integer. It runs before key checks so that a file of a newer
// version is reported as such rather than as a list of unknown keys.
func checkVersion(path string, root *yaml.Node) error {
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "version" {
			continue
		}
		v := root.Content[i+1]
		if v.Kind != yaml.ScalarNode || v.Tag != "!!int" || !isDecimal(v.Value) {
			return nodeError(path, v, "version is a plain integer, such as version: %s", formatVersion)
		}
		if v.Value != formatVersion {
			return nodeError(path, v, "unsupported version %s; this loader reads version %s", v.Value, formatVersion)
		}
		return nil
	}
	return nodeError(path, root, "missing required key \"version\"")
}

// decodeStrict decodes a mapping node into one of the raw structs. Keys the
// struct does not declare are reported at the key's position; the library's
// own known-fields check then runs as a second guard.
func decodeStrict(path string, n *yaml.Node, out any) error {
	if n.Kind != yaml.MappingNode {
		return nodeError(path, n, "expected a mapping, found %s", describe(n))
	}
	allowed := keysOf(reflect.TypeOf(out).Elem())
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if !slices.Contains(allowed, k.Value) {
			return nodeError(path, k, "unknown key %q; expected one of %s", k.Value, strings.Join(allowed, ", "))
		}
	}
	if err := n.Load(out, yaml.WithKnownFields()); err != nil {
		return yamlError(path, err)
	}
	return nil
}

// keysOf lists the YAML keys a raw struct accepts, following inline fields.
func keysOf(t reflect.Type) []string {
	var keys []string
	for i := range t.NumField() {
		f := t.Field(i)
		name, opts, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if opts == "inline" {
			keys = append(keys, keysOf(f.Type)...)
			continue
		}
		if name != "" && name != "-" {
			keys = append(keys, name)
		}
	}
	return keys
}

// describe names the kind of a node for error messages.
func describe(n *yaml.Node) string {
	switch n.Kind {
	case yaml.MappingNode:
		return "a mapping"
	case yaml.SequenceNode:
		return "a list"
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			return "an empty value"
		}
		return fmt.Sprintf("the scalar %q", n.Value)
	default:
		return "an unexpected node"
	}
}

// isDecimal reports whether s is a non-negative integer in plain decimal:
// digits only, no sign, no underscore, no leading zero.
func isDecimal(s string) bool {
	if s == "" || len(s) > 1 && s[0] == '0' {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
