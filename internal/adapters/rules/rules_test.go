/*
 * @file rules_test.go
 * @brief Tests of the rule loader: the embedded default pack, merging, semantic checks and determinism.
 * @author Santiago Caicedo
 */

package rules

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/santyxswc/sink-php/internal/domain"
	"github.com/santyxswc/sink-php/internal/taint"
)

// header is the minimal declaration most test files build on.
const header = `version: 1
kinds:
  - id: sql
  - id: html
rules:
  - id: php/sql-injection
    kind: sql
    cwe: CWE-89
    security-severity: "8.8"
    message: SQL injection
    help: Bind it.
  - id: php/reflected-xss
    kind: html
    cwe: CWE-79
    security-severity: "6.1"
    message: XSS
    help: Escape it.
`

// loadFiles loads an in-memory pack made of the given files, all placed in
// the directory "pack".
func loadFiles(t *testing.T, files map[string]string) (*taint.Model, error) {
	t.Helper()
	fsys := fstest.MapFS{}
	for name, body := range files {
		fsys["pack/"+name] = &fstest.MapFile{Data: []byte(body)}
	}
	return LoadFS(fsys, "pack")
}

// findSink returns the sink with an id, failing the test if it is missing.
func findSink(t *testing.T, m *taint.Model, id string) taint.Sink {
	t.Helper()
	for _, s := range m.Sinks {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("sink %q not found", id)
	return taint.Sink{}
}

// findFlow returns the flow with an id, failing the test if it is missing.
func findFlow(t *testing.T, m *taint.Model, id string) taint.Flow {
	t.Helper()
	for _, f := range m.Flows {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("flow %q not found", id)
	return taint.Flow{}
}

// kind returns the bit of a kind the model must declare.
func kind(t *testing.T, m *taint.Model, name string) taint.Kinds {
	t.Helper()
	k, ok := m.Kind(name)
	if !ok {
		t.Fatalf("kind %q not declared", name)
	}
	return k
}

// TestDefaultPack checks that the embedded pack loads and that
// representative entries land in the model as written.
func TestDefaultPack(t *testing.T) {
	m, err := Default()
	if err != nil {
		t.Fatalf("Default: %v", err)
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	sql, html := kind(t, m, "sql"), kind(t, m, "html")
	shell, include, path := kind(t, m, "shell"), kind(t, m, "include"), kind(t, m, "path")
	code, unser := kind(t, m, "code"), kind(t, m, "unserialize")
	all := sql | html | shell | include | path | code | unser

	if got := m.KindNames; !reflect.DeepEqual(got, []string{"sql", "html", "shell", "include", "path", "code", "unserialize"}) {
		t.Errorf("KindNames = %v", got)
	}
	r := m.Rules[m.RuleOfKind[0]]
	if r.ID != "php/sql-injection" || r.CWE != 89 || r.SecuritySeverity != "8.8" || r.Level != domain.LevelError ||
		r.Precision != "high" || r.Kind != "sql" || r.Name != "SQL injection" || r.Help == "" || r.FullDescription == "" {
		t.Errorf("sql rule = %+v", r)
	}
	x := m.Rules[m.RuleOfKind[1]]
	if x.ID != "php/reflected-xss" || x.CWE != 79 || x.SecuritySeverity != "6.1" ||
		x.ShortDescription != "Request data is written to the HTML response without escaping" ||
		!strings.HasPrefix(x.FullDescription, "A value taken from the HTTP request is written") {
		t.Errorf("xss rule = %+v", x)
	}
	newRules := []struct {
		kind, id string
		cwe      int
		severity string
	}{
		{"shell", "php/command-injection", 78, "9.8"},
		{"include", "php/file-inclusion", 98, "9.8"},
		{"path", "php/path-traversal", 22, "7.5"},
		{"code", "php/code-injection", 94, "9.8"},
		{"unserialize", "php/unsafe-deserialization", 502, "8.1"},
	}
	for i, want := range newRules {
		r := m.Rules[m.RuleOfKind[i+2]]
		if r.ID != want.id || r.Kind != want.kind || r.CWE != want.cwe || r.SecuritySeverity != want.severity ||
			r.Name == r.ShortDescription || r.Help == "" || r.FullDescription == r.ShortDescription {
			t.Errorf("%s rule = %+v", want.kind, r)
		}
	}

	tests := []struct {
		name string
		got  any
		want any
	}{
		{"mysqli_query", findSink(t, m, "php.mysqli-query"), taint.Sink{
			ID: "php.mysqli-query", Matcher: taint.Matcher{Kind: taint.MatchFunction, Name: "mysqli_query"},
			Arg: taint.Position{Kind: taint.PosArg, Index: 1}, Kind: sql, Rows: true}},
		{"PDO::prepare", findSink(t, m, "php.pdo.prepare"), taint.Sink{
			ID: "php.pdo.prepare", Matcher: taint.Matcher{Kind: taint.MatchMethod, Class: "pdo", Name: "prepare", UnknownReceiver: true},
			Arg: taint.Position{Kind: taint.PosArg, Index: 0}, Kind: sql, Rows: true}},
		{"echo", findSink(t, m, "php.echo"), taint.Sink{
			ID: "php.echo", Matcher: taint.Matcher{Kind: taint.MatchConstruct, Name: "echo"},
			Arg: taint.Position{Kind: taint.PosAllArgs}, Kind: html}},
		{"htmlspecialchars", findFlow(t, m, "php.htmlspecialchars"), taint.Flow{
			ID: "php.htmlspecialchars", Matcher: taint.Matcher{Kind: taint.MatchFunction, Name: "htmlspecialchars"},
			From: taint.Position{Kind: taint.PosArg, Index: 0}, To: taint.Position{Kind: taint.PosReturn}, Removes: html}},
		{"intval", findFlow(t, m, "php.intval"), taint.Flow{
			ID: "php.intval", Matcher: taint.Matcher{Kind: taint.MatchFunction, Name: "intval"},
			From: taint.Position{Kind: taint.PosAllArgs}, To: taint.Position{Kind: taint.PosReturn}, Removes: all}},
		{"system", findSink(t, m, "php.system"), taint.Sink{
			ID: "php.system", Matcher: taint.Matcher{Kind: taint.MatchFunction, Name: "system"},
			Arg: taint.Position{Kind: taint.PosArg, Index: 0}, Kind: shell}},
		{"backticks", findSink(t, m, "php.backtick"), taint.Sink{
			ID: "php.backtick", Matcher: taint.Matcher{Kind: taint.MatchConstruct, Name: "shell_exec"},
			Arg: taint.Position{Kind: taint.PosAllArgs}, Kind: shell}},
		{"basename", findFlow(t, m, "php.basename"), taint.Flow{
			ID: "php.basename", Matcher: taint.Matcher{Kind: taint.MatchFunction, Name: "basename"},
			From: taint.Position{Kind: taint.PosArg, Index: 0}, To: taint.Position{Kind: taint.PosReturn}, Removes: path | include}},
		{"base64_encode keeps path, include and code", findFlow(t, m, "php.base64-encode").Removes, sql | html | shell | unser},
		{"SplFileObject constructor", findSink(t, m, "php.splfileobject.construct").Matcher, taint.Matcher{
			Kind: taint.MatchMethod, Class: "splfileobject", Name: "__construct"}},
		{"querySingle lower-cased", findSink(t, m, "php.sqlite3.query-single").Matcher, taint.Matcher{
			Kind: taint.MatchMethod, Class: "sqlite3", Name: "querysingle", UnknownReceiver: true}},
		{"str_replace propagator", findFlow(t, m, "php.str-replace.arg2"), taint.Flow{
			ID: "php.str-replace.arg2", Matcher: taint.Matcher{Kind: taint.MatchFunction, Name: "str_replace"},
			From: taint.Position{Kind: taint.PosArg, Index: 2}, To: taint.Position{Kind: taint.PosReturn}}},
		{"superglobals", m.Sources[0], taint.Source{
			ID: "php.superglobals", Variables: []string{"_GET", "_POST", "_REQUEST", "_COOKIE"}, Kinds: all}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !reflect.DeepEqual(tt.got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", tt.got, tt.want)
			}
		})
	}
}

// TestDeterministic loads the default pack twice and expects equal models.
func TestDeterministic(t *testing.T) {
	a, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Error("two loads of the default pack differ")
	}
}

// TestMerge checks that kinds and rules declared in one file are used by
// another, and that files are read in name order.
func TestMerge(t *testing.T) {
	m, err := loadFiles(t, map[string]string{
		"b.yaml": "version: 1\nsinks:\n  - id: s.echo\n    construct: echo\n    arg: all\n    kind: html\n",
		"a.yml":  header + "sinks:\n  - id: s.query\n    function: mysql_query\n    arg: 0\n    kind: sql\n",
		"c.txt":  "not a rule file",
	})
	if err != nil {
		t.Fatalf("LoadFS: %v", err)
	}
	var ids []string
	for _, s := range m.Sinks {
		ids = append(ids, s.ID)
	}
	if !reflect.DeepEqual(ids, []string{"s.query", "s.echo"}) {
		t.Errorf("sinks = %v", ids)
	}
}

// TestLoadDirs merges a directory on disk with the default pack.
func TestLoadDirs(t *testing.T) {
	dir := t.TempDir()
	body := "version: 1\nsinks:\n  - id: custom.run-query\n    method: { class: '\\App\\Db', name: runQuery }\n    arg: 0\n    kind: sql\n"
	if err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := LoadDirs(dir)
	if err != nil {
		t.Fatalf("LoadDirs: %v", err)
	}
	s := findSink(t, m, "custom.run-query")
	if s.Matcher != (taint.Matcher{Kind: taint.MatchMethod, Class: `app\db`, Name: "runquery"}) {
		t.Errorf("matcher = %+v", s.Matcher)
	}

	dup := "version: 1\nsinks:\n  - id: php.echo\n    construct: print\n    arg: all\n    kind: html\n"
	if err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(dup), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDirs(dir); err == nil || !strings.HasPrefix(err.Error(), filepath.ToSlash(dir)+"/custom.yaml:3:9: ") {
		t.Errorf("duplicate of a default id: err = %v", err)
	}
	if _, err := LoadDirs(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing directory accepted")
	}
}

// TestSemanticErrors covers the checks that need the whole merge, each with
// the exact position reported.
func TestSemanticErrors(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string // prefix of the error
	}{
		{"duplicate id across files", map[string]string{
			"a.yaml": header + "sinks:\n  - id: x\n    function: f\n    arg: 0\n    kind: sql\n",
			"b.yaml": "version: 1\nsanitizers:\n  - id: x\n    function: g\n    removes: all\n",
		}, `pack/b.yaml:3:9: id "x" is already used at pack/a.yaml:19`},
		{"guard on a construct", map[string]string{
			"a.yaml": header + "guards:\n  - id: g\n    construct: echo\n    arg: 0\n    removes: all\n",
		}, `pack/a.yaml:19:5: a guard is a function or a static method`},
		{"guard on any receiver", map[string]string{
			"a.yaml": header + "guards:\n  - id: g\n    method: { class: A, name: ok }\n    unknown-receiver: match\n    arg: 0\n    removes: all\n",
		}, `pack/a.yaml:19:5: a guard is a function or a static method`},
		{"when without constants", map[string]string{
			"a.yaml": header + "sanitizers:\n  - id: s\n    function: f\n    removes: all\n    when: { arg: 1 }\n",
		}, `pack/a.yaml:22:11: is lists the constants`},
		{"when without arg", map[string]string{
			"a.yaml": header + "sanitizers:\n  - id: s\n    function: f\n    removes: all\n    when: { is: [A] }\n",
		}, `pack/a.yaml:22:11: missing required key "arg"`},
		{"within something else than quotes or a script", map[string]string{
			"a.yaml": header + "sanitizers:\n  - id: s\n    function: esc\n    removes: [sql]\n    within: brackets\n",
		}, `pack/a.yaml:22:13: within is quotes or script, found "brackets"`},
		{"guard without arg", map[string]string{
			"a.yaml": header + "guards:\n  - id: g\n    function: ok\n    removes: all\n",
		}, `pack/a.yaml:19:5: missing required key "arg"`},
		{"guard that trusts its own argument", map[string]string{
			"a.yaml": header + "guards:\n  - id: g\n    function: ok\n    arg: 0\n    trusted: [0]\n    removes: all\n",
		}, `pack/a.yaml:22:15: trusted lists other arguments than arg`},
		{"duplicate kind", map[string]string{
			"a.yaml": header,
			"b.yaml": "version: 1\nkinds:\n  - id: sql\n",
		}, `pack/b.yaml:3:9: kind "sql" is already declared at pack/a.yaml:3`},
		{"duplicate rule id", map[string]string{"a.yaml": header + `  - id: php/sql-injection
    kind: html
    cwe: CWE-1
    security-severity: "1.0"
    message: m
    help: h
`}, `pack/a.yaml:18:9: rule "php/sql-injection" is already declared`},
		{"two rules for one kind", map[string]string{"a.yaml": header + `  - id: other
    kind: sql
    cwe: CWE-1
    security-severity: "1.0"
    message: m
    help: h
`}, `pack/a.yaml:19:11: kind "sql" is already reported by rule "php/sql-injection"`},
		{"kind used but not declared", map[string]string{
			"a.yaml": header + "sinks:\n  - id: x\n    function: f\n    arg: 0\n    kind: shell\n",
		}, `pack/a.yaml:22:11: kind "shell" is not declared`},
		{"removes an undeclared kind", map[string]string{
			"a.yaml": header + "sanitizers:\n  - id: x\n    function: f\n    removes: [sql, xml]\n",
		}, `pack/a.yaml:21:20: kind "xml" is not declared`},
		{"sink kind without a rule", map[string]string{
			"a.yaml": "version: 1\nkinds:\n  - id: sql\nsinks:\n  - id: x\n    function: f\n    arg: 0\n    kind: sql\n",
		}, `pack/a.yaml:8:11: kind "sql" is used by a sink but no rule reports it`},
		{"missing required key", map[string]string{
			"a.yaml": header + "sinks:\n  - id: x\n    function: f\n    kind: sql\n",
		}, `pack/a.yaml:19:5: missing required key "arg"`},
		{"missing rule help", map[string]string{
			"a.yaml": "version: 1\nkinds: [{id: sql}]\nrules:\n  - id: r\n    kind: sql\n    cwe: CWE-89\n    security-severity: \"8.8\"\n    message: m\n",
		}, `pack/a.yaml:4:5: missing required key "help"`},
		{"two matchers", map[string]string{
			"a.yaml": header + "sinks:\n  - id: x\n    function: f\n    construct: echo\n    arg: 0\n    kind: sql\n",
		}, `pack/a.yaml:19:5: an entry names exactly one of function, method or construct`},
		{"no matcher", map[string]string{
			"a.yaml": header + "sinks:\n  - id: x\n    arg: 0\n    kind: sql\n",
		}, `pack/a.yaml:19:5: an entry names exactly one of`},
		{"source with variable and function", map[string]string{
			"a.yaml": header + "sources:\n  - id: x\n    variable: $_GET\n    function: f\n",
		}, `pack/a.yaml:19:5: a source names variable or one of`},
		{"variable without dollar", map[string]string{
			"a.yaml": header + "sources:\n  - id: x\n    variable: [_GET]\n",
		}, `pack/a.yaml:20:16: variable "_GET" is a PHP variable name`},
		{"bad cwe", map[string]string{
			"a.yaml": strings.Replace(header, "CWE-89", "89", 1),
		}, `pack/a.yaml:8:10: cwe is a string, found the scalar "89"`},
		{"severity not quoted", map[string]string{
			"a.yaml": strings.Replace(header, `"8.8"`, "8.8", 1),
		}, `pack/a.yaml:9:24: security-severity is a quoted decimal`},
		{"severity out of range", map[string]string{
			"a.yaml": strings.Replace(header, `"8.8"`, `"10.5"`, 1),
		}, `pack/a.yaml:9:24: security-severity is a decimal from 0.0 to 10.0`},
		{"bad level", map[string]string{
			"a.yaml": strings.Replace(header, "help: Bind it.\n", "help: Bind it.\n    level: fatal\n", 1),
		}, `pack/a.yaml:12:12: level is one of error, warning, note`},
		{"bad precision", map[string]string{
			"a.yaml": strings.Replace(header, "help: Bind it.\n", "help: Bind it.\n    precision: total\n", 1),
		}, `pack/a.yaml:12:16: precision is one of very-high, high, medium, low`},
		{"arg is all or an integer", map[string]string{
			"a.yaml": header + "sinks:\n  - id: x\n    function: f\n    arg: every\n    kind: sql\n",
		}, `pack/a.yaml:21:10: arg is a non-negative integer in plain decimal or all`},
		{"negative arg", map[string]string{
			"a.yaml": header + "sinks:\n  - id: x\n    function: f\n    arg: -1\n    kind: sql\n",
		}, `pack/a.yaml:21:10: arg is a non-negative integer`},
		{"removes empty list", map[string]string{
			"a.yaml": header + "sanitizers:\n  - id: x\n    function: f\n    removes: []\n",
		}, `pack/a.yaml:21:14: removes is all or a non-empty list of kinds`},
		{"unknown-receiver other value", map[string]string{
			"a.yaml": header + "sinks:\n  - id: x\n    method: {class: A, name: b}\n    unknown-receiver: yes\n    arg: 0\n    kind: sql\n",
		}, `pack/a.yaml:21:23: unknown-receiver accepts only match`},
		{"unknown-receiver on a function", map[string]string{
			"a.yaml": header + "sinks:\n  - id: x\n    function: f\n    unknown-receiver: match\n    arg: 0\n    kind: sql\n",
		}, `pack/a.yaml:21:23: unknown-receiver applies only to a method matcher`},
		{"method without class", map[string]string{
			"a.yaml": header + "sinks:\n  - id: x\n    method: {name: b}\n    arg: 0\n    kind: sql\n",
		}, `pack/a.yaml:20:13: method needs both class and name`},
		{"unknown key inside method", map[string]string{
			"a.yaml": header + "sinks:\n  - id: x\n    method: {class: A, name: b, static: x}\n    arg: 0\n    kind: sql\n",
		}, `pack/a.yaml:20:33: unknown key "static"`},
		{"bad position", map[string]string{
			"a.yaml": header + "propagators:\n  - id: x\n    function: f\n    from: arg[01]\n",
		}, `pack/a.yaml:21:11: from is arg[N], arg[*], receiver or return`},
		{"propagator without from", map[string]string{
			"a.yaml": header + "propagators:\n  - id: x\n    function: f\n",
		}, `pack/a.yaml:19:5: missing required key "from"`},
		{"unknown construct", map[string]string{
			"a.yaml": header + "sinks:\n  - id: x\n    construct: printf\n    arg: 0\n    kind: html\n",
		}, `pack/a.yaml:20:16: unknown construct "printf"`},
		{"bad function name", map[string]string{
			"a.yaml": header + "sinks:\n  - id: x\n    function: my func\n    arg: 0\n    kind: html\n",
		}, `pack/a.yaml:20:15: function "my func" contains whitespace`},
		{"control character in id", map[string]string{
			"a.yaml": header + "sinks:\n  - id: \"x\\u0007\"\n    function: f\n    arg: 0\n    kind: html\n",
		}, `pack/a.yaml:19:9: id "x\a" contains whitespace or a control character`},
		{"id is a number", map[string]string{
			"a.yaml": header + "sinks:\n  - id: 12\n    function: f\n    arg: 0\n    kind: html\n",
		}, `pack/a.yaml:19:9: id is a string, found the scalar "12"`},
		{"section is not a list", map[string]string{
			"a.yaml": header + "sinks: {id: x}\n",
		}, `pack/a.yaml:18:8: sinks is a list, found a mapping`},
		{"empty section", map[string]string{
			"a.yaml": header + "sinks:\n",
		}, `pack/a.yaml:18:7: sinks is a list, found an empty value`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadFiles(t, tt.files)
			if err == nil {
				t.Fatalf("loaded without error, want %q", tt.want)
			}
			if !strings.HasPrefix(err.Error(), tt.want) {
				t.Errorf("error = %q\nwant prefix %q", err, tt.want)
			}
		})
	}
}

// TestEmptyDirectory rejects a pack directory with no rule file.
func TestEmptyDirectory(t *testing.T) {
	fsys := fstest.MapFS{"pack/readme.txt": &fstest.MapFile{Data: []byte("x")}}
	if _, err := LoadFS(fsys, "pack"); err == nil {
		t.Error("empty pack accepted")
	}
	if _, err := LoadFS(fsys); err == nil {
		t.Error("no directories accepted")
	}
}

// TestDeclaredSanitizer checks the declared key on sanitizers.
func TestDeclaredSanitizer(t *testing.T) {
	// declared: true parses and is carried into the model.
	m, err := loadFiles(t, map[string]string{
		"a.yaml": header + `
sanitizers:
  - id: acme.clean
    function: clean_input
    from: arg[0]
    removes: [html]
    declared: true
`,
	})
	if err != nil {
		t.Fatalf("LoadFS: %v", err)
	}
	f := findFlow(t, m, "acme.clean")
	if !f.Declared {
		t.Errorf("declared not carried into model: %+v", f)
	}
	if f.From.Kind != taint.PosArg || f.From.Index != 0 {
		t.Errorf("from = %+v, want arg[0]", f.From)
	}
	if f.To.Kind != taint.PosReturn {
		t.Errorf("to = %+v, want return", f.To)
	}
	if f.Removes != kind(t, m, "html") {
		t.Errorf("removes = %v, want html", f.Removes)
	}

	// declared: false is the default.
	m, err = loadFiles(t, map[string]string{
		"a.yaml": header + `
sanitizers:
  - id: acme.clean2
    function: clean_input
    removes: all
`,
	})
	if err != nil {
		t.Fatalf("LoadFS: %v", err)
	}
	f = findFlow(t, m, "acme.clean2")
	if f.Declared {
		t.Errorf("declared default is true, want false: %+v", f)
	}

	// declared on a propagator is an error.
	_, err = loadFiles(t, map[string]string{
		"a.yaml": header + `
propagators:
  - id: acme.prop
    function: foo
    from: arg[0]
    declared: true
`,
	})
	if err == nil || !strings.Contains(err.Error(), "unknown key \"declared\"") {
		t.Errorf("declared on propagator: err = %v", err)
	}

	// declared on a source is an error.
	_, err = loadFiles(t, map[string]string{
		"a.yaml": header + `
sources:
  - id: acme.src
    function: foo
    declared: true
`,
	})
	if err == nil || !strings.Contains(err.Error(), "unknown key \"declared\"") {
		t.Errorf("declared on source: err = %v", err)
	}

	// declared on a sink is an error.
	_, err = loadFiles(t, map[string]string{
		"a.yaml": header + `
sinks:
  - id: acme.sink
    function: foo
    arg: 0
    kind: sql
    declared: true
`,
	})
	if err == nil || !strings.Contains(err.Error(), "unknown key \"declared\"") {
		t.Errorf("declared on sink: err = %v", err)
	}

	// declared on a guard is an error.
	_, err = loadFiles(t, map[string]string{
		"a.yaml": header + `
guards:
  - id: acme.guard
    function: foo
    arg: 0
    removes: all
    declared: true
`,
	})
	if err == nil || !strings.Contains(err.Error(), "unknown key \"declared\"") {
		t.Errorf("declared on guard: err = %v", err)
	}

	// declared: true with within is an error.
	_, err = loadFiles(t, map[string]string{
		"a.yaml": header + `
sanitizers:
  - id: acme.clean3
    function: foo
    removes: [html]
    declared: true
    within: quotes
`,
	})
	if err == nil || !strings.Contains(err.Error(), "a declared sanitizer may not have within") {
		t.Errorf("declared with within: err = %v", err)
	}

	// declared: true with when is an error.
	_, err = loadFiles(t, map[string]string{
		"a.yaml": header + `
sanitizers:
  - id: acme.clean4
    function: foo
    removes: [html]
    declared: true
    when: { arg: 1, is: [A] }
`,
	})
	if err == nil || !strings.Contains(err.Error(), "a declared sanitizer may not have when") {
		t.Errorf("declared with when: err = %v", err)
	}

	// declared with non-boolean is an error.
	_, err = loadFiles(t, map[string]string{
		"a.yaml": header + `
sanitizers:
  - id: acme.clean5
    function: foo
    removes: [html]
    declared: "yes"
`,
	})
	if err == nil || !strings.Contains(err.Error(), "declared is a boolean") {
		t.Errorf("declared non-boolean: err = %v", err)
	}
}
