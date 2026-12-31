/*
 * @file cli_test.go
 * @brief End-to-end tests: golden cases under testdata/cases, exit codes, SARIF output to a file and byte-identical
 * output across runs.
 * @author Santiago Caicedo
 */

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/santyxswc/sink-php/internal/adapters/fs"
	"github.com/santyxswc/sink-php/internal/adapters/phpfrontend"
	"github.com/santyxswc/sink-php/internal/adapters/rules"
	"github.com/santyxswc/sink-php/internal/app"
)

const casesDir = "../../testdata/cases"

// Test cases mark the lines where a finding is expected:
//
//	echo $_GET['q']; // expect: php/reflected-xss
//
// "expect-above:" refers to the previous line, for places where a comment
// cannot share the line. A finding is reported for a whole statement, so an
// expectation is met by a finding whose lines include the marked one. Every
// finding must be expected and every expectation must be met.
//
// The corpus of published vulnerabilities has two more markers. "fp:" is a
// finding the tool reports and should not: it is expected, so that the day
// it goes away the marker is removed. "todo:" is a flaw the tool misses: no
// finding is expected, so that the day it is found the marker becomes
// "expect:".
var expectation = regexp.MustCompile(`(expect|expect-above|fp):\s*([a-z0-9/-]+)`)

// checkProgram scans root as one program and compares the findings with
// the markers in its files. Paths in messages are relative to base. It
// returns the number of findings expected.
func checkProgram(t *testing.T, scanner app.Scanner, base, root string) int {
	t.Helper()
	result, err := scanner.Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Stats.Skipped) != 0 || result.Stats.FilesWithSyntaxErrors != 0 || result.Stats.Files == 0 {
		t.Errorf("test cases must be readable and parse cleanly: %+v", result.Stats)
	}
	if result.Stats.Taint.NotSolved != 0 || result.Stats.Taint.NotSettled != 0 {
		t.Errorf("the analysis did not converge: %+v", result.Stats.Taint)
	}
	name := func(path string) string {
		rel, err := filepath.Rel(base, filepath.FromSlash(path))
		if err != nil {
			t.Fatal(err)
		}
		return filepath.ToSlash(rel)
	}

	type mark struct {
		file string
		line int
		rule string
	}
	for _, f := range result.Findings {
		if f.Snippet == "" || len(f.Trace) < 2 {
			t.Errorf("%s:%d: a finding needs a snippet and a trace: %+v", f.Location.Path, f.Location.Start.Line, f)
		}
	}

	var want []mark
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".php" {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, text := range strings.Split(string(src), "\n") {
			for _, m := range expectation.FindAllStringSubmatch(text, -1) {
				target := i + 1
				if m[1] == "expect-above" {
					target--
				}
				want = append(want, mark{name(path), target, m[2]})
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	met := make([]bool, len(want))
	for _, f := range result.Findings {
		expected := false
		for i, w := range want {
			if w.file == name(f.Location.Path) && w.rule == f.RuleID &&
				f.Location.Start.Line <= w.line && w.line <= f.Location.End.Line {
				met[i], expected = true, true
			}
		}
		if !expected {
			t.Errorf("unexpected finding: %s:%d %s", name(f.Location.Path), f.Location.Start.Line, f.RuleID)
		}
	}
	for i, w := range want {
		if !met[i] {
			t.Errorf("missing finding:    %s:%d %s", w.file, w.line, w.rule)
		}
	}
	return len(want)
}

// newScanner returns a scanner with the built-in rules.
func newScanner(t *testing.T) app.Scanner {
	t.Helper()
	frontend, err := phpfrontend.New()
	if err != nil {
		t.Fatal(err)
	}
	model, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return app.Scanner{Sources: fs.Sources{}, Frontend: frontend, Workers: 4, Model: model}
}

// TestGoldenCases scans every entry of the cases directory as a program of
// its own: a file alone, or a directory whose files belong together.
func TestGoldenCases(t *testing.T) {
	scanner := newScanner(t)
	entries, err := os.ReadDir(casesDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no test cases found")
	}
	total := 0
	for _, entry := range entries {
		t.Run(entry.Name(), func(t *testing.T) {
			total += checkProgram(t, scanner, casesDir, filepath.Join(casesDir, entry.Name()))
		})
	}
	if total == 0 {
		t.Error("the test cases expect no finding at all")
	}
}

const cvesDir = "../../testdata/cves"

// TestPublishedVulnerabilities scans the reproductions of published flaws:
// the shape of the code before the fix, and after it. See the README of
// the directory for what each one stands for.
func TestPublishedVulnerabilities(t *testing.T) {
	scanner := newScanner(t)
	entries, err := os.ReadDir(cvesDir)
	if err != nil {
		t.Fatal(err)
	}
	cases := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		cases++
		for _, state := range []string{"vulnerable", "fixed"} {
			t.Run(entry.Name()+"/"+state, func(t *testing.T) {
				checkProgram(t, scanner, cvesDir, filepath.Join(cvesDir, entry.Name(), state))
			})
		}
	}
	if cases == 0 {
		t.Fatal("no published vulnerability found")
	}
}

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestExitCodes(t *testing.T) {
	clean := filepath.Join(t.TempDir(), "clean.php")
	if err := os.WriteFile(clean, []byte("<?php echo 'hello';\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		args []string
		want int
	}{
		{"findings", []string{"scan", filepath.Join(casesDir, "xss_direct.php")}, exitFindings},
		{"clean", []string{"scan", clean}, exitClean},
		{"missing path", []string{"scan", filepath.Join(t.TempDir(), "nope")}, exitError},
		{"no path", []string{"scan"}, exitError},
		{"unknown format", []string{"scan", "--format", "xml", clean}, exitError},
		{"bad workers", []string{"scan", "--workers", "0", clean}, exitError},
		{"unknown command", []string{"frobnicate"}, exitError},
		{"version", []string{"--version"}, exitClean},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := runCLI(t, tt.args...)
			if code != tt.want {
				t.Errorf("exit code %d, want %d (stderr: %s)", code, tt.want, stderr)
			}
			if tt.want == exitError && !strings.HasPrefix(stderr, "sink-php: ") {
				t.Errorf("errors must be reported on stderr, got %q", stderr)
			}
		})
	}
}

func TestSARIFOutputToFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "report.sarif")
	code, stdout, stderr := runCLI(t, "scan", "--format", "sarif", "-o", out, "--stats", casesDir)
	if code != exitFindings {
		t.Fatalf("exit code %d, want %d (stderr: %s)", code, exitFindings, stderr)
	}
	if stdout != "" {
		t.Errorf("with -o nothing goes to stdout, got %q", stdout)
	}
	if !strings.Contains(stderr, "files analyzed:") {
		t.Errorf("--stats must print to stderr, got %q", stderr)
	}

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatalf("report is not JSON: %v", err)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) == 0 {
		t.Errorf("expected one run with results")
	}
}

func TestOutputIsByteIdenticalAcrossRuns(t *testing.T) {
	_, first, _ := runCLI(t, "scan", "--format", "sarif", casesDir)
	for range 5 {
		if _, again, _ := runCLI(t, "scan", "--format", "sarif", "--workers", "3", casesDir); again != first {
			t.Fatal("two runs over the same input produced different output")
		}
	}
}

func TestDumpCommands(t *testing.T) {
	source := filepath.Join(t.TempDir(), "page.php")
	if err := os.WriteFile(source, []byte("<?php\nif ($a) { echo $_GET['q']; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, stderr := runCLI(t, "dump", "ir", source)
	if code != exitClean {
		t.Fatalf("dump ir: exit code %d (stderr: %s)", code, stderr)
	}
	for _, want := range []string{"func {main}():", "branch $a -> b1, b2", `echo($_GET["q"])`} {
		if !strings.Contains(out, want) {
			t.Errorf("dump ir lacks %q:\n%s", want, out)
		}
	}

	code, out, stderr = runCLI(t, "dump", "cfg", source)
	if code != exitClean {
		t.Fatalf("dump cfg: exit code %d (stderr: %s)", code, stderr)
	}
	if !strings.HasPrefix(out, "digraph cfg {") || !strings.Contains(out, "f0_b0 -> f0_b1") {
		t.Errorf("dump cfg is not a graph:\n%s", out)
	}

	if code, _, _ := runCLI(t, "dump", "ir", filepath.Join(t.TempDir(), "nope.php")); code != exitError {
		t.Errorf("dump of a missing file: exit code %d, want %d", code, exitError)
	}
}

func TestRulesCommands(t *testing.T) {
	code, out, stderr := runCLI(t, "rules", "list")
	if code != exitClean || !strings.Contains(out, "php/sql-injection") || !strings.Contains(out, "CWE-89") {
		t.Errorf("rules list: exit code %d, output %q, stderr %q", code, out, stderr)
	}
	if code, out, _ := runCLI(t, "rules", "validate"); code != exitClean || !strings.HasPrefix(out, "ok: ") {
		t.Errorf("rules validate: exit code %d, output %q", code, out)
	}

	// A project adds a sink of its own and a scan uses it.
	dir := t.TempDir()
	pack := "version: 1\nsinks:\n  - id: app.run-sql\n    function: run_sql\n    arg: 0\n    kind: sql\n"
	if err := os.WriteFile(filepath.Join(dir, "app.yaml"), []byte(pack), 0o644); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "page.php")
	if err := os.WriteFile(source, []byte("<?php\nrun_sql('SELECT ' . $_GET['c']);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "scan", source); code != exitClean {
		t.Errorf("without the pack: exit code %d, want %d", code, exitClean)
	}
	code, out, stderr = runCLI(t, "scan", "--rules", dir, source)
	if code != exitFindings || !strings.Contains(out, "php/sql-injection") {
		t.Errorf("with the pack: exit code %d, output %q, stderr %q", code, out, stderr)
	}
	if code, _, _ := runCLI(t, "rules", "validate", dir); code != exitClean {
		t.Errorf("rules validate of a good pack: exit code %d", code)
	}

	// A broken pack is refused with its position.
	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, "bad.yaml"), []byte("version: 1\nsinks:\n  - id: x\n    function: f\n    arg: 0\n    kind: nope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCLI(t, "rules", "validate", bad)
	if code != exitError || !strings.Contains(stderr, "bad.yaml:6:") {
		t.Errorf("rules validate of a bad pack: exit code %d, stderr %q", code, stderr)
	}
	if code, _, _ := runCLI(t, "scan", "--rules", bad, source); code != exitError {
		t.Errorf("scan with a bad pack: exit code %d, want %d", code, exitError)
	}
}

func TestBaseline(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "page.php")
	sarif := filepath.Join(dir, "known.sarif")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(source, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	write("<?php\n$q = $_GET['q'];\necho $q;\necho $q;\n")
	if code, _, stderr := runCLI(t, "scan", "--format", "sarif", "-o", sarif, source); code != exitFindings {
		t.Fatalf("first scan: exit code %d, stderr %q", code, stderr)
	}

	// The same code, moved down and reformatted, is all known.
	write("<?php\n\n// a comment\n$q  =  $_GET['q'];\n\necho   $q;\necho $q;\n")
	code, out, stderr := runCLI(t, "scan", "--stats", "--baseline", sarif, source)
	if code != exitClean || !strings.Contains(stderr, "findings in baseline:     2") {
		t.Errorf("unchanged code: exit code %d, output %q, stderr %q", code, out, stderr)
	}

	// A new flow is reported; the known ones stay out.
	write("<?php\n$q = $_GET['q'];\necho $q;\necho $q;\nprint $_POST['new'];\n")
	code, out, _ = runCLI(t, "scan", "--baseline", sarif, source)
	if code != exitFindings || !strings.Contains(out, ":5:") || !strings.Contains(out, "1 finding in") {
		t.Errorf("new flow: exit code %d, output %q", code, out)
	}

	// A file that is not a report is an error, not an empty baseline.
	if code, _, _ := runCLI(t, "scan", "--baseline", source, source); code != exitError {
		t.Errorf("bad baseline: exit code %d, want %d", code, exitError)
	}
	if code, _, _ := runCLI(t, "scan", "--baseline", filepath.Join(dir, "missing.sarif"), source); code != exitError {
		t.Errorf("missing baseline: exit code %d, want %d", code, exitError)
	}
}

func TestFailOn(t *testing.T) {
	dir := t.TempDir()
	xss := filepath.Join(dir, "xss.php")   // severity 6.1
	sqli := filepath.Join(dir, "sqli.php") // severity 8.8
	if err := os.WriteFile(xss, []byte("<?php\necho $_GET['q'];\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sqli, []byte("<?php\nmysqli_query($db, 'SELECT ' . $_GET['q']);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		level string
		file  string
		want  int
	}{
		{"any", xss, exitFindings}, {"low", xss, exitFindings}, {"medium", xss, exitFindings},
		{"high", xss, exitClean}, {"critical", xss, exitClean}, {"none", xss, exitClean},
		{"high", sqli, exitFindings}, {"critical", sqli, exitClean}, {"none", sqli, exitClean},
		{"severe", xss, exitError},
	}
	for _, tt := range tests {
		code, out, _ := runCLI(t, "scan", "--fail-on", tt.level, tt.file)
		if code != tt.want {
			t.Errorf("--fail-on %s %s: exit code %d, want %d", tt.level, filepath.Base(tt.file), code, tt.want)
		}
		// The findings are reported whatever the exit status is.
		if tt.want != exitError && !strings.Contains(out, "1 finding in") {
			t.Errorf("--fail-on %s: the finding is missing from the report: %q", tt.level, out)
		}
	}
}

// TestHardening covers what the tool does with a tree prepared by somebody
// else: a report path that is a link, files it cannot read, and comments
// that silence findings.
func TestHardening(t *testing.T) {
	dir := t.TempDir()
	page := filepath.Join(dir, "page.php")
	if err := os.WriteFile(page, []byte("<?php\necho $_GET['a']; // sink-php:ignore\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("the report is not written through a link", func(t *testing.T) {
		target := filepath.Join(t.TempDir(), "target.txt")
		if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(t.TempDir(), "out.sarif")
		if err := os.Symlink(target, out); err != nil {
			t.Skipf("symbolic links unavailable: %v", err)
		}
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"scan", "--format", "sarif", "-o", out, page}, &stdout, &stderr); code != 2 {
			t.Errorf("exit code %d, want 2; stderr: %s", code, stderr.String())
		}
		if got, _ := os.ReadFile(target); string(got) != "keep" {
			t.Errorf("the target of the link was overwritten: %q", got)
		}
	})

	t.Run("suppressions can be turned off", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"scan", page}, &stdout, &stderr); code != 0 {
			t.Errorf("with the comment: exit code %d, want 0\n%s", code, stdout.String())
		}
		stdout.Reset()
		if code := run(context.Background(), []string{"scan", "--no-suppressions", page}, &stdout, &stderr); code != 1 || !strings.Contains(stdout.String(), "php/reflected-xss") {
			t.Errorf("with --no-suppressions: exit code %d, want 1 and the finding\n%s", code, stdout.String())
		}
	})

	t.Run("what was not read is said", func(t *testing.T) {
		tree := t.TempDir()
		if err := os.WriteFile(filepath.Join(tree, "ok.php"), []byte("<?php\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(page, filepath.Join(tree, "link.php")); err != nil {
			t.Skipf("symbolic links unavailable: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(tree, "vendor"), 0o755); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"scan", tree}, &stdout, &stderr); code != 0 {
			t.Errorf("exit code %d, want 0", code)
		}
		// The link is an omission; the vendor directory is a choice.
		if !strings.Contains(stderr.String(), "1 paths were skipped") {
			t.Errorf("no warning about the link on standard error: %q", stderr.String())
		}
		stderr.Reset()
		run(context.Background(), []string{"scan", "--stats", tree}, &stdout, &stderr)
		for _, want := range []string{"link.php: symbolic link, not followed", "vendor: directory left out of the scan"} {
			if !strings.Contains(stderr.String(), want) {
				t.Errorf("--stats does not list %q:\n%s", want, stderr.String())
			}
		}

		// With --strict an incomplete scan is a failed scan, and the report
		// is still written.
		stdout.Reset()
		stderr.Reset()
		if code := run(context.Background(), []string{"scan", "--strict", "--format", "sarif", tree}, &stdout, &stderr); code != 2 {
			t.Errorf("--strict: exit code %d, want 2", code)
		}
		if !strings.Contains(stderr.String(), "the scan is incomplete: 1 paths skipped") {
			t.Errorf("--strict: standard error: %q", stderr.String())
		}
		if !strings.Contains(stdout.String(), `"id": "path-skipped"`) {
			t.Errorf("--strict: the report does not name the skipped path:\n%s", stdout.String())
		}
		// The vendor directory alone is a choice, not an omission.
		if err := os.Remove(filepath.Join(tree, "link.php")); err != nil {
			t.Fatal(err)
		}
		if code := run(context.Background(), []string{"scan", "--strict", tree}, &stdout, &stderr); code != 0 {
			t.Errorf("--strict with nothing skipped: exit code %d, want 0", code)
		}
	})

	t.Run("a function that needs too much room is cut short", func(t *testing.T) {
		// A state entry for each pair of branch and variable: 3000 of
		// each would take gigabytes.
		var src strings.Builder
		src.WriteString("<?php $v = $_GET['x']; while ($c) {")
		for i := range 3000 {
			fmt.Fprintf(&src, " if ($c%d) { $v%d = $v; } else { $v = $v%d; }", i, i, i)
		}
		src.WriteString(" } echo $v;\n")
		big := filepath.Join(t.TempDir(), "big.php")
		if err := os.WriteFile(big, []byte(src.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		var stdout, stderr bytes.Buffer
		run(context.Background(), []string{"scan", big}, &stdout, &stderr)
		runtime.ReadMemStats(&after)
		if !strings.Contains(stderr.String(), "the analysis of 1 functions was cut short") {
			t.Errorf("no warning on standard error: %q", stderr.String())
		}
		if grown := (after.TotalAlloc - before.TotalAlloc) >> 20; grown > 2048 {
			t.Errorf("the scan allocated %d MB", grown)
		}
	})

	t.Run("code nested too deep is said", func(t *testing.T) {
		deep := filepath.Join(t.TempDir(), "deep.php")
		src := "<?php\n" + strings.Repeat("if ($a) {", 600) + "echo $_GET['a'];" + strings.Repeat("}", 600) + "\n"
		if err := os.WriteFile(deep, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		run(context.Background(), []string{"scan", "--stats", deep}, &stdout, &stderr)
		if !strings.Contains(stderr.String(), "nested deeper than") {
			t.Errorf("--stats does not say that part of the file was left out:\n%s", stderr.String())
		}
	})
}

// BenchmarkScan measures a whole scan: reading, parsing, lowering and the
// taint analysis. It scans the test cases, or the directory named by
// SINKPHP_CORPUS when a larger program is at hand:
//
//	SINKPHP_CORPUS=/path/to/laravel/framework go test ./cmd/sink-php -run '^$' -bench Scan -benchmem
func BenchmarkScan(b *testing.B) {
	root := os.Getenv("SINKPHP_CORPUS")
	if root == "" {
		root = casesDir
	}
	frontend, err := phpfrontend.New()
	if err != nil {
		b.Fatal(err)
	}
	model, err := rules.Builtin()
	if err != nil {
		b.Fatal(err)
	}
	scanner := app.Scanner{Sources: fs.Sources{}, Frontend: frontend, Workers: 4, Model: model}

	var lines, files int
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		result, err := scanner.Scan(context.Background(), root)
		if err != nil {
			b.Fatal(err)
		}
		lines, files = result.Stats.Lines, result.Stats.Files
	}
	b.StopTimer()
	seconds := b.Elapsed().Seconds() / float64(b.N)
	b.ReportMetric(float64(lines)/seconds, "lines/s")
	b.ReportMetric(float64(files), "files")
}

// TestDeclaredSanitizer scans, with the shipped rules, a program whose own
// function a rule file calls a sanitizer of its first argument: the findings
// through that argument are gone, the one through the second argument stays,
// and the candidates say by which parameter the data went in.
func TestDeclaredSanitizer(t *testing.T) {
	source := t.TempDir()
	program := `<?php
function clean_input($v) { $v = trim($v); return str_replace(array('<', '>'), '', $v); }
function pick($a, $b) { return $b . $a; }
$name = clean_input($_GET['name']);
echo $name;
echo pick($_GET['first'], 'x');
echo pick('x', $_GET['second']);
`
	if err := os.WriteFile(filepath.Join(source, "page.php"), []byte(program), 0o644); err != nil {
		t.Fatal(err)
	}
	pack := t.TempDir()
	entries := `version: 1

sanitizers:
  - id: test.clean_input
    function: clean_input
    from: arg[0]
    removes: [html]
    declared: true
  - id: test.pick
    function: pick
    from: arg[0]
    removes: [html]
    declared: true
`
	if err := os.WriteFile(filepath.Join(pack, "own.yaml"), []byte(entries), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, stderr := runCLI(t, "scan", source)
	if code != exitFindings || strings.Count(out, "[php/reflected-xss]") != 3 {
		t.Fatalf("without the rule file: status %d, want three findings\n%s%s", code, out, stderr)
	}
	code, out, stderr = runCLI(t, "scan", "--rules", pack, source)
	if code != exitFindings || strings.Count(out, "[php/reflected-xss]") != 1 || !strings.Contains(out, `$_GET["second"]`) {
		t.Fatalf("with the rule file: status %d, want only the finding of the second argument\n%s%s", code, out, stderr)
	}

	_, out, stderr = runCLI(t, "scan", "--format", "candidates", source)
	var report struct {
		Candidates []struct {
			Function string
			Findings []struct{ Params []int }
		}
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("the candidates are not JSON: %v\n%s%s", err, out, stderr)
	}
	got := map[string][]int{}
	for _, c := range report.Candidates {
		for _, f := range c.Findings {
			got[c.Function] = append(got[c.Function], f.Params...)
		}
	}
	slices.Sort(got["pick"])
	if !slices.Equal(got["clean_input"], []int{0}) || !slices.Equal(got["pick"], []int{0, 1}) {
		t.Errorf("the parameters of the candidates are %v, want clean_input [0] and pick [0 1]", got)
	}
}
