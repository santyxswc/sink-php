/*
 * @file frontend_test.go
 * @brief Tests of the PHP frontend: reported and safe expressions, positions with multi-byte text, syntax errors,
 * cancellation, deep nesting and a fuzz target.
 * @author Santiago Caicedo
 */

package phpfrontend

import (
	"context"
	"strings"
	"testing"

	"github.com/santyxswc/sink-php/internal/adapters/rules"
	"github.com/santyxswc/sink-php/internal/app"
	"github.com/santyxswc/sink-php/internal/domain"
	"github.com/santyxswc/sink-php/internal/ir"
	"github.com/santyxswc/sink-php/internal/taint"
)

func newWorker(t testing.TB) app.Worker {
	t.Helper()
	frontend, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	w, err := frontend.NewWorker()
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	t.Cleanup(w.Close)
	return w
}

func analyze(t testing.TB, w app.Worker, src string) app.FileResult {
	t.Helper()
	res, err := w.Analyze(context.Background(), "test.php", []byte(src))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	return res
}

func TestSyntaxErrorsAreCountedNotFatal(t *testing.T) {
	w := newWorker(t)
	res := analyze(t, w, "<?php\nfunction broken( {\necho $_GET['q'];\n")
	if res.ErrorNodes+res.MissingNodes == 0 {
		t.Error("expected ERROR or MISSING nodes for broken source")
	}
	if res.Lines != 3 {
		t.Errorf("got %d lines, want 3", res.Lines)
	}
}

func TestLineCount(t *testing.T) {
	tests := map[string]int{"": 0, "a": 1, "a\n": 1, "a\nb": 2, "\n\n": 2}
	for src, want := range tests {
		if got := countLines([]byte(src)); got != want {
			t.Errorf("countLines(%q) = %d, want %d", src, got, want)
		}
	}
}

func TestCancelledContext(t *testing.T) {
	w := newWorker(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// Large enough for the parser to consult the progress callback.
	src := []byte("<?php\n" + strings.Repeat("echo $_GET['q'];\n", 50_000))
	if _, err := w.Analyze(ctx, "big.php", src); err == nil {
		t.Fatal("expected an error from a cancelled context")
	}

	// The worker must be usable again after a cancelled parse.
	res := analyze(t, w, `<?php echo $_GET['q'];`)
	if res.IR == nil || len(res.IR.Functions) != 1 || res.Lines != 1 {
		t.Errorf("after cancellation: got %+v, want one lowered function", res)
	}
}

func TestDeepNestingDoesNotOverflow(t *testing.T) {
	w := newWorker(t)
	depth := 20_000
	src := "<?php echo " + strings.Repeat("(", depth) + "$_GET['q']" + strings.Repeat(")", depth) + ";"
	// The finding is beyond the depth bound and is deliberately missed; the
	// point is that analysis ends.
	if _, err := w.Analyze(context.Background(), "deep.php", []byte(src)); err != nil {
		t.Fatalf("Analyze: %v", err)
	}
}

// FuzzAnalyze checks the contract for untrusted input: any byte sequence
// yields a result or an error, never a crash. The lowered code must satisfy
// the invariants of the IR, the taint analysis must terminate on it, and
// the positions of what it reports must stay in range.
func FuzzAnalyze(f *testing.F) {
	seeds := []string{
		"",
		`<?php echo $_GET['q'];`,
		"<?php $a[\"\\0*\\0k\"]['b'] = $_GET['q']; echo $a[\"\\0*\\0k\"]['b']; $o->{\"\\x01\"} = $a; $_SESSION[\"\\0\" . $i]['c'] = $o; echo $_SESSION[\"\\x03\"];",
		`<p><?= $_POST['a'] ?? '' ?></p>`,
		"<?php echo <<<EOT\n{$_GET['q']}\nEOT;\n",
		`<?php echo "a $_GET[q] {$_COOKIE['c']}" . $_REQUEST['r'];`,
		"<?php function broken( { echo $_GET['q'];",
		"<?php echo $_GET['\xff\xfe'];",
		`<?php echo $x ? $_GET['a'] : ($_GET['b'] ?: $_GET['c']);`,
		"<?php try { foreach ($a as $k => [$x, $y]) { if ($x) continue; return f($y); } } catch (E $e) { } finally { g(); }",
		"<?php try { return f(); } finally { g(); done: }",
		"<?php $f = fn($x) => $x . $y; $g = function () use (&$z) { yield $z; }; class C { function m() { return static::$p[1] ?? new self; } }",
		"<?php switch ($a) { case 1: $b .= \"x{$c['k']}\"; default: goto end; } end: $r = match($a) { 1, 2 => $b, default => throw new E };",
		"<?php namespace A; use B\\{C, function d}; [$a, [$b]] = $c; $$n = &$o->p; `ls $x`; echo <<<T\n $v {$w->q()}\nT;\n",
		"<?php $y = $x; $x = $_GET['q']; include 'host.php'; function g() { global $y; include 'host.php'; echo $y; } extract($_POST);",
		"<?php class K extends Controller { function a($id, Request $r) { return view('v', ['a' => $r->x])->with('b', $id); } }",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	w := newWorker(f)
	model, err := rules.Builtin()
	if err != nil {
		f.Fatal(err)
	}
	// A second file that includes the fuzzed one, at the top level and
	// inside a function, so that flows across files are exercised too.
	host, err := w.Analyze(context.Background(), "host.php", []byte(
		"<?php\nfunction host($a) {\n  include 'fuzz.php';\n  return $x . $a;\n}\n"+
			"$x = $_GET['x'];\nrequire __DIR__ . '/fuzz.php';\necho host($_POST['a']), $y;\n"))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		res, err := w.Analyze(context.Background(), "fuzz.php", src)
		if err != nil {
			return
		}
		verify(t, res.IR)
		lines := countLines(src)
		check := func(loc domain.Location) {
			start, end := loc.Start, loc.End
			if start.Line < 1 || start.Column < 1 || end.Line < start.Line {
				t.Fatalf("invalid location %+v", loc)
			}
			if start.Line > lines+1 || end.Line > lines+1 {
				t.Fatalf("location %+v outside a file of %d lines", loc, lines)
			}
		}
		findings, stats := taint.Analyze(context.Background(), model, []*ir.File{res.IR, host.IR}, 2)
		if stats.NotSolved != 0 {
			t.Fatalf("the dataflow of %d functions did not converge", stats.NotSolved)
		}
		for _, finding := range findings {
			if finding.Location.Path != "fuzz.php" {
				continue // positions in the host file are not about the input
			}
			check(finding.Location)
			for _, step := range finding.Trace {
				if step.Location.Path == "fuzz.php" {
					check(step.Location)
				}
			}
		}
	})
}
