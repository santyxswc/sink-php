/*
 * @file engine_test.go
 * @brief End-to-end tests of the taint analysis: PHP source is lowered by the real frontend and analyzed with the
 * built-in rules; each case states the lines and rules that must be reported, and nothing else may be.
 * @author Santiago Caicedo
 */

package taint_test

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/santyxswc/sink-php/internal/adapters/phpfrontend"
	"github.com/santyxswc/sink-php/internal/adapters/rules"
	"github.com/santyxswc/sink-php/internal/domain"
	"github.com/santyxswc/sink-php/internal/ir"
	"github.com/santyxswc/sink-php/internal/taint"
)

const (
	xss  = "php/reflected-xss"
	sqli = "php/sql-injection"
)

// analyze lowers the sources and runs the taint analysis on them as one
// program. Sources are named a.php, b.php, ... in order; a source that
// starts with a line "@path" is given that path instead.
func analyze(t *testing.T, sources ...string) []domain.Finding {
	return analyzeWithModel(t, func() (*taint.Model, error) { return rules.Builtin() }, sources...)
}

// analyzeWithRules loads a model from the given YAML rule string and runs
// the analysis. The rule string is a complete rule file (with version: 1).
func analyzeWithRules(t *testing.T, ruleYAML string, sources ...string) []domain.Finding {
	t.Helper()
	model, err := loadModelFromString(t, ruleYAML)
	if err != nil {
		t.Fatal(err)
	}
	return analyzeWithModel(t, func() (*taint.Model, error) { return model, nil }, sources...)
}

// loadModelFromString parses a rule file from a string.
func loadModelFromString(t *testing.T, yaml string) (*taint.Model, error) {
	t.Helper()
	fsys := fstest.MapFS{"pack/test.yaml": &fstest.MapFile{Data: []byte(yaml)}}
	return rules.LoadFS(fsys, "pack")
}

// analyzeWithModel runs the analysis with a model provider function.
func analyzeWithModel(t *testing.T, modelFn func() (*taint.Model, error), sources ...string) []domain.Finding {
	t.Helper()
	frontend, err := phpfrontend.New()
	if err != nil {
		t.Fatal(err)
	}
	worker, err := frontend.NewWorker()
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	model, err := modelFn()
	if err != nil {
		t.Fatal(err)
	}
	var files []*ir.File
	for i, src := range sources {
		name := string(rune('a'+i)) + ".php"
		if rest, ok := strings.CutPrefix(src, "@"); ok {
			name, src, _ = strings.Cut(rest, "\n")
		}
		res, err := worker.Analyze(context.Background(), name, []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if res.ErrorNodes+res.MissingNodes != 0 {
			t.Fatalf("%s does not parse cleanly", name)
		}
		for _, fn := range res.IR.Functions {
			if err := fn.Verify(); err != nil {
				t.Fatal(err)
			}
		}
		files = append(files, res.IR)
	}
	findings, stats, err := taint.AnalyzeSettled(context.Background(), model, files, 4)
	if err != nil {
		t.Fatal(err)
	}
	if alone, _ := taint.Analyze(context.Background(), model, files, 1); !reflect.DeepEqual(alone, findings) {
		t.Fatalf("one worker finds %v, four find %v", summarize(alone), summarize(findings))
	}
	if stats.NotSolved != 0 || stats.NotSettled != 0 {
		t.Fatalf("the analysis did not converge: %+v", stats)
	}
	return findings
}

// summarize renders findings as "file:line rule", sorted.
func summarize(findings []domain.Finding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, fmt.Sprintf("%s:%d %s", f.Location.Path, f.Location.Start.Line, f.RuleID))
	}
	sort.Strings(out)
	return out
}

// at builds the expectation for a finding in a.php.
func at(line int, rule string) string { return fmt.Sprintf("a.php:%d %s", line, rule) }

type testCase struct {
	name string
	src  string
	want []string
}

func run(t *testing.T, tests []testCase) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := summarize(analyze(t, "<?php\n"+tt.src))
			want := append([]string{}, tt.want...)
			sort.Strings(want)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("source:\n%s\n got: %v\nwant: %v", tt.src, got, want)
			}
		})
	}
}

func TestSourcesReachSinks(t *testing.T) {
	run(t, []testCase{
		{"echo", `echo $_GET['q'];`, []string{at(2, xss)}},
		{"print", `print $_POST['q'];`, []string{at(2, xss)}},
		{"exit", `exit($_COOKIE['q']);`, []string{at(2, xss)}},
		{"die", `die("bad " . $_REQUEST['q']);`, []string{at(2, xss)}},
		{"printf", `printf("%s", $_GET['q']);`, []string{at(2, xss)}},
		{"concatenation", `echo 'a' . $_GET['q'] . 'b';`, []string{at(2, xss)}},
		{"interpolation", `echo "a {$_GET['q']} b";`, []string{at(2, xss)}},
		{"simple interpolation", `echo "a $_GET[q] b";`, []string{at(2, xss)}},
		{"heredoc", "echo <<<EOT\n{$_GET['q']}\nEOT;\n", []string{at(2, xss)}},
		{"null coalescing", `echo $_GET['q'] ?? '';`, []string{at(2, xss)}},
		{"ternary branch", `echo $ok ? $_GET['q'] : '';`, []string{at(2, xss)}},
		{"short ternary", `echo $_GET['q'] ?: 'none';`, []string{at(2, xss)}},
		{"nested subscript", `echo $_POST['a']['b'];`, []string{at(2, xss)}},
		{"one finding per sink", `echo $_GET['a'], $_GET['b'];`, []string{at(2, xss)}},
		{"through a variable", "$q = $_GET['q'];\necho $q;", []string{at(3, xss)}},
		{"through two variables", "$a = $_GET['q'];\n$b = $a;\n$c = \"<b>$b</b>\";\necho $c;", []string{at(5, xss)}},
		{"compound assignment", "$html = '<p>';\n$html .= $_GET['q'];\necho $html;", []string{at(4, xss)}},
		{"mysqli_query", "$id = $_GET['id'];\nmysqli_query($db, \"SELECT * FROM t WHERE id = $id\");", []string{at(3, sqli)}},
		{"query method", `$pdo->query("SELECT * FROM t WHERE id = " . $_GET['id']);`, []string{at(2, sqli)}},
		{"prepare with tainted text", `$st = $pdo->prepare("SELECT * FROM t WHERE n = '" . $_POST['n'] . "'");`, []string{at(2, sqli)}},
		{"sprintf", "$sql = sprintf(\"SELECT * FROM t WHERE n = '%s'\", $_GET['n']);\nmysqli_query($db, $sql);", []string{at(3, sqli)}},
		{"both rules", "$v = $_GET['v'];\necho $v;\nmysqli_query($db, \"SELECT $v\");", []string{at(3, xss), at(4, sqli)}},
		{"extract", "extract($_GET);\necho $name;", []string{at(3, xss)}},
		{"foreach value", "foreach ($_GET as $v) {\n  echo $v;\n}", []string{at(3, xss)}},
		{"foreach key", "foreach ($_POST as $k => $v) {\n  echo $k;\n}", []string{at(3, xss)}},
		{"loop carried", "$out = '';\nforeach ($rows as $r) {\n  echo $out;\n  $out = $_GET['q'];\n}", []string{at(4, xss)}},
		{"string cast", `echo (string) $_GET['q'];`, []string{at(2, xss)}},
		{"propagator", `echo strtoupper(trim($_GET['q']));`, []string{at(2, xss)}},
		{"unknown function propagates", `echo my_unknown_helper($_GET['q']);`, []string{at(2, xss)}},
	})
}

func TestSafeCodeIsNotReported(t *testing.T) {
	run(t, []testCase{
		{"html sanitizer", `echo htmlspecialchars($_GET['q']);`, nil},
		{"int cast", `echo (int) $_GET['q'];`, nil},
		{"intval", `mysqli_query($db, "SELECT * FROM t WHERE id = " . intval($_GET['id']));`, nil},
		{"arithmetic", `echo $_GET['q'] + 1;`, nil},
		{"condition only", `echo $_GET['q'] ? 'a' : 'b';`, nil},
		{"comparison", "if ($_GET['mode'] === 'x') {\n  echo 'mode x';\n}", nil},
		{"count", `echo count($_POST);`, nil},
		{"ordinary variable", `echo $rows['q'];`, nil},
		{"not a sink", `$q = $_GET['q'];`, nil},
		{"overwritten", "$q = $_GET['q'];\n$q = 'safe';\necho $q;", nil},
		{"sanitized in place", "$q = $_GET['q'];\n$q = htmlspecialchars($q);\necho $q;", nil},
		{"bound parameter", "$st = $pdo->prepare('SELECT * FROM t WHERE id = ?');\n$st->execute([$_GET['id']]);", nil},
		{"isset", `echo isset($_GET['q']);`, nil},
		{"unset", "$q = $_GET['q'];\nunset($q);\necho $q;", nil},
		{"other key of the array", "$row = ['id' => 7, 'name' => $_GET['n']];\necho $row['id'];", nil},
		{"other property", "$o->name = $_GET['n'];\necho $o->id;", nil},
		{"inline html", `?><p>$_GET['q']</p>`, nil},
	})
}

func TestKindsAreTrackedSeparately(t *testing.T) {
	run(t, []testCase{
		{"html escaping does not stop sql", "$n = htmlspecialchars($_GET['n']);\nmysqli_query($db, \"SELECT * FROM t WHERE n = '$n'\");", []string{at(3, sqli)}},
		{"sql escaping does not stop html", "$n = mysqli_real_escape_string($db, $_GET['n']);\necho $n;", []string{at(3, xss)}},
		{"sql escaping stops sql", "$n = mysqli_real_escape_string($db, $_GET['n']);\nmysqli_query($db, \"SELECT * FROM t WHERE n = '$n'\");", nil},
		{"both escapes", "$n = htmlspecialchars(addslashes($_GET['n']));\necho $n;\nmysqli_query($db, \"SELECT '$n'\");", nil},
		{"sanitized on one branch only", "$n = $_GET['n'];\nif ($ok) {\n  $n = htmlspecialchars($n);\n}\necho $n;", []string{at(6, xss)}},
		{"sanitized on both branches", "$n = $_GET['n'];\nif ($ok) {\n  $n = htmlspecialchars($n);\n} else {\n  $n = strip_tags($n);\n}\necho $n;", nil},
		{"each kind keeps its own path", "$n = $_GET['n'];\nif ($ok) {\n  $n = htmlspecialchars($n);\n} else {\n  $n = addslashes($n);\n}\necho $n;\nmysqli_query($db, \"SELECT '$n'\");",
			[]string{at(8, xss), at(9, sqli)}},
	})
}

func TestFieldsAndArrays(t *testing.T) {
	run(t, []testCase{
		{"array key", "$row = ['id' => 7, 'name' => $_GET['n']];\necho $row['name'];", []string{at(3, xss)}},
		{"whole array", "$row = ['id' => 7, 'name' => $_GET['n']];\necho implode(',', $row);", []string{at(3, xss)}},
		{"append", "$parts = [];\n$parts[] = $_GET['q'];\necho $parts[0];", []string{at(4, xss)}},
		{"computed key", "$a[$k] = $_GET['q'];\necho $a['x'];", []string{at(3, xss)}},
		{"property", "$o->name = $_GET['n'];\necho $o->name;", []string{at(3, xss)}},
		{"field overwritten", "$a['x'] = $_GET['q'];\n$a['x'] = 'safe';\necho $a['x'];", nil},
		{"copy keeps fields", "$a = ['x' => $_GET['q'], 'y' => 1];\n$b = $a;\necho $b['y'];\necho $b['x'];", []string{at(5, xss)}},
		{"destructuring", "[$a, $b] = [$_GET['q'], 'safe'];\necho $b;\necho $a;", []string{at(4, xss)}},
		{"positional element", "$a = ['safe', $_GET['q']];\necho $a[0];\necho $a[1];", []string{at(4, xss)}},
		{"nested path", "$a['x']['y'] = $_GET['q'];\necho $a['x']['z'];\necho $a['w'];\necho $a['x']['y'];\necho implode($a['x']);", []string{at(5, xss), at(6, xss)}},
		{"static property", "Config::$title = $_GET['t'];\necho Config::$title;\necho Config::$other;", []string{at(3, xss)}},
		{"compact", "$name = $_GET['n'];\n$id = 1;\n$data = compact('name', 'id');\necho $data['id'];\necho $data['name'];", []string{at(6, xss)}},
	})
}

func TestMoreSources(t *testing.T) {
	run(t, []testCase{
		{"filled by reference", "preg_match('@^(.+?)/?$@', $_SERVER['REQUEST_URI'], $found);\necho $found[1];\nparse_str($_SERVER['QUERY_STRING'], $q);\necho $q['a'];\npreg_match('/x/', 'constant', $found);\necho $found[0];",
			[]string{at(3, xss), at(5, xss)}},
		{"request headers", "echo $_SERVER['HTTP_USER_AGENT'];\necho $_SERVER['REQUEST_URI'];\necho $_SERVER['DOCUMENT_ROOT'];\necho $_SERVER[$k];",
			[]string{at(2, xss), at(3, xss)}},
		{"uploaded file", "$f = $_FILES['doc'];\nmove_uploaded_file($_FILES['doc']['tmp_name'], '/srv/up/' . $_FILES['doc']['name']);\nmove_uploaded_file($_FILES['doc']['tmp_name'], '/srv/up/x');",
			[]string{at(3, "php/path-traversal")}},
		{"request body", "$in = json_decode(file_get_contents('php://input'), true);\nsystem('ping ' . $in['host']);\necho file_get_contents('/etc/motd');",
			[]string{at(3, "php/command-injection")}},
		{"request body through a stream", "$h = fopen('php://input', 'r');\n$body = stream_get_contents($h);\necho $body;\n$g = fopen('/tmp/x', 'r');\necho fread($g, 10);",
			[]string{at(4, xss)}},
		{"file contents are not the path", "$name = $_GET['f'];\n$text = file_get_contents('/srv/docs/' . basename($name));\necho $text;", nil},
	})
}

func TestValidationGuards(t *testing.T) {
	run(t, []testCase{
		{"exit unless numeric", "$id = $_GET['id'];\nif (!is_numeric($id)) {\n  exit;\n}\nmysqli_query($db, \"SELECT $id\");\necho $id;", nil},
		{"only inside the checked branch", "$id = $_GET['id'];\nif (ctype_digit($id)) {\n  echo $id;\n}\necho $id;", []string{at(6, xss)}},
		{"the failed branch stays tainted", "$id = $_GET['id'];\nif (is_numeric($id)) {\n  echo 'ok';\n} else {\n  echo $id;\n}", []string{at(6, xss)}},
		{"all operands of and", "$o = explode('.', $_GET['ip']);\nif (is_numeric($o[0]) && is_numeric($o[1])) {\n  system('ping ' . $o[0] . '.' . $o[1]);\n  system('ping ' . $o[2]);\n}",
			[]string{at(5, "php/command-injection")}},
		{"either operand of or is not enough", "$a = $_GET['a'];\nif (is_numeric($a) || $force) {\n  echo $a;\n}", []string{at(4, xss)}},
		{"or of failed checks, then exit", "$a = $_GET['a'];\n$b = $_GET['b'];\nif (!is_numeric($a) || !ctype_alnum($b)) {\n  return;\n}\necho $a, $b;", nil},
		{"a new value forgets the check", "$id = $_GET['id'];\nif (is_numeric($id)) {\n  $id = $_GET['other'];\n  echo $id;\n}", []string{at(5, xss)}},
		{"a check before a loop that rewrites", "$v = $_GET['v'];\nif (!is_numeric($v)) {\n  exit;\n}\nwhile ($c) {\n  echo $v;\n  $v = $_GET['w'];\n}", []string{at(7, xss)}},
		{"copies made before and after the check are clean", "$id = $_GET['id'];\n$raw = $id;\nif (is_numeric($id)) {\n  $n = $id;\n  echo $n;\n  echo $raw;\n}", nil},
		{"element of a source", "if (isset($_GET['n']) && is_numeric($_GET['n'])) {\n  echo $_GET['n'];\n  echo $_GET['m'];\n}", []string{at(4, xss)}},
		{"allow-list", "$pages = ['home', 'about'];\n$p = $_GET['p'];\nif (in_array($p, $pages)) {\n  include \"pages/$p.php\";\n}", nil},
		{"allow-list chosen by the request", "$p = $_GET['p'];\nif (in_array($p, $_POST['pages'])) {\n  echo $p;\n}", []string{at(4, xss)}},
		{"equal to a constant", "$p = $_GET['p'];\nif ($p !== 'a.php' && $p != 'b.php') {\n  exit;\n}\ninclude $p;", nil},
		{"loosely equal to a number", "$p = $_GET['p'];\nif ($p == 1) {\n  echo $p;\n}\nif ($p === 1) {\n  echo $p;\n}", []string{at(4, xss)}},
		{"switch cases", "$x = $_GET['x'];\nswitch ($x) {\n  case 'a':\n  case 'b':\n    echo $x;\n    break;\n  default:\n    echo $x;\n}", []string{at(9, xss)}},
		{"check on a case-folded copy", "$ext = $_GET['e'];\nif (strtolower($ext) == 'jpg' || strtoupper($ext) === 'PNG') {\n  echo $ext;\n}\nif (in_array(strtolower($ext), ['gif', 'bmp'])) {\n  echo $ext;\n}\nif (md5($ext) == 'abc') {\n  echo $ext;\n}",
			[]string{at(10, xss)}},
		{"a range that lets markup through", "$x = $_GET['x'];\nif (preg_match('/^[.-z]+$/', $x)) {\n  echo $x;\n}\nif (preg_match('/^[A-z]+$/', $x)) {\n  echo $x;\n}", []string{at(4, xss), at(7, xss)}},
		{"a write to another element keeps the check", "$row = ['id' => $_POST['id']];\nif (is_numeric($row['id'])) {\n  $row['name'] = 'x';\n  echo $row['id'];\n  $row['id'] = $_GET['other'];\n  echo $row['id'];\n}", []string{at(7, xss)}},
		{"abort ends the request", "$id = $_GET['id'];\nif (!is_numeric($id)) {\n  abort(422);\n}\necho $id;", nil},
		{"anchored pattern", "$x = $_GET['x'];\nif (preg_match('/^[a-z0-9_-]+$/i', $x)) {\n  echo $x;\n}\nif (preg_match('/^\\d+\\.\\d+$/', $x)) {\n  echo $x;\n}", nil},
		{"pattern that is not anchored", "$x = $_GET['x'];\nif (preg_match('/[a-z]+/', $x)) {\n  echo $x;\n}\nif (preg_match('/^.*$/', $x)) {\n  echo $x;\n}",
			[]string{at(4, xss), at(7, xss)}},
		{"ternary", "$x = $_GET['x'];\necho is_numeric($x) ? $x : 0;\necho is_numeric($x) ? 0 : $x;", []string{at(4, xss)}},
		{"clean value stored in a source", "$_GET['page'] = 'home';\necho $_GET['page'];\necho $_GET['other'];", []string{at(4, xss)}},
		{"stored on one path only", "if ($c) {\n  $_GET['page'] = 'home';\n}\necho $_GET['page'];", []string{at(5, xss)}},
		{"default for a missing or bad value", "if (!isset($_COOKIE['l']) || !in_array($_COOKIE['l'], ['en', 'es'])) {\n  $_COOKIE['l'] = 'en';\n}\necho $_COOKIE['l'];", nil},
	})
}

func TestControlFlow(t *testing.T) {
	run(t, []testCase{
		{"either branch", "if ($c) {\n  $v = $_GET['q'];\n} else {\n  $v = 'safe';\n}\necho $v;", []string{at(7, xss)}},
		{"while", "$v = 'safe';\nwhile ($c) {\n  $v = $_GET['q'];\n}\necho $v;", []string{at(6, xss)}},
		{"switch fall through", "switch ($c) {\n  case 1:\n    $v = $_GET['q'];\n  case 2:\n    echo $v;\n}", []string{at(6, xss)}},
		{"match", "$v = match ($c) {\n  1 => $_GET['q'],\n  default => 'safe',\n};\necho $v;", []string{at(6, xss)}},
		{"try and catch", "$v = 'safe';\ntry {\n  $v = $_GET['q'];\n  risky();\n} catch (Exception $e) {\n  echo $v;\n}", []string{at(7, xss)}},
		{"finally", "try {\n  $v = $_GET['q'];\n} finally {\n  echo $v;\n}", []string{at(5, xss)}},
		{"unreachable after return", "$v = $_GET['q'];\nreturn;\necho $v;", nil},
		{"short circuit value", "$v = $_GET['q'] ?: $_GET['r'];\necho $v;", []string{at(3, xss)}},
		{"sanitized before the loop exit", "$v = $_GET['q'];\ndo {\n  $v = htmlspecialchars($v);\n} while ($c);\necho $v;", nil},
	})
}

func TestCallsAreFollowed(t *testing.T) {
	run(t, []testCase{
		{"identity", "function id($x) { return $x; }\necho id($_GET['q']);", []string{at(3, xss)}},
		{"callee sanitizes", "function clean($x) { return htmlspecialchars($x); }\necho clean($_GET['q']);", nil},
		{"callee returns a source", "function input() { return $_GET['q']; }\necho input();", []string{at(3, xss)}},
		{"sink inside the callee", "function show($x) {\n  echo $x;\n}\nshow($_GET['q']);", []string{at(3, xss)}},
		{"sink inside the callee, safe caller", "function show($x) {\n  echo $x;\n}\nshow('hello');", nil},
		{"only the tainted parameter", "function f($a, $b) { return $b; }\necho f($_GET['q'], 'safe');\necho f('safe', $_GET['q']);", []string{at(4, xss)}},
		{"two levels", "function inner($x) { return \"<i>$x</i>\"; }\nfunction outer($y) { return inner($y); }\necho outer($_GET['q']);", []string{at(4, xss)}},
		{"sink two levels down", "function run($sql) {\n  mysqli_query($GLOBALS['db'], $sql);\n}\nfunction find($id) {\n  run(\"SELECT * FROM t WHERE id = $id\");\n}\nfind($_GET['id']);", []string{at(3, sqli)}},
		{"declared after use", "echo late($_GET['q']);\nfunction late($x) { return $x; }", []string{at(2, xss)}},
		{"recursion", "function walk($x, $n) {\n  if ($n == 0) { return $x; }\n  return walk($x, $n - 1);\n}\necho walk($_GET['q'], 3);", []string{at(6, xss)}},
		{"mutual recursion", "function a($x) { return b($x); }\nfunction b($x) { return $c ? $x : a($x); }\necho a($_GET['q']);", []string{at(4, xss)}},
		{"kinds through a callee", "function esc($x) { return addslashes($x); }\n$v = esc($_GET['q']);\necho $v;\nmysqli_query($db, \"SELECT '$v'\");", []string{at(4, xss)}},
		{"named argument", "function f($a, $b) { return $b; }\necho f(b: $_GET['q'], a: 'safe');\necho f(b: 'safe', a: $_GET['q']);", []string{at(3, xss)}},
		{"variadic", "function join_all(...$parts) { return implode(' ', $parts); }\necho join_all('a', 'b', $_GET['q']);", []string{at(3, xss)}},
		{"static method", "class H {\n  static function wrap($x) { return \"<b>$x</b>\"; }\n}\necho H::wrap($_GET['q']);", []string{at(5, xss)}},
		{"method on a new object", "class V {\n  function show($x) {\n    echo $x;\n  }\n}\n$v = new V();\n$v->show($_GET['q']);", []string{at(4, xss)}},
		{"method on this", "class V {\n  function page() {\n    $this->show($_GET['q']);\n  }\n  function show($x) {\n    echo $x;\n  }\n}", []string{at(7, xss)}},
		{"inherited method", "class Base {\n  function show($x) {\n    echo $x;\n  }\n}\nclass Page extends Base {}\n$p = new Page();\n$p->show($_GET['q']);", []string{at(4, xss)}},
		{"constructor stores, method prints", "class Greeting {\n  private $name;\n  function __construct($name) { $this->name = $name; }\n  function render() {\n    echo $this->name;\n  }\n}\n$g = new Greeting($_GET['n']);\n$g->render();", []string{at(6, xss)}},
		{"constructor sanitizes", "class Greeting {\n  private $name;\n  function __construct($name) { $this->name = htmlspecialchars($name); }\n  function render() {\n    echo $this->name;\n  }\n}\n$g = new Greeting($_GET['n']);\n$g->render();", nil},
		{"promoted constructor parameter", "class Q {\n  function __construct(private string $text) {}\n  function text() { return $this->text; }\n}\n$q = new Q($_GET['q']);\necho $q->text();", []string{at(7, xss)}},
		{"setter then getter", "class Box {\n  private $v;\n  function set($v) { $this->v = $v; }\n  function get() { return $this->v; }\n}\n$b = new Box();\n$b->set($_GET['q']);\necho $b->get();", []string{at(9, xss)}},
		{"wrapper around a sink is reported once", "class Db {\n  function query($sql) {\n    return $this->pdo->query($sql);\n  }\n}\nfunction find($db) {\n  $db->query('SELECT ' . $_GET['c']);\n}", []string{at(4, sqli)}},
		{"closure captures", "$q = $_GET['q'];\n$show = function () use ($q) {\n  echo $q;\n};", []string{at(4, xss)}},
		{"arrow function captures", "$q = $_GET['q'];\n$f = fn() => print($q);", []string{at(3, xss)}},
		{"closure captures clean data", "$q = 'safe';\n$show = function () use ($q) {\n  echo $q;\n};", nil},
		{"typed receiver", "function save(PDO $pdo) {\n  $pdo->exec('DELETE FROM t WHERE id = ' . $_GET['id']);\n}", []string{at(3, sqli)}},
		{"receiver of another class", "class Logger {\n  function query($x) { return 1; }\n}\nfunction f(Logger $log) {\n  $log->query($_GET['q']);\n}", nil},
	})
}

func TestFlowsAcrossFiles(t *testing.T) {
	lib := "<?php\nfunction render_title($t) {\n  echo \"<h1>$t</h1>\";\n}\nfunction current_user() { return $_COOKIE['user']; }\n"
	page := "<?php\nrender_title($_GET['title']);\necho current_user();\n"
	got := summarize(analyze(t, page, lib))
	want := []string{"a.php:3 " + xss, "b.php:3 " + xss}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %v, want %v", got, want)
	}
}

// program analyzes several files and compares the findings. The first
// source is a.php, the second b.php, and so on; directories are part of the
// names given in paths.
func program(t *testing.T, want []string, sources ...string) {
	t.Helper()
	got := summarize(analyze(t, sources...))
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestIncludesShareVariables(t *testing.T) {
	t.Run("the included file sees the variables of the includer", func(t *testing.T) {
		program(t, []string{"b.php:2 " + xss},
			"<?php\n$title = $_GET['t'];\nrequire 'b.php';\n",
			"<?php\necho \"<h1>$title</h1>\";\n")
	})
	t.Run("the includer sees the variables of the included file", func(t *testing.T) {
		program(t, []string{"a.php:3 " + xss},
			"<?php\ninclude __DIR__ . '/b.php';\necho $html;\n",
			"<?php\n$html .= '<pre>' . $_GET['name'] . '</pre>';\n")
	})
	t.Run("a path that ends in a variable is resolved by its directory", func(t *testing.T) {
		program(t, []string{"app/index.php:3 " + xss},
			"@app/index.php\n<?php\nrequire_once ROOT . \"pages/source/{$level}\";\necho $html;\n",
			"@app/pages/source/low.php\n<?php\n$html = $_GET['name'];\n",
			"@app/pages/source/high.php\n<?php\n$html = htmlspecialchars($_GET['name']);\n",
			"@app/pages/other.php\n<?php\n$html = $_GET['other'];\n")
	})
	t.Run("a path with a variable in the middle", func(t *testing.T) {
		program(t, []string{"index.php:3 " + xss},
			"@index.php\n<?php\ninclude 'pages/' . $page . '.php';\necho $body;\n",
			"@pages/home.php\n<?php\n$body = $_GET['q'];\n",
			"@pages/admin/home.php\n<?php\n$body = $_GET['other'];\n",
			"@other/home.php\n<?php\n$body = $_GET['other'];\n")
	})
	t.Run("an include inside a function", func(t *testing.T) {
		program(t, []string{"a.php:4 " + xss, "tpl.php:2 " + xss},
			"<?php\nfunction render($title) {\n  include 'tpl.php';\n  echo $x;\n}\nrender($_GET['t']);\n",
			"@tpl.php\n<?php\necho $_GET['direct'];\n$x = $_POST['x'];\n")
	})
	t.Run("a relative path is resolved against the including file", func(t *testing.T) {
		program(t, []string{"one/index.php:3 " + xss},
			"@one/index.php\n<?php\nrequire 'lib.php';\necho $v;\n",
			"@one/lib.php\n<?php\n$v = $_GET['v'];\n",
			"@two/index.php\n<?php\nrequire 'lib.php';\necho $v;\n",
			"@two/lib.php\n<?php\n$v = 'safe';\n")
	})
	t.Run("a shared file does not carry variables from one page to another", func(t *testing.T) {
		program(t, []string{"one.php:4 " + xss},
			"@one.php\n<?php\n$html = $_GET['q'];\nrequire 'lib.php';\necho $html;\n",
			"@two.php\n<?php\n$html = 'safe';\nrequire 'lib.php';\necho $html;\n",
			"@lib.php\n<?php\n$ready = true;\n")
	})
	t.Run("a shared file gives each page back only its own data", func(t *testing.T) {
		program(t, []string{"one.php:4 " + xss},
			"@one.php\n<?php\n$html = $_GET['q'];\nrequire 'lib.php';\necho $html, $box;\n",
			"@two.php\n<?php\n$html = 'safe';\nrequire 'lib.php';\necho $html, $box;\n",
			"@lib.php\n<?php\nif (!isset($html)) {\n  $html = '';\n}\n$box = \"<div>$html</div>\";\n")
	})
	t.Run("a file that is not included shares nothing", func(t *testing.T) {
		program(t, nil,
			"<?php\necho $html;\n",
			"<?php\n$html = $_GET['name'];\n")
	})
	t.Run("an include that fixes nothing is not followed", func(t *testing.T) {
		program(t, nil,
			"<?php\ninclude $page;\necho $html;\n",
			"<?php\n$html = $_GET['name'];\n")
	})
	t.Run("includes that form a cycle", func(t *testing.T) {
		program(t, []string{"a.php:3 " + xss, "b.php:3 " + xss},
			"<?php\ninclude 'b.php';\necho $x;\n$y = $_GET['y'];\n",
			"<?php\ninclude 'a.php';\necho $y;\n$x = $_GET['x'];\n")
	})
	t.Run("a global read in a function", func(t *testing.T) {
		program(t, []string{"a.php:5 " + xss},
			"<?php\n$banner = $_GET['b'];\nfunction show() {\n  global $banner;\n  echo $banner;\n}\n")
	})
}

func TestLaravel(t *testing.T) {
	controller := func(body string) string {
		return "@app/Http/Controllers/UserController.php\n<?php\nnamespace App\\Http\\Controllers;\n" +
			"use Illuminate\\Http\\Request;\nuse Illuminate\\Support\\Facades\\DB;\n" +
			"class UserController extends Controller {\n" + body + "\n}\n"
	}
	const file = "app/Http/Controllers/UserController.php"
	view := func(name, body string) string { return "@resources/views/" + name + ".php\n" + body }

	t.Run("request input reaches raw SQL", func(t *testing.T) {
		program(t, []string{file + ":8 " + sqli}, controller(
			"  public function index(Request $request) {\n    $name = $request->input('name');\n"+
				"    return DB::select(\"SELECT * FROM users WHERE name = '$name'\");\n  }"))
	})
	t.Run("bound parameters are safe", func(t *testing.T) {
		program(t, nil, controller(
			"  public function index(Request $request) {\n    $name = $request->input('name');\n"+
				"    return DB::select('SELECT * FROM users WHERE name = ?', [$name]);\n  }"))
	})
	t.Run("whereRaw on a builder", func(t *testing.T) {
		program(t, []string{file + ":7 " + sqli}, controller(
			"  public function index(Request $request) {\n"+
				"    return User::query()->whereRaw('age > ' . $request->query('age'))->get();\n  }"))
	})
	t.Run("where binds its value", func(t *testing.T) {
		program(t, nil, controller(
			"  public function index(Request $request) {\n"+
				"    return User::where('name', $request->input('name'))->orderByRaw('id desc')->get();\n  }"))
	})
	t.Run("request property", func(t *testing.T) {
		program(t, []string{file + ":7 " + sqli}, controller(
			"  public function index(Request $request) {\n"+
				"    DB::statement(\"DELETE FROM t WHERE id = {$request->id}\");\n  }"))
	})
	t.Run("route parameter", func(t *testing.T) {
		program(t, []string{file + ":7 " + sqli}, controller(
			"  public function show($slug) {\n"+
				"    return DB::select(\"SELECT * FROM posts WHERE slug = '$slug'\");\n  }"))
	})
	t.Run("only public actions are routed to", func(t *testing.T) {
		program(t, []string{file + ":7 " + sqli, file + ":22 " + sqli}, controller(
			"  public function show($slug) {\n    return DB::select(\"SELECT '$slug'\");\n  }\n"+
				"  private function helper($slug) {\n    return DB::select(\"SELECT '$slug'\");\n  }\n"+
				"  protected function other($slug) {\n    return DB::select(\"SELECT '$slug'\");\n  }\n"+
				"  public static function make($slug) {\n    return DB::select(\"SELECT '$slug'\");\n  }\n"+
				"  public function typed(?int $a, User|null $u, int|float $n, ?string $s) {\n    return DB::select(\"SELECT $a $u $n\");\n  }\n"+
				"  public function union(string|int $id) {\n    return DB::select(\"SELECT $id\");\n  }"))
	})
	t.Run("allow-list kept in a property", func(t *testing.T) {
		program(t, nil, controller(
			"  private $sortable = ['name', 'email'];\n  public function index(Request $request) {\n    $sort = $request->query('sort');\n"+
				"    if (!in_array($sort, $this->sortable)) {\n      abort(400);\n    }\n"+
				"    return User::query()->orderByRaw($sort)->get();\n  }"))
	})
	t.Run("numeric route parameter", func(t *testing.T) {
		program(t, nil, controller(
			"  public function show(int $id) {\n"+
				"    return DB::select(\"SELECT * FROM posts WHERE id = $id\");\n  }"))
	})
	t.Run("helper function", func(t *testing.T) {
		program(t, []string{file + ":7 " + xss}, controller(
			"  public function show() {\n"+
				"    return response('<h1>' . request('title') . '</h1>');\n  }"))
	})
	t.Run("view data printed raw", func(t *testing.T) {
		program(t, []string{"resources/views/users/show.php:2 " + xss},
			controller("  public function show(Request $request) {\n"+
				"    return view('users.show', ['bio' => $request->input('bio'), 'id' => 7]);\n  }"),
			view("users/show", "<h1><?= $id ?></h1>\n<p><?= $bio ?></p>\n<p><?= e($bio) ?></p>\n"))
	})
	t.Run("view data through compact and with", func(t *testing.T) {
		program(t, []string{"resources/views/a.php:1 " + xss, "resources/views/b.php:1 " + xss},
			controller("  public function a(Request $request) {\n    $bio = $request->input('bio');\n"+
				"    return view('a', compact('bio'));\n  }\n"+
				"  public function b(Request $request) {\n"+
				"    return view('b')->with('title', $request->input('t'))->with(['n' => 1]);\n  }"),
			view("a", "<p><?= $bio ?></p>\n"),
			view("b", "<p><?= $title ?></p>\n<p><?= $n ?></p>\n"))
	})
	t.Run("a view only sees the keys it is given", func(t *testing.T) {
		program(t, nil,
			controller("  public function show(Request $request) {\n    $bio = $request->input('bio');\n"+
				"    return view('users.show', ['name' => 'x']);\n  }"),
			view("users/show", "<p><?= $bio ?></p>\n"))
	})
}

func TestTraceExplainsTheFlow(t *testing.T) {
	src := "<?php\nfunction wrap($x) {\n  return \"<b>$x</b>\";\n}\n$name = $_GET['name'];\n$html = wrap($name);\necho $html;\n"
	findings := analyze(t, src)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	f := findings[0]
	if f.Message != "Untrusted data from `$_GET[\"name\"]` reaches `echo`" {
		t.Errorf("message: %s", f.Message)
	}
	var got []string
	for _, s := range f.Trace {
		got = append(got, fmt.Sprintf("%d: %s", s.Location.Start.Line, s.Message))
	}
	want := []string{
		"5: user input enters through `$_GET[\"name\"]`",
		"6: returned by `wrap()`",
		"6: assigned to `$html`",
		"7: reaches `echo`",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("trace:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestTraceGoesIntoTheCallee(t *testing.T) {
	src := "<?php\nfunction show($msg) {\n  $html = \"<p>$msg</p>\";\n  echo $html;\n}\nshow($_POST['m']);\n"
	findings := analyze(t, src)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	var got []string
	for _, s := range findings[0].Trace {
		got = append(got, fmt.Sprintf("%d: %s", s.Location.Start.Line, s.Message))
	}
	want := []string{
		"6: user input enters through `$_POST[\"m\"]`",
		"6: passed to `show()`",
		"3: assigned to `$html`",
		"4: reaches `echo`",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("trace:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestResultsAreDeterministic(t *testing.T) {
	src := "<?php\nfunction a($x) { return b($x) . $x; }\nfunction b($x) { return $x ? a($x) : $_GET['z']; }\n" +
		"$v = [$_GET['a'], $_POST['b'], $_COOKIE['c']];\nforeach ($v as $k => $i) { echo a($i), $$k; }\nextract($_REQUEST);\necho $q;\n"
	first := fmt.Sprintf("%+v", analyze(t, src))
	for range 20 {
		if again := fmt.Sprintf("%+v", analyze(t, src)); again != first {
			t.Fatalf("two runs differ:\n%s\n%s", first, again)
		}
	}
}

// TestMetamorphic checks that rewriting a program without changing what it
// does leaves the answer alone: a flow written in one statement, through
// variables, through functions, through an array or through an object is
// the same flow, and a value made safe stays safe along every one of them.
func TestClosuresAreCalled(t *testing.T) {
	run(t, []testCase{
		{"sink inside the closure", "$show = function ($v) {\n  echo $v;\n};\n$show($_GET['q']);\n$show('safe');", []string{at(3, xss)}},
		{"sanitizer inside the closure", "$clean = function ($v) {\n  return htmlspecialchars($v);\n};\necho $clean($_GET['q']);", nil},
		{"captured value", "$q = $_GET['q'];\n$get = fn() => $q;\necho $get();", []string{at(4, xss)}},
		{"captured by use", "$q = $_GET['q'];\n$show = function () use ($q) {\n  echo $q;\n};\n$show();", []string{at(4, xss)}},
		{"called where it is created", "echo (function ($v) {\n  return intval($v);\n})($_GET['q']);\necho (fn($v) => $v)($_GET['q']);", []string{at(5, xss)}},
		{"a variable that holds two closures", "$f = function ($v) {\n  return intval($v);\n};\nif ($c) {\n  $f = function ($v) {\n    return $v;\n  };\n}\necho $f($_GET['q']);", []string{at(10, xss)}},
		{"a parameter is any callable", "function apply($f, $v) {\n  return $f($v);\n}\necho apply('strtoupper', $_GET['q']);", []string{at(5, xss)}},
	})
}

// TestQuotedContext covers escaping for a quoted literal: the value is safe
// between quotes and nowhere else.
func TestQuotedContext(t *testing.T) {
	const esc = "$id = mysqli_real_escape_string($c, $_GET['id']);\n"
	run(t, []testCase{
		{"outside quotes", esc + "mysqli_query($c, \"SELECT a FROM t WHERE id = $id\");", []string{at(3, sqli)}},
		{"inside quotes", esc + "mysqli_query($c, \"SELECT a FROM t WHERE n = '$id'\");\nmysqli_query($c, 'SELECT a FROM t WHERE n = \"' . $id . '\"');", nil},
		{"concatenation outside quotes", esc + "mysqli_query($c, 'SELECT a FROM t WHERE id = ' . $id . ' LIMIT 1');", []string{at(3, sqli)}},
		{"both in one query", esc + "mysqli_query($c, \"SELECT a FROM t WHERE n = '$id' AND id = $id\");", []string{at(3, sqli)}},
		{"backticks quote names, not values", esc + "mysqli_query($c, \"SELECT a FROM t ORDER BY `$id`\");", []string{at(3, sqli)}},
		{"an escaped quote does not close the literal", esc + "mysqli_query($c, \"SELECT a FROM t WHERE n = 'it\\\\'s $id'\");", nil},
		{"quotes opened and closed in other statements", esc + "$q = \"SELECT a FROM t WHERE n = '\";\n$q .= $id;\n$q .= \"'\";\nmysqli_query($c, $q);", nil},
		{"quotes opened and closed in a property", esc + "$o->q = \"SELECT a FROM t WHERE n = '\";\n$o->q .= $id;\n$o->q .= \"'\";\nmysqli_query($c, $o->q);", nil},
		{"query built in pieces", esc + "$q = 'SELECT a FROM t WHERE 1';\n$q .= \" AND n LIKE '%\" . $id . \"%'\";\nmysqli_query($c, $q);\n$q .= ' ORDER BY ' . $id;\nmysqli_query($c, $q);",
			[]string{at(7, sqli)}},
		{"a fragment that is quoted later", esc + "$name = 'user_' . $id;\nmysqli_query($c, \"SELECT a FROM t WHERE n = '$name'\");", nil},
		{"a fragment that is never quoted", esc + "$where = 'id = ' . $id;\nmysqli_query($c, \"SELECT a FROM t WHERE $where\");", []string{at(4, sqli)}},
		{"a helper that adds the quotes", "function quote($v) {\n  return \"'\" . $v . \"'\";\n}\n" + esc + "mysqli_query($c, 'SELECT a FROM t WHERE n = ' . quote($id));", nil},
		{"a helper that builds a condition", "function cond($v) {\n  return 'id = ' . $v;\n}\n" + esc + "mysqli_query($c, 'SELECT a FROM t WHERE ' . cond($id));", []string{at(6, sqli)}},
		{"a helper that escapes", "function esc($c, $v) {\n  return mysqli_real_escape_string($c, $v);\n}\n$e = esc($c, $_GET['x']);\nmysqli_query($c, \"SELECT a FROM t WHERE id = $e\");\nmysqli_query($c, \"SELECT a FROM t WHERE id = '$e'\");",
			[]string{at(6, sqli)}},
		{"a helper that runs the query", "function byId($c, $v) {\n  mysqli_query($c, \"SELECT a FROM t WHERE id = $v\");\n}\nfunction byName($c, $v) {\n  mysqli_query($c, \"SELECT a FROM t WHERE n = '$v'\");\n}\n" + esc + "byId($c, $id);\nbyName($c, $id);",
			[]string{at(3, sqli)}},
		{"a number check still clears it", esc + "if (is_numeric($id)) {\n  mysqli_query($c, \"SELECT a FROM t WHERE id = $id\");\n}\n$n = (int) $id;\nmysqli_query($c, \"SELECT a FROM t WHERE id = $n\");", nil},
		{"escaping for SQL is not escaping for HTML", esc + "echo $id;", []string{at(3, xss)}},
		{"without escaping, quotes do not help", "$id = $_GET['id'];\nmysqli_query($c, \"SELECT a FROM t WHERE n = '$id'\");", []string{at(3, sqli)}},
		{"addslashes and the object form", "$a = addslashes($_GET['a']);\n$b = $db->real_escape_string($_GET['b']);\n$db->query(\"SELECT a FROM t WHERE a = '$a' AND b = $b\");", []string{at(4, sqli)}},
	})
}

func TestMetamorphic(t *testing.T) {
	sources := []string{"$_GET['a']", "$_POST['b']", "$_COOKIE['c']"}
	sinks := []struct {
		rule, stmt, safe string // stmt uses the value <V>; safe makes the value <X> harmless for the rule
	}{
		{xss, "echo <V>;", "htmlspecialchars(<X>)"},
		{sqli, "mysqli_query($db, \"SELECT * FROM t WHERE c = '\" . <V> . \"'\");", "intval(<X>)"},
		{"php/command-injection", "system('ls ' . <V>);", "escapeshellarg(<X>)"},
	}
	// Each shape is a program around a source and a sink statement that
	// reads the variable $v.
	shapes := []struct {
		name string
		code string
	}{
		{"direct", "$v = <SRC>;\n<SINK>"},
		{"copies", "$a = <SRC>;\n$b = $a;\n$v = $b;\n<SINK>"},
		{"concatenation", "$v = 'x' . <SRC> . 'y';\n<SINK>"},
		{"interpolation", "$a = <SRC>;\n$v = \"x {$a} y\";\n<SINK>"},
		{"ternary", "$v = $c ? <SRC> : 'x';\n<SINK>"},
		{"branches", "if ($c) {\n  $v = <SRC>;\n} else {\n  $v = 'x';\n}\n<SINK>"},
		{"loop", "$v = '';\nforeach ($list as $item) {\n  $v .= <SRC>;\n}\n<SINK>"},
		{"array element", "$data = ['k' => <SRC>, 'other' => 1];\n$v = $data['k'];\n<SINK>"},
		{"function returns it", "function pass($p) {\n  return $p;\n}\n$v = pass(<SRC>);\n<SINK>"},
		{"function in a function", "function inner($p) {\n  return $p;\n}\nfunction outer($p) {\n  return inner($p);\n}\n$v = outer(<SRC>);\n<SINK>"},
		{"sink in a function", "function run($v, $db) {\n  <SINK>\n}\nrun(<SRC>, $db);"},
		{"object property", "class Box {\n  public $value;\n}\n$box = new Box();\n$box->value = <SRC>;\n$v = $box->value;\n<SINK>"},
		{"constructor and getter", "class Holder {\n  private $value;\n  function __construct($value) {\n    $this->value = $value;\n  }\n  function get() {\n    return $this->value;\n  }\n}\n$h = new Holder(<SRC>);\n$v = $h->get();\n<SINK>"},
		{"static method", "class Util {\n  static function pass($p) {\n    return $p;\n  }\n}\n$v = Util::pass(<SRC>);\n<SINK>"},
		{"closure", "$pass = function ($p) {\n  return $p;\n};\n$v = $pass(<SRC>);\n<SINK>"},
		{"arrow function with capture", "$a = <SRC>;\n$get = fn() => $a;\n$v = $get();\n<SINK>"},
		{"by-value default", "function orDefault($p = 'x') {\n  return $p;\n}\n$v = orDefault(<SRC>);\n<SINK>"},
	}
	for _, shape := range shapes {
		for _, sink := range sinks {
			for _, source := range sources {
				name := shape.name + "/" + strings.TrimPrefix(sink.rule, "php/") + "/" + source
				build := func(value string) string {
					code := strings.ReplaceAll(shape.code, "<SINK>", strings.ReplaceAll(sink.stmt, "<V>", "$v"))
					return "<?php\n" + strings.ReplaceAll(code, "<SRC>", value)
				}
				t.Run(name, func(t *testing.T) {
					found := analyze(t, build(source))
					if len(found) != 1 || found[0].RuleID != sink.rule {
						t.Errorf("tainted: got %v, want one %s\n%s", summarize(found), sink.rule, build(source))
					}
					if len(found) == 1 && len(found[0].Trace) < 2 {
						t.Errorf("tainted: the trace has %d steps, want at least the source and the sink", len(found[0].Trace))
					}
					safe := build(strings.ReplaceAll(sink.safe, "<X>", source))
					if found := analyze(t, safe); len(found) != 0 {
						t.Errorf("made safe: got %v, want nothing\n%s", summarize(found), safe)
					}
				})
			}
		}
	}
}

func TestSessionOutlivesTheRequest(t *testing.T) {
	keep := "<?php\nsession_start();\n$_SESSION['id'] = $_POST['id'];\n$_SESSION['n'] = (int) $_POST['n'];\n"
	t.Run("another script reads what was kept", func(t *testing.T) {
		use := "<?php\nsession_start();\n$id = $_SESSION['id'];\nmysqli_query($c, \"SELECT a FROM t WHERE id = '$id'\");\n"
		program(t, []string{"b.php:4 " + sqli}, keep, use)
	})
	t.Run("keys are told apart", func(t *testing.T) {
		use := "<?php\nmysqli_query($c, \"SELECT a FROM t WHERE n = \" . $_SESSION['n']);\nmysqli_query($c, \"SELECT a FROM t WHERE o = \" . $_SESSION['other']);\n"
		program(t, nil, keep, use)
	})
	t.Run("a key that is not written in the code may be any", func(t *testing.T) {
		use := "<?php\nfunction pick($k) {\n  echo $_SESSION[$k];\n}\n"
		program(t, []string{"b.php:3 " + xss}, keep, use)
	})
	t.Run("a session that only holds clean values is clean", func(t *testing.T) {
		set := "<?php\n$_SESSION['user'] = 'admin';\n$_SESSION['token'] = md5(uniqid());\n"
		use := "<?php\necho $_SESSION['user'], $_SESSION['token'];\n"
		program(t, nil, set, use)
	})
	t.Run("kept inside a function, read inside another", func(t *testing.T) {
		set := "<?php\nfunction remember() {\n  $_SESSION['q'] = $_GET['q'];\n}\n"
		use := "<?php\nfunction show() {\n  echo $_SESSION['q'];\n}\n"
		program(t, []string{"b.php:3 " + xss}, set, use)
	})
	t.Run("a check on the value read still counts", func(t *testing.T) {
		use := "<?php\n$id = $_SESSION['id'];\nif (!is_numeric($id)) {\n  exit;\n}\nmysqli_query($c, \"SELECT a FROM t WHERE id = $id\");\n"
		program(t, nil, keep, use)
	})
	t.Run("the trace says where the data was kept", func(t *testing.T) {
		use := "<?php\necho $_SESSION['id'];\n"
		findings := analyze(t, keep, use)
		if len(findings) != 1 {
			t.Fatalf("got %d findings, want 1", len(findings))
		}
		var got []string
		for _, s := range findings[0].Trace {
			got = append(got, fmt.Sprintf("%s:%d: %s", s.Location.Path, s.Location.Start.Line, s.Message))
		}
		want := []string{
			"a.php:3: user input enters through `$_POST[\"id\"]`",
			"b.php:2: read back from `$_SESSION[\"id\"]`, where an earlier request kept it",
			"b.php:2: reaches `echo`",
		}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("trace:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})
}

func TestTablesOutliveTheRequest(t *testing.T) {
	add := "<?php\n$msg = mysqli_real_escape_string($c, $_POST['msg']);\n$age = (int) $_POST['age'];\n$hash = md5($_POST['pass']);\n" +
		"$query = \"INSERT INTO book ( comment, age, pass ) VALUES ( '$msg', $age, '$hash' )\";\nmysqli_query($c, $query);\n"
	read := func(query, use string) string {
		return "<?php\nfunction show($c) {\n  $result = mysqli_query($c, \"" + query + "\");\n  $row = mysqli_fetch_assoc($result);\n  " + use + "\n}\n"
	}
	tests := []struct {
		name  string
		write string
		read  string
		want  []string
	}{
		{"a column read back and printed", add, read("SELECT comment FROM book", "echo $row['comment'];"), []string{"b.php:5 " + xss}},
		{"every column", add, read("SELECT * FROM book WHERE id = 1", "echo $row['comment'];"), []string{"b.php:5 " + xss}},
		{"a column that holds a number", add, read("SELECT age FROM book", "echo $row['age'];"), nil},
		{"a column that holds a hash", add, read("SELECT pass FROM book", "echo $row['pass'];"), nil},
		{"a row count is not the rows", add, read("SELECT comment FROM book", "echo mysqli_num_rows($result);"), nil},
		{"another table", add, read("SELECT comment FROM posts", "echo $row['comment'];"), nil},
		{"escaped when printed", add, read("SELECT comment FROM book", "echo htmlspecialchars($row['comment']);"), nil},
		{"escaping for the query is undone by the database", add,
			read("SELECT comment FROM book", "mysqli_query($c, \"SELECT 1 FROM t WHERE c = '\" . $row['comment'] . \"'\");"),
			[]string{"b.php:5 " + sqli}},
		{"a join reads both tables", add, read("SELECT b.comment, u.name FROM users u JOIN book b ON b.user = u.id", "echo $row['comment'];"), []string{"b.php:5 " + xss}},
		{"update with a where clause",
			"<?php\n$q = \"UPDATE users SET first_name = '\" . $_POST['first'] . \"' WHERE user_id = \" . $_POST['id'];\nmysqli_query($c, $q);\n",
			read("SELECT first_name, user_id FROM users", "echo $row['first_name'];"), []string{"a.php:3 " + sqli, "b.php:5 " + xss}},
		{"what selects the rows is not stored",
			"<?php\n$q = \"UPDATE users SET seen = 1 WHERE name = '\" . addslashes($_POST['name']) . \"'\";\nmysqli_query($c, $q);\n",
			read("SELECT name FROM users", "echo $row['name'];"), nil},
		{"values without a column list",
			"<?php\nmysqli_query($c, \"INSERT INTO log VALUES (NULL, '\" . addslashes($_SERVER['HTTP_USER_AGENT']) . \"')\");\n",
			read("SELECT agent FROM log", "echo $row['agent'];"), []string{"b.php:5 " + xss}},
		{"the query a variable holds where it runs",
			"<?php\n$q = \"INSERT INTO a (v) VALUES ('\" . addslashes($_GET['v']) . \"')\";\nmysqli_query($c, $q);\n$q = \"INSERT INTO b (v) VALUES ('x')\";\nmysqli_query($c, $q);\n",
			read("SELECT v FROM b", "echo $row['v'];"), nil},
		{"a query built with .=",
			"<?php\n$q = \"INSERT INTO a (v) \";\n$q .= \"VALUES ('\" . addslashes($_GET['v']) . \"')\";\nmysqli_query($c, $q);\n",
			read("SELECT v FROM a", "echo $row['v'];"), []string{"b.php:5 " + xss}},
		{"a method of an unknown connection",
			"<?php\n$db->query(\"INSERT INTO a (v) VALUES ('\" . addslashes($_GET['v']) . \"')\");\n",
			"<?php\nforeach ($db->query(\"SELECT v FROM a\") as $row) {\n  echo $row['v'];\n}\n", []string{"b.php:3 " + xss}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			program(t, tc.want, tc.write, tc.read)
		})
	}
	t.Run("the trace names the table", func(t *testing.T) {
		findings := analyze(t, add, read("SELECT comment FROM book", "echo $row['comment'];"))
		if len(findings) != 1 {
			t.Fatalf("got %d findings, want 1", len(findings))
		}
		var got []string
		for _, s := range findings[0].Trace {
			got = append(got, fmt.Sprintf("%s:%d: %s", s.Location.Path, s.Location.Start.Line, s.Message))
		}
		want := "a.php:6: stored in the table `book`\nb.php:3: read back from the table `book`, where an earlier request stored it"
		if !strings.Contains(strings.Join(got, "\n"), want) {
			t.Errorf("trace:\n%s\nwant it to contain:\n%s", strings.Join(got, "\n"), want)
		}
	})
}

func TestTraceFollowsThePathThatReachesTheSink(t *testing.T) {
	// Two paths join: one through a sanitizer, one not. The finding exists
	// because of the second, and the trace must not show the first.
	src := "<?php\n$x = $_GET['a'];\nif ($c) {\n  $y = htmlspecialchars($x);\n} else {\n  $y = $x;\n}\necho $y;\n"
	findings := analyze(t, src)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	for _, s := range findings[0].Trace {
		if strings.Contains(s.Message, "htmlspecialchars") {
			t.Errorf("the trace goes through the sanitizer: line %d: %s", s.Location.Start.Line, s.Message)
		}
	}
}

func TestFailedQueryQuotesTheRequest(t *testing.T) {
	try := func(query, handler string) string {
		return "$id = $_GET['id'];\n$q = \"" + query + "\";\ntry {\n  $r = $db->query($q);\n} catch (Exception $e) {\n  " + handler + "\n}\n"
	}
	run(t, []testCase{
		{"the message printed", try("SELECT a FROM t WHERE id = '\" . addslashes($id) . \"'", "echo $e->getMessage();"), []string{at(7, xss)}},
		{"the message escaped", try("SELECT a FROM t WHERE id = '\" . addslashes($id) . \"'", "echo htmlspecialchars($e->getMessage());"), nil},
		{"a query with a number in it", try("SELECT a FROM t WHERE id = \" . (int) $id . \"", "echo $e->getMessage();"), nil},
		{"a constant query", try("SELECT a FROM t", "echo $e->getMessage();"), nil},
		{"the exception not printed", try("SELECT a FROM t WHERE id = '\" . addslashes($id) . \"'", "echo 'failed';"), nil},
	})
	t.Run("the trace names the query", func(t *testing.T) {
		findings := analyze(t, "<?php\n"+try("SELECT a FROM t WHERE id = '\" . addslashes($id) . \"'", "echo $e->getMessage();"))
		var got []string
		for _, f := range findings {
			for _, s := range f.Trace {
				got = append(got, s.Message)
			}
		}
		if want := "quoted in the error message of `->query()` when the query fails"; !strings.Contains(strings.Join(got, "\n"), want) {
			t.Errorf("trace:\n%s\nwant a step: %s", strings.Join(got, "\n"), want)
		}
	})
	t.Run("another call in the try block", func(t *testing.T) {
		src := "<?php\ntry {\n  $x = compute($_GET['a']);\n} catch (Exception $e) {\n  echo $e->getMessage();\n}\n"
		program(t, nil, src)
	})
}

func TestPreparedStatementsFillTheTable(t *testing.T) {
	show := "<?php\nforeach ($db->query(\"SELECT a FROM t\") as $row) {\n  echo $row['a'];\n}\n"
	found := []string{"b.php:3 " + xss}
	tests := []struct {
		name  string
		write string
		want  []string
	}{
		{"values in execute", `$s = $db->prepare("INSERT INTO t (a, b) VALUES (?, ?)"); $s->execute([$_POST['x'], 1]);`, found},
		{"the value of another column", `$s = $db->prepare("INSERT INTO t (a, b) VALUES (?, ?)"); $s->execute([1, $_POST['x']]);`, nil},
		{"a chained call", `$db->prepare("INSERT INTO t (a) VALUES (?)")->execute([$_POST['x']]);`, found},
		{"names with a colon", `$s = $db->prepare("INSERT INTO t (a, b) VALUES (:a, :b)"); $s->execute([':a' => $_POST['x'], ':b' => 1]);`, found},
		{"names without a colon", `$s = $db->prepare("INSERT INTO t (a, b) VALUES (:a, :b)"); $s->execute(['a' => 1, 'b' => $_POST['x']]);`, nil},
		{"an update", `$s = $db->prepare("UPDATE t SET a = :a WHERE id = :id"); $s->execute(['a' => $_POST['x'], 'id' => 1]);`, found},
		{"what selects the rows is not stored", `$s = $db->prepare("UPDATE t SET a = 1 WHERE id = ?"); $s->execute([$_POST['x']]);`, nil},
		{"bindValue by name", `$s = $db->prepare("INSERT INTO t (a) VALUES (:a)"); $s->bindValue(':a', $_POST['x']); $s->execute();`, found},
		{"bindValue by position", `$s = $db->prepare("INSERT INTO t (b, a) VALUES (?, ?)"); $s->bindValue(2, $_POST['x']); $s->execute();`, found},
		{"bindValue of another position", `$s = $db->prepare("INSERT INTO t (b, a) VALUES (?, ?)"); $s->bindValue(1, $_POST['x']); $s->execute();`, nil},
		{"bindParam before the value", `$s = $db->prepare("INSERT INTO t (a) VALUES (:a)"); $s->bindParam(':a', $v); $v = $_POST['x']; $s->execute();`, found},
		{"bindValue before the value", `$s = $db->prepare("INSERT INTO t (a) VALUES (:a)"); $s->bindValue(':a', $v); $v = $_POST['x']; $s->execute();`, nil},
		{"mysqli bind_param", `$s = $db->prepare("INSERT INTO t (b, a) VALUES (?, ?)"); $n = $_POST['x']; $s->bind_param("is", $id, $n); $s->execute();`, found},
		{"mysqli functions", `$s = mysqli_prepare($c, "INSERT INTO t (a) VALUES (?)"); mysqli_stmt_bind_param($s, "s", $v); $v = $_POST['x']; mysqli_stmt_execute($s);`, found},
		{"a value made harmless", `$s = $db->prepare("INSERT INTO t (a) VALUES (?)"); $s->execute([htmlspecialchars($_POST['x'])]);`, nil},
		{"a question mark in a literal", `$s = $db->prepare("INSERT INTO t (a, b) VALUES ('why?', ?)"); $s->execute([$_POST['x']]);`, nil},
		{"the statement a variable holds where it runs", `$s = $db->prepare("INSERT INTO t (a) VALUES (?)"); $s = $db->prepare("INSERT INTO other (a) VALUES (?)"); $s->execute([$_POST['x']]);`, nil},
		{"an array built before", `$v = ['a' => $_POST['x']]; $s = $db->prepare("INSERT INTO t (a) VALUES (:a)"); if ($s) { $s->execute($v); }`, found},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			program(t, tc.want, "<?php\n"+tc.write+"\n", show)
		})
	}
}

func TestPropertiesAreToldApart(t *testing.T) {
	class := func(body string) string { return "class Page {\n" + body + "\n}\n" }
	set := "function set($v) { $this->title = $v; }\n"
	run(t, []testCase{
		{"the property that was set", class(set+"function show() { echo $this->title; }") + "$p = new Page;\n$p->set($_GET['t']);\n$p->show();", []string{at(4, xss)}},
		{"another property", class(set+"function show() { echo $this->file; }") + "$p = new Page;\n$p->set($_GET['t']);\n$p->show();", nil},
		{"another property, from outside", class(set) + "$p = new Page;\n$p->set($_GET['t']);\necho $p->file;", nil},
		{"the property, from outside", class(set) + "$p = new Page;\n$p->set($_GET['t']);\necho $p->title;", []string{at(8, xss)}},
		{"returned by a getter", class(set+"function get() { return $this->title; }") + "$p = new Page;\n$p->set($_GET['t']);\necho $p->get();", []string{at(8, xss)}},
		{"a getter of another property", class(set+"function get() { return $this->file; }") + "$p = new Page;\n$p->set($_GET['t']);\necho $p->get();", nil},
		{"the constructor", class("function __construct($a, $b) { $this->a = $a; $this->b = $b; }\nfunction show() { echo $this->b; }") + "$p = new Page(1, $_GET['b']);\n$p->show();\n$q = new Page($_GET['a'], 1);\n$q->show();", []string{at(4, xss)}},
		{"moved from one property to another", class(set+"function build() { $this->html = '<b>' . $this->title; }\nfunction show() { echo $this->html; }") + "$p = new Page;\n$p->set($_GET['t']);\n$p->build();\n$p->show();", []string{at(5, xss)}},
		{"not moved yet", class(set+"function show() { echo $this->html; }") + "$p = new Page;\n$p->set($_GET['t']);\n$p->show();", nil},
		{"a method that calls another", class(set+"function run($v) { $this->set($v); $this->show(); }\nfunction show() { echo $this->title; }") + "$p = new Page;\n$p->run($_GET['t']);", []string{at(5, xss)}},
		{"a method that calls another, other property", class(set+"function run($v) { $this->set($v); $this->show(); }\nfunction show() { echo $this->file; }") + "$p = new Page;\n$p->run($_GET['t']);", nil},
		{"a property chosen at run time", class("function set($k, $v) { $this->$k = $v; }\nfunction show() { echo $this->title; }") + "$p = new Page;\n$p->set('title', $_GET['t']);\n$p->show();", []string{at(4, xss)}},
		{"every property read", class(set+"function show() { foreach ($this as $v) { echo $v; } }") + "$p = new Page;\n$p->set($_GET['t']);\n$p->show();", []string{at(4, xss)}},
		{"an element of an array in a property", class("function set($k, $v) { $this->vars[$k] = $v; }\nfunction show() { echo $this->vars['t']; }\nfunction load() { include $this->files['t']; }") + "$p = new Page;\n$p->set('t', $_GET['t']);\n$p->show();\n$p->load();", []string{at(4, xss)}},
		{"a magic getter", class("function set($v) { $this->data = $v; }\nfunction __get($k) { return $this->data; }\nfunction show() { echo $this->title; }") + "$p = new Page;\n$p->set($_GET['t']);\n$p->show();\necho $p->name;", []string{at(5, xss), at(10, xss)}},
		{"a magic getter and a declared property", class("private $file;\nfunction set($v) { $this->data = $v; }\nfunction __get($k) { return $this->data; }\nfunction show() { echo $this->file; }") + "$p = new Page;\n$p->set($_GET['t']);\n$p->show();", nil},
		{"a declared property, set, with a magic getter", class("private $file;\nfunction set($v) { $this->file = $v; }\nfunction __get($k) { return $this->$k; }\nfunction show() { echo $this->file; }") + "$p = new Page;\n$p->set($_GET['t']);\n$p->show();\necho $p->name;", []string{at(6, xss), at(11, xss)}},
		{"array access", class("function set($v) { $this->data = $v; }\nfunction offsetGet($k) { return $this->data; }") + "$p = new Page;\n$p->set($_GET['t']);\necho $p['name'];", []string{at(8, xss)}},
		{"a magic getter in a subclass", class("function set($v) { $this->data = $v; }") + "class Sub extends Page { function __get($k) { return $this->data; } }\n$p = new Sub;\n$p->set($_GET['t']);\necho $p->name;", []string{at(8, xss)}},
		{"calls in a chain", class("function set($v) { $this->title = $v; return $this; }\nfunction show() { echo $this->title; }") + "(new Page)->set($_GET['t'])->show();", []string{at(4, xss)}},
		{"parent::", class(set) + "class Sub extends Page {\nfunction go($v) { parent::set($v); echo $this->title; }\n}\n(new Sub)->go($_GET['t']);", []string{at(7, xss)}},
		{"an object in a property", class(set+"function show() { echo $this->title; }") + "class Site {\nprivate Page $page;\nfunction go() { $this->page->set($_GET['t']); $this->page->show(); }\n}\n(new Site)->go();", []string{at(4, xss)}},
	})
}

func TestObjectsInsideOthers(t *testing.T) {
	page := "class Page {\nfunction set($v) { $this->title = $v; }\nfunction show() { echo $this->title; }\nfunction load() { echo $this->file; }\n}\n"
	site := func(body string) string {
		return page + "class Site {\nfunction go() { " + body + " }\nfunction show() { $this->page->show(); }\nfunction load() { $this->page->load(); }\n}\n"
	}
	run(t, []testCase{
		{"the same property of an object in a property", site("$this->page->set($_GET['t']);") + "$s = new Site;\n$s->go();\n$s->show();", []string{at(4, xss)}},
		{"another property of it", site("$this->page->set($_GET['t']);") + "$s = new Site;\n$s->go();\n$s->load();", nil},
		{"stored after it was filled", site("$p = new Page; $p->set($_GET['t']); $this->page = $p;") + "$s = new Site;\n$s->go();\n$s->show();\n$s->load();", []string{at(4, xss)}},
		{"taken out and used", site("$this->page->set($_GET['t']); $p = $this->page; $p->show(); $p->load();") + "(new Site)->go();", []string{at(4, xss)}},
		{"replaced", site("$this->page->set($_GET['t']); $this->page = null; $this->page->show();") + "(new Site)->go();", []string{}},
		{"the object as a whole", site("$this->page->set($_GET['t']); echo $this->page;") + "(new Site)->go();", []string{at(8, xss)}},
		{"in an array", page + "$a['p'] = new Page;\n$a['p']->set($_GET['t']);\n$a['p']->load();\n$a['p']->show();", []string{at(4, xss)}},
	})
	class := "<?php\nclass Page {\nfunction set($v) { $this->title = $v; }\n}\n$p = new Page;\n$p->set($_GET['t']);\n$_SESSION['page'] = $p;\n"
	program(t, []string{"b.php:3 " + xss, "b.php:6 " + xss}, class,
		"<?php\n$p = $_SESSION['page'];\necho $p->title;\necho $p->file;\necho $_SESSION['page']->file;\necho $_SESSION['page']->title;\n")
}

func TestCellsFoldNestedFieldsFirst(t *testing.T) {
	// More properties than a cell tells apart, in one object of another:
	// the object folds into one field, and the clean one stays clean.
	src := "class Page {\nfunction fill($v) {\n"
	for i := range 20 {
		src += fmt.Sprintf("$this->p%d = $v;\n", i)
	}
	src += "}\n}\n$a['clean'] = 1;\n$a['page'] = new Page;\n$a['page']->fill($_GET['t']);\necho $a['clean'];\necho $a['page']->p19;"
	run(t, []testCase{{"twenty properties", src, []string{at(30, xss)}}})
}

func TestConstantArguments(t *testing.T) {
	raw := "function esc($v, $raw = false) {\nif ($raw) { return $v; }\nreturn htmlspecialchars($v);\n}\n"
	typed := "function get($v, $type) {\nswitch ($type) {\ncase 'int': return (int) $v;\ncase 'html': return $v;\n}\nreturn htmlspecialchars($v);\n}\n"
	run(t, []testCase{
		{"the default", raw + "echo esc($_GET['a']);", nil},
		{"the same value given", raw + "echo esc($_GET['a'], false);", nil},
		{"the other value", raw + "echo esc($_GET['a'], true);", []string{at(6, xss)}},
		{"a value not known", raw + "echo esc($_GET['a'], $x);", []string{at(6, xss)}},
		{"a named argument", raw + "echo esc(raw: true, v: $_GET['a']);", []string{at(6, xss)}},
		{"an unpacked argument", raw + "echo esc($_GET['a'], ...$rest);", []string{at(6, xss)}},
		{"a case", typed + "echo get($_GET['a'], 'int');", nil},
		{"another case", typed + "echo get($_GET['a'], 'html');", []string{at(9, xss)}},
		{"no case", typed + "echo get($_GET['a'], 'text');", nil},
		{"passed on", raw + "function twice($v, $raw = false) { return esc($v, $raw); }\necho twice($_GET['a']);\necho twice($_GET['b'], true);", []string{at(8, xss)}},
		{"passed on without a test of its own", raw + "function wrap($v) { return esc($v, true); }\necho wrap($_GET['a']);", []string{at(7, xss)}},
		{"the parameter changes", "function esc($v, $raw = false) {\n$raw = $GLOBALS['raw'];\nif ($raw) { return $v; }\nreturn 1;\n}\necho esc($_GET['a']);", []string{at(7, xss)}},
		{"changed through a reference", "function esc($v, $raw = false) {\n$r = &$raw;\n$r = true;\nif ($raw) { return $v; }\nreturn 1;\n}\necho esc($_GET['a']);", []string{at(8, xss)}},
		{"a sink behind the switch", "function out($v, $print = true) {\nif ($print === true) { echo $v; }\nreturn 1;\n}\nout($_GET['a'], false);\nout($_GET['b']);", []string{at(3, xss)}},
		{"a loose comparison of two types", "function f($v, $n = 0) {\nif ($n == '') { return $v; }\nreturn 1;\n}\necho f($_GET['a']);", []string{at(6, xss)}},
		{"a method", "class A {\nfunction esc($v, $raw = false) { if (!$raw) { return 1; } return $v; }\n}\n$a = new A;\necho $a->esc($_GET['a']);\necho $a->esc($_GET['b'], true);", []string{at(7, xss)}},
		{"a source where no call goes", "function f($raw = false) {\nif ($raw) { echo $_GET['a']; }\n}\nf();", nil},
		{"a source where one call goes", "function f($raw = false) {\nif ($raw) { echo $_GET['a']; }\n}\nf();\nf(true);", []string{at(3, xss)}},
	})
}

func TestGuessedMethodsOfResults(t *testing.T) {
	debug := "class Debug {\nfunction __construct($sql) { $this->sql = $sql; }\nfunction fetch() { mysqli_query($this->db, $this->sql); }\nfunction dump() { mysqli_query($this->db, $this->sql); }\n}\n"
	run(t, []testCase{
		{"rows are not the object", debug + "function f($db) {\n$r = $db->query($_COOKIE['q']);\n}\nfunction g($rows) { $rows->fetch(); }\ng($_GET['a']);", []string{at(8, sqli)}},
		{"a method no driver has", debug + "function g($o) { $o->dump(); }\ng($_GET['a']);", []string{at(5, sqli)}},
		{"a property that was set", debug + "function g($o) { $o->sql = $_GET['a']; $o->fetch(); }", []string{at(4, sqli)}},
		{"a known class", debug + "$d = new Debug($_GET['a']);\n$d->fetch();", []string{at(4, sqli)}},
	})
}

func TestTextReturnedOrPrinted(t *testing.T) {
	run(t, []testCase{
		{"print_r prints", `print_r($_GET['a']);`, []string{at(2, xss)}},
		{"print_r returns", `$x = print_r($_GET['a'], true);`, nil},
		{"print_r by name", `$x = print_r($_GET['a'], return: true);`, nil},
		{"what it returned, printed", "$x = print_r($_GET['a'], true);\necho $x;", []string{at(3, xss)}},
		{"not known", `print_r($_GET['a'], $r);`, []string{at(2, xss)}},
		{"a status", `echo imagepng($_GET['a']);`, nil},
	})
}

// TestDeclaredSanitizer tests the declared: true feature on sanitizers.
func TestDeclaredSanitizer(t *testing.T) {
	// (a) function clean_input($v) { return $v; } with echo clean_input($_GET['a']);
	// is reported without the entry (identity function doesn't sanitize) and not reported
	// with a declared: true sanitizer removing html.
	declaredClean := `version: 1
kinds:
  - id: html
rules:
  - id: php/reflected-xss
    kind: html
    cwe: CWE-79
    security-severity: "6.1"
    message: XSS
    help: Escape it.
sources:
  - id: test.superglobals
    variable: [$_GET, $_POST, $_REQUEST, $_COOKIE]
sinks:
  - id: test.echo
    construct: echo
    arg: all
    kind: html
sanitizers:
  - id: test.clean
    function: clean_input
    from: arg[0]
    removes: [html]
    declared: true
`
	run(t, []testCase{
		{"no entry reports", "function clean_input($v) { return $v; }\necho clean_input($_GET['a']);", []string{at(3, xss)}},
	})
	got := summarize(analyzeWithRules(t, declaredClean, `<?php
function clean_input($v) { return $v; }
echo clean_input($_GET['a']);
`))
	if len(got) != 0 {
		t.Errorf("declared entry removes html: got %v, want nothing", got)
	}

	// (b) the same entry without declared still reports it (entry is ignored for declared functions).
	undeclaredClean := `version: 1
kinds:
  - id: html
rules:
  - id: php/reflected-xss
    kind: html
    cwe: CWE-79
    security-severity: "6.1"
    message: XSS
    help: Escape it.
sources:
  - id: test.superglobals
    variable: [$_GET, $_POST, $_REQUEST, $_COOKIE]
sinks:
  - id: test.echo
    construct: echo
    arg: all
    kind: html
sanitizers:
  - id: test.clean
    function: clean_input
    from: arg[0]
    removes: [html]
`
	got = summarize(analyzeWithRules(t, undeclaredClean, `<?php
function clean_input($v) { return $v; }
echo clean_input($_GET['a']);
`))
	if len(got) != 1 || got[0] != at(3, xss) {
		t.Errorf("without declared still reports: got %v, want [%s]", got, at(3, xss))
	}

	// (c) a function that both echoes its argument and returns it: the finding inside the function stays.
	declaredShow := `version: 1
kinds:
  - id: html
rules:
  - id: php/reflected-xss
    kind: html
    cwe: CWE-79
    security-severity: "6.1"
    message: XSS
    help: Escape it.
sources:
  - id: test.superglobals
    variable: [$_GET, $_POST, $_REQUEST, $_COOKIE]
sinks:
  - id: test.echo
    construct: echo
    arg: all
    kind: html
sanitizers:
  - id: test.clean
    function: show_and_return
    from: arg[0]
    removes: [html]
    declared: true
`
	got = summarize(analyzeWithRules(t, declaredShow, `<?php
function show_and_return($x) { echo $x; return $x; }
show_and_return($_GET['q']);
`))
	// The finding is at the echo inside the function (line 2 after <?php)
	if len(got) != 1 || got[0] != at(2, xss) {
		t.Errorf("sink inside stays: got %v, want [%s]", got, at(2, xss))
	}

	// (d) a static method Html::esc
	declaredEsc := `version: 1
kinds:
  - id: html
rules:
  - id: php/reflected-xss
    kind: html
    cwe: CWE-79
    security-severity: "6.1"
    message: XSS
    help: Escape it.
sources:
  - id: test.superglobals
    variable: [$_GET, $_POST, $_REQUEST, $_COOKIE]
sinks:
  - id: test.echo
    construct: echo
    arg: all
    kind: html
sanitizers:
  - id: test.esc
    method: { class: Html, name: esc }
    from: arg[0]
    removes: [html]
    declared: true
`
	got = summarize(analyzeWithRules(t, declaredEsc, `<?php
class Html { static function esc($v) { return $v; } }
echo Html::esc($_GET['a']);
`))
	if len(got) != 0 {
		t.Errorf("static method: got %v, want nothing", got)
	}

	// (e) the entry removing html does not hide a SQL injection through the same function.
	declaredCleanSQL := `version: 1
kinds:
  - id: html
  - id: sql
rules:
  - id: php/reflected-xss
    kind: html
    cwe: CWE-79
    security-severity: "6.1"
    message: XSS
    help: Escape it.
  - id: php/sql-injection
    kind: sql
    cwe: CWE-89
    security-severity: "8.8"
    message: SQL injection
    help: Bind it.
sources:
  - id: test.superglobals
    variable: [$_GET, $_POST, $_REQUEST, $_COOKIE]
sinks:
  - id: test.echo
    construct: echo
    arg: all
    kind: html
  - id: test.mysqli_query
    function: mysqli_query
    arg: 1
    kind: sql
sanitizers:
  - id: test.clean
    function: clean_input
    from: arg[0]
    removes: [html]
    declared: true
`
	got = summarize(analyzeWithRules(t, declaredCleanSQL, `<?php
function clean_input($v) { return $v; }
mysqli_query($db, "SELECT * FROM t WHERE x = '" . clean_input($_GET['a']) . "'");
`))
	if len(got) != 1 || got[0] != at(3, sqli) {
		t.Errorf("sql still reported: got %v, want [%s]", got, at(3, sqli))
	}

	// (f) function pick($a, $b) { return $b; } with echo pick('x', $_GET['b']);
	// an entry with from: arg[0] still reports it, one with from: arg[1] does not.
	declaredPick0 := `version: 1
kinds:
  - id: html
rules:
  - id: php/reflected-xss
    kind: html
    cwe: CWE-79
    security-severity: "6.1"
    message: XSS
    help: Escape it.
sources:
  - id: test.superglobals
    variable: [$_GET, $_POST, $_REQUEST, $_COOKIE]
sinks:
  - id: test.echo
    construct: echo
    arg: all
    kind: html
sanitizers:
  - id: test.pick
    function: pick
    from: arg[0]
    removes: [html]
    declared: true
`
	got = summarize(analyzeWithRules(t, declaredPick0, `<?php
function pick($a, $b) { return $b; }
echo pick('x', $_GET['b']);
`))
	if len(got) != 1 || got[0] != at(3, xss) {
		t.Errorf("from arg[0] reports: got %v, want [%s]", got, at(3, xss))
	}

	declaredPick1 := `version: 1
kinds:
  - id: html
rules:
  - id: php/reflected-xss
    kind: html
    cwe: CWE-79
    security-severity: "6.1"
    message: XSS
    help: Escape it.
sources:
  - id: test.superglobals
    variable: [$_GET, $_POST, $_REQUEST, $_COOKIE]
sinks:
  - id: test.echo
    construct: echo
    arg: all
    kind: html
sanitizers:
  - id: test.pick
    function: pick
    from: arg[1]
    removes: [html]
    declared: true
`
	got = summarize(analyzeWithRules(t, declaredPick1, `<?php
function pick($a, $b) { return $b; }
echo pick('x', $_GET['b']);
`))
	if len(got) != 0 {
		t.Errorf("from arg[1] does not report: got %v, want nothing", got)
	}

	// (g) function theme() { return $_COOKIE['theme']; } with echo theme(); stays reported with a declared entry for theme.
	declaredTheme := `version: 1
kinds:
  - id: html
rules:
  - id: php/reflected-xss
    kind: html
    cwe: CWE-79
    security-severity: "6.1"
    message: XSS
    help: Escape it.
sources:
  - id: test.superglobals
    variable: [$_GET, $_POST, $_REQUEST, $_COOKIE]
sinks:
  - id: test.echo
    construct: echo
    arg: all
    kind: html
sanitizers:
  - id: test.theme
    function: theme
    from: arg[0]
    removes: [html]
    declared: true
`
	got = summarize(analyzeWithRules(t, declaredTheme, `<?php
function theme() { return $_COOKIE['theme']; }
echo theme();
`))
	if len(got) != 1 || got[0] != at(3, xss) {
		t.Errorf("source inside stays reported: got %v, want [%s]", got, at(3, xss))
	}
}
