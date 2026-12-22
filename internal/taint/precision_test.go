/*
 * @file precision_test.go
 * @brief Tests of what the analysis tells apart: fields and keys across calls, declared types, loops that rewrite an
 * array, functions that never return and checks that depend on a constant. Every safe case has an unsafe twin.
 * @author Santiago Caicedo
 */

package taint_test

import (
	"strings"
	"testing"
)

// TestFieldsAcrossCalls covers arrays and objects handed to a function.
func TestFieldsAcrossCalls(t *testing.T) {
	const row = "$row = ['id' => 1, 'name' => $_GET['n']];\n"
	run(t, []testCase{
		{"only the field that is read", "function id($r) { return $r['id']; }\nfunction name($r) { return $r['name']; }\n" + row + "echo id($row);\necho name($row);", []string{at(6, xss)}},
		{"sink on one field", "function show($r) { echo $r['name']; }\nfunction count_of($r) { echo $r['id']; }\n" + row + "show($row);\ncount_of($row);", []string{at(2, xss)}},
		{"through two functions", "function outer($r) { return inner($r); }\nfunction inner($r) { return $r['id']; }\nfunction whole($r) { return $r; }\n" + row + "echo outer($row);\n$copy = whole($row);\necho $copy['id'];\necho $copy['name'];", []string{at(9, xss)}},
		{"properties of an object", "class P { public $id; public $name; }\nfunction id($p) { return $p->id; }\nfunction name($p) { return $p->name; }\n$p = new P();\n$p->id = 1;\n$p->name = $_GET['n'];\necho id($p);\necho name($p);", []string{at(9, xss)}},
		{"array returned", "function load() { return ['id' => 1, 'name' => $_GET['n']]; }\n$r = load();\necho $r['id'];\necho $r['name'];", []string{at(5, xss)}},
		{"a parameter assigned again", "function f($r) { $r = ['id' => $r['name']]; return $r['id']; }\n" + row + "echo f($row);", []string{at(4, xss)}},
		{"a source as argument", "function id($r) { return (int) $r['id']; }\nfunction name($r) { return $r['name']; }\necho id($_POST);\necho name($_POST);", []string{at(5, xss)}},
		{"a field written after the whole", "$row = $_POST;\n$row['id'] = 1;\necho $row['id'];\necho $row['name'];", []string{at(5, xss)}},
		{"a field written on one branch", "$row = $_POST;\nif ($c) {\n  $row['id'] = 1;\n}\necho $row['id'];", []string{at(6, xss)}},
	})
}

// TestKeysAndValues covers arrays whose keys go one way and values another.
func TestKeysAndValues(t *testing.T) {
	run(t, []testCase{
		{"fixed keys, tainted values", "$d = ['a' => $_GET['a'], 'b' => $_GET['b']];\nforeach ($d as $k => $v) {\n  echo $k;\n}\necho implode(',', array_keys($d));", nil},
		{"tainted key", "$d[$_GET['k']] = 1;\nforeach ($d as $k => $v) {\n  echo $k;\n  echo $v;\n}", []string{at(4, xss)}},
		{"keys across a call", "function cols($d) {\n  $out = '';\n  foreach ($d as $k => $v) {\n    $out .= $k;\n  }\n  return $out;\n}\necho cols(['a' => $_GET['a']]);\necho cols([$_GET['b'] => 'x']);", []string{at(10, xss)}},
		{"keys of the request", "foreach ($_POST as $k => $v) {\n  $d[$k] = 1;\n}\nforeach ($d as $k => $v) {\n  echo $k;\n}", []string{at(6, xss)}},
	})
}

// TestArgumentsByReference covers what a function leaves in its arguments.
func TestArgumentsByReference(t *testing.T) {
	run(t, []testCase{
		{"cleaned", "function clean(&$v) { $v = intval($v); }\n$id = $_GET['id'];\nclean($id);\necho $id;", nil},
		{"filled", "function fill(&$v) { $v = $_GET['q']; }\n$x = 'a';\nfill($x);\necho $x;", []string{at(5, xss)}},
		{"left alone", "function look(&$v) { return strlen($v); }\n$q = $_GET['q'];\nlook($q);\necho $q;", []string{at(5, xss)}},
		{"cleaned on one path", "function maybe(&$v, $c) { if ($c) { $v = intval($v); } }\n$q = $_GET['q'];\nmaybe($q, $z);\necho $q;", []string{at(5, xss)}},
		{"copied to another", "function copy_to($a, &$b) { $b = $a; }\ncopy_to($_GET['q'], $x);\necho $x;", []string{at(4, xss)}},
	})
}

// TestDeclaredTypes covers types written in the program: scalars that PHP
// enforces, and classes that say which method a call runs.
func TestDeclaredTypes(t *testing.T) {
	run(t, []testCase{
		{"scalar parameter", "function f(int $id, string $s) {\n  echo $id;\n  echo $s;\n}\nf($_GET['id'], $_GET['s']);", []string{at(4, xss)}},
		{"scalar result", "function f($v): int { return $v; }\nfunction g($v): string { return $v; }\necho f($_GET['v']);\necho g($_GET['v']);", []string{at(5, xss)}},
		{"nullable and union", "function f(?int $a, int|string $b) {\n  echo $a;\n  echo $b;\n}\nf($_GET['a'], $_GET['b']);", []string{at(4, xss)}},
		{"scalar property", "class A {\n  private int $id;\n  private $name;\n  function __construct() { $this->id = $_GET['id']; $this->name = $_GET['n']; }\n  function show() {\n    echo $this->id;\n    echo $this->name;\n  }\n}\n(new A())->show();", []string{at(8, xss)}},
		{"class of a property", "class Safe { function put($v) { } }\nclass Page { function put($v) { echo $v; } }\nclass A {\n  private Safe $s;\n  function run() { $this->s->put($_GET['q']); }\n}\nclass B {\n  private Page $p;\n  function run() { $this->p->put($_GET['q']); }\n}", []string{at(3, xss)}},
		{"class of a library", "use Lib\\Bus;\nclass Page { function send($v) { echo $v; } }\nclass A {\n  function __construct(private Bus $bus) { }\n  function run() { $this->bus->send($_GET['q']); }\n}", nil},
		{"class that a function returns", "class Safe { function put($v) { } }\nclass Page { function put($v) { echo $v; } }\nfunction safe(): Safe { return make(); }\nfunction page(): Page { return make(); }\nsafe()->put($_GET['a']);\n$p = page();\n$p->put($_GET['b']);", []string{at(3, xss)}},
		{"method of an interface", "interface Out { function put($v); }\nclass Page implements Out { function put($v) { echo $v; } }\nfunction f(Out $o) { $o->put($_GET['q']); }", []string{at(3, xss)}},
	})
}

// TestRewrittenArrays covers loops that replace every element of an array.
func TestRewrittenArrays(t *testing.T) {
	const ids = "$ids = explode(',', $_GET['ids']);\n"
	const show = "\necho implode(',', $ids);"
	run(t, []testCase{
		{"by key", ids + "foreach ($ids as $k => $v) {\n  $ids[$k] = intval($v);\n}" + show, nil},
		{"by reference", ids + "foreach ($ids as &$v) {\n  $v = intval($v);\n}" + show, nil},
		{"every branch writes or removes", ids + "foreach ($ids as $k => $v) {\n  if ($v == '') {\n    unset($ids[$k]);\n  } else {\n    $ids[$k] = (int) $v;\n  }\n}" + show, nil},
		{"one branch does not", ids + "foreach ($ids as $k => $v) {\n  if ($c) {\n    $ids[$k] = (int) $v;\n  }\n}" + show, []string{at(8, xss)}},
		{"a break leaves the rest", ids + "foreach ($ids as $k => $v) {\n  $ids[$k] = (int) $v;\n  if ($c) {\n    break;\n  }\n}" + show, []string{at(9, xss)}},
		{"another key", ids + "foreach ($ids as $k => $v) {\n  $ids[$k + 1] = (int) $v;\n}" + show, []string{at(6, xss)}},
		{"the write is not a cleaning", ids + "foreach ($ids as $k => $v) {\n  $ids[$k] = trim($v);\n}" + show, []string{at(6, xss)}},
		{"tainted by the loop", "$ids = [1, 2];\nforeach ($ids as $k => $v) {\n  $ids[$k] = $_GET['q'];\n}" + show, []string{at(6, xss)}},
		{"tainted by reference", "$ids = [1, 2];\nforeach ($ids as &$v) {\n  $v = $_GET['q'];\n}" + show, []string{at(6, xss)}},
		{"cleaned by the function that is named", "function each_one(&$a, $fn) {\n  foreach ($a as $k => $v) {\n    $a[$k] = $fn($v);\n  }\n}\n" + ids + "each_one($ids, 'intval');" + show, nil},
		{"handed to another that does not clean", "function each_one(&$a, $fn) {\n  foreach ($a as $k => $v) {\n    $a[$k] = $fn($v);\n  }\n}\n" + ids + "each_one($ids, 'trim');" + show, []string{at(9, xss)}},
	})
}

// TestFunctionsThatNeverReturn covers checks that end the request through a
// function of the program.
func TestFunctionsThatNeverReturn(t *testing.T) {
	const check = "$q = $_GET['q'];\nif (!ctype_digit($q)) {\n  fail('no');\n}\necho $q;"
	run(t, []testCase{
		{"it ends the request", "function fail($m) { echo 'x'; exit; }\n" + check, nil},
		{"it throws", "function fail($m) { throw new Exception($m); }\n" + check, nil},
		{"through another", "function fail($m) { stop($m); }\nfunction stop($m) { die('x'); }\n" + check, nil},
		{"it may return", "function fail($m) { if ($m) { exit; } }\n" + strings.Replace(check, "'no'", "$c", 1), []string{at(7, xss)}},
		{"a constant decides that it returns", "function fail($m) { if ($m) { exit; } }\n" + strings.Replace(check, "'no'", "''", 1), []string{at(7, xss)}},
		{"it returns", "function fail($m) { log_it($m); }\n" + check, []string{at(7, xss)}},
		{"static method", "class E { static function fail($m) { throw new Exception($m); } }\n$q = $_GET['q'];\nif (!ctype_digit($q)) {\n  E::fail('no');\n}\necho $q;", nil},
		{"caught where it is called", "function fail($m) { throw new Exception($m); }\n$q = $_GET['q'];\ntry {\n  if (!ctype_digit($q)) {\n    fail('no');\n  }\n} catch (Exception $e) { }\necho $q;", []string{at(9, xss)}},
		{"recursion", "function fail($m) { if ($m) { fail(''); } exit; }\n" + check, nil},
	})
}

// TestChecksWithAConstant covers filter_var and the outcomes of a check that
// are compared with true, false or 1.
func TestChecksWithAConstant(t *testing.T) {
	const q = "$q = $_GET['q'];\n"
	run(t, []testCase{
		{"filter that lets numbers through", "echo filter_var($_GET['q'], FILTER_VALIDATE_INT);", nil},
		{"filter that lets markup through", "echo filter_var($_GET['q'], FILTER_VALIDATE_URL);", []string{at(2, xss)}},
		{"no filter", "echo filter_var($_GET['q']);", []string{at(2, xss)}},
		{"as a condition", q + "if (filter_var($q, FILTER_VALIDATE_IP)) {\n  echo $q;\n}", nil},
		{"compared with false", q + "if (filter_var($q, FILTER_VALIDATE_IP) === false) {\n  exit;\n}\necho $q;", nil},
		{"compared the wrong way", q + "if (filter_var($q, FILTER_VALIDATE_IP) !== false) {\n  exit;\n}\necho $q;", []string{at(6, xss)}},
		{"preg_match compared with 1", q + "if (preg_match('/^[a-z]+$/D', $q) !== 1) {\n  exit;\n}\necho $q;", nil},
		{"uuid", "use Ramsey\\Uuid\\Uuid;\n" + q + "if (!Uuid::isValid($q)) {\n  exit;\n}\necho $q;", nil},
		{"another class with that method", "use App\\Token;\n" + q + "if (!Token::isValid($q)) {\n  exit;\n}\necho $q;", []string{at(7, xss)}},
	})
}
