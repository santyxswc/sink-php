/*
 * @file callback_test.go
 * @brief Functions of PHP that call another one: what the callback does to the data, and the flaws inside it.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestCallbackForms covers the ways to name a callback.
func TestCallbackForms(t *testing.T) {
	const show = "\necho $a[0];"
	const esc = "class T {\n  static function esc($v) { return htmlspecialchars($v); }\n  function raw($v) { return trim($v); }\n  function run() { $a = array_map([$this, 'raw'], $_GET['v']); echo $a[0]; $b = array_map([$this, 'esc'], $_GET['v']); echo $b[0]; }\n}\n"
	run(t, []testCase{
		{"a function of PHP that cleans", "$a = array_map('intval', $_GET['v']);" + show, nil},
		{"a function of PHP that does not", "$a = array_map('trim', $_GET['v']);" + show, []string{at(3, xss)}},
		{"a function of the program", "function esc($v) { return htmlspecialchars($v); }\n$a = array_map('esc', $_GET['v']);" + show, nil},
		{"a closure", "$a = array_map(function ($v) { return (int) $v; }, $_GET['v']);" + show, nil},
		{"a closure that gives it back", "$a = array_map(function ($v) { return $v . '!'; }, $_GET['v']);" + show, []string{at(3, xss)}},
		{"an arrow function", "$a = array_map(fn($v) => htmlspecialchars($v), $_GET['v']);" + show, nil},
		{"in a variable", "$f = fn($v) => (int) $v;\n$a = array_map($f, $_GET['v']);" + show, nil},
		{"in a variable assigned twice", "$f = fn($v) => (int) $v;\nif ($q) { $f = fn($v) => $v; }\n$a = array_map($f, $_GET['v']);" + show, []string{at(5, xss)}},
		{"not known", "$a = array_map($f, $_GET['v']);" + show, []string{at(3, xss)}},
		{"first-class syntax", "$a = array_map(intval(...), $_GET['v']);" + show, nil},
		{"a static method by name", esc + "$a = array_map('T::esc', $_GET['v']);" + show, []string{at(5, xss)}},
		{"a static method as an array", esc + "$a = array_map(['T', 'esc'], $_GET['v']);\n$b = array_map([T::class, 'esc'], $_GET['v']);\necho $b[0];" + show, []string{at(5, xss)}},
		{"called through a variable", esc + "$f = ['T', 'esc'];\necho $f($_GET['v']);", []string{at(5, xss)}},
	})
}

// TestCallbackFunctions covers what each function does with its callback.
func TestCallbackFunctions(t *testing.T) {
	run(t, []testCase{
		{"the keys stay", "$a = array_map('intval', $_GET);\nforeach ($a as $k => $v) {\n  echo $k;\n  echo $v;\n}", []string{at(4, xss)}},
		{"two arrays", "$a = array_map(fn($x, $y) => $y, $_GET['v'], $b);\necho $a[0];\n$a = array_map(fn($x, $y) => $x, $_GET['v'], $b);\necho $a[0];", []string{at(5, xss)}},
		{"a flaw inside", "array_map(function ($v) {\n  echo $v;\n}, $_GET['v']);", []string{at(3, xss)}},
		{"a sink as the callback", "array_map('system', $_GET['v']);", []string{at(2, "php/command-injection")}},
		{"array_walk", "array_walk($_GET, function ($v, $k) {\n  echo $k;\n  echo $v;\n});", []string{at(3, xss), at(4, xss)}},
		{"array_walk that cleans", "$a = $_GET['v'];\narray_walk($a, function (&$v) { $v = (int) $v; });\necho $a[0];", nil},
		{"array_walk without a reference", "$a = $_GET['v'];\narray_walk($a, function ($v) { $v = (int) $v; });\necho $a[0];", []string{at(4, xss)}},
		{"array_walk with one more argument", "array_walk($b, function ($v, $k, $x) { echo $x; }, $_GET['v']);", []string{at(2, xss)}},
		{"usort", "$a = $_GET['v'];\nusort($a, function ($x, $y) { echo $y; return 0; });", []string{at(3, xss)}},
		{"uksort", "uksort($_GET, function ($x, $y) { echo $y; return 0; });", []string{at(2, xss)}},
		{"array_reduce", "echo array_reduce($_GET['v'], fn($c, $v) => $c . $v, '');\necho array_reduce($_GET['v'], fn($c, $v) => $c + 1, 0);", []string{at(2, xss)}},
		{"the first value of array_reduce", "echo array_reduce($b, fn($c, $v) => $c . 'x', $_GET['v']);", []string{at(2, xss)}},
		{"call_user_func", "function f($a, $b) { return $b; }\necho call_user_func('f', $_GET['v'], 1);\necho call_user_func('f', 1, $_GET['v']);", []string{at(4, xss)}},
		{"call_user_func_array", "function f($a, $b) { return $b; }\necho call_user_func_array('f', [$_GET['v'], 1]);\necho call_user_func_array('f', [1, $_GET['v']]);", []string{at(4, xss)}},
		{"call_user_func_array with a list", "function f($a, $b) { return $b; }\necho call_user_func_array('f', $_GET['v']);", []string{at(3, xss)}},
		{"a function named by the request", "call_user_func($_GET['f'], 1);", []string{at(2, "php/code-injection")}},
		{"preg_replace_callback", "echo preg_replace_callback('/x/', fn($m) => 'y', $_GET['v']);\necho preg_replace_callback('/x/', fn($m) => $_GET['w'], 'text');\necho preg_replace_callback('/x/', fn($m) => $m[0], $safe);", []string{at(2, xss), at(3, xss)}},
		{"the object of a callback is not the text", "class U {\n  function __construct() { $this->host = $_SERVER['HTTP_HOST']; }\n  function up($m) { return ' (1)'; }\n  function name($n) { return preg_replace_callback('/$/', array($this, 'up'), $n); }\n}\n$u = new U();\necho $u->name('a');\necho $u->name($_GET['v']);", []string{at(9, xss)}},
	})
}

// TestArrayFilter covers the elements that a callback lets through.
func TestArrayFilter(t *testing.T) {
	const show = "\necho $a[0];"
	run(t, []testCase{
		{"a check of PHP", "$a = array_filter($_GET['v'], 'is_numeric');" + show, nil},
		{"a check of the program", "function ok($v) { return ctype_digit($v); }\n$a = array_filter($_GET['v'], 'ok');" + show, nil},
		{"a check in a closure", "$a = array_filter($_GET['v'], function ($v) { return ctype_digit($v); });" + show, nil},
		{"a check upside down", "$a = array_filter($_GET['v'], fn($v) => !ctype_digit($v));" + show, []string{at(3, xss)}},
		{"not a check", "$a = array_filter($_GET['v'], fn($v) => $v !== '');" + show, []string{at(3, xss)}},
		{"without a callback", "$a = array_filter($_GET['v']);" + show, []string{at(3, xss)}},
		{"a check of the keys", "$a = array_filter($_GET['v'], 'is_numeric', ARRAY_FILTER_USE_KEY);" + show, []string{at(3, xss)}},
	})
}
