/*
 * @file kind_test.go
 * @brief Branches picked by the type of an argument, and what is neither text nor an array.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestTypeOfArgument covers a function that only leaves arrays as they are.
func TestTypeOfArgument(t *testing.T) {
	const f = "function f($v) { if (is_array($v)) { return implode('', $v); } return htmlspecialchars($v); }\n"
	run(t, []testCase{
		{"text put together", f + "echo f('/x' . $_GET['v']);", nil},
		{"a conversion", f + "echo f((string) $_GET['v']);", nil},
		{"a function that returns text", f + "echo f(trim($_GET['v']));", nil},
		{"a function of the program with its name", "namespace A;\nfunction trim($v) { return $v; }\n" + f + "echo f(trim($_GET['v']));", []string{at(5, xss)}},
		{"a variable", f + "$x = 'a' . $_GET['v'];\nif ($c) { $x = 'b'; }\necho f($x);", nil},
		{"a variable that may be an array", f + "$x = 'a';\nif ($c) { $x = $_GET['v']; }\necho f($x);", []string{at(5, xss)}},
		{"a variable that becomes an array", f + "$x = 'a' . $c;\nif ($c) { $x = [$_GET['v']]; }\necho f($x);", []string{at(5, xss)}},
		{"a variable that a call writes", f + "$x = 'a' . $c;\nparse_str($_GET['v'], $x);\necho f($x);", []string{at(5, xss)}},
		{"a variable that a file may write", f + "$x = 'a' . $c;\nextract($_GET);\necho f($x);", []string{at(5, xss)}},
		{"a declared parameter", f + "function g(string $s) { return f($s); }\necho g($_GET['v']);", nil},
		{"a declared parameter that may be null", f + "function g(array $s = null) { return f($s); }\necho g($_GET['v']);", []string{at(4, xss)}},
		{"not known", f + "echo f($_GET['v']);", []string{at(3, xss)}},
	})
}

// TestNeitherTextNorArray covers the branch left after both tests fail.
func TestNeitherTextNorArray(t *testing.T) {
	run(t, []testCase{
		{"array first", "$v = $_GET['v'];\nif (is_array($v)) { exit; } elseif (is_string($v)) { exit; } else { echo $v; }", nil},
		{"text first", "$v = $_GET['v'];\nif (is_string($v)) { exit; }\nif (!is_array($v)) { echo $v; }", nil},
		{"both at once", "$v = $_GET['v'];\nif (!is_string($v) && !is_array($v)) { echo $v; }", nil},
		{"either of them", "$v = $_GET['v'];\nif (!is_string($v) || !is_array($v)) {\n  echo $v;\n}", []string{at(4, xss)}},
		{"only one test", "$v = $_GET['v'];\nif (is_string($v)) { exit; }\necho implode('', $v);", []string{at(4, xss)}},
		{"the same test twice", "$v = $_GET['v'];\nif (is_array($v)) { exit; }\nif (is_array($v)) { exit; }\necho $v;", []string{at(5, xss)}},
		{"two variables", "$v = $_GET['v'];\nif (is_array($w)) { exit; }\nif (is_string($v)) { exit; }\necho implode('', $v);", []string{at(5, xss)}},
		{"written in between", "$v = $_GET['v'];\nif (is_array($v)) { exit; }\n$v = $_GET['w'];\nif (is_string($v)) { exit; }\necho implode('', $v);", []string{at(6, xss)}},
		{"another way in", "$v = $_GET['v'];\nif ($c) { if (is_array($v)) { exit; } }\nif (is_string($v)) { exit; }\necho implode('', $v);", []string{at(5, xss)}},
		{"a helper that calls itself", "function esc($v) { if (is_array($v)) { return array_map(fn($x) => esc($x), $v); } elseif (is_string($v)) { return htmlspecialchars($v); } else { return $v; } }\necho esc($_GET['v']);", nil},
	})
}

// TestTypeAcrossInclude covers a function that includes a file: only the
// variables that the file uses may change.
func TestTypeAcrossInclude(t *testing.T) {
	const page = "<?php\nfunction f($v) { if (is_array($v)) { return implode('', $v); } return htmlspecialchars($v); }\n" +
		"function g() {\n  $x = '/x' . $_GET['v'];\n  require_once LIB . '/b.php';\n  return f($x);\n}\necho g();\n"
	t.Run("a file that leaves the variable alone", func(t *testing.T) {
		program(t, nil, page, "<?php\n$other = 1;\nfunction h() { $x = []; }\n")
	})
	t.Run("a file that uses it", func(t *testing.T) {
		program(t, []string{"a.php:8 " + xss, "a.php:8 " + xss}, page, "<?php\n$x = [$_GET['w']];\n")
	})
	t.Run("a file that may write any", func(t *testing.T) {
		program(t, []string{"a.php:8 " + xss, "a.php:8 " + xss}, page, "<?php\nextract($_POST);\n")
	})
	t.Run("a file that is not there", func(t *testing.T) {
		program(t, []string{"a.php:8 " + xss}, page)
	})
}
