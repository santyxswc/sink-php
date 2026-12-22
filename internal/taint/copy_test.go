/*
 * @file copy_test.go
 * @brief Checks made on a copy, in a loop that stops, or by a function that gets the array and the name of a key.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestCheckOnCopy covers what a check on a variable says about its origin.
func TestCheckOnCopy(t *testing.T) {
	run(t, []testCase{
		{"the origin", "$v = $_GET['a'];\nif (!ctype_digit($v)) { exit; }\necho $_GET['a'];", nil},
		{"the copy", "$v = $_GET['a'];\nif (!ctype_digit($_GET['a'])) { exit; }\necho $v;", nil},
		{"a copy of a copy", "$v = $_GET['a'];\n$w = $v;\nif (!ctype_digit($w)) { exit; }\necho $_GET['a'];", nil},
		{"with a default", "$v = $_GET['a'] ?? null;\nif ($v !== null && !ctype_digit($v)) { exit; }\necho $_GET['a'];", nil},
		{"only when it is set", "$v = null;\nif (isset($_GET['a'])) { $v = $_GET['a']; }\nif (!ctype_digit($v)) { exit; }\necho $_GET['a'];", nil},
		{"only on one way", "$v = '1';\nif ($c) { $v = $_GET['a']; }\nif (!ctype_digit($v)) { exit; }\necho $_GET['a'];", []string{at(5, xss)}},
		{"kinds that a check leaves", "$v = $_GET['a'];\n$w = $v;\nif (!filter_var($w, FILTER_VALIDATE_EMAIL)) { exit; }\necho $v;", []string{at(5, xss)}},
		{"another key", "$v = $_GET['a'];\nif (!ctype_digit($v)) { exit; }\necho $_GET['b'];", []string{at(4, xss)}},
		{"a changed copy", "$v = $_GET['a'];\n$v = substr($v, 0, 1);\nif (!ctype_digit($v)) { exit; }\necho $_GET['a'];", []string{at(5, xss)}},
		{"a copy given another value", "$v = $_GET['a'];\n$v = $_GET['b'];\nif (!ctype_digit($v)) { exit; }\necho $_GET['a'];", []string{at(5, xss)}},
		{"an origin given another value", "$a = $_GET['a'];\n$v = $a;\n$a = $_GET['b'];\nif (!ctype_digit($v)) { exit; }\necho $a;", []string{at(6, xss)}},
		{"a check that fails", "$v = $_GET['a'];\nif (ctype_digit($v)) { exit; }\necho $_GET['a'];", []string{at(4, xss)}},
	})
}

// TestEmptyValues covers what is empty, not set or false.
func TestEmptyValues(t *testing.T) {
	run(t, []testCase{
		{"empty", "$v = $_GET['a'];\nif (empty($v)) { echo $v; }", nil},
		{"not empty", "$v = $_GET['a'];\nif (!empty($v)) { echo $v; }", []string{at(3, xss)}},
		{"false", "$v = $_GET['a'];\nif (!$v) { echo $v; }", nil},
		{"true", "$v = $_GET['a'];\nif ($v) { echo $v; }", []string{at(3, xss)}},
		{"not set", "if (!isset($_GET['a'])) { echo $_GET['a']; }", nil},
		{"one of two is not set", "if (!isset($_GET['a'], $_GET['b'])) {\n  echo $_GET['a'];\n}", []string{at(3, xss)}},
		{"equal to the empty text", "$v = $_GET['a'];\nif ($v == '') { echo $v; }", nil},
		{"different from it", "$v = $_GET['a'];\nif ($v != '') { echo $v; }", []string{at(3, xss)}},
		{"the whole request", "if (!empty($_POST)) { if (!ctype_digit($_POST['a'])) { exit; } }\necho $_POST['a'];", nil},
		{"the whole request, another key", "if (!empty($_POST)) { if (!ctype_digit($_POST['a'])) { exit; } }\necho $_POST['b'];", []string{at(3, xss)}},
	})
}

// TestLoopThatStops covers a loop that ends the request at a bad element.
func TestLoopThatStops(t *testing.T) {
	const loop = "$a = $_GET['a'];\nforeach ($a as $k => $v) { if (!ctype_digit($v)) { exit; } }\n"
	run(t, []testCase{
		{"the elements", loop + "echo implode(',', $a);", nil},
		{"one of them", loop + "echo $a[0];", nil},
		{"the origin", loop + "echo implode(',', $_GET['a']);", nil},
		{"the keys", loop + "foreach ($a as $k => $v) { echo $k; }", []string{at(4, xss)}},
		{"written afterwards", loop + "$a[] = $_GET['b'];\necho $a[0];", []string{at(5, xss), at(5, xss)}},
		{"a break", "$a = $_GET['a'];\nforeach ($a as $v) { if (!ctype_digit($v)) { break; } }\necho $a[0];", []string{at(4, xss)}},
		{"a continue", "$a = $_GET['a'];\nforeach ($a as $v) { if ($c) { continue; } if (!ctype_digit($v)) { exit; } }\necho $a[0];", []string{at(4, xss)}},
		{"the check comes after a change", "$a = $_GET['a'];\nforeach ($a as $v) { $v = substr($v, 0, 1); if (!ctype_digit($v)) { exit; } }\necho $a[0];", []string{at(4, xss)}},
		{"a change after the check", "$a = $_GET['a'];\nforeach ($a as $v) { if (!ctype_digit($v)) { exit; } $v = $_GET['b']; }\necho $a[0];", nil},
		{"another array", loop + "foreach ($b as $v) { if (!ctype_digit($v)) { exit; } }\necho $_GET['b'];", []string{at(5, xss)}},
		{"inside another loop", "foreach ($c as $d) {\n  $a = $_GET[$d];\n  foreach ($a as $v) { if (!ctype_digit($v)) { exit; } }\n  echo $a[0];\n}", nil},
	})
}

// TestCheckByName covers functions that check one element of an array.
func TestCheckByName(t *testing.T) {
	const check = "define('ID', '/^\\d+$/');\nfunction check($name, $all, $list, $pattern) {\n  $v = null;\n  if (isset($all[$name])) { $v = $all[$name]; }\n  if (empty($v)) { return true; }\n" +
		"  if ($list) { foreach ($v as $x) { if (!preg_match($pattern, $x)) { die('no'); } } }\n  elseif (!preg_match($pattern, $v)) { die('no'); }\n}\n"
	run(t, []testCase{
		{"a value", check + "check('a', $_GET, false, ID);\necho $_GET['a'];", nil},
		{"a list", check + "check('a', $_GET, true, ID);\necho implode(',', $_GET['a']);", nil},
		{"another name", check + "check('a', $_GET, false, ID);\necho $_GET['b'];", []string{at(11, xss)}},
		{"another array", check + "check('a', $_GET, false, ID);\necho $_POST['a'];", []string{at(11, xss)}},
		{"a pattern that lets anything in", check + "check('a', $_GET, false, '/^.*$/');\necho $_GET['a'];", []string{at(11, xss)}},
		{"a name that is not known", check + "check($n, $_GET, false, ID);\necho $_GET['a'];", []string{at(11, xss)}},
		{"a function that returns when it is bad", "function check($n, $all) { if (!ctype_digit($all[$n])) { return false; } return true; }\ncheck('a', $_GET);\necho $_GET['a'];", []string{at(4, xss)}},
		{"a constant declared twice", "define('P', '/^\\d+$/');\ndefine('P', '/^.*$/');\nif (!preg_match(P, $_GET['a'])) { exit; }\necho $_GET['a'];", []string{at(5, xss)}},
		{"a constant of a class", "class C { const P = '/^\\d+$/'; static function ok($v) { return preg_match(self::P, $v); } }\nif (!C::ok($_GET['a'])) { exit; }\necho $_GET['a'];", nil},
		{"a setting is not taken as fixed", "define('DB', 'mysql');\nif (DB == 'other') { echo $_GET['a']; }", []string{at(3, xss)}},
	})
}
