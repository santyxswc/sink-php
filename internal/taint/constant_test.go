/*
 * @file constant_test.go
 * @brief Constant propagation: values that settle a branch, a name or a type, each with a case that looks the same
 * and is not settled.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestConstantsInside covers what is known without a caller.
func TestConstantsInside(t *testing.T) {
	run(t, []testCase{
		{"a branch that is never taken", "$raw = false;\nif ($raw) {\n  echo $_GET['q'];\n}\nif (!$raw) {\n  echo $_GET['r'];\n}", []string{at(7, xss)}},
		{"the value may have changed", "$raw = false;\nif ($c) {\n  $raw = true;\n}\nif ($raw) {\n  echo $_GET['q'];\n}", []string{at(7, xss)}},
		{"a loop changes it", "$raw = false;\nwhile ($c) {\n  if ($raw) {\n    echo $_GET['q'];\n  }\n  $raw = true;\n}", []string{at(5, xss)}},
		{"a function changes the global", "function on() { global $raw; $raw = true; }\n$raw = false;\non();\nif ($raw) {\n  echo $_GET['q'];\n}", []string{at(6, xss)}},
		{"a function changes it by reference", "function on(&$x) { $x = true; }\n$raw = false;\non($raw);\nif ($raw) {\n  echo $_GET['q'];\n}", []string{at(6, xss)}},
		{"a reference changes it", "$raw = false;\n$other = &$raw;\n$other = true;\nif ($raw) {\n  echo $_GET['q'];\n}", []string{at(6, xss)}},
		{"a closure changes it", "$raw = false;\n$on = function () use (&$raw) { $raw = true; };\n$on();\nif ($raw) {\n  echo $_GET['q'];\n}", []string{at(6, xss)}},
		{"an included file may change it", "$raw = false;\ninclude 'config.php';\nif ($raw) {\n  echo $_GET['q'];\n}", []string{at(5, xss)}},
		{"an exception skips the write", "$raw = true;\ntry {\n  work();\n  $raw = false;\n} catch (Exception $e) { }\nif ($raw) {\n  echo $_GET['q'];\n}", []string{at(8, xss)}},
		{"a pattern kept in a variable", "$word = '/^[a-z]+$/D';\nif (preg_match($word, $_GET['q'])) {\n  echo $_GET['q'];\n}", nil},
		{"a loose pattern kept in a variable", "$word = '/^.+$/D';\nif (preg_match($word, $_GET['q'])) {\n  echo $_GET['q'];\n}", []string{at(4, xss)}},
		{"a key kept in a variable", "$k = 'a';\n$d = ['a' => 1, 'b' => $_GET['b']];\necho $d[$k];\n$k = 'b';\necho $d[$k];", []string{at(6, xss)}},
	})
}

// TestVariablesByName covers $$name.
func TestVariablesByName(t *testing.T) {
	run(t, []testCase{
		{"the name is known", "$a = $_GET['a'];\n$b = 1;\n$n = 'b';\necho $$n;\n$n = 'a';\necho $$n;", []string{at(7, xss)}},
		{"one of two names", "$a = $_GET['a'];\n$b = 1;\n$d = 2;\n$n = $c ? 'b' : 'd';\necho $$n;\n$n = $c ? 'b' : 'a';\necho $$n;", []string{at(8, xss)}},
		{"the start of the name is known", "$user = $_GET['a'];\n$list_asc = ['x'];\necho ${'list_' . $c};\n$list_own = $_GET['b'];\necho ${'list_' . $c};", []string{at(6, xss)}},
		{"nothing is known", "$user = $_GET['a'];\necho $$c;", []string{at(3, xss)}},
		{"written under a list of names", "foreach (['name', 'mail'] as $f) {\n  $$f = $_POST[$f];\n}\necho $other;\necho $name;", []string{at(6, xss)}},
		{"a name of the list is not known", "foreach (['name', $c] as $f) {\n  $$f = $_POST[$f];\n}\necho $other;", []string{at(5, xss)}},
		{"written under the start of a name", "${'f_' . $c} = $_POST['v'];\necho $key;\necho $f_key;", []string{at(4, xss)}},
		{"written under the end of a name", "$n = $c . '_sort';\n$$n = $_POST['v'];\necho $key;\necho $name_sort;", []string{at(5, xss)}},
		{"a function of PHP in between", "function f() { global $n; }\n$n = $c . '_sort';\n$$n = strtolower($_POST['v']);\necho $key;\necho $name_sort;", []string{at(6, xss)}},
		{"a function that writes the name in between", "function f() { global $n; $n = 'key'; }\n$n = $c . '_sort';\nf();\n$$n = $_POST['v'];\necho $key;", []string{at(6, xss)}},
		{"written under a start and an end", "${'f_' . $c . '_sort'} = $_POST['v'];\necho $f_key;\necho $a_sort;\necho $f_a_sort;", []string{at(5, xss)}},
		{"the end of the name is known", "$user = $_GET['a'];\n$n = $c . '_sort';\necho $$n;\n$name_sort = $_GET['b'];\necho $$n;", []string{at(6, xss)}},
		{"written and read under other ends", "${$c . '_a'} = $_GET['a'];\necho ${$d . '_b'};\necho ${$d . '_a'};", []string{at(4, xss)}},
		{"two ends of a name", "$n = $c ? $d . '_sort' : $d . '_port';\n$$n = $_POST['v'];\necho $key;\necho $export;", []string{at(5, xss)}},
		{"through an included file", "foreach (['name'] as $f) {\n  $$f = $_POST[$f];\n}\necho $name;", []string{at(5, xss)}},
	})
}

// TestTypesByName covers settype() and functions that tell types apart.
func TestTypesByName(t *testing.T) {
	const get = "function get($n, $default) {\n  $v = $_GET[$n];\n  $type = gettype($default);\n  settype($v, $type);\n  return $v;\n}\n"
	const quote = "function quote($v) {\n  if (is_int($v)) {\n    return $v;\n  }\n  return is_array($v) ? implode(',', $v) : htmlspecialchars($v);\n}\n"
	run(t, []testCase{
		{"the type of the default", get + "echo get('id', 0);", nil},
		{"the default is a text", get + "echo get('id', '');", []string{at(8, xss)}},
		{"the type is written out", "$v = $_GET['v'];\nsettype($v, 'integer');\necho $v;", nil},
		{"the type is not known", "$v = $_GET['v'];\nsettype($v, $c);\necho $v;", []string{at(4, xss)}},
		{"many texts are one case", quote + "quote('a'); quote('b'); quote('c'); quote('d'); quote('e'); quote('f'); quote('g'); quote('h'); quote('i');\nquote('j'); quote('k'); quote('l'); quote('m'); quote('n'); quote('o'); quote('p'); quote('q'); quote('r');\necho quote('s');", nil},
		{"handed on through a copy", "function esc($v, $raw = false) {\n  $keep = $raw;\n  return out($v, $keep);\n}\nfunction out($v, $keep) {\n  return $keep ? $v : htmlspecialchars($v);\n}\necho esc($_GET['a']);\necho esc($_GET['b'], true);", []string{at(10, xss)}},
	})
}
