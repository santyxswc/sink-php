/*
 * @file textual_test.go
 * @brief Tests of functions that only turn into text what they are given: the keys of an array stay behind.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestKeysLeftBehind(t *testing.T) {
	const call = "$y = array_map('intval', $_GET['a']);\nmysqli_query($c, 'SELECT ' . f($y));\n"
	yes := []string{at(3, sqli)}
	run(t, []testCase{
		{"joined", call + "function f($e) { return implode(', ', $e); }", nil},
		{"as text", call + "function f($e) { return '(' . $e . ')'; }", nil},
		{"one or the other", call + "function f($e) { if (is_array($e)) { return implode(', ', $e); } return trim($e); }", nil},
		{"through another function", call + "function f($e) { return g($e); } function g($e) { return implode(', ', $e); }", nil},
		{"the elements are not harmless", "$y = array_map('trim', $_GET['a']);\nmysqli_query($c, 'SELECT ' . f($y));\nfunction f($e) { return implode(', ', $e); }", yes},
		{"the keys are joined", call + "function f($e) { return implode(', ', array_keys($e)); }", yes},
		{"the keys in a loop", call + "function f($e) { $s = ''; foreach ($e as $k => $v) { $s .= $k; } return $s; }", yes},
		{"in a query string", call + "function f($e) { return urldecode(http_build_query($e)); }", yes},
		{"through one that returns it", call + "function f($e) { return key(g($e)); } function g($e) { return $e; }", yes},
		{"through a variable", call + "function f($e) { $x = $e; return key($x); }", yes},
		{"by its name", call + "function f($e) { $n = $z; return key($$n); }", yes},
		{"two functions that call each other", call + "function f($e, $n = 0) { return $n ? implode(', ', $e) : g($e); } function g($e) { return f($e, 1); }", nil},
	})
}
