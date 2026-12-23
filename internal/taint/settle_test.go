/*
 * @file settle_test.go
 * @brief Elements of the request that one function checks and another one reads.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestRequestCheckedElsewhere(t *testing.T) {
	const (
		check = "function check() { if (!is_numeric($_GET['id'])) { exit; } }\n"
		get   = "function get($n) { return $_GET[$n]; }\n"
		is    = "function is($n) { return isset($_GET[$n]); }\n"
		set   = "function set($n, $v) { $_GET[$n] = $v; }\n"
		num   = is + set + "function num($n) { if (is($n)) { $v = filter_var($_GET[$n], FILTER_VALIDATE_INT); if ($v === false) { exit; } set($n, $v); return $v; } return; }\n"
	)
	run(t, []testCase{
		{"checked in a function", check + "check(); echo $_GET['id'];", nil},
		{"not called", check + "echo $_GET['id'];", []string{at(3, xss)}},
		{"read before", check + "echo $_GET['id']; check();", []string{at(3, xss)}},
		{"another element", check + "check(); echo $_GET['x'];", []string{at(3, xss)}},
		{"in one way only", "function check($a) { if ($a && !is_numeric($_GET['id'])) { exit; } }\ncheck($b); echo $_GET['id'];", []string{at(3, xss)}},
		{"in one way out of an if", check + "if ($b) { check(); } echo $_GET['id'];", []string{at(3, xss)}},
		{"it answers", "function ok() { return is_numeric($_GET['id']); }\nif (ok()) { echo $_GET['id']; }", nil},
		{"it answers no", "function ok() { return is_numeric($_GET['id']); }\nif (!ok()) { echo $_GET['id']; }", []string{at(3, xss)}},
		{"through two functions", check + "function all() { check(); } all(); echo $_GET['id'];", nil},
		{"read in another function", check + get + "check(); echo get('id');", nil},
		{"another one read in a function", check + get + "check(); echo get('x');", []string{at(4, xss)}},
		{"the name is given", num + get + "num('id'); echo get('id');", nil},
		{"the name is given, for another", num + get + "num('id'); echo get('x');", []string{at(6, xss)}},
		{"what is written is dirty", set + check + "check(); set('id', $_GET['x']); echo $_GET['id'];", []string{at(4, xss)}},
		{"and read in a function", set + check + get + "check(); set('id', $_GET['x']); echo get('id');", []string{at(5, xss)}},
		{"what is written is clean", set + "set('id', 5); echo $_GET['id'];", nil},
		{"made dirty in a function", check + "function dirty() { $_GET['id'] = $_GET['x']; }\ncheck(); dirty(); echo $_GET['id'];", []string{at(4, xss)}},
		{"a default that is given", is + "function f($n, $o = 'x') { if (is($n)) { $_GET[$n] = (int) $_GET[$n]; } else { $_GET[$n] = $o; } }\nf('id'); echo $_GET['id'];", nil},
		{"a default that is dirty", is + "function f($n, $o = 'x') { if (is($n)) { $_GET[$n] = (int) $_GET[$n]; } else { $_GET[$n] = $o; } }\nf('id', $_COOKIE['c']); echo $_GET['id'];", []string{at(4, xss)}},
		{"a parameter read from the request", "function f($v) { $_GET['id'] = $v; echo $_GET['id']; }\nf($_COOKIE['c']);", []string{at(2, xss)}},
		{"a clean one", "function f($v) { $_GET['id'] = $v; echo $_GET['id']; }\nf('x');", nil},
		{"empty, seen in a copy", "function none($n) { if (isset($_GET[$n])) { $v = $_GET[$n]; if (!empty($v)) { return false; } } return true; }\nif (none('id')) { echo $_GET['id']; }", nil},
		{"not empty, seen in a copy", "function none($n) { if (isset($_GET[$n])) { $v = $_GET[$n]; if (!empty($v)) { return false; } } return true; }\nif (!none('id')) { echo $_GET['id']; }", []string{at(3, xss)}},
		{"kept by an earlier request", check + "$_SESSION['k'] = $_GET['id']; check(); echo $_SESSION['j'];", nil},
	})
}
