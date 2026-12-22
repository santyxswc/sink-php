/*
 * @file flag_test.go
 * @brief Checks whose answer is kept in a variable, and expressions put together from constants.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestFlags covers the checks whose answer is tested later.
func TestFlags(t *testing.T) {
	const read = "$n = $_GET['n'];\n"
	bad := []string{at(4, xss)}
	run(t, []testCase{
		{"kept", read + "$ok = ctype_digit($n);\nif ($ok) { echo $n; }", nil},
		{"on the other way", read + "$ok = ctype_digit($n);\nif (!$ok) { echo $n; }", bad},
		{"ends the request", read + "$ok = ctype_digit($n);\nif (!$ok) { exit; } echo $n;", nil},
		{"the opposite kept", read + "$no = !ctype_digit($n);\nif ($no) { exit; } echo $n;", bad},
		{"with more conditions", read + "$ok = ctype_digit($n) && $c;\nif ($ok) { echo $n; }", nil},
		{"or something else", read + "$ok = ctype_digit($n) || $c;\nif ($ok) { echo $n; }", bad},
		{"narrowed later", read + "$ok = ctype_digit($n); $ok = $ok && $c;\nif ($ok) { echo $n; }", nil},
		{"narrowed with &=", read + "$ok = ctype_digit($n); $ok &= $c;\nif ($ok) { echo $n; }", nil},
		{"widened with |=", read + "$ok = ctype_digit($n); $ok |= $c;\nif ($ok) { echo $n; }", bad},
		{"another value since", read + "$ok = ctype_digit($n); $n = $_GET['m'];\nif ($ok) { echo $n; }", bad},
		{"another answer since", read + "$ok = ctype_digit($n); $ok = $c;\nif ($ok) { echo $n; }", bad},
		{"another answer on one way", read + "$ok = ctype_digit($n); if ($c) { $ok = true; }\nif ($ok) { echo $n; }", bad},
		{"false on one way", read + "$ok = ctype_digit($n); if ($c) { $ok = false; }\nif ($ok) { echo $n; }", nil},
		{"false until checked", read + "$ok = false; if (ctype_digit($n)) { $ok = true; }\nif ($ok) { echo $n; }", nil},
		{"true until checked", read + "$ok = true; if (!ctype_digit($n)) { $ok = false; }\nif ($ok) { echo $n; }", nil},
		{"about another variable", read + "$m = $_GET['m']; $ok = ctype_digit($m);\nif ($ok) { echo $n; }", bad},
		{"copied", read + "$ok = ctype_digit($n); $go = $ok;\nif ($go) { echo $n; }", nil},
		{"by reference in between", read + "$ok = ctype_digit($n); preg_match('/(.*)/', $_GET['m'], $ok);\nif ($ok) { echo $n; }", bad},
		{"by a function of the program", "function ok($v) { return preg_match('/^[a-z]+$/', $v) === 1; }\n$n = $_GET['n']; $ok = ok($n);\nif ($ok) { echo $n; }", nil},
	})
}

// TestPatternPieces covers expressions that are put together from constants.
func TestPatternPieces(t *testing.T) {
	const class = "class U { const P = '([a-z][\\w.@\\-]*|[0-9])'; const Q = '.*'; }\n"
	run(t, []testCase{
		{"a safe piece", class + "if (preg_match('/^' . U::P . '$/', $_GET['n'])) { echo $_GET['n']; }", nil},
		{"another piece", class + "if (preg_match('/^' . U::Q . '$/', $_GET['n'])) { echo $_GET['n']; }", []string{at(3, xss)}},
		{"no end", class + "if (preg_match('/^' . U::P . '/', $_GET['n'])) { echo $_GET['n']; }", []string{at(3, xss)}},
		{"kept in a variable", class + "$re = '/^' . U::P . '$/';\nif (preg_match($re, $_GET['n'])) { echo $_GET['n']; }", nil},
		{"harmless in a page only", "$d = $_GET['d'];\nif (!preg_match('/^[\\d :-]+$/', $d)) { exit; }\necho $d;\nmysqli_query($c, 'SELECT ' . $d);", []string{at(5, sqli)}},
	})
}
