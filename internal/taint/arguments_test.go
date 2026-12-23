/*
 * @file arguments_test.go
 * @brief Tests of functions that read their arguments with func_get_args() and func_get_arg().
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestArgumentsByPosition(t *testing.T) {
	yes := []string{at(3, xss)}
	run(t, []testCase{
		{"one past the parameters", "function f($s) { $a = func_get_args(); return $a[1]; }\necho f('k', $_GET['a']);", yes},
		{"a parameter", "function f($s) { $a = func_get_args(); return $a[0]; }\necho f($_GET['a']);", yes},
		{"without parameters", "function f() { return implode(',', func_get_args()); }\necho f(1, $_GET['a']);", yes},
		{"one of them", "function f($s) { return func_get_arg(1); }\necho f(1, $_GET['a']);", yes},
		{"one of the parameters", "function f($s) { return func_get_arg(0); }\necho f(1, $_GET['a']);", nil},
		{"with a variadic one", "function f($s, ...$r) { return implode(func_get_args()); }\necho f(1, $_GET['a']);", yes},
		{"in a method", "class C { function f($s) { foreach (func_get_args() as $v) { $s .= $v; } return $s; } }\n$c = new C(); echo $c->f(1, $_GET['a']);", yes},
		{"nothing from the request", "function f($s) { return implode(func_get_args()); }\necho f(1, 2);", nil},
		{"escaped", "function f($s) { return htmlspecialchars(implode(func_get_args())); }\necho f(1, $_GET['a']);", nil},
	})
}
