/*
 * @file name_test.go
 * @brief Tests of names put between backticks in a query.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestNamesBetweenBackticks(t *testing.T) {
	yes := []string{at(3, sqli)}
	const get = "$v = $_GET['v'];\n"
	run(t, []testCase{
		{"doubled", get + "mysqli_query($c, 'SELECT * FROM `' . str_replace('`', '``', $v) . '`');", nil},
		{"taken out", get + "mysqli_query($c, 'SELECT * FROM `' . str_replace('`', '', $v) . '`');", nil},
		{"through a variable", get + "$n = str_replace('`', '``', $v); mysqli_query($c, \"SELECT * FROM `$n`\");", nil},
		{"by a function", get + "function name($n) { $q = '`'; return $q . str_replace($q, $q . $q, $n) . $q; } mysqli_query($c, 'SELECT * FROM ' . name($v));", nil},
		{"outside them", get + "mysqli_query($c, 'SELECT * FROM ' . str_replace('`', '``', $v));", yes},
		{"after them", get + "mysqli_query($c, 'SELECT * FROM `t` ' . str_replace('`', '``', $v) . ' ');", yes},
		{"between other quotes", get + "mysqli_query($c, \"SELECT '\" . str_replace('`', '``', $v) . \"'\");", yes},
		{"nothing doubled", get + "mysqli_query($c, 'SELECT * FROM `' . $v . '`');", yes},
		{"replaced by one that is not", get + "mysqli_query($c, 'SELECT * FROM `' . str_replace('`', '\\\\`', $v) . '`');", yes},
		{"other quotes doubled", get + "mysqli_query($c, 'SELECT * FROM `' . str_replace('\"', '\"\"', $v) . '`');", yes},
		{"changed afterwards", get + "$n = str_replace('`', '``', $v); $n = $v; mysqli_query($c, \"SELECT * FROM `$n`\");", yes},
		{"printed", get + "echo '`' . str_replace('`', '``', $v) . '`';", []string{at(3, xss)}},
	})
}
