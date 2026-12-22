/*
 * @file rows_test.go
 * @brief The result of a query is made of rows, not of the text of the query.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestRowsAreNotTheQuery covers the calls that run or prepare a query, and
// the ones that look alike and hand their text back.
func TestRowsAreNotTheQuery(t *testing.T) {
	const wrap = "class Db {\n  private $pdo;\n  function __construct(PDO $pdo) { $this->pdo = $pdo; }\n  function run($sql) {\n    $s = $this->pdo->prepare($sql);\n    $s->execute();\n    return $s;\n  }\n}\n$db = new Db($pdo);\n"
	run(t, []testCase{
		{"query", "$r = $pdo->query('SELECT a FROM t WHERE b = ' . $_GET['b']);\necho $r->fetch()['a'];", []string{at(2, sqli)}},
		{"mysqli", "$r = mysqli_query($c, 'SELECT a FROM t WHERE b = ' . $_GET['b']);\necho mysqli_fetch_assoc($r)['a'];", []string{at(2, sqli)}},
		{"escaped, so nothing at all", "$b = mysqli_real_escape_string($c, $_GET['b']);\n$r = mysqli_query($c, \"SELECT a FROM t WHERE b = '$b'\");\necho mysqli_fetch_assoc($r)['a'];", nil},
		{"through a class of the program", wrap + "$r = $db->run('SELECT a FROM t WHERE b = ' . $_GET['b']);\nforeach ($r as $row) { echo $row['a']; }", []string{at(6, sqli)}},
		{"the text itself is printed", "$q = 'SELECT a FROM t WHERE b = ' . $_GET['b'];\n$r = $pdo->query($q);\necho $q;", []string{at(3, sqli), at(4, xss)}},
		{"rows that a request stored", "$a = mysqli_real_escape_string($c, $_POST['a']);\nmysqli_query($c, \"INSERT INTO t (a) VALUES ('$a')\");\n$r = mysqli_query($c, 'SELECT a FROM t');\necho mysqli_fetch_assoc($r)['a'];", []string{at(5, xss)}},
		{"a call nobody described", "$r = $api->run('SELECT a FROM t WHERE b = ' . $_GET['b']);\necho $r;", []string{at(3, xss)}},
	})
}
