/*
 * @file element_test.go
 * @brief Tests of arrays and objects that are returned or passed out of a field with their own fields apart, and of database connections.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestElementsWithFields covers $core->user in a return and in an argument,
// where only one of its elements is tainted.
func TestElementsWithFields(t *testing.T) {
	const core = "class Core { public $user = []; }\n$core = new Core();\n$core->user['lang'] = $_GET['l'];\n"
	const get = core + "function user() { global $core; return $core->user; }\n"
	const cached = core + "function user($id) {\n  global $core;\n  static $known;\n  if ($id == $core->user['id']) { return $core->user; }\n  return $known[$id];\n}\n"
	const show = core + "function name($u) { echo $u['name']; }\nfunction lang($u) { echo $u['lang']; }\n"
	run(t, []testCase{
		{"another element of what is returned", get + "$u = user();\necho $u['name'];", nil},
		{"the element of what is returned", get + "$u = user();\necho $u['lang'];", []string{at(7, xss)}},
		{"one of two returns", cached + "$u = user(3);\necho $u['name'];", nil},
		{"one of two returns, the element", cached + "$u = user(3);\necho $u['lang'];", []string{at(12, xss)}},
		{"all of what is returned", get + "echo implode(',', user());", []string{at(6, xss)}},
		{"the whole element is tainted", "$core->user = $_GET['u'];\nfunction user() { global $core; return $core->user; }\n$u = user();\necho $u['name'];", []string{at(5, xss)}},
		{"another element of an argument", show + "name($core->user);", nil},
		{"the element of an argument", show + "lang($core->user);", []string{at(6, xss)}},
		{"an element of an array", "$all['user']['lang'] = $_GET['l'];\nfunction user() { global $all; return $all['user']; }\n$u = user();\necho $u['name'];\necho $u['lang'];", []string{at(6, xss)}},
	})
}

// TestConnections checks that where a connection goes to does not taint what
// its queries return, and that the queries are still sinks.
func TestConnections(t *testing.T) {
	const rows = "$r = $db->query('SELECT name FROM users');\necho $r->fetch_assoc()['name'];"
	run(t, []testCase{
		{"PDO", "$db = new PDO($_POST['dsn']);\n$r = $db->query('SELECT name FROM users');\necho $r->fetch()['name'];", nil},
		{"mysqli", "$db = new mysqli($_POST['host']);\n" + rows, nil},
		{"mysqli_connect", "$db = mysqli_connect($_POST['host']);\necho mysqli_fetch_assoc(mysqli_query($db, 'SELECT 1'))['name'];", nil},
		{"ADOdb", "$db = ADONewConnection($_POST['type']);\nfunction rows() { global $db; return $db->SelectLimit('SELECT 1', 5); }\n$r = rows();\necho $r->fields['name'];", nil},
		{"the query is a sink", "$db = new mysqli($_POST['host']);\n$db->query('SELECT ' . $_GET['q']);", []string{at(3, sqli)}},
		{"the class of the connection", "$c = $_GET['c'];\n$db = new PDO('sqlite:a');\necho $c;", []string{at(4, xss)}},
	})
}
