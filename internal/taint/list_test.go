/*
 * @file list_test.go
 * @brief Lists of rows built by the program: the fields of a row are told apart after it goes through a list, and the
 * keys of an array are not part of its text.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestFieldsInLists covers rows kept in a list.
func TestFieldsInLists(t *testing.T) {
	const list = "$rows[] = ['id' => 1, 'name' => $_GET['v']];\n"
	run(t, []testCase{
		{"walked", list + "foreach ($rows as $r) {\n  echo $r['id'];\n  echo $r['name'];\n}", []string{at(5, xss)}},
		{"by number", list + "echo $rows[0]['id'];\necho $rows[0]['name'];\n$r = $rows[$i];\necho $r['id'];\necho $r['name'];", []string{at(4, xss), at(7, xss)}},
		{"a row in a variable", "$r = ['id' => 1];\n$r['name'] = $_GET['v'];\n$rows[$i] = $r;\nforeach ($rows as $k => $x) { echo $k; echo $x['id']; }\nforeach ($rows as $x) { echo $x['name']; }", []string{at(6, xss)}},
		{"two kinds of rows", list + "$rows[] = ['id' => $_GET['w'], 'name' => 'x'];\nforeach ($rows as $r) {\n  echo $r['id'];\n  echo $r['name'];\n}", []string{at(5, xss), at(6, xss)}},
		{"a row that is all from the request", "$rows[] = $_GET;\nforeach ($rows as $r) { echo $r['id']; }", []string{at(3, xss)}},
		{"changed in the loop", list + "foreach ($rows as $r) { $r['id'] = $r['name']; echo $r['id']; }", []string{at(3, xss)}},
		{"a list inside a row", "$rows[] = ['tags' => [$_GET['v']], 'id' => 1];\nforeach ($rows as $r) {\n  echo $r['id'];\n  foreach ($r['tags'] as $t) { echo $t; }\n}", []string{at(5, xss)}},
		{"the names of the columns of a query", "function insert($rows) {\n  foreach ($rows as $r) { foreach ($r as $k => $v) { $q[] = addslashes($v); } $all[] = \"('\" . implode(\"', '\", $q) . \"')\"; }\n  return '(' . implode(', ', array_keys($rows[0])) . ') VALUES ' . implode(', ', $all);\n}\n" + list + "mysqli_query($c, 'INSERT INTO t ' . insert($rows));\n$raw[] = [$_GET['k'] => 1];\nmysqli_query($c, 'INSERT INTO t ' . insert($raw));", []string{at(9, sqli)}},
		{"objects", "class U { public $name; public $id; }\n$u = new U();\n$u->name = $_GET['v'];\n$us[] = $u;\nforeach ($us as $x) {\n  echo $x->id;\n  echo $x->name;\n}", []string{at(8, xss)}},
	})
}

// TestKeysAreNotText covers values that may be an array with keys from the
// request.
func TestKeysAreNotText(t *testing.T) {
	const esc = "function esc($v) { if (is_array($v)) { return array_map('esc', $v); } return htmlspecialchars($v); }\n"
	run(t, []testCase{
		{"printed", esc + "echo esc($_GET['v']);", nil},
		{"in a text", esc + "$x = esc($_GET['v']);\necho \"<b>$x</b>\";\necho '<b>' . strtoupper($x) . '</b>';\necho (string) $x;", nil},
		{"the keys themselves", esc + "foreach (esc($_GET['v']) as $k => $v) {\n  echo $v;\n  echo $k;\n}", []string{at(5, xss)}},
		{"all of it in a text", esc + "echo json_encode(esc($_GET['v']));\necho print_r(esc($_GET['v']), true);", []string{at(3, xss), at(4, xss)}},
		{"by a function of the program that does not clean", "function id($v) { if (is_array($v)) { return array_map('id', $v); } return trim($v); }\necho id($_GET['v']);", []string{at(3, xss)}},
	})
}

// TestClassOfCallback covers a class named in a text without its namespace.
func TestClassOfCallback(t *testing.T) {
	const class = "namespace A\\B;\nclass T { static function esc($v) { return htmlspecialchars($v); } }\n"
	run(t, []testCase{
		{"the only one", class + "$a = array_map('T::esc', $_GET['v']);\necho $a[0];", nil},
		{"in full", class + "$a = array_map('A\\B\\T::esc', $_GET['v']);\necho $a[0];", nil},
		{"none", class + "$a = array_map('U::esc', $_GET['v']);\necho $a[0];", []string{at(5, xss)}},
	})
}
