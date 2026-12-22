/*
 * @file column_test.go
 * @brief Columns of a table: what one column holds is not in another, as long as the keys of the row are the names of
 * the columns.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// stored is a request that keeps a name in a table.
const stored = "$n = addslashes($_POST['n']);\nmysqli_query($c, \"INSERT INTO t (name) VALUES ('$n')\");\n"

// TestColumnsOfRow covers a row read with the functions of PHP and through
// the ones of the program.
func TestColumnsOfRow(t *testing.T) {
	const rows = stored + "$r = mysqli_query($c, 'SELECT * FROM t');\n"
	run(t, []testCase{
		{"by name", rows + "$row = mysqli_fetch_assoc($r);\necho $row['id'];\necho $row['name'];", []string{at(7, xss)}},
		{"by number", rows + "$row = mysqli_fetch_row($r);\necho $row[1];", []string{at(6, xss)}},
		{"as properties", rows + "$row = mysqli_fetch_object($r);\necho $row->name;", []string{at(6, xss)}},
		{"in a list", rows + "while ($row = mysqli_fetch_assoc($r)) { $all[] = $row; }\nforeach ($all as $one) {\n  echo $one['id'];\n  echo $one['name'];\n}\necho $all[0]['id'];\necho $all[0]['name'];", []string{at(8, xss), at(11, xss)}},
		{"kept under the value of a column", rows + "while ($row = mysqli_fetch_assoc($r)) { $all[$row['id']] = $row; }\necho $all[$i]['id'];\necho $all[$i]['name'];", []string{at(7, xss)}},
		{"through functions of the program", rows + "function next_row($r) { return mysqli_fetch_assoc($r); }\nfunction show($row) { echo $row['id']; }\nfunction tell($row) { echo $row['name']; }\n$row = next_row($r);\nshow($row);\ntell($row);", []string{at(7, xss)}},
		{"the names of the columns", rows + "foreach (mysqli_fetch_assoc($r) as $k => $v) {\n  echo $k;\n  echo $v;\n}", []string{at(7, xss)}},
		{"in an object", rows + "class Row {\n  public $data;\n  function load($r) { $this->data = mysqli_fetch_assoc($r); }\n  function get($k) { return $this->data[$k]; }\n}\n$o = new Row();\n$o->load($r);\necho $o->data['id'];\necho $o->data['name'];\necho $o->get('name');", []string{at(13, xss), at(14, xss)}},
		{"in the session", rows + "$_SESSION['u'] = mysqli_fetch_assoc($r);\necho $_SESSION['u']['id'];\necho $_SESSION['u']['name'];", []string{at(7, xss)}},
	})
}

// TestColumnsRenamed covers rows whose keys are no longer the names of the
// columns.
func TestColumnsRenamed(t *testing.T) {
	const row = stored + "$r = mysqli_query($c, 'SELECT * FROM t');\n$row = mysqli_fetch_assoc($r);\n"
	run(t, []testCase{
		{"alias", stored + "$r = mysqli_query($c, 'SELECT id, name AS title FROM t');\n$row = mysqli_fetch_assoc($r);\necho $row['id'];\necho $row['title'];", []string{at(7, xss)}},
		{"alias without AS", stored + "$r = mysqli_query($c, 'SELECT id, name title FROM t');\n$row = mysqli_fetch_assoc($r);\necho $row['title'];", []string{at(6, xss)}},
		{"an expression", stored + "$r = mysqli_query($c, 'SELECT UPPER(name) AS title FROM t');\n$row = mysqli_fetch_assoc($r);\necho $row['title'];", []string{at(6, xss)}},
		{"a query inside", stored + "$r = mysqli_query($c, 'SELECT x.title FROM t JOIN (SELECT name AS title FROM t) x');\n$row = mysqli_fetch_assoc($r);\necho $row['title'];", []string{at(6, xss)}},
		{"a key made from the name", row + "foreach ($row as $k => $v) { $out['user_' . $k] = $v; }\necho $out['user_name'];", []string{at(7, xss)}},
		{"a key looked up", row + "foreach ($row as $k => $v) { $out[$map[$k]] = $v; }\necho $out['title'];", []string{at(7, xss)}},
		{"copied one by one: what is stored may be a row", row + "foreach ($row as $k => $v) { $out[$k] = $v; }\necho $out['name'];", []string{at(7, xss)}},
		{"by a function of the program", row + "function up($row) { foreach ($row as $k => $v) { $out['user_' . $k] = $v; } return $out; }\n$u = up($row);\necho $u['user_name'];", []string{at(8, xss)}},
		{"in an array literal", row + "$out = ['title' => $row['name'], 'n' => $row['id']];\necho $out['n'];\necho $out['title'];", []string{at(8, xss)}},
		{"data kept as text in the column", row + "$d = json_decode($row['name'], true);\necho $d['title'];", []string{at(7, xss)}},
		{"and read by number", "$n = addslashes($_POST['n']);\nmysqli_query($c, \"INSERT INTO t (name) VALUES ('$n')\");\n$row = mysqli_fetch_row(mysqli_query($c, 'SELECT name FROM t'));\n$d = json_decode($row[0], true);\necho $d['title'];", []string{at(6, xss)}},
		{"key and value pairs", stored + "$s = $pdo->query('SELECT id, name FROM t');\n$all = $s->fetchAll(PDO::FETCH_KEY_PAIR);\necho $all['x'];", []string{at(6, xss)}},
		{"extract()", row + "extract($row);\necho $name;", []string{at(7, xss)}},
		{"a text made of it", row + "$page['body'] = 'Name: ' . $row['name'];\necho $page['body'];", []string{at(7, xss)}},
	})
}

// TestColumnsFromKeys covers queries whose columns come out of an array.
func TestColumnsFromKeys(t *testing.T) {
	const set = "function set($data) {\n  foreach ($data as $k => $v) { $p[] = $k . \" = '\" . addslashes($v) . \"'\"; }\n  return implode(', ', $p);\n}\n"
	const read = "$row = mysqli_fetch_assoc(mysqli_query($c, 'SELECT * FROM t'));\necho $row['id'];\necho $row['name'];"
	run(t, []testCase{
		{"update", set + "$d = ['id' => 1, 'name' => $_POST['n']];\nmysqli_query($c, 'UPDATE t SET ' . set($d) . ' WHERE id = 1');\n" + read, []string{at(10, xss)}},
		{"kept in a variable", set + "$d['name'] = $_POST['n'];\n$s = set($d);\nmysqli_query($c, 'UPDATE t SET ' . $s . ' WHERE id = 1');\n" + read, []string{at(11, xss)}},
		{"insert", set + "$d = ['name' => $_POST['n']];\nmysqli_query($c, 'INSERT INTO t SET ' . set($d));\n" + read, []string{at(10, xss)}},
		{"the whole request", set + "$d = array_map('addslashes', $_POST);\nmysqli_query($c, 'UPDATE t SET ' . set(array_slice($d, 0, 3)));\n" + read, []string{at(7, sqli), at(9, xss), at(10, xss)}},
		{"in two elements", set + "$n = $_POST['n'];\n$d = ['name' => $n, 'id' => $n];\nmysqli_query($c, 'UPDATE t SET ' . set($d));\n" + read, []string{at(10, xss), at(11, xss)}},
	})
}
