/*
 * @file depth_test.go
 * @brief Paths of fields three steps deep: what is told apart, and what must not be lost.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestDeepPaths covers objects in objects and arrays in arrays.
func TestDeepPaths(t *testing.T) {
	const row = "class Row {\n  public $cols = [];\n  function set($k, $v) { $this->cols[$k] = $v; }\n  function names() { foreach ($this->cols as $k => $v) { echo $k; } }\n  function values() { foreach ($this->cols as $k => $v) { echo $v; } }\n}\nclass Page {\n  public $row;\n  function __construct() { $this->row = new Row(); }\n  function put($k, $v) { $this->row->set($k, $v); }\n  function names() { $this->row->names(); }\n  function values() { $this->row->values(); }\n}\n$p = new Page();\n"
	run(t, []testCase{
		{"the values of an array in an object in an object", row + "$p->put('a', $_GET['v']);\n$p->names();", nil},
		{"and they are found", row + "$p->put('a', $_GET['v']);\n$p->values();", []string{at(6, xss)}},
		{"and so are the keys", row + "$p->put($_GET['k'], 1);\n$p->names();", []string{at(5, xss)}},
		{"an append is an element, not a key", "$d[] = $_GET['v'];\nforeach ($d as $k => $v) {\n  echo $k;\n  echo $v;\n}", []string{at(5, xss)}},
		{"an append to an element", "$d['a'][] = $_GET['v'];\necho $d['b'][0];\necho $d['a'][0];", []string{at(4, xss)}},
		{"three keys", "$d['a']['b']['c'] = $_GET['v'];\necho $d['a']['b']['x'];\necho $d['a']['b']['c'];", []string{at(4, xss)}},
		{"four keys are three", "$d['a']['b']['c']['d'] = $_GET['v'];\necho $d['a']['b']['x']['d'];\necho $d['a']['b']['c']['x'];", []string{at(4, xss)}},
		{"a clean value on the way", "$d = $_GET;\n$d['a']['b'] = [];\necho $d['a']['b']['c'];\necho $d['a']['x']['c'];", []string{at(5, xss)}},
		{"the clean value is written to again", "$d = $_GET;\n$d['a']['b'] = [];\n$d['a']['b']['c'] = $_GET['v'];\necho $d['a']['b']['x'];\necho $d['a']['b']['c'];", []string{at(6, xss)}},
	})
}

// TestUnknownStepOnTheWay covers a key that is not known in the middle of a
// path: it may be any of the ones written out.
func TestUnknownStepOnTheWay(t *testing.T) {
	run(t, []testCase{
		{"written under it", "$d[$i]['name'] = $_GET['v'];\necho $d['x']['id'];\necho $d['x']['name'];", []string{at(4, xss)}},
		{"read under it", "$d['x']['name'] = $_GET['v'];\necho $d[$i]['id'];\necho $d[$i]['name'];", []string{at(4, xss)}},
		{"it reaches a clean element", "$d = $_GET;\n$d['x'] = [];\n$d[$i]['name'] = $_GET['v'];\necho $d['x']['name'];", []string{at(5, xss)}},
		{"it reaches a clean field inside", "$d = $_GET;\n$d['x']['name'] = 1;\n$d[$i]['name'] = $_GET['v'];\necho $d['x']['name'];", []string{at(5, xss)}},
		{"a path that joins", "$d = $_GET;\nif ($c) {\n  $d['x']['name'] = 1;\n}\necho $d['x']['name'];", []string{at(6, xss)}},
		{"clean on both sides", "$d = $_GET;\nif ($c) {\n  $d['x']['name'] = 1;\n} else {\n  $d['x']['name'] = 2;\n}\necho $d['x']['name'];\necho $d['x']['id'];", []string{at(9, xss)}},
		{"kept in the session", "$_SESSION['a']['b']['c'] = $_GET['v'];\necho $_SESSION['a']['b']['x'];\necho $_SESSION['a']['b']['c'];", []string{at(4, xss)}},
	})
}

// TestGuessedMethodMovesNothing checks that rows of a query, read with a
// method that a class of the program has too, do not fill the properties of
// that class.
func TestGuessedMethodMovesNothing(t *testing.T) {
	run(t, []testCase{
		{"fetch", "class Log {\n  public $sel; public $db;\n  function fetch() {\n    $this->db->last = $this->sel->sql;\n    echo $this->db->file;\n    return $this->sel->fetch();\n  }\n}\nfunction rows($r) {\n  while ($row = $r->fetch()) { $out[] = $row; }\n  return $out;\n}\n$r = $db->query(\"SELECT * FROM t WHERE id = \" . (int) $_GET['id']);\nrows($r);", nil},
	})
}
