/*
 * @file deposit_test.go
 * @brief What a function keeps from its parameters, text constants of classes and arrays that work as a list of what
 * is allowed.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestDeposits covers functions that keep in the session, or in a table, what
// their callers give them.
func TestDeposits(t *testing.T) {
	const keep = "function keep($v) { $_SESSION['v'] = $v; }\n"
	const set = "class S { static function set($k, $v) { $_SESSION[$k] = $v; } }\n"
	yes := []string{at(3, xss)}
	run(t, []testCase{
		{"a parameter", keep + "keep($_GET['a']); echo $_SESSION['v'];", yes},
		{"another element", keep + "keep($_GET['a']); echo $_SESSION['w'];", nil},
		{"a harmless value", keep + "keep((int) $_GET['a']); echo $_SESSION['v'];", nil},
		{"made harmless inside", "function keep($v) { $_SESSION['v'] = htmlspecialchars($v); }\nkeep($_GET['a']); echo $_SESSION['v'];", nil},
		{"through two functions", keep + "function outer($v) { keep($v); } outer($_GET['a']); echo $_SESSION['v'];", yes},
		{"the key is given too", set + "S::set('v', $_GET['a']); echo $_SESSION['v'];", yes},
		{"another key is given", set + "S::set('w', $_GET['a']); echo $_SESSION['v'];", nil},
		{"a property", "class A { public $n; function save() { $_SESSION['v'] = $this->n; } }\n$a = new A; $a->n = $_GET['a']; $a->save(); echo $_SESSION['v'];", []string{at(3, xss)}},
		{"one field of an array", "function keep($r) { $_SESSION['v'] = $r['name']; }\nkeep(['name' => 'x', 'id' => $_GET['a']]); echo $_SESSION['v'];", nil},
		{"all of the session", "function keep($v) { $_SESSION = $v; }\nkeep($_GET); echo $_SESSION['v'];", nil},
		{"one more of a list", "function keep($v) { $_SESSION['l'][] = $v; }\nkeep($_GET['a']); echo $_SESSION['l'][0];", []string{at(3, xss)}},
		{"any element of a list", "function keep($k, $v) { $_SESSION['l'][$k] = $v; }\nkeep($k, $_GET['a']); echo $_SESSION['l']['b'];", nil},
		{"a table", "function add($db, $v) { $db->query(\"INSERT INTO t (a) VALUES ('\" . addslashes($v) . \"')\"); }\nadd($db, $_POST['x']); $r = $db->query('SELECT a FROM t'); $row = $r->fetch_assoc();\necho $row['a'];", []string{at(4, xss)}},
		{"another column of the table", "function add($db, $v) { $db->query(\"INSERT INTO t (a, b) VALUES ('\" . addslashes($v) . \"', 1)\"); }\nadd($db, $_POST['x']); $r = $db->query('SELECT b FROM t'); $row = $r->fetch_assoc();\necho $row['b'];", nil},
	})
}

// TestConstantsOfAClass covers constants of a class that name an element.
func TestConstantsOfAClass(t *testing.T) {
	const names = "class K { const USER = 'user'; const LANG = 'lang'; static function get($k) { return $_SESSION[$k]; } }\n"
	run(t, []testCase{
		{"the key of an element", names + "$_SESSION[K::LANG] = $_GET['a']; echo $_SESSION[K::USER];", nil},
		{"the same key", names + "$_SESSION[K::LANG] = $_GET['a'];\necho $_SESSION['lang'];", []string{at(4, xss)}},
		{"the argument of a call", names + "$_SESSION['lang'] = $_GET['a']; echo K::get(K::USER);", nil},
		{"the same argument", names + "$_SESSION['lang'] = $_GET['a'];\necho K::get(K::LANG);", []string{at(4, xss)}},
		{"a class below has another", "class A { const K = 'user'; function f() { return $_SESSION[static::K]; } }\nclass B extends A { const K = 'lang'; }\n$_SESSION['lang'] = $_GET['a']; echo (new B)->f();", []string{at(4, xss)}},
	})
}

// TestListOfKeys covers isset($list[$x]) as a check of $x.
func TestListOfKeys(t *testing.T) {
	yes := []string{at(4, xss)}
	run(t, []testCase{
		{"a list in the code", "$l = ['a' => 1, 'b' => 2];\n$x = $_GET['x'];\nif (isset($l[$x])) { echo $x; }", nil},
		{"the other way out", "$l = ['a' => 1];\n$x = $_GET['x'];\nif (!isset($l[$x])) { echo $x; }", []string{at(4, xss)}},
		{"it ends when it is not there", "$l = load(); $x = $_GET['x'];\nif (!isset($l[$x])) { exit; }\necho $x;", nil},
		{"in small letters", "$l = load(); $x = $_GET['x'];\nif (!isset($l[strtolower((string) $x)])) { exit; }\necho $x;", nil},
		{"a function that answers", "function ok($x) { $l = load(); return isset($l[$x]); }\n$x = $_GET['x'];\nif (ok($x)) { echo $x; }", nil},
		{"keys that the request gives", "$x = $_GET['x']; $l = [];\n$l[$_GET['y']] = 1;\nif (isset($l[$x])) { echo $x; }", yes},
		{"the list is the request", "$x = $_GET['x'];\n\nif (isset($_POST[$x])) { echo $x; }", yes},
		{"the list is in the session", "$x = $_GET['x'];\n\nif (isset($_SESSION[$x])) { echo $x; }", yes},
		{"the list is a property", "$x = $_GET['x'];\n\nif (isset($o->seen[$x])) { echo $x; }", yes},
		{"the list comes from the caller", "function f($l, $x) { if (isset($l[$x])) { echo $x; } }\n\nf($_POST, $_GET['x']);", []string{at(2, xss)}},
		{"the list is filled by reference", "$x = $_GET['x'];\nparse_str($_GET['q'], $l);\nif (isset($l[$x])) { echo $x; }", yes},
		{"one key among others", "$l = ['a' => ['b' => 1]]; $x = $_GET['x'];\n\nif (isset($l['a'][$x])) { echo $x; }", yes},
	})
}
