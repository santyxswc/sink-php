/*
 * @file session_test.go
 * @brief Elements of the session whose key is put together, and functions that are only analyzed for what they are
 * called with.
 * @author Santiago Caicedo
 */

package taint_test

import (
	"slices"
	"testing"
)

func TestSessionKeys(t *testing.T) {
	yes := []string{at(3, xss)}
	run(t, []testCase{
		{"another start", "$_SESSION['page_' . $id] = $_GET['a'];\necho $_SESSION['user'];", nil},
		{"the same start", "$_SESSION['page_' . $id] = $_GET['a'];\necho $_SESSION['page_1'];", yes},
		{"two keys that are put together", "$_SESSION['page_' . $id] = $_GET['a'];\necho $_SESSION['page_' . $other];", yes},
		{"one start inside the other", "$_SESSION['page_' . $id] = $_GET['a'];\necho $_SESSION['page_x' . $other];", yes},
		{"two starts", "$_SESSION['page_' . $id] = $_GET['a'];\necho $_SESSION['sort_' . $other];", nil},
		{"a key that is not known", "$_SESSION['page_' . $id] = $_GET['a'];\necho $_SESSION[$k];", yes},
		{"written under a key that is not known", "$_SESSION[$k] = $_GET['a'];\necho $_SESSION['page_' . $id];", yes},
		{"the start is not known", "$_SESSION[$id . '_page'] = $_GET['a'];\necho $_SESSION['user'];", yes},
		{"what is inside", "$_SESSION['q' . $id]['name'] = $_GET['a'];\necho $_SESSION['q1']['name'];", yes},
		{"another one inside", "$_SESSION['q' . $id]['name'] = $_GET['a'];\necho $_SESSION['q1']['size'];", nil},
		{"all of it", "$_SESSION['q' . $id]['name'] = $_GET['a'];\nprint_r($_SESSION);", yes},
		{"in a variable", "$k = 'page_' . $id; $_SESSION[$k] = $_GET['a'];\necho $_SESSION['user'];", nil},
		{"with a setting of PHP", "function f() { $_SESSION['user'] = $_GET['a']; }\n$k = ini_get('session.upload_progress.prefix') . $id; echo $_SESSION[$k];", nil},
		{"with a setting that is not known", "$_SESSION['user'] = $_GET['a'];\n$k = ini_get('my.prefix') . $id; echo $_SESSION[$k];", yes},
		{"with sprintf", "$k = sprintf('page_%s', $id); $_SESSION[$k] = $_GET['a'];\necho $_SESSION['user'];", nil},
		{"with sprintf, the same", "$k = sprintf('page_%s', $id); $_SESSION[$k] = $_GET['a'];\necho $_SESSION['page_1'];", yes},
		{"with sprintf, from the first letter", "$k = sprintf('%s_page', $id); $_SESSION[$k] = $_GET['a'];\necho $_SESSION['user'];", yes},
	})
}

// TestPropertyAsKey covers a key of the session that an object keeps.
func TestPropertyAsKey(t *testing.T) {
	yes := []string{at(4, xss)}
	class := func(construct, more string) string {
		return "function f() { $_SESSION['user'] = $_GET['a']; }\nclass A { private $id; function __construct($n) { " + construct + " } " + more + " function show() {\necho $_SESSION[$this->id]; } }"
	}
	run(t, []testCase{
		{"the start is known", class("$this->id = 'conf' . $n;", ""), nil},
		{"the start is the same", class("$this->id = 'us' . $n;", ""), yes},
		{"it is not known", class("$this->id = $n;", ""), yes},
		{"another method changes it", class("$this->id = 'conf' . $n;", "function name($n) { $this->id = $n; }"), yes},
		{"by reference", class("$this->id = 'conf' . $n;", "function name() { preg_match('/x/', 'x', $this->id); }"), yes},
		{"the constructor does not give it", class("", "function name() { $this->id = 'conf'; }"), yes},
		{"another class has one", class("$this->id = 'conf' . $n;", "") + " class B { function __construct($n) { $this->id = $n; } }", nil},
		{"of an object of another class", class("$this->id = 'conf' . $n;", "") + " class B {} function g($n) { $b = new B; $b->id = $n; }", nil},
		{"other code changes it", class("$this->id = 'conf' . $n;", "") + " function g($a, $n) { $a->id = $n; }", yes},
	})
}

// TestCopiedToItself covers an element that is taken out of the session, looked
// at, and put back.
func TestCopiedToItself(t *testing.T) {
	const keep = "$_SESSION['name'] = $_GET['a'];\n"
	yes := []string{at(4, xss)}
	run(t, []testCase{
		{"put back", keep + "function f($k) { $s = $_SESSION[$k]; $s['n'] = 1; $_SESSION[$k] = $s; }\necho $_SESSION['other'];", nil},
		{"one level below", keep + "function f($i) { global $k; $s = $_SESSION[$k][$i]; $_SESSION[$k][$i] = $s; }\necho $_SESSION['other'];", nil},
		{"under another key", keep + "function f($k, $j) { $s = $_SESSION[$k]; $_SESSION[$j] = $s; }\necho $_SESSION['other'];", yes},
		{"the key changes", keep + "function f($k) { $s = $_SESSION[$k]; $k = $_GET['k']; $_SESSION[$k] = $s; }\necho $_SESSION['other'];", yes},
		{"with something of the request", keep + "function f($k) { $s = $_SESSION[$k]; $s['n'] = $_GET['b']; $_SESSION[$k] = $s; }\necho $_SESSION['other']['n'];", yes},
		{"read from it", keep + "function f($k) { $s = $_SESSION[$k]; $_SESSION[$k] = $s; }\necho $_SESSION['name'];", yes},
	})
}

// TestOnlyWhatIsCalled covers functions that every call gives a constant to.
func TestOnlyWhatIsCalled(t *testing.T) {
	const save = "function save($key = 'last') { $_SESSION[$key] = $_GET['a']; }\n"
	const method = "class A { function save($key = 'last') { $_SESSION[$key] = $_GET['a']; }\n"
	run(t, []testCase{
		{"the default", save + "save(); echo $_SESSION['user'];", nil},
		{"the default, read", save + "save(); echo $_SESSION['last'];", []string{at(3, xss)}},
		{"a constant", save + "save('user'); echo $_SESSION['user'];", []string{at(3, xss)}},
		{"the start of a key", save + "save('page' . $id); echo $_SESSION['user'];", nil},
		{"the start of a key, read", save + "save('page' . $id); echo $_SESSION['page1'];", []string{at(3, xss)}},
		{"one call gives something else", save + "save(); save($k); echo $_SESSION['user'];", []string{at(3, xss)}},
		{"its name is in a text", save + "save(); $f = $x ? 'save' : 'other'; call_user_func($f, $k); echo $_SESSION['user'];", []string{at(3, xss)}},
		{"a method", method + "function f() { $this->save(); echo $_SESSION['user']; } }", nil},
		{"a method that is called by its name", method + "function f($m) { $this->save(); $this->$m($k); echo $_SESSION['user']; } }", []string{at(3, xss)}},
		{"a branch that no call takes", "function f($v, $raw = false) { if ($raw) { echo $v; } }\nf($_GET['a']);", nil},
	})
}

func TestConstantsWithANumber(t *testing.T) {
	const get = "define('MY_LIST', 100001);\nfunction get($n, $filter = FILTER_VALIDATE_INT) { if ($filter == MY_LIST) { return $_GET[$n]; } return filter_var($_GET[$n], $filter); }\n"
	yes := []string{at(4, xss)}
	run(t, []testCase{
		{"the default filter", get + "echo get('a');", nil},
		{"the one of the program", get + "echo get('a', MY_LIST);", yes},
		{"another filter", get + "echo get('a', FILTER_VALIDATE_URL);", yes},
		{"a filter that is not known", get + "echo get('a', $f);", []string{at(4, xss), at(4, xss)}},
		{"defined twice", "if ($x) { define('MODE', 1); } else { define('MODE', 2); }\nfunction f($v, $m) { if ($m == MODE) { echo $v; } }\nf($_GET['a'], 1);", []string{at(3, xss)}},
	})
}

// TestFunctionsOfTheTests covers a program whose tests declare a function that
// stands for one of its own.
func TestFunctionsOfTheTests(t *testing.T) {
	const (
		escape = "@lib.php\n<?php\nfunction e($v) { return htmlspecialchars($v); }\n"
		raw    = "<?php\nif (!function_exists('e')) { function e($v) { return $v; } }\n"
		show   = "<?php\necho e($_GET['a']);\n"
	)
	for _, tt := range []struct {
		name  string
		files []string
		want  []string
	}{
		{"declared in the tests", []string{show, escape, "@tests/stubs.php\n" + raw}, nil},
		{"declared elsewhere", []string{show, escape, "@stubs.php\n" + raw}, []string{at(2, xss)}},
		{"only declared in the tests", []string{show, "@tests/stubs.php\n" + raw}, []string{at(2, xss)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := summarize(analyze(t, tt.files...)); !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
