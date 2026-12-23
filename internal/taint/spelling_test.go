/*
 * @file spelling_test.go
 * @brief Elements of the session whose key comes from somewhere else: a list, an array of options, the caller.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestKeysFromOptions covers a function that is told the keys in an array.
func TestKeysFromOptions(t *testing.T) {
	const store = "function store($filters, $prefix = '') { foreach ($filters as $k => $o) { if (isset($o['session'])) { $s = $o['session']; } else { $s = $prefix . '_' . $k; } $_SESSION[$s] = $_GET[$k]; } }\n"
	yes := []string{at(3, xss)}
	run(t, []testCase{
		{"another key", store + "$f = ['page' => ['default' => 1]]; store($f, 'list'); echo $_SESSION['user'];", nil},
		{"the key that is put together", store + "$f = ['page' => ['default' => 1]]; store($f, 'list'); echo $_SESSION['list_page'];", yes},
		{"the key in the options", store + "$f = ['page' => ['session' => 'user']]; store($f, 'list'); echo $_SESSION['user'];", yes},
		{"added later", store + "$f = ['page' => []]; $f['page']['session'] = 'user'; store($f, 'list'); echo $_SESSION['user'];", yes},
		{"added under a key that is not known", store + "$f = ['page' => []]; $f[$x] = ['session' => 'user']; store($f, 'list'); echo $_SESSION['user'];", yes},
		{"the options are not known", store + "$f = options(); store($f, 'list'); echo $_SESSION['user'];", yes},
		{"the options come from the request", store + "store($_POST, 'list'); echo $_SESSION['user'];", yes},
		{"merged", store + "$f = array_merge(['a' => []], ['b' => ['session' => 'user']]); store($f, 'list'); echo $_SESSION['user'];", yes},
		{"a second call", store + "store(['a' => []], 'list'); store(['a' => ['session' => 'user']], 'other'); echo $_SESSION['user'];", yes},
		{"the prefix is not known", store + "store(['a' => []], $p); echo $_SESSION['user'];", yes},
		{"through a filter of a plugin", store + "function hook($v) { $f = plugin(); $v = $f($v); return $v; }\n$f = hook(['page' => []]); store($f, 'list'); echo $_SESSION['user'];", nil},
		{"a filter with the key", store + "function hook($v) { $f = plugin(); $v = $f($v); return $v; }\n$f = hook(['page' => ['session' => 'user']]); store($f, 'list'); echo $_SESSION['user'];", []string{at(4, xss)}},
	})
}

// TestKeysFromLists covers keys that a loop takes from a list, and the ways in
// which a key may be another one.
func TestKeysFromLists(t *testing.T) {
	yes := []string{at(3, xss)}
	run(t, []testCase{
		{"not in the list", "foreach (['name', 'mail'] as $k) { $_SESSION[$k] = $_GET[$k]; }\necho $_SESSION['user'];", nil},
		{"in the list", "foreach (['name', 'mail'] as $k) { $_SESSION[$k] = $_GET[$k]; }\necho $_SESSION['mail'];", yes},
		{"the list grows", "$l = ['name']; $l[] = 'user'; foreach ($l as $k) { $_SESSION[$k] = $_GET[$k]; }\necho $_SESSION['user'];", yes},
		{"the keys of the request", "foreach ($_GET as $k => $v) { $_SESSION[$k] = $v; }\necho $_SESSION['user'];", yes},
		{"put together in a loop", "$k = 'us'; while (f()) { $k .= 'er'; }\n$_SESSION[$k] = $_GET['a']; echo $_SESSION['user'];", yes},
		{"another start, in a loop", "$k = 'us'; while (f()) { $k .= 'er'; }\n$_SESSION[$k] = $_GET['a']; echo $_SESSION['name'];", nil},
		{"by reference", "$k = 'name'; g($k); function g(&$x) { $x = 'user'; }\n$_SESSION[$k] = $_GET['a']; echo $_SESSION['user'];", yes},
		{"a global that a function writes", "function g() { global $k; $k = 'user'; } $k = h() ? 'name' : 'mail'; g();\n$_SESSION[$k] = $_GET['a']; echo $_SESSION['user'];", yes},
		{"a write by name", "$k = h() ? 'name' : 'mail'; $$n = 'user';\n$_SESSION[$k] = $_GET['a']; echo $_SESSION['user'];", yes},
		{"extract", "$k = h() ? 'name' : 'mail'; extract($o);\n$_SESSION[$k] = $_GET['a']; echo $_SESSION['user'];", yes},
		{"what a function returns", "function k($a) { if ($a) { return 'name'; } return 'user'; }\n$_SESSION[k($b)] = $_GET['a']; echo $_SESSION['user'];", yes},
		{"what a function returns, another", "function k($a) { if ($a) { return 'name'; } return 'mail'; }\n$_SESSION[k($b)] = $_GET['a']; echo $_SESSION['user'];", nil},
		{"read by a key of a list", "$_SESSION['user'] = $_GET['a'];\nforeach (['name', 'mail'] as $k) { echo $_SESSION[$k]; }", nil},
		{"read by a key of a list that has it", "$_SESSION['user'] = $_GET['a'];\nforeach (['name', 'user'] as $k) { echo $_SESSION[$k]; }", []string{at(3, xss)}},
		{"inside", "foreach (['a', 'b'] as $k) { $_SESSION['cart'][$k] = $_GET[$k]; }\necho $_SESSION['cart']['c']; echo $_SESSION['user'];", nil},
		{"inside, the same", "foreach (['a', 'b'] as $k) { $_SESSION['cart'][$k] = $_GET[$k]; }\necho $_SESSION['cart']['b'];", yes},
	})
}

// TestKeysThatOthersMayGive covers functions with calls that are not seen.
func TestKeysThatOthersMayGive(t *testing.T) {
	const box = "class Box { function put($k) { $k = trim2($k); $_SESSION[$k] = $_GET['a']; } function all() { foreach (['name'] as $k) { $this->put($k); } } }\nfunction trim2($k) { return $k; }\n"
	run(t, []testCase{
		{"every call is seen", box + "$b = new Box(); $b->all(); echo $_SESSION['user'];", nil},
		{"called on an object that is not known", box + "$b = new Box(); $b->all(); $z->put('user'); echo $_SESSION['user'];", []string{at(4, xss)}},
		{"a trait", "trait T { function put($k) { $_SESSION[$k] = $_GET['a']; } function go() { $this->put(h()); } }\nclass C { use T; } (new C())->go(); echo $_SESSION['user'];", []string{at(3, xss)}},
		{"a class below", "class P { function go() { save(h()); } }\nclass C extends P {} function save($k) { $_SESSION[$k] = $_GET['a']; }\n(new C())->go(); echo $_SESSION['user'];", []string{at(4, xss)}},
		{"the class is in a text", "class P { function go() { save(h()); } }\nfunction save($k) { $_SESSION[$k] = $_GET['a']; }\n$c = 'P'; $o = new $c; $o->go(); echo $_SESSION['user'];", []string{at(4, xss)}},
	})
}
