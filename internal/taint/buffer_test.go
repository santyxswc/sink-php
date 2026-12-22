/*
 * @file buffer_test.go
 * @brief What is printed into an output buffer, catches that nothing reaches and loops that end with a flag.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestOutputBuffers(t *testing.T) {
	const tail = " return $o; }\n"
	run(t, []testCase{
		{"kept and not used", "function f() { ob_start(); echo $_GET['a']; $o = ob_get_clean();" + tail + "f();", nil},
		{"kept and printed", "function f() { ob_start(); echo $_GET['a']; $o = ob_get_clean();" + tail + "echo f();", []string{at(3, xss)}},
		{"kept and escaped", "function f() { ob_start(); echo $_GET['a']; $o = ob_get_clean();" + tail + "echo htmlspecialchars(f());", nil},
		{"contents, then end", "function f() { ob_start(); print $_GET['a']; $o = ob_get_contents(); ob_end_clean();" + tail + "echo f();", []string{at(3, xss)}},
		{"thrown away", "ob_start(); echo $_GET['a']; ob_end_clean();", nil},
		{"emptied, then filled", "ob_start(); echo $_GET['a']; ob_clean(); echo 'x'; echo ob_get_clean();", nil},
		{"sent", "ob_start();\necho $_GET['a'];\nob_end_flush();", []string{at(4, xss)}},
		{"sent and returned", "ob_start(); echo $_GET['a'];\n$x = ob_get_flush();", []string{at(3, xss)}},
		{"still open at the end", "ob_start();\necho $_GET['a'];", []string{at(3, xss)}},
		{"still open on one path", "ob_start();\necho $_GET['a'];\nif ($x) { ob_end_clean(); }", []string{at(3, xss)}},
		{"the script ends inside", "ob_start();\necho $_GET['a'];\nif ($x) { exit; }\nob_end_clean();", []string{at(3, xss)}},
		{"after it", "ob_start(); echo 'x'; ob_end_clean();\necho $_GET['a'];", []string{at(3, xss)}},
		{"one inside another", "ob_start(); echo 'a'; ob_start(); echo $_GET['a']; $in = ob_get_clean(); $out = ob_get_clean();\necho $out;", nil},
		{"one sent to another", "ob_start(); echo 'a'; ob_start(); echo $_GET['a']; ob_end_flush(); $out = ob_get_clean();\necho $out;", []string{at(3, xss)}},
		{"with a function that sees the text", "ob_start('f');\necho $_GET['a'];\nob_end_clean();", []string{at(3, xss)}},
		{"in a loop", "foreach ($a as $x) { ob_start(); echo $_GET['a']; $all .= ob_get_clean(); }\necho $all;", []string{at(3, xss)}},
		{"what print returns", "ob_start(); $r = print $_GET['a']; ob_end_clean();\necho $r;", nil},
	})
}

func TestIdleCatches(t *testing.T) {
	body := func(try, catch string) string {
		return "function e($v) { try { " + try + " } catch (" + catch + " $e) { return $v; } }\necho e($_GET['a']);"
	}
	run(t, []testCase{
		{"nothing throws", body("return htmlspecialchars((string) $v);", "Exception"), nil},
		{"with its namespace", body("return htmlspecialchars($v);", `\Exception`), nil},
		{"an error too", body("return htmlspecialchars($v);", "Throwable"), []string{at(3, xss)}},
		{"another function first", body("check($v); return htmlspecialchars($v);", "Exception"), []string{at(3, xss)}},
		{"a throw", body("if ($x) { throw new Exception(); } return htmlspecialchars($v);", "Exception"), []string{at(3, xss)}},
	})
}

func TestLoopsThatEndWithAFlag(t *testing.T) {
	run(t, []testCase{
		{"the body always runs", "$v = $_GET['a']; $again = true;\nwhile ($again) { $v = (int) $v; $again = false; }\necho $v;", nil},
		{"it may not", "$v = $_GET['a'];\nwhile ($again) { $v = (int) $v; $again = false; }\necho $v;", []string{at(4, xss)}},
		{"a flag that says it is valid", "$v = $_GET['a']; $ok = false;\nif (ctype_digit($v)) { $ok = 'id'; }\nif (!$ok) { exit; }\necho $v;", nil},
		{"a flag set anyway", "$v = $_GET['a']; $ok = false;\nif (ctype_digit($v)) { $ok = 'id'; } else { $ok = 'name'; }\nif (!$ok) { exit; }\necho $v;", []string{at(5, xss)}},
	})
}
