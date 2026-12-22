/*
 * @file replace_test.go
 * @brief What preg_replace() with a list of allowed characters makes harmless, and where.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestAllowedCharacters covers the kinds that each list rules out.
func TestAllowedCharacters(t *testing.T) {
	const query = ";\nmysqli_query($c, \"SELECT * FROM t WHERE a = '$x'\");\nmysqli_query($c, \"SELECT * FROM t WHERE a = $x\");\necho $x;"
	run(t, []testCase{
		{"letters and digits", "$x = preg_replace('/[^a-z0-9_]/i', '', $_GET['v'])" + query, nil},
		{"spaces too: only between quotes", "$x = preg_replace('/[^\\w\\s]+/', ' ', $_GET['v'])" + query, []string{at(4, sqli)}},
		{"quotes too", "$x = preg_replace('/[^\\w\\']/', '', $_GET['v'])" + query, []string{at(3, sqli), at(4, sqli), at(5, xss)}},
		{"brackets of a tag", "$x = preg_replace('/[^\\w<> ]/', '', $_GET['v'])" + query, []string{at(4, sqli), at(5, xss)}},
		{"a list of what goes away", "$x = preg_replace('/[<>]/', '', $_GET['v'])" + query, []string{at(3, sqli), at(4, sqli), at(5, xss)}},
		{"the replacement brings one back", "$x = preg_replace('/[^a-z]/', '<', $_GET['v'])" + query, []string{at(4, sqli), at(5, xss)}},
		{"the replacement is what matched", "$x = preg_replace('/[^a-z]/', '$0', $_GET['v'])" + query, []string{at(3, sqli), at(4, sqli), at(5, xss)}},
		{"the replacement is from the request", "$x = preg_replace('/[^a-z]/', $_GET['v'], 'a b')" + query, []string{at(3, sqli), at(4, sqli), at(5, xss)}},
		{"only the first one", "$x = preg_replace('/[^a-z]/', '', $_GET['v'], 1)" + query, []string{at(3, sqli), at(4, sqli), at(5, xss)}},
		{"a pattern that is not known", "$x = preg_replace($p, '', $_GET['v'])" + query, []string{at(3, sqli), at(4, sqli), at(5, xss)}},
	})
}

// TestGroupsOfMatch covers what preg_match() writes in its last argument.
func TestGroupsOfMatch(t *testing.T) {
	const show = ";\necho $m[1];\necho $m[2];"
	run(t, []testCase{
		{"a number and the rest", "preg_match('/^(\\d+)-(.*)$/', $_GET['v'], $m)" + show, []string{at(4, xss)}},
		{"only words", "preg_match('/^(\\d+)-(gif|png)$/', $_GET['v'], $m)" + show, nil},
		{"the whole match", "preg_match('/^(\\d+)-(.*)$/', $_GET['v'], $m);\necho $m[0];", []string{at(3, xss)}},
		{"one that is not known", "preg_match('/^(\\d+)-(.*)$/', $_GET['v'], $m);\necho $m[$i];", []string{at(3, xss)}},
		{"an expression that is not known", "preg_match($p, $_GET['v'], $m)" + show, []string{at(3, xss), at(4, xss)}},
		{"all of them", "preg_match_all('/(\\d+)=(\\S+)/', $_GET['v'], $m);\nforeach ($m[1] as $x) { echo $x; }\nforeach ($m[2] as $x) { echo $x; }", []string{at(4, xss)}},
		{"all of them, one match in each", "preg_match_all('/(\\d+)=(\\S+)/', $_GET['v'], $m, PREG_SET_ORDER);\nforeach ($m as $x) { echo $x[2]; }", []string{at(3, xss)}},
		{"what was there before", "$m[1] = $_GET['w'];\npreg_match('/(\\d+)/', $_GET['v'], $m);\necho $m[1];", nil},
	})
}

// TestKeyAskedFor covers functions that return the element they are asked for.
func TestKeyAskedFor(t *testing.T) {
	const conf = "$conf['name'] = $_GET['v'];\n$conf['id'] = 1;\nfunction conf($k, $d = null) { global $conf; return $conf[$k] ?? $d; }\n"
	run(t, []testCase{
		{"of a global variable", conf + "echo conf('id');\necho conf('name');", []string{at(6, xss)}},
		{"the default", conf + "echo conf('id', $_GET['w']);", []string{at(5, xss)}},
		{"not known", conf + "echo conf($k);", []string{at(5, xss)}},
		{"of the object", "class O {\n  private $o = [];\n  function __construct() { $this->o = ['host' => $_SERVER['HTTP_HOST'], 'dir' => '/x']; }\n  function get($k) { return $this->o[$k]; }\n}\n$o = new O();\necho $o->get('dir');\necho $o->get('host');", []string{at(9, xss)}},
		{"of the request", "function get($k) { return $_GET[$k]; }\necho (int) get('a');\necho get('b');", []string{at(4, xss)}},
	})
}
