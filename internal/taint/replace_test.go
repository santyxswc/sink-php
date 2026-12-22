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
