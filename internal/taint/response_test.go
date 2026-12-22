/*
 * @file response_test.go
 * @brief The type of the response and the loops that filter a list: what they make harmless, and what they do not.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestResponseType covers pages that are not sent as HTML.
func TestResponseType(t *testing.T) {
	const json = "header('Content-Type: application/json');\n"
	const show = "echo $_GET['v'];"
	run(t, []testCase{
		{"json", json + show, nil},
		{"with a character set", "header('Content-type: text/plain; charset=' . $c);\n" + show, nil},
		{"printed by a function", "function out($d) { echo $d; }\n" + json + "out($_GET['v']);", nil},
		{"set by a function", "function json() { header('Content-Type: application/json'); }\njson();\n" + show, nil},
		{"another header after it", json + "header('X-Name: ' . $n);\nheader('HTTP/1.1 404 Not Found');\nheader_remove('X-Name');\n" + show, nil},
		{"the name of a function", json + "echo $_GET['v'] . '(' . json_encode($d) . ')';\necho \"{$_GET['w']}($d);\";\necho json_encode($d) . $_GET['x'];", []string{at(3, xss), at(4, xss)}},
		{"printed before", show + "\n" + json, []string{at(2, xss)}},
		{"on one path only", "if ($q) { header('Content-Type: application/json'); }\n" + show, []string{at(3, xss)}},
		{"html after it", json + "header('Content-Type: text/html');\n" + show, []string{at(4, xss)}},
		{"a type that is not known", json + "header('Content-Type: ' . $t);\n" + show, []string{at(4, xss)}},
		{"a header that is not known", json + "header($h);\n" + show, []string{at(4, xss)}},
		{"removed", json + "header_remove();\n" + show, []string{at(4, xss)}},
		{"svg runs scripts", "header('Content-Type: image/svg+xml');\n" + show, []string{at(3, xss)}},
		{"a function that may return before", "function json($a) { if ($a) { return; } header('Content-Type: application/json'); }\njson($z);\n" + show, []string{at(4, xss)}},
		{"a function that sets html", "function html() { header('Content-Type: text/html'); }\n" + json + "html();\n" + show, []string{at(5, xss)}},
		{"html set where it is printed", "function page($d) { header('Content-Type: text/html'); echo $d; }\n" + json + "page($_GET['v']);", []string{at(2, xss)}},
		{"html set deeper", "function html() { header('Content-Type: text/html'); }\nfunction page($d) { html(); echo $d; }\n" + json + "page($_GET['v']);", []string{at(3, xss)}},
		{"a file included after it", json + "include 'page.php';\n" + show, []string{at(4, xss)}},
		{"other flaws stay", json + "mysqli_query($c, $_GET['v']);", []string{at(3, sqli)}},
	})
}

// TestLoopsThatFilter covers loops that remove the elements that do not pass
// a check.
func TestLoopsThatFilter(t *testing.T) {
	const list = "$a = explode(',', $_GET['v']);\n"
	const show = "\necho implode(',', $a);"
	run(t, []testCase{
		{"removed when it fails", list + "foreach ($a as $k => $x) { if (!ctype_digit($x)) { unset($a[$k]); } }" + show, nil},
		{"kept when it passes", list + "foreach ($a as $k => $x) { if (ctype_digit($x)) { continue; } unset($a[$k]); }" + show, nil},
		{"code after the check", list + "foreach ($a as $k => $x) { if (!ctype_digit($x)) { unset($a[$k]); } $n++; }" + show, nil},
		{"rewritten or kept", list + "foreach ($a as $k => $x) { if (!ctype_digit($x)) { $a[$k] = 0; } }" + show, nil},
		{"another check", list + "foreach ($a as $k => $x) { if ($x == '') { unset($a[$k]); } }" + show, []string{at(4, xss)}},
		{"the check upside down", list + "foreach ($a as $k => $x) { if (ctype_digit($x)) { unset($a[$k]); } }" + show, []string{at(4, xss)}},
		{"a break leaves the rest", list + "foreach ($a as $k => $x) { if (!ctype_digit($x)) { unset($a[$k]); break; } }" + show, []string{at(4, xss)}},
		{"a copy that was changed", list + "foreach ($a as $k => $x) { $x = (int)$x; if ($x > 3) { unset($a[$k]); } }" + show, []string{at(4, xss)}},
		{"a copy changed by reference", list + "foreach ($a as $k => $x) { settype($x, 'int'); if ($x > 3) { unset($a[$k]); } }" + show, []string{at(4, xss)}},
		{"another array", list + "foreach ($a as $k => $x) { if (!ctype_digit($x)) { unset($b[$k]); } }" + show, []string{at(4, xss)}},
		{"another key", list + "foreach ($a as $k => $x) { if (!ctype_digit($x)) { unset($a[$j]); } }" + show, []string{at(4, xss)}},
		{"added inside the loop", list + "foreach ($a as $k => $x) { if (!ctype_digit($x)) { unset($a[$k]); } $a[] = $_GET['w']; }" + show, []string{at(4, xss), at(4, xss)}},
		{"all of it in a try", "try {\n" + list + "foreach ($a as $k => $x) { if (!ctype_digit($x)) { unset($a[$k]); } }" + show + "\n} catch (E $e) { echo 'no'; }", nil},
		{"the catch sees the list as it was", "try {\n" + list + "foreach ($a as $k => $x) { if (!ctype_digit($x)) { unset($a[$k]); } }\n} catch (E $e) { echo $a[0]; }", []string{at(5, xss)}},
		{"in a try", list + "foreach ($a as $k => $x) { try { check($x); if (!ctype_digit($x)) { unset($a[$k]); } } catch (E $e) { } }" + show, []string{at(4, xss)}},
	})
}
