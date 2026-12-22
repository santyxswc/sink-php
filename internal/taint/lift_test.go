/*
 * @file lift_test.go
 * @brief Request variables that a program escapes as a whole when it starts.
 * @author Santiago Caicedo
 */

package taint_test

import (
	"slices"
	"strings"
	"testing"
)

// TestLifts covers one script. $q builds a query with the value in quotes.
func TestLifts(t *testing.T) {
	const esc = "function esc(&$v, $k) { $v = addslashes($v); }\n"
	const use = "\nmysqli_query($c, \"SELECT 1 FROM t WHERE a = '{$_GET['a']}'\");"
	bad := []string{at(4, sqli)}
	run(t, []testCase{
		{"walked", esc + "array_walk_recursive($_GET, 'esc');" + use, nil},
		{"walked if it is an array", esc + "if (is_array($_GET)) { array_walk_recursive($_GET, 'esc'); }" + use, nil},
		{"unless PHP does it", esc + "if (!get_magic_quotes_gpc()) { array_walk($_GET, 'esc'); }" + use, nil},
		{"only at times", esc + "if ($c) { array_walk($_GET, 'esc'); }" + use, bad},
		{"another one", esc + "array_walk($_POST, 'esc');" + use, bad},
		{"later", esc + "$x = 1;" + use + "\narray_walk($_GET, 'esc');", bad},
		{"by a function that does nothing", "function esc(&$v, $k) { $w = addslashes($v); }\narray_walk($_GET, 'esc');" + use, bad},
		{"by a function that does it at times", "function esc(&$v, $k) { if ($k) { $v = addslashes($v); } }\narray_walk($_GET, 'esc');" + use, bad},
		{"without a reference", "function esc($v, $k) { $v = addslashes($v); }\narray_walk($_GET, 'esc');" + use, bad},
		{"mapped", "\n$_GET = array_map('addslashes', $_GET);" + use, nil},
		{"mapped by a function that calls itself", "function esc($v) { return is_array($v) ? array_map('esc', $v) : addslashes($v); }\n$_GET = array_map('esc', $_GET);" + use, nil},
		{"by a function called for it", "function all() { $_GET = array_map('addslashes', $_GET); }\nall();" + use, nil},
		{"by a function that is not called", "function all() { $_GET = array_map('addslashes', $_GET); }\n$x = 1;" + use, bad},
		{"undone for all", "$_GET = array_map('addslashes', $_GET);\n$_GET = array_map('stripslashes', $_GET);" + use, bad},
		{"an element written after", "$_GET = array_map('addslashes', $_GET);\n$_GET['a'] = $_COOKIE['b'];" + use, bad},
		{"a constant written after", "$_GET = array_map('addslashes', $_GET);\n$_GET['b'] = 'x';" + use, nil},
		{"as numbers", "\n$_GET = array_map('intval', $_GET);\necho $_GET['a'];", nil},
		{"escaping is not for a page", "\n$_GET = array_map('addslashes', $_GET);\necho $_GET['a'];", []string{at(4, xss)}},
		{"outside quotes", "\n$_GET = array_map('addslashes', $_GET);\nmysqli_query($c, 'SELECT 1 FROM t WHERE a = ' . $_GET['a']);", bad},
		{"undone for one", "\n$_GET = array_map('addslashes', $_GET);\nmysqli_query($c, \"SELECT '\" . stripslashes($_GET['a']) . \"'\");", bad},
		{"undone in a function, not seen", "function un($v) { return stripslashes($v); }\n$_GET = array_map('addslashes', $_GET);\nmysqli_query($c, \"SELECT '\" . un($_GET['a']) . \"'\");", nil},
		{"undone and done again", "\n$_GET = array_map('addslashes', $_GET);\nmysqli_query($c, \"SELECT '\" . addslashes(stripslashes($_GET['a'])) . \"'\");", nil},
		{"the keys", "\n$_GET = array_map('addslashes', $_GET); foreach ($_GET as $k => $v) {\nmysqli_query($c, \"SELECT '$k'\"); }", bad},
	})
}

// TestLiftsAcrossFiles covers what the escaping reaches: a.php is the start.
func TestLiftsAcrossFiles(t *testing.T) {
	const start = "@start.php\n<?php\n$_GET = array_map('addslashes', $_GET);\n"
	const query = "mysqli_query($c, \"SELECT '{$_GET['a']}'\");\n"
	in := func(name string, line string) string { return name + ":" + line + " " + sqli }
	tests := []struct {
		name  string
		files []string
		want  []string
	}{
		{"the file that includes it", []string{start, "<?php\ninclude 'start.php';\n" + query}, nil},
		{"before the include", []string{start, "<?php\n" + query + "include 'start.php';\n"}, []string{in("b.php", "2")}},
		{"a file that does not", []string{start, "<?php\n" + query}, []string{in("b.php", "2")}},
		{"a file included after it", []string{start, "<?php\ninclude 'start.php';\ninclude 'page.php';\n", "@page.php\n<?php\n" + query}, nil},
		{"included from elsewhere too", []string{start, "<?php\ninclude 'start.php';\ninclude 'page.php';\n", "@page.php\n<?php\n" + query, "<?php\ninclude 'page.php';\n"}, []string{in("page.php", "2")}},
		{"a function called after it", []string{start, "<?php\ninclude 'start.php';\nq();\n", "@lib.php\n<?php\nfunction q() {\n" + query + "}\n"}, nil},
		{"a function called before it too", []string{start, "<?php\nq();\ninclude 'start.php';\nq();\n", "@lib.php\n<?php\nfunction q() {\n" + query + "}\n"}, []string{in("lib.php", "3")}},
		{"a function that nobody is seen to call", []string{start, "<?php\ninclude 'start.php';\ninclude 'lib.php';\n", "@lib.php\n<?php\nfunction q() {\n" + query + "}\n"}, nil},
		{"the same in a file that nobody includes", []string{start, "<?php\ninclude 'start.php';\n", "@lib.php\n<?php\nfunction q() {\n" + query + "}\n"}, []string{in("lib.php", "3")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := summarize(analyze(t, tt.files...))
			if !slices.Equal(got, tt.want) {
				t.Errorf("%s\n got: %v\nwant: %v", strings.Join(tt.files, "\n"), got, tt.want)
			}
		})
	}
	// A front controller that may load many pages.
	files := []string{start, "@admin.php\n<?php\ninclude 'start.php';\ninclude 'pages/' . $p . '.php';\n"}
	for i := range 30 {
		files = append(files, "@pages/p"+string(rune('a'+i%26))+string(rune('a'+i/26))+".php\n<?php\n"+query)
	}
	if got := summarize(analyze(t, files...)); len(got) != 0 {
		t.Errorf("behind a front controller: %v", got)
	}
}

// TestChecksOutliveIncludes covers checks made before an include, and an error
// that ends the script.
func TestChecksOutliveIncludes(t *testing.T) {
	const check = "<?php\nif (!ctype_digit($_GET['a'])) { exit; }\ninclude 'inc.php';\necho $_GET['a'];\n"
	for _, tt := range []struct {
		name, inc string
		want      []string
	}{
		{"a file that reads it", "$x = $_GET['a']; $y = 1;", nil},
		{"a file that writes it", "$_GET['a'] = $_POST['b'];", []string{at(4, xss)}},
		{"a file whose include writes it", "include 'deep.php';", []string{at(4, xss)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := summarize(analyze(t, check, "@inc.php\n<?php\n"+tt.inc, "@deep.php\n<?php\n$_GET['a'] = $_POST['b'];"))
			if !slices.Equal(got, tt.want) {
				t.Errorf("got: %v\nwant: %v", got, tt.want)
			}
		})
	}
	run(t, []testCase{
		{"a fatal error", "if (!is_numeric($_GET['a'])) { trigger_error('no', E_USER_ERROR); }\necho $_GET['a'];", nil},
		{"a warning", "if (!is_numeric($_GET['a'])) { trigger_error('no', E_USER_WARNING); }\necho $_GET['a'];", []string{at(3, xss)}},
	})
}
