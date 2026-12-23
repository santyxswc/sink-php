/*
 * @file shared_test.go
 * @brief Tests of the class of global variables that hold one object, and of ADOdb.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestSharedObjects calls a method that two classes have, on an object that
// another file made: only one of them prints what it gets.
func TestSharedObjects(t *testing.T) {
	const classes = "@lib.php\n<?php\nclass Page { function show($v) { echo $v; } }\nclass Log { function show($v) { return strlen($v); } }\n"
	const use = "@use.php\n<?php\nfunction f() { global $out; $out->show($_GET['v']); }\nf();\n"
	yes := []string{"lib.php:2 " + xss}
	for _, tt := range []struct {
		name string
		made string
		want []string
	}{
		{"the class that prints", "$out = new Page();", yes},
		{"the class that does not", "$out = new Log();", nil},
		{"nothing before it is made", "$out = null;\n$out = false;\n$out = new Log();", nil},
		{"through $GLOBALS", "$GLOBALS['out'] = new Log();", nil},
		{"in a function", "function start() { global $out; $out = new Log(); }", nil},
		{"one of two classes", "if ($_GET['a']) { $out = new Log(); } else { $out = new Page(); }", yes},
		{"another class through $GLOBALS", "$out = new Log();\n$GLOBALS['out'] = new Page();", yes},
		{"something that is not known", "$out = new Log();\n$out = other();", yes},
		{"by reference", "$out = new Log();\nfunction change(&$v) { $v = new Page(); }\nchange($out);", yes},
		{"a local variable with the name", "$out = new Log();\nfunction g() { $out = new Page(); return $out; }", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			program(t, tt.want, classes, "@start.php\n<?php\n"+tt.made+"\n", use)
		})
	}
	t.Run("in another file of the page", func(t *testing.T) {
		program(t, nil, classes, "@start.php\n<?php\n$out = new Log();\n", "@use.php\n<?php\ninclude 'start.php';\n$out->show($_GET['v']);\nfunction f() { global $out; }\n")
	})
}

func TestADOdb(t *testing.T) {
	const start = "@start.php\n<?php\n$db = false;\n$db = ADONewConnection($_POST['type']);\n"
	for _, tt := range []struct {
		name string
		code string
		want []string
	}{
		{"the query is a sink", "function f($q) { global $db; return $db->Execute($q); }\nf('SELECT ' . $_GET['q']);", []string{"use.php:2 " + sqli}},
		{"bound parameters are not", "function f($v) { global $db; return $db->Execute('SELECT ?', [$v]); }\nf($_GET['q']);", nil},
		{"rows do not hold the parameters", "function f($v) { global $db; return $db->GetRow('SELECT ?', [$v]); }\n$r = f($_GET['q']);\necho $r['name'];", nil},
		{"quoted", "function f($v) { global $db; return $db->GetOne('SELECT ' . $db->qstr($v)); }\nf($_GET['q']);", nil},
		{"with a limit", "$any->SelectLimit('SELECT ' . $_GET['q'], 5);", []string{"use.php:2 " + sqli}},
		{"execute() of another class", "$statement->execute([$_GET['q']]);", nil},
	} {
		t.Run(tt.name, func(t *testing.T) { program(t, tt.want, start, "@use.php\n<?php\n"+tt.code+"\n") })
	}
}
