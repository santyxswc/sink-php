/*
 * @file filled_test.go
 * @brief Tests of variables that a script changes without assigning them, read by the script that includes it.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestVariablesFilledByCalls(t *testing.T) {
	const class = "@lang.php\n<?php\nclass Lang { function set($l) { $this->name = $l; } }\nfunction fill(&$v) { $v = $_GET['v']; }\n"
	yes := []string{"b.php:2 " + xss}
	for _, tt := range []struct {
		name    string
		sources []string
		want    []string
	}{
		{"an object, read by a function", []string{class, "@a.php\n<?php\n$lang->set($_GET['l']);\n", "@b.php\n<?php\nfunction f() { global $lang; echo $lang->name; }\n"}, nil},
		{"an object that the script makes, read by a function", []string{class, "@a.php\n<?php\n$lang = new Lang();\n$lang->set($_GET['l']);\n", "@b.php\n<?php\nfunction f() { global $lang; echo $lang->name; }\n"}, yes},
		{"an object, read by who includes it", []string{class, "@a.php\n<?php\n$lang->set($_GET['l']);\n", "@b.php\n<?php $lang = new Lang(); include 'a.php';\necho $lang->name;\n"}, yes},
		{"by reference", []string{class, "@a.php\n<?php\nfill($x);\n", "@b.php\n<?php include 'a.php';\necho $x;\n"}, yes},
		{"by a function of PHP", []string{class, "@a.php\n<?php\npreg_match('/a(.*)/', $_GET['l'], $x);\n", "@b.php\n<?php include 'a.php';\necho $x[1];\n"}, yes},
		{"another property", []string{class, "@a.php\n<?php\n$lang->set($_GET['l']);\n", "@b.php\n<?php\nfunction f() { global $lang; echo $lang->id; }\n"}, nil},
		{"a clean value", []string{class, "@a.php\n<?php\n$lang->set('en');\n", "@b.php\n<?php\nfunction f() { global $lang; echo $lang->name; }\n"}, nil},
		{"passed by value", []string{class, "@a.php\n<?php\nstrlen($x);\n", "@b.php\n<?php include 'a.php';\necho $x;\n"}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) { program(t, tt.want, tt.sources...) })
	}
}
