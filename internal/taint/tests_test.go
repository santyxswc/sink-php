/*
 * @file tests_test.go
 * @brief Tests of how the tests of a program are set apart from the program.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

const (
	pageClass = "<?php\nclass Page {\n  private $q;\n  function __construct($q) { $this->q = $q; }\n  function show() { echo $this->q; }\n}\nfunction q() { return $_GET['q']; }\n"
	showsPage = "<?php\n$p = new Page(q());\n$p->show();\n"
)

// TestTestsAreNotCallers covers flows that exist only because a test puts the
// objects together, and the ones that must still be reported.
func TestTestsAreNotCallers(t *testing.T) {
	page := []string{"app/Page.php:5 " + xss}
	for _, tt := range []struct {
		name    string
		sources []string
		want    []string
	}{
		{"only a test calls", []string{"@app/Page.php\n" + pageClass, "@tests/PageCase.php\n" + showsPage}, nil},
		{"by the name of the file", []string{"@app/Page.php\n" + pageClass, "@app/PageTest.php\n" + showsPage}, nil},
		{"the program calls too", []string{"@app/Page.php\n" + pageClass, "@tests/PageCase.php\n" + showsPage, "@app/index.php\n" + showsPage}, page},
		{"a name that ends alike", []string{"@app/Page.php\n" + pageClass, "@app/latest.php\n" + showsPage}, page},
		{"all in a directory named test", []string{"@srv/test/app/Page.php\n" + pageClass, "@srv/test/app/index.php\n" + showsPage}, []string{"srv/test/app/Page.php:5 " + xss}},
		{"only tests are scanned", []string{"@app/PageTest.php\n" + pageClass, "@app/ShowTest.php\n" + showsPage}, []string{"app/PageTest.php:5 " + xss}},
		{"inside a test", []string{"@app/a.php\n<?php\n", "@tests/b.php\n<?php\necho $_GET['q'];\n"}, []string{"tests/b.php:2 " + xss}},
		{"it begins in a test", []string{"@app/a.php\n<?php\nfunction show($v) { echo $v; }\n", "@tests/b.php\n<?php\nshow($_GET['q']);\n"}, []string{"app/a.php:2 " + xss}},
		{"it ends in a test", []string{"@app/a.php\n<?php\nfunction q() { return $_GET['q']; }\n", "@tests/b.php\n<?php\necho q();\n"}, []string{"tests/b.php:2 " + xss}},
		{"kept in the session by a test", []string{"@app/a.php\n<?php\necho $_SESSION['q'];\n", "@tests/b.php\n<?php\n$_SESSION['q'] = $_GET['q'];\n"}, nil},
		{"kept in the session by the program", []string{"@app/a.php\n<?php\necho $_SESSION['q'];\n", "@app/b.php\n<?php\n$_SESSION['q'] = $_GET['q'];\n", "@tests/c.php\n<?php\n"}, []string{"app/a.php:2 " + xss}},
		{"a global of a test", []string{"@app/a.php\n<?php\nfunction f() { global $g; echo $g; }\nf();\n", "@tests/b.php\n<?php\n$g = $_GET['q'];\n"}, nil},
		{"a test includes the program", []string{"@app/a.php\n<?php\necho $g;\n", "@tests/b.php\n<?php\n$g = $_GET['q'];\ninclude __DIR__ . '/../app/a.php';\n"}, nil},
		{"a closure of a test", []string{"@app/a.php\n<?php\n", "@tests/b.php\n<?php\n$g = $_GET['q'];\n$f = function () use ($g) { echo $g; };\n"}, []string{"tests/b.php:3 " + xss}},
	} {
		t.Run(tt.name, func(t *testing.T) { program(t, tt.want, tt.sources...) })
	}
}
