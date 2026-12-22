/*
 * @file receiver_test.go
 * @brief Which method a call runs when no declaration says the class of the object.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestReceiver covers two classes with a method of the same name; the one of
// Bad prints what it is given and the one of Good does not.
func TestReceiver(t *testing.T) {
	const classes = "class Good { function go($v) { return 1; } }\nclass Bad { function go($v) { echo $v; } }\n"
	bad := []string{at(3, xss)}
	run(t, []testCase{
		{"a property given one class", classes + "class A { public $o; function make() { $this->o = new Good(); }\nfunction f() { $this->o->go($_GET['v']); } }", nil},
		{"the other class", classes + "class A { public $o; function make() { $this->o = new Bad(); }\nfunction f() { $this->o->go($_GET['v']); } }", bad},
		{"given one of two", classes + "class A { public $o; function make($c) { $this->o = new Good(); if ($c) { $this->o = new Bad(); } }\nfunction f() { $this->o->go($_GET['v']); } }", bad},
		{"given something else", classes + "class A { public $o; function make($x) { $this->o = new Good(); $this->o = $x; }\nfunction f() { $this->o->go($_GET['v']); } }", bad},
		{"given another class from outside", classes + "class A { public $o; function make() { $this->o = new Good(); }\nfunction f() { $this->o->go($_GET['v']); } }\n$a = new A(); $a->o = new Bad();", bad},
		{"given another class by an heir", classes + "class A { public $o; function make() { $this->o = new Good(); }\nfunction f() { $this->o->go($_GET['v']); } }\nclass B extends A { function make() { $this->o = new Bad(); } }", bad},
		{"no object first", classes + "class A { public $o = null; function make() { $this->o = null; $this->o = new Good(); }\nfunction f() { $this->o->go($_GET['v']); } }", nil},
		{"a declared parameter", classes + "class A { private $o; function __construct(Good $g) { $this->o = $g; }\nfunction f() { $this->o->go($_GET['v']); } }", nil},
		{"a class or false", classes + "function make(): Good|false { return $x; }\n$o = make();\n$o->go($_GET['v']);", nil},
		{"one of two classes", classes + "function make(): Good|Bad { return $x; }\n$o = make();\n$o->go($_GET['v']);", bad},
		{"a static method", "class Bad {\n  static function go($v) { echo $v; }\n}\n$o->go($_GET['v']);", nil},
		{"more arguments than it takes", "class Bad {\n  function go($v) { echo $v; }\n}\n$o->go($_GET['v'], 1);", nil},
		{"any number of arguments", "class Bad {\n  function go(...$v) { echo $v[0]; }\n}\n$o->go($_GET['v'], 1);", bad},
	})
}
