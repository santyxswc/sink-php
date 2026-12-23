/*
 * @file maker_test.go
 * @brief Tests of objects that nothing shows being made, and of what gets in the way of their methods.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestObjectsFromElsewhere(t *testing.T) {
	const request = "class Request {\n  private $get; private $n = 1; public $safe;\n  function __construct() { $this->get = $_GET; $this->safe = (int) $_GET['n']; }\n" +
		"  function param($k) { return $this->get[$k]; }\n  function number() { return $this->n . $this->safe; }\n  function clear() { $this->get = []; return $this->get['a']; }\n}\n"
	yes := []string{at(9, xss)}
	run(t, []testCase{
		{"from a container", request + `$r = $container->get('request'); echo $r->param('q');`, yes},
		{"another field", request + `$r = $container->get('request'); echo $r->number();`, nil},
		{"overwritten in the method", request + `$r = $container->get('request'); echo $r->clear();`, nil},
		{"made with new as well", request + `$r = new Request(); echo $r->param('q');`, yes},
		{"in a property", request + `class C { function f() { echo $this->request->param('q'); } }`, yes},
		{"with new and a name", "class Page {\n  function __construct() { $this->id = $_GET['id']; }\n  function show() { echo $this->id; }\n}\n$class = $route . 'Page'; $p = new $class(); $p->show();", []string{at(4, xss)}},
		{"what the constructor is given", "class Page {\n  function __construct($id) { $this->id = $id; }\n  function show() { echo $this->id; }\n}", nil},
		{"the constructor of the parent", "class Base {\n  function __construct() { $this->id = $_GET['id']; }\n}\nclass Page extends Base {\n  function show() { echo $this->id; }\n}", []string{at(6, xss)}},
		{"cleaned by the constructor", "class Page {\n  function __construct() { $this->id = (int) $_GET['id']; }\n  function show() { echo $this->id; }\n}", nil},
		{"a static method", "class Page {\n  static $id;\n  function __construct() { $this->id = $_GET['id']; }\n  static function show() { echo self::$other; }\n}", nil},
		{"the constructor calls a method that writes the field", "class Page {\n  private $m;\n  function __construct() { $this->load($_GET['a']); }\n  function load($v) { $this->m['x'] = $v; $this->m['y'] = $_GET['b']; }\n  function show() { echo $this->m['x']; }\n}", []string{at(6, xss)}},
	})
}

func TestTypedReads(t *testing.T) {
	const reader = "interface Caster { function cast(&$v, $d); }\nclass RealCaster implements Caster {\n" +
		"  function set(&$out, $v, $type) { settype($v, $type); $out = $v; if ($type == 'string') { $out = htmlspecialchars($out); } }\n" +
		"  function cast(&$v, $d) { if (is_array($v) !== is_array($d)) { $v = is_array($d) ? [] : $d; return; } $type = gettype($d); $this->set($v, $v, $type); }\n}\n" +
		"class Request {\n  private $in; private $caster;\n" +
		"  function __construct(Caster $c = null) { if ($c) { $this->caster = $c; } else { $this->caster = new RealCaster(); } $this->in = $_GET; }\n" +
		"  function raw($n, $d) { if (!isset($this->in[$n])) { return $d; } return $this->in[$n]; }\n" +
		"  function read($n, $d) { $v = $this->raw($n, $d); if ($v === array() || $v === $d) { return $v; } $this->caster->cast($v, $d); return $v; }\n" +
		"  function variable($n, $d) { return $this->read($n, $d); }\n}\n$r = $container->get('request');\n"
	run(t, []testCase{
		{"raw", reader + `echo $r->raw('a', '');`, []string{at(15, xss)}},
		{"a number", reader + `mysqli_query($c, "SELECT " . $r->variable('a', 0));`, nil},
		{"a text in HTML", reader + `echo $r->variable('a', '');`, nil},
		{"a text in SQL", reader + `mysqli_query($c, "SELECT " . $r->variable('a', ''));`, []string{at(15, sqli)}},
	})
}

func TestEqualToAnEmptyArray(t *testing.T) {
	run(t, []testCase{
		{"equal", `$v = $_GET['a']; if ($v === array()) { echo $v; }`, nil},
		{"not equal", `$v = $_GET['a']; if ($v !== []) { echo $v; }`, []string{at(2, xss)}},
		{"an array with something", `$v = $_GET['a']; if ($v == [$x]) { echo $v; }`, []string{at(2, xss)}},
	})
}

func TestVariablesThroughAnEvent(t *testing.T) {
	yes := []string{at(2, xss)}
	run(t, []testCase{
		{"another variable", `$a = $_GET['a']; $b = 1; $vars = ['a']; extract($d->trigger('x', compact($vars))); echo $b;`, nil},
		{"the same variable", `$a = $_GET['a']; $vars = ['a']; extract($d->trigger('x', compact($vars))); echo $a;`, yes},
		{"with names in the call", `$a = $_GET['a']; $b = 1; extract($d->trigger('x', compact('a'))); echo $b; echo $a;`, yes},
		{"a call that gets something else", `$b = 1; extract(load($_GET)); echo $b;`, yes},
		{"the request itself", `$b = 1; extract($_GET); echo $b;`, yes},
	})
}
