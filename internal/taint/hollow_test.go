/*
 * @file hollow_test.go
 * @brief Tests of what is known of parameters left at their default: null, or an array without elements.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestHollowOptions prints the input only when an option asks for it.
func TestHollowOptions(t *testing.T) {
	const get = "$_GET['v']"
	yes := []string{"a.php:2 " + xss}
	for _, tt := range []struct {
		name, params, test, call string
		want                     []string
	}{
		{"isset, not given", "$v, $o = array()", "isset($o['raw'])", "f(" + get + ");", nil},
		{"isset, short array", "$v, $o = []", "isset($o['raw'])", "f(" + get + ");", nil},
		{"isset, given", "$v, $o = []", "isset($o['raw'])", "f(" + get + ", ['raw' => 1]);", yes},
		{"isset, a variable", "$v, $o = []", "isset($o['raw'])", "f(" + get + ", $x);", yes},
		{"isset, both", "$v, $o = []", "isset($o['raw'])", "f('x', ['raw' => 1]); f(" + get + ");", nil},
		{"not empty", "$v, $o = []", "!empty($o['raw'])", "f(" + get + ");", nil},
		{"empty", "$v, $o = []", "empty($o['raw'])", "f(" + get + ");", yes},
		{"the element", "$v, $o = []", "$o['raw']", "f(" + get + ");", nil},
		{"with a default", "$v, $o = []", "$o['raw'] ?? false", "f(" + get + ");", nil},
		{"with another default", "$v, $o = []", "$o['raw'] ?? true", "f(" + get + ");", yes},
		{"a deeper element", "$v, $o = []", "isset($o['a']['raw'])", "f(" + get + ");", nil},
		{"the array itself", "$v, $o = []", "$o", "f(" + get + ");", nil},
		{"the array is set", "$v, $o = []", "isset($o)", "f(" + get + ");", yes},
		{"a default with elements", "$v, $o = ['raw' => 1]", "isset($o['raw'])", "f(" + get + ");", yes},
		{"null, isset", "$v, $o = null", "isset($o)", "f(" + get + ");", nil},
		{"null, given", "$v, $o = null", "isset($o)", "f(" + get + ", 1);", yes},
		{"null, an element", "$v, $o = null", "isset($o['raw'])", "f(" + get + ");", nil},
		{"null, empty", "$v, $o = null", "!empty($o)", "f(" + get + ");", nil},
		{"by reference", "$v, &$o = []", "isset($o['raw'])", "f(" + get + ");", yes},
	} {
		t.Run(tt.name, func(t *testing.T) {
			program(t, tt.want, "@a.php\n<?php function f("+tt.params+") { if ("+tt.test+")\n echo $v; }\n"+tt.call+"\n")
		})
	}
}

// TestHollowFilled adds elements to the array before it is asked about.
func TestHollowFilled(t *testing.T) {
	yes := []string{"a.php:3 " + xss}
	for _, tt := range []struct {
		name, code string
		want       []string
	}{
		{"never", "", nil},
		{"by key", "$o['raw'] = 1;", yes},
		{"by a computed key", "$o[$_GET['k']] = 1;", yes},
		{"appended", "$o[] = 1;", yes},
		{"at times", "if ($c) { $o['raw'] = 1; }", yes},
		{"in a loop", "foreach ($c as $k) { $o[$k] = 1; }", yes},
		{"by reference", "$r = &$o; $r['raw'] = 1;", yes},
		{"by reference to an element", "$r = &$o['raw']; $r = 1;", yes},
		{"by a function", "fill($o);", yes},
		{"by PHP", "preg_match('/x/', $c, $o);", yes},
		{"another array", "$o = $c;", yes},
		{"merged", "$o = array_merge($o, $c);", yes},
		{"added", "$o += $c;", yes},
		{"by name", "extract($c);", yes},
	} {
		t.Run(tt.name, func(t *testing.T) {
			program(t, tt.want, "@a.php\n<?php\nfunction fill(&$a) { $a['raw'] = 1; } function f($v, $c) { $o = []; "+tt.code+"\n if (isset($o['raw'])) echo $v; }\nf($_GET['v'], $_GET['c']);\n")
		})
	}
}
