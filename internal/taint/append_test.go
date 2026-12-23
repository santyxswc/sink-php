/*
 * @file append_test.go
 * @brief Tests of the functions of PHP that add elements to an array in place.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestAppends(t *testing.T) {
	yes := []string{"a.php:3 " + xss}
	for _, tt := range []struct {
		name, code string
		want       []string
	}{
		{"at the end", "$a = []; array_push($a, $v); echo $a[0];", yes},
		{"at the start", "$a = ['x']; array_unshift($a, $v); echo $a[0];", yes},
		{"one of several", "$a = []; array_push($a, 'x', $v); echo implode($a);", yes},
		{"nothing of the request", "$a = []; array_push($a, 'x', (int) $v); echo implode($a);", nil},
		{"the elements of another", "$a = []; array_push($a, ...$_GET['l']); echo $a[0];", yes},
		{"in the middle", "$a = ['x']; array_splice($a, 1, 0, [$v]); echo $a[1];", yes},
		{"in the middle, not an array", "$a = ['x']; array_splice($a, 1, 0, $v); echo $a[1];", yes},
		{"only taken out", "$a = ['x']; array_splice($a, (int) $v, 1); echo $a[0];", nil},
		{"in an element", "$a = []; array_push($a['k'], $v); echo $a['k'][0];", yes},
		{"in another element", "$a = ['j' => 'x']; array_push($a['k'], $v); echo $a['j'];", nil},
		{"in a property", "class C { public $l = []; function add($x) { array_push($this->l, $x); } } $c = new C; $c->add($v); echo $c->l[0];", yes},
		{"with fields", "$a = []; array_push($a, ['id' => 1, 'name' => $v]); foreach ($a as $r) echo $r['id'];", nil},
		{"a field of the request", "$a = []; array_push($a, ['id' => 1, 'name' => $v]); foreach ($a as $r) echo $r['name'];", yes},
		{"a function of the program", "namespace N; function array_push(&$a, $x) {} $a = ['x']; array_push($a, $v); echo $a[0];", nil},
	} {
		t.Run(tt.name, func(t *testing.T) { program(t, tt.want, "@a.php\n<?php\n$v = $_GET['v'];\n"+tt.code+"\n") })
	}
}
