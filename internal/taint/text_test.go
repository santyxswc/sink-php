/*
 * @file text_test.go
 * @brief Tests of arrays that are turned into text, which PHP writes as "Array".
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestArraysAsText(t *testing.T) {
	yes := []string{"a.php:3 " + xss}
	const list = "class L implements ArrayAccess { private $l = []; function offsetSet($k, $v): void { $this->l[$k] = $v; } function offsetGet($k): mixed { return $this->l[$k]; } function __toString() { return implode($this->l); } } "
	const esc = "function esc($x) { if (is_array($x)) return array_map('trim', $x); return htmlspecialchars($x); } "
	for _, tt := range []struct {
		name, code string
		want       []string
	}{
		{"printed", "$a = [$v]; echo $a;", nil},
		{"in a text", "$a = [$v]; echo \"x $a\";", nil},
		{"joined to a text", "$a['k'] = $v; echo 'x' . $a;", nil},
		{"inside another", "$a['k']['j'] = $v; echo $a['k'];", nil},
		{"an element", "$a = [$v]; echo $a[0];", yes},
		{"an element of an element", "$a['k']['j'] = $v; echo $a['k']['j'];", yes},
		{"an element with some key", "$a['k'] = $v; echo $a[$_GET['k']];", yes},
		{"all of them", "$a = [$v]; echo implode($a);", yes},
		{"as JSON", "$a = [$v]; echo json_encode($a);", yes},
		{"text or an array", "$a = $_GET['c'] ? [$v] : $v; echo $a;", yes},
		{"a helper for text and arrays", esc + "echo esc($v);", nil},
		{"the elements it gives back", esc + "$a = esc([$v]); echo $a[0];", yes},
		{"an object that is both", list + "$a = new L; $a['k'] = $v; echo $a;", yes},
		{"an array where there is such a class", list + "function f($x) { $a = [$x]; echo $a; } f($v);", nil},
		{"the property of an object", "$o = new stdClass; $o->p = $v; echo $o->p;", yes},
	} {
		t.Run(tt.name, func(t *testing.T) { program(t, tt.want, "@a.php\n<?php\n$v = $_GET['v'];\n"+tt.code+"\n") })
	}
}
