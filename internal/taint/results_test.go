/*
 * @file results_test.go
 * @brief Tests of the functions of PHP whose result holds nothing of what they are given (rules/php/results.yaml).
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestHarmlessResults(t *testing.T) {
	yes := []string{"a.php:3 " + xss}
	for _, tt := range []struct {
		name, code string
		want       []string
	}{
		{"the name of a type", "echo gettype($v);", nil},
		{"yes or no", "echo is_callable($v);", nil},
		{"a number", "echo substr_count($v, 'a');", nil},
		{"how many elements", "$a = []; echo array_push($a, $v);", nil},
		{"but the array has the value", "$a = []; array_push($a, $v); echo $a[0];", yes},
		{"sorted, it is the same array", "sort($_GET['a']); echo $_GET['a'][0];", yes},
		{"the time of a date", "echo date('Y-m-d', $v);", nil},
		{"the format of a date", "echo date($v, 0);", yes},
		{"the prefix of an identifier", "echo uniqid($v);", yes},
		{"another base", "echo base_convert($v, 10, 16);", nil},
		{"the hash of a file", "echo hash_file('sha256', 'a.txt', $v);", nil},
		{"a query string", "echo '<a href=\"?' . http_build_query(['q' => $v, $v => 1], '', '&amp;') . '\">';", nil},
		{"a query string, in a query", "mysqli_query($c, 'SELECT ' . http_build_query([$v]));", []string{"a.php:3 " + sqli}},
		{"the name of a table for PostgreSQL", "pg_query($c, 'SELECT * FROM ' . pg_escape_identifier($c, $v));", nil},
		{"a function of the program with the name", "function mb_ord($x) { return $x; } echo mb_ord($v);", yes},
	} {
		t.Run(tt.name, func(t *testing.T) { program(t, tt.want, "@a.php\n<?php\n$v = $_GET['v'];\n"+tt.code+"\n") })
	}
}
