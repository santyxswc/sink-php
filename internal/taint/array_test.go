/*
 * @file array_test.go
 * @brief Functions of PHP that give back an array with the elements of the ones they get.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

// TestKeptFields covers the fields that stay apart through such a function.
func TestKeptFields(t *testing.T) {
	const page = "$p = ['a' => $_GET['a'], 'b' => 'x'];\n"
	run(t, []testCase{
		{"merge, the clean one", page + "$q = array_merge($p, ['c' => 'y']);\necho $q['b'], $q['c'];", nil},
		{"merge, the other one", page + "$q = array_merge($p, ['c' => 'y']);\necho $q['a'];", []string{at(4, xss)}},
		{"merge, from the second", page + "$q = array_merge(['c' => 'y'], $p);\necho $q['c'];\necho $q['a'];", []string{at(5, xss)}},
		{"merge into itself", page + "$p = array_merge($p, ['c' => $_GET['c']]);\necho $p['b'];\necho $p['c'];", []string{at(5, xss)}},
		{"merge with the request", page + "$q = array_merge($p, $_POST);\necho $q['b'];", []string{at(4, xss)}},
		{"merge numbers again", "$q = array_merge(['x'], [$_GET['a']]);\necho $q[1];", []string{at(3, xss)}},
		{"replace keeps the numbers", "$q = array_replace(['x', 'y'], [1 => $_GET['a']]);\necho $q[0];\necho $q[1];", []string{at(4, xss)}},
		{"filter without a check", page + "$q = array_filter($p);\necho $q['b'];\necho $q['a'];", []string{at(5, xss)}},
		{"the difference is part of the first", page + "$q = array_diff_key(['c' => 'y'], $p);\necho $q['c'];", nil},
		{"all the elements", page + "$q = array_unique($p);\necho implode(',', $q);", []string{at(4, xss)}},
		{"unpacked", page + "$q = array_merge(...[$p]);\necho $q['a'];", []string{at(4, xss)}},
		{"in a function, not apart", page + "function add($p) { return array_merge($p, ['c' => 1]); }\n$q = add($p);\necho $q['b'];\necho $q['a'];", []string{at(5, xss), at(6, xss)}},
		{"a function of the program with the name", "namespace A;\nfunction array_merge($a, $b) { return ['b' => $a['a']]; }\n" + page + "$q = array_merge($p, []);\necho $q['b'];", []string{at(6, xss)}},
	})
}
