/*
 * @file number_test.go
 * @brief Tests of the constants of classes that stand for a number and choose what a function does.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestNumbersOfClasses(t *testing.T) {
	const input = "class Input {\n  const TEXT = 0; const INT = 1; const HEX = 0x1; const SUM = 1 + 1;\n" +
		"  function get($n, $type = Input::TEXT) { switch ($type) { case Input::INT: return (int) $_GET[$n]; default: return $_GET[$n]; } }\n" +
		"  function own($n, $type = self::TEXT) { if ($type === self::INT) { return (int) $_GET[$n]; } return $_GET[$n]; }\n" +
		"  function open($n, $type) { if ($type === static::INT) { return (int) $_GET[$n]; } return $_GET[$n]; }\n}\n$m = new Input();\n"
	yes := []string{at(9, xss)}
	run(t, []testCase{
		{"a number", input + `echo $m->get('a', Input::INT);`, nil},
		{"written as a number", input + `echo $m->get('a', 1);`, nil},
		{"in another base", input + `echo $m->get('a', Input::HEX);`, nil},
		{"in another case", input + `echo $m->get('a', INPUT::INT);`, nil},
		{"with self", input + `echo $m->own('a', Input::INT);`, nil},
		{"the default", input + `echo $m->get('a');`, yes},
		{"another number", input + `echo $m->own('a', Input::TEXT);`, yes},
		{"computed", input + `echo $m->get('a', Input::SUM);`, yes},
		{"of an unknown class", input + `echo $m->get('a', Other::INT);`, yes},
		{"inherited", input + "class Sub extends Input {}\necho $m->get('a', Sub::INT);", nil},
		{"given another value below", input + "class Sub extends Input { const INT = 1 + 1; }\necho $m->get('a', Sub::INT);", []string{at(10, xss)}},
		{"static, with another value below", input + "class Sub extends Input { const INT = 5; }\necho $m->open('a', 1);", []string{at(10, xss)}},
		{"from an interface", "interface Kinds { const INT = 1; }\nclass In implements Kinds {\n  function get($n, $t) { if ($t == self::INT) { return (int) $_GET[$n]; } return $_GET[$n]; }\n}\n$m = new In();\necho $m->get('a', Kinds::INT);\necho $m->get('a', 2);", []string{at(8, xss)}},
	})
}
