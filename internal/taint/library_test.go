/*
 * @file library_test.go
 * @brief Tests of the cases of enums and of the objects that a container of services gives.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestCasesOfEnums(t *testing.T) {
	const suit = "enum Suit: string { case A = 'a'; function show($v) { echo $v; } } class Other { function show($v) {} static function from($v) { return $v; } } "
	yes := []string{"a.php:3 " + xss}
	for _, tt := range []struct {
		name, code string
		want       []string
	}{
		{"a case", "echo Suit::from($v)->value;", nil},
		{"or none", "echo Suit::tryFrom($v)?->value;", nil},
		{"not an enum", "echo Other::from($v);", yes},
		{"not known", "echo Unknown::from($v);", yes},
	} {
		t.Run(tt.name, func(t *testing.T) { program(t, tt.want, "@a.php\n<?php\n"+suit+" $v = $_GET['v'];\n "+tt.code+"\n") })
	}
	t.Run("its methods are known", func(t *testing.T) {
		program(t, []string{"a.php:2 " + xss}, "@a.php\n<?php\n"+suit+"\nSuit::from('a')->show($_GET['v']);\n")
	})
}

// TestServices calls a method that two classes have, on what a container
// gives: only one of them prints.
func TestServices(t *testing.T) {
	const classes = "<?php\nnamespace App;\nclass Page { function show($v) { echo $v; } }\nclass Log { function show($v) { return 1; } }\n"
	yes := []string{"lib.php:3 " + xss}
	for _, tt := range []struct {
		name, code string
		want       []string
	}{
		{"a function", "app(\\App\\Log::class)->show($_GET['v']);", nil},
		{"the class that prints", "app(\\App\\Page::class)->show($_GET['v']);", yes},
		{"a method", "$c->get(\\App\\Log::class)->show($_GET['v']);", nil},
		{"a name in a text", "resolve('App\\Log')->show($_GET['v']);", nil},
		{"the name of a service", "$c->get('log')->show($_GET['v']);", yes},
	} {
		t.Run(tt.name, func(t *testing.T) { program(t, tt.want, "@lib.php\n"+classes, "@a.php\n<?php\n"+tt.code+"\n") })
	}
}
