/*
 * @file marks_test.go
 * @brief Keys and names with the control characters that the analysis uses inside the names of fields.
 * @author Santiago Caicedo
 */

package taint_test

import (
	"context"
	"testing"

	"github.com/santyxswc/sink-php/internal/ir"
	"github.com/santyxswc/sink-php/internal/taint"
)

// TestKeysWithControlCharacters covers the keys of an object that was turned
// into an array: (array) $o puts a private property under "\0Class\0name".
func TestKeysWithControlCharacters(t *testing.T) {
	yes := []string{at(3, xss)}
	run(t, []testCase{
		{"written and read", "$a[\"\\0*\\0x\"] = $_GET['q'];\necho $a[\"\\0*\\0x\"];", yes},
		{"another one", "$a[\"\\0*\\0x\"] = $_GET['q'];\necho $a[\"\\0*\\0y\"];", nil},
		{"with an element inside", "$a[\"\\0*\\0x\"]['b'] = $_GET['q'];\necho $a[\"\\0*\\0x\"]['b'];", yes},
		{"in a literal", "$a = [\"\\0*\\0x\" => $_GET['q']];\necho $a[\"\\0*\\0x\"];", yes},
		{"in the session", "$_SESSION[\"\\0x\"]['b'] = $_GET['q'];\necho $_SESSION[\"\\0x\"]['b'];", yes},
		{"the start of a key", "$_SESSION[\"\\0x\" . $i] = $_GET['q'];\necho $_SESSION[\"\\0x1\"];", yes},
		{"a mark alone", "$a[\"\\x01\"] = $_GET['q'];\necho $a[\"\\x01\"]; echo $a[\"\\x02\"];", yes},
		{"a computed property", "$o->{\"a\\0b\"} = $_GET['q'];\necho $o->{\"a\\0b\"};", yes},
		{"a variable", "${\"a\\0b\"} = $_GET['q'];\necho ${\"a\\0b\"};", yes},
		{"a property of this", "class A { function s($v) { $this->{\"\\0p\"} = $v; } function g() { echo $this->{\"\\0p\"}; } }\n$a = new A(); $a->s($_GET['q']); $a->g();", []string{at(2, xss)}},
	})
}

// TestFaultIsReported checks that a fault in the analysis of one function is
// told and does not end the scan.
func TestFaultIsReported(t *testing.T) {
	broken := &ir.Function{Name: "broken", Kind: ir.FuncNamed, Blocks: []*ir.Block{{Instrs: []ir.Instr{{Op: ir.OpIter, Name: "value", Dst: &ir.Place{Root: ir.RootVar, Name: "x"}}}, Term: ir.Terminator{Kind: ir.TermReturn}}}}
	broken.Finish()
	file := &ir.File{Path: "a.php", Functions: []*ir.Function{broken}}
	_, stats := taint.Analyze(context.Background(), &taint.Model{}, []*ir.File{file}, 1)
	if stats.NotSolved != 1 {
		t.Errorf("NotSolved = %d, want 1", stats.NotSolved)
	}
}
