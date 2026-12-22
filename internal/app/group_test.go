/*
 * @file group_test.go
 * @brief Which findings are the same flaw and which are not.
 * @author Santiago Caicedo
 */

package app

import (
	"testing"

	"github.com/santyxswc/sink-php/internal/domain"
)

// TestGroup checks what is listed under one finding.
func TestGroup(t *testing.T) {
	at := func(path string, line int) domain.Location {
		return domain.Location{Path: path, Start: domain.Position{Line: line, Column: 1}}
	}
	flow := func(rule string, sink domain.Location, steps ...domain.TraceStep) domain.Finding {
		return domain.Finding{RuleID: rule, Location: sink, Trace: append(steps, domain.TraceStep{Location: sink})}
	}
	enter := func(what string) domain.TraceStep {
		return domain.TraceStep{Location: at("page.php", 1), Message: what}
	}
	call := func(path string, line int) domain.TraceStep {
		return domain.TraceStep{Location: at(path, line), Call: true}
	}
	run := domain.TraceStep{Location: at("page.php", 5), Message: "assigned"}
	for _, tt := range []struct {
		name     string
		findings []domain.Finding
		want     []int // how many places each finding lists besides its own
	}{
		{"one call, two uses in a file", []domain.Finding{
			flow("sql", at("db.php", 10), enter("a"), call("page.php", 3)),
			flow("sql", at("db.php", 20), enter("a"), call("page.php", 3), call("db.php", 12)),
		}, []int{1}},
		{"two calls", []domain.Finding{
			flow("sql", at("db.php", 10), enter("a"), call("page.php", 3)),
			flow("sql", at("db.php", 20), enter("a"), call("page.php", 4)),
		}, []int{0, 0}},
		{"two sources on a line", []domain.Finding{
			flow("sql", at("db.php", 10), enter("a"), call("page.php", 3)),
			flow("sql", at("db.php", 20), enter("b"), call("page.php", 3)),
		}, []int{0, 0}},
		{"two rules", []domain.Finding{
			flow("sql", at("db.php", 10), enter("a"), call("page.php", 3)),
			flow("xss", at("db.php", 20), enter("a"), call("page.php", 3)),
		}, []int{0, 0}},
		{"one call that spreads over the program", []domain.Finding{
			flow("sql", at("one.php", 10), enter("a"), call("page.php", 3), call("app.php", 7)),
			flow("sql", at("two.php", 20), enter("a"), call("page.php", 3), call("app.php", 8)),
		}, []int{0, 0}},
		{"uses in the file of the source", []domain.Finding{
			flow("xss", at("page.php", 10), enter("a")),
			flow("xss", at("page.php", 20), enter("a")),
		}, []int{0, 0}},
		{"reached without a call", []domain.Finding{
			flow("xss", at("view.php", 10), enter("a"), run),
			flow("xss", at("view.php", 20), enter("a"), run),
		}, []int{0, 0}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := group(tt.findings)
			if len(got) != len(tt.want) {
				t.Fatalf("got %d findings, want %d", len(got), len(tt.want))
			}
			for i, f := range got {
				if len(f.Related) != tt.want[i] {
					t.Errorf("finding %d lists %d places, want %d", i, len(f.Related), tt.want[i])
				}
			}
		})
	}
}
