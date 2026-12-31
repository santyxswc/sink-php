/*
 * @file candidates_test.go
 * @brief Tests of the grouping of findings by the functions their data came out of.
 * @author Santiago Caicedo
 */

package app

import (
	"slices"
	"testing"

	"github.com/santyxswc/sink-php/internal/domain"
)

// finding makes a finding at a line of page.php that names the functions.
func finding(line int, through ...domain.Through) domain.Finding {
	return domain.Finding{
		RuleID:   "php/reflected-xss",
		Location: domain.Location{Path: "page.php", Start: domain.Position{Line: line, Column: 1}},
		Through:  through,
	}
}

func TestCandidates(t *testing.T) {
	clean := domain.Through{Name: "clean_input", Path: "lib.php", StartLine: 2, EndLine: 6}
	second := clean
	second.Param = 1
	strip := domain.Through{Name: "strip", Path: "lib.php", StartLine: 8, EndLine: 10}
	alike := domain.Through{Name: "strip", Path: "other.php", StartLine: 3, EndLine: 5}

	got := Candidates([]domain.Finding{
		finding(5, strip, clean),
		finding(6),
		finding(7, second, clean, second),
		finding(8, alike),
	})

	want := []struct {
		name  string
		path  string
		lines []int
	}{
		{"clean_input", "lib.php", []int{5, 7}},
		{"strip", "lib.php", []int{5}},
		{"strip", "other.php", []int{8}},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d candidates, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		c := got[i]
		if c.Function != w.name || c.Declared.Path != w.path || len(c.Uses) != len(w.lines) {
			t.Errorf("candidate %d is %s in %s with %d findings, want %s in %s with %d", i, c.Function, c.Declared.Path, len(c.Uses), w.name, w.path, len(w.lines))
			continue
		}
		for j, line := range w.lines {
			if c.Uses[j].Finding.Location.Start.Line != line {
				t.Errorf("candidate %d, finding %d is at line %d, want %d", i, j, c.Uses[j].Finding.Location.Start.Line, line)
			}
		}
	}
	if params := got[0].Uses[1].Params; !slices.Equal(params, []int{0, 1}) {
		t.Errorf("the data of the second finding went in by %v, want the parameters 0 and 1", params)
	}
	if clean := got[0].Declared; clean.StartLine != 2 || clean.EndLine != 6 {
		t.Errorf("clean_input is declared at lines %d to %d, want 2 to 6", clean.StartLine, clean.EndLine)
	}
}

func TestCandidatesOfNothing(t *testing.T) {
	if got := Candidates([]domain.Finding{finding(1), finding(2)}); len(got) != 0 {
		t.Errorf("findings that name no function gave %+v", got)
	}
}
