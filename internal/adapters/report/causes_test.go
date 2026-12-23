/*
 * @file causes_test.go
 * @brief Tests of the report by causes.
 * @author Santiago Caicedo
 */

package report

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/santyxswc/sink-php/internal/app"
	"github.com/santyxswc/sink-php/internal/domain"
)

// flow returns a finding of a rule whose data enters at a line of in.php and
// goes through one step in the middle.
func flow(rule string, enters int, middle string, sink int) domain.Finding {
	at := func(path string, line int) domain.Location {
		return domain.Location{Path: path, Start: domain.Position{Line: line, Column: 1}}
	}
	return domain.Finding{RuleID: rule, Location: at("out.php", sink), Trace: []domain.TraceStep{
		{Location: at("in.php", enters), Message: "user input enters"},
		{Location: at("mid.php", 5), Message: middle},
		{Location: at("out.php", sink), Message: "reaches `echo`"},
	}}
}

func TestCausesReport(t *testing.T) {
	r := app.Result{Stats: app.Stats{Files: 3}, Findings: []domain.Finding{
		flow("xss", 1, "a", 10), flow("xss", 2, "a", 11), flow("sql", 1, "a", 12),
		flow("xss", 3, "b", 20), flow("xss", 4, "b", 21), flow("xss", 5, "b", 22), flow("xss", 6, "b", 23),
		flow("xss", 7, "evil\x1b[2J", 30),
	}}
	var buf bytes.Buffer
	if err := (Causes{}).Report(&buf, r); err != nil {
		t.Fatal(err)
	}
	want := `4 findings go through mid.php:5  b
      from 4 places
      to xss (4)
      first at out.php:20
3 findings go through mid.php:5  a
      from in.php:1  user input enters (2)
      from in.php:2  user input enters (1)
      to xss (2), sql (1)
      first at out.php:10
1 finding with no step in common with another

8 findings in 3 files
`
	if buf.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", buf.String(), want)
	}
}

// TestCausesReportIsShort checks the bound on what is listed, that nothing is
// left out of the counts, and that the text of the project cannot drive the
// terminal.
func TestCausesReportIsShort(t *testing.T) {
	var r app.Result
	for i := range maxCauses + 2 {
		step := fmt.Sprintf("step %d \x1b[2J", i)
		r.Findings = append(r.Findings, flow("xss", 100+i, step, 200+i), flow("xss", 300+i, step, 400+i))
	}
	var buf bytes.Buffer
	if err := (Causes{}).Report(&buf, r); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(buf.String(), "first at"); got != maxCauses {
		t.Errorf("%d causes are listed, want %d", got, maxCauses)
	}
	if !strings.Contains(buf.String(), "4 findings go through 2 other steps\n") {
		t.Errorf("the causes left out are not counted:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), "\x1b") {
		t.Error("the output contains a raw control character")
	}
}
