/*
 * @file candidates_test.go
 * @brief Tests of the JSON report of candidates.
 * @author Santiago Caicedo
 */

package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/santyxswc/sink-php/internal/app"
	"github.com/santyxswc/sink-php/internal/domain"
)

func TestCandidatesReport(t *testing.T) {
	clean := domain.Through{Name: "clean_input", Path: "lib.php", StartLine: 2, EndLine: 6}
	result := app.Result{Findings: []domain.Finding{
		{
			RuleID:      "php/reflected-xss",
			Location:    domain.Location{Path: "page.php", Start: domain.Position{Line: 5, Column: 33}},
			Snippet:     "<input value='<?php echo $name; ?>'>",
			Fingerprint: "abc",
			Through:     []domain.Through{clean},
		},
		{RuleID: "php/sql-injection", Location: domain.Location{Path: "page.php", Start: domain.Position{Line: 9, Column: 1}}},
	}}

	var buf bytes.Buffer
	if err := (Candidates{}).Report(&buf, result); err != nil {
		t.Fatal(err)
	}
	var got candidatesJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("the report is not JSON: %v\n%s", err, buf.String())
	}
	if got.Version != 1 || got.Findings != 2 || len(got.Candidates) != 1 {
		t.Fatalf("got version %d, %d findings and %d candidates, want 1, 2 and 1", got.Version, got.Findings, len(got.Candidates))
	}
	c := got.Candidates[0]
	if c.Function != "clean_input" || c.Declared != (declaredJSON{Path: "lib.php", StartLine: 2, EndLine: 6}) {
		t.Errorf("the candidate is %s declared at %+v", c.Function, c.Declared)
	}
	if len(c.Findings) != 1 {
		t.Fatalf("the candidate has %d findings, want 1", len(c.Findings))
	}
	f := c.Findings[0]
	if f.RuleID != "php/reflected-xss" || f.Path != "page.php" || f.Line != 5 || f.Column != 33 || f.Fingerprint != "abc" || f.Snippet != "<input value='<?php echo $name; ?>'>" {
		t.Errorf("the finding of the candidate is %+v", f)
	}
	if !slices.Equal(f.Params, []int{0}) {
		t.Errorf("the data went in by %v, want the parameter 0", f.Params)
	}
}

func TestCandidatesReportOfNothing(t *testing.T) {
	var buf bytes.Buffer
	if err := (Candidates{}).Report(&buf, app.Result{}); err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if string(got["candidates"]) != "[]" {
		t.Errorf("a scan without candidates writes %s, want an empty list", got["candidates"])
	}
}
