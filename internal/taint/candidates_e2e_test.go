/*
 * @file candidates_e2e_test.go
 * @brief End-to-end test for the candidates output format.
 * @author Santiago Caicedo
 */

package taint_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/santyxswc/sink-php/internal/adapters/phpfrontend"
	"github.com/santyxswc/sink-php/internal/adapters/report"
	"github.com/santyxswc/sink-php/internal/adapters/rules"
	"github.com/santyxswc/sink-php/internal/app"
	"github.com/santyxswc/sink-php/internal/ir"
	"github.com/santyxswc/sink-php/internal/taint"
)

func TestCandidatesFormatE2E(t *testing.T) {
	// lib.php declares clean_input
	libSrc := `<?php
function clean_input($v) {
    $v = trim($v);
    return str_replace(array('<','>'), '', $v);
}
`
	// page.php uses clean_input on $_GET['name'] and $_POST['bio']
	pageSrc := `<?php
$name = clean_input($_GET['name']);
?>
<html><body><?php echo $name; ?></body></html>
<?php
echo clean_input($_POST['bio']);
`
	frontend, err := phpfrontend.New()
	if err != nil {
		t.Fatal(err)
	}
	worker, err := frontend.NewWorker()
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	model, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}

	var files []*ir.File
	for i, src := range []string{libSrc, pageSrc} {
		name := string(rune('a'+i)) + ".php"
		res, err := worker.Analyze(context.Background(), name, []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if res.ErrorNodes+res.MissingNodes != 0 {
			t.Fatalf("%s does not parse cleanly", name)
		}
		for _, fn := range res.IR.Functions {
			if err := fn.Verify(); err != nil {
				t.Fatal(err)
			}
		}
		files = append(files, res.IR)
	}

	findings, stats := taint.AnalyzeWith(context.Background(), model, files, 4, taint.Options{Through: true})
	if stats.NotSolved != 0 {
		t.Fatalf("the analysis did not converge: %+v", stats)
	}

	// Check that we have 2 findings (one for each echo)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}

	// Build the app.Result and generate candidates format
	result := app.Result{
		Findings: findings,
		Rules:    model.Rules,
	}

	var buf strings.Builder
	reporter := report.Candidates{}
	if err := reporter.Report(&buf, result); err != nil {
		t.Fatalf("report failed: %v", err)
	}
	t.Logf("Candidates output:\n%s", buf.String())

	// Parse the JSON output
	var candReport struct {
		Version    int `json:"version"`
		Findings   int `json:"findings"`
		Candidates []struct {
			Function string `json:"function"`
			Declared struct {
				Path      string `json:"path"`
				StartLine int    `json:"startLine"`
				EndLine   int    `json:"endLine"`
			} `json:"declared"`
			Findings []struct {
				RuleID      string `json:"ruleId"`
				Path        string `json:"path"`
				Line        int    `json:"line"`
				Column      int    `json:"column"`
				Snippet     string `json:"snippet"`
				Fingerprint string `json:"fingerprint"`
			} `json:"findings"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(buf.String()), &candReport); err != nil {
		t.Fatalf("failed to parse JSON: %v\nOutput: %s", err, buf.String())
	}

	// Check version and total findings
	if candReport.Version != 1 {
		t.Errorf("version = %d, want 1", candReport.Version)
	}
	if candReport.Findings != 2 {
		t.Errorf("findings = %d, want 2", candReport.Findings)
	}

	// Should have exactly one candidate: clean_input
	if len(candReport.Candidates) != 1 {
		t.Fatalf("expected 1 candidate, got %d: %+v", len(candReport.Candidates), candReport.Candidates)
	}

	cand := candReport.Candidates[0]
	if cand.Function != "clean_input" {
		t.Errorf("candidate function = %q, want %q", cand.Function, "clean_input")
	}
	if cand.Declared.Path != "a.php" {
		t.Errorf("candidate path = %q, want %q", cand.Declared.Path, "a.php")
	}
	// clean_input starts at line 2, ends at line 5 (closing brace)
	if cand.Declared.StartLine != 2 {
		t.Errorf("candidate startLine = %d, want 2", cand.Declared.StartLine)
	}
	if cand.Declared.EndLine != 5 {
		t.Errorf("candidate endLine = %d, want 5", cand.Declared.EndLine)
	}

	// Should have 2 findings for clean_input
	if len(cand.Findings) != 2 {
		t.Errorf("candidate findings = %d, want 2", len(cand.Findings))
	}

	// Check that both findings are for php/reflected-xss
	for _, f := range cand.Findings {
		if f.RuleID != "php/reflected-xss" {
			t.Errorf("finding ruleId = %q, want php/reflected-xss", f.RuleID)
		}
		if f.Path != "b.php" {
			t.Errorf("finding path = %q, want b.php", f.Path)
		}
	}

	// The first finding should be at line 4 (echo $name; inside HTML)
	// The second finding should be at line 6 (echo clean_input($_POST['bio']);)
	foundLine4 := false
	foundLine6 := false
	for _, f := range cand.Findings {
		if f.Line == 4 {
			foundLine4 = true
		}
		if f.Line == 6 {
			foundLine6 = true
		}
	}
	if !foundLine4 {
		t.Errorf("missing finding at line 4")
	}
	if !foundLine6 {
		t.Errorf("missing finding at line 6")
	}
}
