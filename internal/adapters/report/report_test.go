/*
 * @file report_test.go
 * @brief Tests of the reporters: SARIF structure, empty results, path to URI conversion, text layout and control
 * character handling.
 * @author Santiago Caicedo
 */

package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/santyxswc/sink-php/internal/app"
	"github.com/santyxswc/sink-php/internal/domain"
)

func sampleResult() app.Result {
	return app.Result{
		Rules: []domain.Rule{{
			ID: "php/reflected-xss", Name: "Reflected cross-site scripting",
			ShortDescription: "short", FullDescription: "full", Help: "help",
			CWE: 79, SecuritySeverity: "6.1", Precision: "high", Level: domain.LevelError,
		}},
		Findings: []domain.Finding{{
			RuleID:  "php/reflected-xss",
			Message: "Value read from $_GET is written to the HTML response without escaping.",
			Location: domain.Location{
				Path:  "src/my page.php",
				Start: domain.Position{Line: 3, Column: 6},
				End:   domain.Position{Line: 3, Column: 16},
			},
			Snippet: "echo $_GET['q'];",
			Related: []domain.Location{{Path: "src/my page.php", Start: domain.Position{Line: 9, Column: 1}, End: domain.Position{Line: 9, Column: 5}}},
		}},
		Stats: app.Stats{Files: 1},
	}
}

func TestSARIFStructure(t *testing.T) {
	var buf bytes.Buffer
	if err := (SARIF{ToolVersion: "1.2.3"}).Report(&buf, sampleResult()); err != nil {
		t.Fatal(err)
	}

	var log map[string]any
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	checks := map[string]any{
		"version":                                                               "2.1.0",
		"runs.0.columnKind":                                                     "unicodeCodePoints",
		"runs.0.tool.driver.name":                                               "sink-php",
		"runs.0.tool.driver.version":                                            "1.2.3",
		"runs.0.tool.driver.rules.0.id":                                         "php/reflected-xss",
		"runs.0.tool.driver.rules.0.properties.tags.1":                          "external/cwe/cwe-79",
		"runs.0.tool.driver.rules.0.properties.precision":                       "high",
		"runs.0.tool.driver.rules.0.properties.security-severity":               "6.1",
		"runs.0.tool.driver.rules.0.defaultConfiguration.level":                 "error",
		"runs.0.results.0.ruleId":                                               "php/reflected-xss",
		"runs.0.results.0.ruleIndex":                                            float64(0),
		"runs.0.results.0.level":                                                "error",
		"runs.0.results.0.locations.0.physicalLocation.artifactLocation.uri":    "src/my%20page.php",
		"runs.0.results.0.locations.0.physicalLocation.region.startLine":        float64(3),
		"runs.0.results.0.locations.0.physicalLocation.region.startColumn":      float64(6),
		"runs.0.results.0.locations.0.physicalLocation.region.endColumn":        float64(16),
		"runs.0.results.0.relatedLocations.0.physicalLocation.region.startLine": float64(9),
	}
	for path, want := range checks {
		if got := lookup(t, log, path); got != want {
			t.Errorf("%s = %v, want %v", path, got, want)
		}
	}
}

func TestSARIFEmptyResultHasArrays(t *testing.T) {
	var buf bytes.Buffer
	if err := (SARIF{}).Report(&buf, app.Result{}); err != nil {
		t.Fatal(err)
	}
	// Code Scanning needs "results": [] to close alerts; null would be wrong.
	if !strings.Contains(buf.String(), `"results": []`) || !strings.Contains(buf.String(), `"rules": []`) {
		t.Errorf("empty result must still contain empty arrays:\n%s", buf.String())
	}
}

func TestSARIFSaysWhatTheScanLeftOut(t *testing.T) {
	result := sampleResult()
	result.Stats.Skipped = []app.Skipped{
		{Path: "src/big file.php", Reason: "larger than the limit"},
		{Path: "vendor", Reason: "directory left out of the scan", Excluded: true},
	}
	result.Stats.Taint.NotSolved = 2
	result.Stats.Taint.NotSettled = 1
	var buf bytes.Buffer
	if err := (SARIF{}).Report(&buf, result); err != nil {
		t.Fatal(err)
	}
	var log map[string]any
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	notes := "runs.0.invocations.0.toolExecutionNotifications."
	checks := map[string]any{
		"runs.0.invocations.0.executionSuccessful":                    true,
		notes + "0.descriptor.id":                                     "path-skipped",
		notes + "0.level":                                             "warning",
		notes + "0.message.text":                                      "src/big file.php: larger than the limit",
		notes + "0.locations.0.physicalLocation.artifactLocation.uri": "src/big%20file.php",
		notes + "1.descriptor.id":                                     "path-excluded",
		notes + "1.level":                                             "note",
		notes + "2.descriptor.id":                                     "analysis-cut-short",
		notes + "2.message.text":                                      "the analysis of 3 functions was cut short; their findings may be incomplete",
	}
	for path, want := range checks {
		if got := lookup(t, log, path); got != want {
			t.Errorf("%s = %v, want %v", path, got, want)
		}
	}

	t.Run("a clean scan has an invocation and no notification", func(t *testing.T) {
		var buf bytes.Buffer
		if err := (SARIF{}).Report(&buf, sampleResult()); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), `"executionSuccessful": true`) || strings.Contains(buf.String(), "toolExecutionNotifications") {
			t.Errorf("unexpected invocation:\n%s", buf.String())
		}
	})

	t.Run("the notifications are bounded", func(t *testing.T) {
		result := sampleResult()
		for i := 0; i < maxNotifications+25; i++ {
			result.Stats.Skipped = append(result.Stats.Skipped, app.Skipped{Path: "a.php", Reason: "unreadable"})
		}
		got := notifications(result.Stats)
		if len(got) != maxNotifications+1 {
			t.Fatalf("got %d notifications, want %d", len(got), maxNotifications+1)
		}
		if last := got[len(got)-1]; last.Descriptor.ID != noteTruncated || last.Message.Text != "25 more paths were skipped or analyzed only in part" {
			t.Errorf("last notification: %+v", last)
		}
	})
}

func TestSARIFUnknownRule(t *testing.T) {
	r := sampleResult()
	r.Rules = nil
	if err := (SARIF{}).Report(&bytes.Buffer{}, r); err == nil {
		t.Fatal("expected an error for a finding without its rule")
	}
}

func TestPathToURI(t *testing.T) {
	tests := map[string]string{
		"a/b.php":         "a/b.php",
		"./a/b.php":       "a/b.php",
		"a b/c#d.php":     "a%20b/c%23d.php",
		"/abs/path.php":   "file:///abs/path.php",
		"dir/ñ.php":       "dir/%C3%B1.php",
		"../up/index.php": "../up/index.php",
	}
	for in, want := range tests {
		if got := pathToURI(in); got != want {
			t.Errorf("pathToURI(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTextReport(t *testing.T) {
	var buf bytes.Buffer
	if err := (Text{}).Report(&buf, sampleResult()); err != nil {
		t.Fatal(err)
	}
	want := "src/my page.php:3:6: Value read from $_GET is written to the HTML response without escaping. [php/reflected-xss]\n" +
		"    echo $_GET['q'];\n" +
		"      also used at src/my page.php:9\n" +
		"\n" +
		"1 finding in 1 file\n"
	if buf.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", buf.String(), want)
	}
}

func TestTextReportNeutralizesControlCharacters(t *testing.T) {
	r := sampleResult()
	r.Findings[0].Location.Path = "evil\x1b[2J.php"
	r.Findings[0].Snippet = "echo $_GET['q']; // \x1b]0;title\x07 \u202e"
	var buf bytes.Buffer
	if err := (Text{}).Report(&buf, r); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"\x1b", "\x07", "\u202e"} {
		if strings.Contains(buf.String(), bad) {
			t.Errorf("output contains raw control character %q", bad)
		}
	}
}

func TestWriteStats(t *testing.T) {
	var buf bytes.Buffer
	err := WriteStats(&buf, app.Stats{Files: 2, Lines: 10, Skipped: []app.Skipped{{Path: "a.php", Reason: "too big"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"files analyzed:           2", "skipped:                  1", "  a.php: too big"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("stats output lacks %q:\n%s", want, buf.String())
		}
	}
}

// lookup follows a dotted path through decoded JSON.
func lookup(t *testing.T, v any, path string) any {
	t.Helper()
	for _, key := range strings.Split(path, ".") {
		switch node := v.(type) {
		case map[string]any:
			v = node[key]
		case []any:
			i := int(key[0] - '0')
			if len(key) != 1 || i >= len(node) {
				t.Fatalf("%s: bad index %q", path, key)
			}
			v = node[i]
		default:
			t.Fatalf("%s: cannot descend into %T at %q", path, v, key)
		}
	}
	return v
}
