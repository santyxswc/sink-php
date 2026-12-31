/*
 * @file candidates.go
 * @brief Writes as JSON the functions of the program that the data of the findings came out of, for a tool that tests them.
 * @author Santiago Caicedo
 */

package report

import (
	"encoding/json"
	"io"

	"github.com/santyxswc/sink-php/internal/app"
)

// Candidates writes the candidates of a scan as JSON: each function of the
// program that the data of some finding came out of, where it is declared,
// and those findings. The scan must have been asked to note the functions
// (app.Scanner.Through), or the list is empty.
type Candidates struct{}

var _ app.Reporter = Candidates{}

// candidatesVersion is the version of the format. It changes when a reader
// of an earlier version would misread the report.
const candidatesVersion = 1

// The types below are the JSON of the report.
type (
	candidatesJSON struct {
		Version    int             `json:"version"`
		Findings   int             `json:"findings"` // of the whole scan
		Candidates []candidateJSON `json:"candidates"`
	}
	candidateJSON struct {
		Function string        `json:"function"`
		Declared declaredJSON  `json:"declared"`
		Findings []findingJSON `json:"findings"`
	}
	declaredJSON struct {
		Path      string `json:"path"`
		StartLine int    `json:"startLine"`
		EndLine   int    `json:"endLine"`
	}
	findingJSON struct {
		RuleID      string `json:"ruleId"`
		Path        string `json:"path"`
		Line        int    `json:"line"`
		Column      int    `json:"column"`
		Snippet     string `json:"snippet"`
		Fingerprint string `json:"fingerprint"`
		Params      []int  `json:"params"` // the parameters the data went in by; -1 is the object
	}
)

// Report writes the candidates of the result.
func (Candidates) Report(w io.Writer, r app.Result) error {
	out := candidatesJSON{Version: candidatesVersion, Findings: len(r.Findings), Candidates: []candidateJSON{}}
	for _, c := range app.Candidates(r.Findings) {
		entry := candidateJSON{
			Function: c.Function,
			Declared: declaredJSON{Path: c.Declared.Path, StartLine: c.Declared.StartLine, EndLine: c.Declared.EndLine},
		}
		for _, use := range c.Uses {
			f := use.Finding
			entry.Findings = append(entry.Findings, findingJSON{
				RuleID:      f.RuleID,
				Path:        f.Location.Path,
				Line:        f.Location.Start.Line,
				Column:      f.Location.Start.Column,
				Snippet:     f.Snippet,
				Fingerprint: f.Fingerprint,
				Params:      use.Params,
			})
		}
		out.Candidates = append(out.Candidates, entry)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
