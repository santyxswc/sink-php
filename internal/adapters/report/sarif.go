/*
 * @file sarif.go
 * @brief SARIF 2.1.0 reporter for GitHub Code Scanning: rules with CWE tags, precision and security severity, and
 * results with regions.
 * @author Santiago Caicedo
 */

package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/santyxswc/sink-php/internal/app"
	"github.com/santyxswc/sink-php/internal/domain"
)

const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	toolName     = "sink-php"
	toolURI      = "https://github.com/santyxswc/sink-php"
)

// SARIF writes findings as a SARIF 2.1.0 log, the format GitHub Code
// Scanning ingests.
type SARIF struct {
	ToolVersion string
}

var _ app.Reporter = SARIF{}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	ColumnKind  string            `json:"columnKind"`
	Results     []sarifResult     `json:"results"`
}

// sarifInvocation describes the run of the tool. Its notifications say
// what the scan left out, so that a report with no results is not read as
// "nothing found" when part of the input was never analyzed.
type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Descriptor sarifDescriptor             `json:"descriptor"`
	Level      string                      `json:"level"`
	Message    sarifText                   `json:"message"`
	Locations  []sarifNotificationLocation `json:"locations,omitempty"`
}

type sarifDescriptor struct {
	ID string `json:"id"`
}

type sarifNotificationLocation struct {
	PhysicalLocation struct {
		ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	} `json:"physicalLocation"`
}

// Identifiers of the notifications of a run.
const (
	notePathSkipped  = "path-skipped"  // a file that was meant to be analyzed and was not, or only in part
	notePathExcluded = "path-excluded" // a directory left out on purpose
	noteCutShort     = "analysis-cut-short"
	noteTruncated    = "notifications-truncated"
)

// maxNotifications bounds the notifications of one report. A tree with a
// hundred thousand unreadable files must not make a report of that size.
const maxNotifications = 1000

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string              `json:"id"`
	Name                 string              `json:"name"`
	ShortDescription     sarifText           `json:"shortDescription"`
	FullDescription      sarifText           `json:"fullDescription"`
	Help                 sarifHelp           `json:"help"`
	DefaultConfiguration sarifConfiguration  `json:"defaultConfiguration"`
	Properties           sarifRuleProperties `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifHelp struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type sarifConfiguration struct {
	Level string `json:"level"`
}

type sarifRuleProperties struct {
	Tags             []string `json:"tags"`
	Precision        string   `json:"precision,omitempty"`
	SecuritySeverity string   `json:"security-severity,omitempty"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex int             `json:"ruleIndex"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
	CodeFlows []sarifCodeFlow `json:"codeFlows,omitempty"`

	// RelatedLocations are the other places that use the same data.
	RelatedLocations []sarifLocation `json:"relatedLocations,omitempty"`

	// PartialFingerprints lets Code Scanning, and a later scan with
	// --baseline, recognize the result after the code around it moved.
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

// fingerprintKey names the fingerprint of a flow. The suffix is the version
// of the way it is computed.
const fingerprintKey = "sinkPhpFlow/v1"

// maxBaselineBytes bounds the report read as a baseline.
const maxBaselineBytes = 256 << 20

// ReadBaseline returns the fingerprints of the results of a SARIF report
// written by an earlier scan.
func ReadBaseline(r io.Reader) (map[string]bool, error) {
	var log struct {
		Runs []struct {
			Results []struct {
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	limited := &io.LimitedReader{R: r, N: maxBaselineBytes + 1}
	if err := json.NewDecoder(limited).Decode(&log); err != nil {
		if limited.N <= 0 {
			return nil, fmt.Errorf("baseline is larger than %d bytes", maxBaselineBytes)
		}
		return nil, fmt.Errorf("baseline is not a SARIF report: %w", err)
	}
	if log.Runs == nil {
		return nil, fmt.Errorf("baseline is not a SARIF report: it has no runs")
	}
	known := map[string]bool{}
	for _, run := range log.Runs {
		for _, result := range run.Results {
			if fp := result.PartialFingerprints[fingerprintKey]; fp != "" {
				known[fp] = true
			}
		}
	}
	return known, nil
}

// sarifCodeFlow is the path of the data of one result. A flow has one
// thread: PHP requests do not share the data the analysis follows.
type sarifCodeFlow struct {
	ThreadFlows []sarifThreadFlow `json:"threadFlows"`
}

type sarifThreadFlow struct {
	Locations []sarifThreadFlowLocation `json:"locations"`
}

type sarifThreadFlowLocation struct {
	Location sarifLocation `json:"location"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
	Message          *sarifText            `json:"message,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
	EndLine     int `json:"endLine"`
	EndColumn   int `json:"endColumn"`
}

// Report writes the SARIF log. Output is deterministic for a given result.
func (s SARIF) Report(w io.Writer, r app.Result) error {
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name:           toolName,
			Version:        s.ToolVersion,
			InformationURI: toolURI,
			Rules:          make([]sarifRule, 0, len(r.Rules)),
		}},
		// Positions in the domain count code points; see domain.Position.
		ColumnKind: "unicodeCodePoints",
		Results:    make([]sarifResult, 0, len(r.Findings)),
	}

	ruleIndex := make(map[string]int, len(r.Rules))
	ruleLevel := make(map[string]domain.Level, len(r.Rules))
	for i, rule := range r.Rules {
		ruleIndex[rule.ID] = i
		ruleLevel[rule.ID] = rule.Level
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
			ID:                   rule.ID,
			Name:                 rule.Name,
			ShortDescription:     sarifText{Text: rule.ShortDescription},
			FullDescription:      sarifText{Text: rule.FullDescription},
			Help:                 sarifHelp{Text: rule.Help, Markdown: rule.Help},
			DefaultConfiguration: sarifConfiguration{Level: string(rule.Level)},
			Properties: sarifRuleProperties{
				Tags:             []string{"security", fmt.Sprintf("external/cwe/cwe-%d", rule.CWE)},
				Precision:        rule.Precision,
				SecuritySeverity: rule.SecuritySeverity,
			},
		})
	}

	for _, f := range r.Findings {
		index, ok := ruleIndex[f.RuleID]
		if !ok {
			return fmt.Errorf("finding refers to unknown rule %q", f.RuleID)
		}
		result := sarifResult{
			RuleID:    f.RuleID,
			RuleIndex: index,
			Level:     string(ruleLevel[f.RuleID]),
			Message:   sarifText{Text: f.Message},
			Locations: []sarifLocation{physicalLocation(f.Location)},
		}
		if f.Fingerprint != "" {
			result.PartialFingerprints = map[string]string{fingerprintKey: f.Fingerprint}
		}
		if len(f.Trace) > 0 {
			flow := sarifThreadFlow{Locations: make([]sarifThreadFlowLocation, 0, len(f.Trace))}
			for _, step := range f.Trace {
				loc := physicalLocation(step.Location)
				loc.Message = &sarifText{Text: step.Message}
				flow.Locations = append(flow.Locations, sarifThreadFlowLocation{Location: loc})
			}
			result.CodeFlows = []sarifCodeFlow{{ThreadFlows: []sarifThreadFlow{flow}}}
		}
		for _, at := range f.Related {
			loc := physicalLocation(at)
			loc.Message = &sarifText{Text: "the same data is used here"}
			result.RelatedLocations = append(result.RelatedLocations, loc)
		}
		run.Results = append(run.Results, result)
	}

	run.Invocations = []sarifInvocation{{ExecutionSuccessful: true, ToolExecutionNotifications: notifications(r.Stats)}}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{Schema: sarifSchema, Version: sarifVersion, Runs: []sarifRun{run}})
}

// notifications lists what the scan left out: the paths it skipped or read
// only in part, and the functions whose analysis was cut short.
func notifications(stats app.Stats) []sarifNotification {
	var out []sarifNotification
	for i, k := range stats.Skipped {
		if i == maxNotifications {
			out = append(out, sarifNotification{
				Descriptor: sarifDescriptor{ID: noteTruncated},
				Level:      "warning",
				Message:    sarifText{Text: fmt.Sprintf("%d more paths were skipped or analyzed only in part", len(stats.Skipped)-i)},
			})
			break
		}
		n := sarifNotification{
			Descriptor: sarifDescriptor{ID: notePathSkipped},
			Level:      "warning",
			Message:    sarifText{Text: k.Path + ": " + k.Reason},
			Locations:  make([]sarifNotificationLocation, 1),
		}
		if k.Excluded {
			n.Descriptor.ID, n.Level = notePathExcluded, "note"
		}
		n.Locations[0].PhysicalLocation.ArtifactLocation.URI = pathToURI(k.Path)
		out = append(out, n)
	}
	if cut := stats.Taint.NotSolved + stats.Taint.NotSettled; cut > 0 {
		out = append(out, sarifNotification{
			Descriptor: sarifDescriptor{ID: noteCutShort},
			Level:      "warning",
			Message:    sarifText{Text: fmt.Sprintf("the analysis of %d functions was cut short; their findings may be incomplete", cut)},
		})
	}
	return out
}

// physicalLocation turns a domain location into a SARIF one.
func physicalLocation(loc domain.Location) sarifLocation {
	return sarifLocation{PhysicalLocation: sarifPhysicalLocation{
		ArtifactLocation: sarifArtifactLocation{URI: pathToURI(loc.Path)},
		Region: sarifRegion{
			StartLine:   loc.Start.Line,
			StartColumn: loc.Start.Column,
			EndLine:     loc.End.Line,
			EndColumn:   loc.End.Column,
		},
	}}
}

// pathToURI turns a slash-separated path into a URI reference, escaping each
// segment. A relative path stays relative, which is what Code Scanning needs
// to match files in the repository.
func pathToURI(path string) string {
	path = strings.TrimPrefix(path, "./")
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	uri := strings.Join(segments, "/")
	if strings.HasPrefix(uri, "/") {
		return "file://" + uri
	}
	return uri
}
