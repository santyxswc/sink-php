/*
 * @file domain.go
 * @brief Vocabulary of the analyzer: rules, findings and source positions. Depends on nothing else in the module.
 * @author Santiago Caicedo
 */

// Package domain holds the vocabulary of the analyzer: rules and findings.
// It depends on nothing else in the module.
package domain

// Level is the default severity level of a rule, using the SARIF names.
type Level string

// Levels a rule can have by default.
const (
	LevelError   Level = "error"
	LevelWarning Level = "warning"
	LevelNote    Level = "note"
)

// Rule describes one kind of finding.
type Rule struct {
	ID               string // stable identifier, e.g. "php/reflected-xss"
	Kind             string // the taint kind this rule reports, e.g. "html"
	Name             string // short human name
	ShortDescription string
	FullDescription  string
	Help             string // remediation advice, Markdown
	CWE              int
	SecuritySeverity string // CVSS-like score as text, e.g. "6.1"
	Precision        string // "very-high", "high", "medium" or "low"
	Level            Level
}

// Position is a point in a source file. Line and Column start at 1 and
// Column counts Unicode code points, not bytes.
type Position struct {
	Line   int
	Column int
}

// Location is a region of a source file. End is exclusive: it is the
// position right after the last character of the region.
type Location struct {
	Path  string // slash-separated, as given on the command line
	Start Position
	End   Position
}

// TraceStep is one step of the path the data took from where it entered the
// program to where it became a problem.
type TraceStep struct {
	Location Location
	Message  string
	Call     bool // the data goes into a function here
}

// Through is a function of the program that the data of a finding came out
// of on its way to the sink, with the place where it is declared.
type Through struct {
	Name      string // "f" or "App\\Models\\User::save"
	Path      string
	StartLine int
	EndLine   int

	// Param is the parameter the data went in through, counted from 0, or
	// -1 when it was in the object the method was called on.
	Param int
}

// Finding is one reported problem.
type Finding struct {
	RuleID   string
	Message  string
	Location Location
	Snippet  string // the source line where the finding starts, trimmed

	// Fingerprint identifies the finding across scans of a changing
	// program. It is made of the rule, the two files and the text of the
	// lines where the data enters and where it is used, so it survives
	// edits elsewhere in those files. It is empty when the source could
	// not be read back.
	Fingerprint string

	// Trace is the path of the data, from the source to the sink. It is
	// empty for findings that are not about a flow.
	Trace []TraceStep

	// Through are the functions of the program that the data went through,
	// from the source to the sink, once for each parameter it went in by. It is filled only when
	// the scan asks for it.
	Through []Through

	// Related are the other places where the same flaw shows: the data goes
	// in through the same call and is used there too.
	Related []Location
}
