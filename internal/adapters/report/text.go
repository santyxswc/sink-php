/*
 * @file text.go
 * @brief Text reporter for terminals and the --stats summary. Neutralizes control characters that come from the
 * scanned project.
 * @author Santiago Caicedo
 */

// Package report writes scan results in the supported output formats.
package report

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/santyxswc/sink-php/internal/app"
)

// Text writes findings for a person reading a terminal.
type Text struct{}

var _ app.Reporter = Text{}

// Report writes one block per finding and a one-line summary.
func (Text) Report(w io.Writer, r app.Result) error {
	out := bufio.NewWriter(w)
	for _, f := range r.Findings {
		fmt.Fprintf(out, "%s:%d:%d: %s [%s]\n",
			printable(f.Location.Path), f.Location.Start.Line, f.Location.Start.Column,
			printable(f.Message), f.RuleID)
		if f.Snippet != "" {
			fmt.Fprintf(out, "    %s\n", printable(f.Snippet))
		}
		for i, step := range f.Trace {
			fmt.Fprintf(out, "      %d. %s:%d  %s\n", i+1, printable(step.Location.Path), step.Location.Start.Line,
				printable(step.Message))
		}
		for _, loc := range f.Related {
			fmt.Fprintf(out, "      also used at %s:%d\n", printable(loc.Path), loc.Start.Line)
		}
	}
	if len(r.Findings) > 0 {
		fmt.Fprintln(out)
	}
	fmt.Fprintf(out, "%s in %s\n", plural(len(r.Findings), "finding"), plural(r.Stats.Files, "file"))
	return out.Flush()
}

// WriteStats writes parse statistics and the list of skipped entries.
func WriteStats(w io.Writer, s app.Stats) error {
	out := bufio.NewWriter(w)
	fmt.Fprintf(out, "files analyzed:           %d\n", s.Files)
	fmt.Fprintf(out, "lines:                    %d\n", s.Lines)
	fmt.Fprintf(out, "bytes:                    %d\n", s.Bytes)
	fmt.Fprintf(out, "files with syntax errors: %d\n", s.FilesWithSyntaxErrors)
	fmt.Fprintf(out, "ERROR nodes:              %d\n", s.ErrorNodes)
	fmt.Fprintf(out, "MISSING nodes:            %d\n", s.MissingNodes)
	fmt.Fprintf(out, "functions lowered:        %d\n", s.Functions)
	if s.Functions > 0 {
		clean := s.Functions - s.FunctionsWithOpaque
		fmt.Fprintf(out, "  fully modelled:         %d (%.1f%%)\n", clean, 100*float64(clean)/float64(s.Functions))
		fmt.Fprintf(out, "  opaque instructions:    %d\n", s.OpaqueInstructions)
	}
	if s.Taint.Functions > 0 {
		fmt.Fprintf(out, "functions analyzed:       %d\n", s.Taint.Functions)
		fmt.Fprintf(out, "  analysis runs:          %d\n", s.Taint.Analyses)
		fmt.Fprintf(out, "  calls resolved:         %d\n", s.Taint.SummaryHits)
		fmt.Fprintf(out, "  not converged:          %d\n", s.Taint.NotSolved+s.Taint.NotSettled)
	}
	fmt.Fprintf(out, "findings suppressed:      %d\n", s.Suppressed)
	fmt.Fprintf(out, "findings in baseline:     %d\n", s.Baselined)
	fmt.Fprintf(out, "skipped:                  %d\n", len(s.Skipped))
	for _, k := range s.Skipped {
		fmt.Fprintf(out, "  %s: %s\n", printable(k.Path), printable(k.Reason))
	}
	return out.Flush()
}

// printable replaces control characters. File names and source lines come
// from the project being scanned, which is untrusted, and a raw escape
// sequence could rewrite what the terminal shows.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || r == ' ' || r == ' ' || unicode.Is(unicode.Bidi_Control, r) {
			return '�'
		}
		return r
	}, s)
}

func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
