/*
 * @file causes.go
 * @brief Reporter that shows a long list of findings by the steps that their traces share.
 * @author Santiago Caicedo
 */

package report

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/app"
	"github.com/santyxswc/sink-php/internal/domain"
)

// maxCauses bounds how many causes are listed, and maxEntries how many of the
// places where the data of one enters.
const (
	maxCauses  = 20
	maxEntries = 3
)

// Causes writes the steps that explain most findings instead of the findings.
type Causes struct{}

var _ app.Reporter = Causes{}

// Report writes one block per cause, the ones behind most findings first.
func (Causes) Report(w io.Writer, r app.Result) error {
	out := bufio.NewWriter(w)
	causes, rest := app.Causes(r.Findings)
	more := 0
	for i, c := range causes {
		if i >= maxCauses {
			more += len(c.Findings)
			continue
		}
		fmt.Fprintf(out, "%s go through %s:%d  %s\n", plural(len(c.Findings), "finding"),
			printable(c.Step.Location.Path), c.Step.Location.Start.Line, printable(c.Step.Message))
		enters := tally(c.Findings, func(f domain.Finding) string {
			return fmt.Sprintf("%s:%d  %s", printable(f.Trace[0].Location.Path), f.Trace[0].Location.Start.Line, printable(f.Trace[0].Message))
		})
		switch {
		case len(enters) > maxEntries:
			fmt.Fprintf(out, "      from %d places\n", len(enters))
		case len(enters) > 1 || c.Step != c.Findings[0].Trace[0]:
			for _, e := range enters {
				fmt.Fprintf(out, "      from %s\n", e)
			}
		}
		fmt.Fprintf(out, "      to %s\n", strings.Join(tally(c.Findings, func(f domain.Finding) string { return f.RuleID }), ", "))
		first := c.Findings[0].Location
		fmt.Fprintf(out, "      first at %s:%d\n", printable(first.Path), first.Start.Line)
	}
	if more > 0 {
		fmt.Fprintf(out, "%s go through %s\n", plural(more, "finding"), plural(len(causes)-maxCauses, "other step"))
	}
	if len(rest) > 0 {
		fmt.Fprintf(out, "%s with no step in common with another\n", plural(len(rest), "finding"))
	}
	if len(r.Findings) > 0 {
		fmt.Fprintln(out)
	}
	fmt.Fprintf(out, "%s in %s\n", plural(len(r.Findings), "finding"), plural(r.Stats.Files, "file"))
	return out.Flush()
}

// tally names what findings have, the most common first, each with how many
// have it.
func tally(findings []domain.Finding, name func(domain.Finding) string) []string {
	count := map[string]int{}
	var names []string
	for _, f := range findings {
		n := name(f)
		if count[n] == 0 {
			names = append(names, n)
		}
		count[n]++
	}
	slices.SortStableFunc(names, func(a, b string) int { return count[b] - count[a] })
	for i, n := range names {
		names[i] = fmt.Sprintf("%s (%d)", n, count[n])
	}
	return names
}
