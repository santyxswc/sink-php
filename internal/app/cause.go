/*
 * @file cause.go
 * @brief Ranks the steps that the traces of many findings share, so that a long report can be read by its causes.
 * @author Santiago Caicedo
 */

package app

import (
	"slices"

	"github.com/santyxswc/sink-php/internal/domain"
)

// Cause is a step that the traces of several findings go through.
type Cause struct {
	Step     domain.TraceStep
	Findings []domain.Finding // in the order of the report
}

// Causes splits the findings by the step that explains most of them: the one
// that the most traces go through, then the one that the most of the others
// do, and so on. Every finding is in one cause, or in the rest when no step of
// it is shared. Of the steps that as many traces share, the one nearest to the
// sink is taken, which says most about them.
//
// On a large project a few values that many pages read, such as a setting or
// the connection to the database, are behind most of the report. Whether they
// are right is one question, not hundreds.
func Causes(findings []domain.Finding) (causes []Cause, rest []domain.Finding) {
	type place struct {
		path    string
		line    int
		message string
	}
	at := func(s domain.TraceStep) place { return place{s.Location.Path, s.Location.Start.Line, s.Message} }

	// through has the findings that go through each step, by index.
	through := map[place][]int{}
	for i, f := range findings {
		for _, s := range f.Trace {
			if on := through[at(s)]; len(on) == 0 || on[len(on)-1] != i {
				through[at(s)] = append(on, i)
			}
		}
	}
	count := make(map[place]int, len(through))
	for p, on := range through {
		count[p] = len(on)
	}
	explained := make([]bool, len(findings))
	for {
		var best domain.TraceStep
		most := 1
		for i, f := range findings {
			if explained[i] {
				continue
			}
			for j := len(f.Trace) - 1; j >= 0; j-- {
				if n := count[at(f.Trace[j])]; n > most {
					best, most = f.Trace[j], n
				}
			}
		}
		if most == 1 {
			break
		}
		c := Cause{Step: best}
		for _, i := range through[at(best)] {
			if explained[i] {
				continue
			}
			explained[i] = true
			c.Findings = append(c.Findings, findings[i])
			var seen []place
			for _, s := range findings[i].Trace {
				if p := at(s); !slices.Contains(seen, p) {
					seen = append(seen, p)
					count[p]--
				}
			}
		}
		causes = append(causes, c)
	}
	for i, f := range findings {
		if !explained[i] {
			rest = append(rest, f)
		}
	}
	return causes, rest
}
