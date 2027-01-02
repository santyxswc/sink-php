/*
 * @file candidates.go
 * @brief Groups the findings by the functions of the program that their data came out of: the ones that may be home-made sanitizers.
 * @author Santiago Caicedo
 */

package app

import (
	"cmp"
	"slices"

	"github.com/santyxswc/sink-php/internal/domain"
)

// Candidate is a function of the program that the data of some findings went
// through before it reached the sink. Such a function may be meant to make
// the data harmless; whether it does is not something the analysis knows.
type Candidate struct {
	Function string
	Declared Declared
	Uses     []Use // in the order of the report
}

// Declared is where a function is declared.
type Declared struct {
	Path      string
	StartLine int
	EndLine   int
}

// Use is a finding whose data went through a candidate.
type Use struct {
	Finding domain.Finding

	// Params are the parameters the data went in by, counted from 0 and
	// in order; -1 is the object the method was called on.
	Params []int
}

// Candidates lists the functions that the findings name in Through. A
// finding is under each of its functions once. The functions that the most
// findings go through come first, and then they are in the order of their
// names and of their places, so that the list is the same on every run.
func Candidates(findings []domain.Finding) []Candidate {
	at := map[Declared]int{}
	var out []Candidate
	for n, f := range findings {
		last := map[int]bool{} // the candidates that already have this finding
		for _, t := range f.Through {
			d := Declared{Path: t.Path, StartLine: t.StartLine, EndLine: t.EndLine}
			i, known := at[d]
			if !known {
				i = len(out)
				at[d] = i
				out = append(out, Candidate{Function: t.Name, Declared: d})
			}
			if !last[i] {
				last[i] = true
				out[i].Uses = append(out[i].Uses, Use{Finding: findings[n]})
			}
			use := &out[i].Uses[len(out[i].Uses)-1]
			if !slices.Contains(use.Params, t.Param) {
				use.Params = append(use.Params, t.Param)
				slices.Sort(use.Params)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Candidate) int {
		return cmp.Or(
			cmp.Compare(len(b.Uses), len(a.Uses)),
			cmp.Compare(a.Function, b.Function),
			cmp.Compare(a.Declared.Path, b.Declared.Path),
			cmp.Compare(a.Declared.StartLine, b.Declared.StartLine),
		)
	})
	return out
}
