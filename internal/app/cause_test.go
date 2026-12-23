/*
 * @file cause_test.go
 * @brief Which steps are named as the causes of a report.
 * @author Santiago Caicedo
 */

package app

import (
	"fmt"
	"slices"
	"testing"

	"github.com/santyxswc/sink-php/internal/domain"
)

// TestCauses gives each finding as the steps of its trace, one letter each.
func TestCauses(t *testing.T) {
	for _, tt := range []struct {
		name     string
		findings []string
		want     []string // the step and the findings that go through it
		rest     []string
	}{
		{"nothing", nil, nil, nil},
		{"no step is shared", []string{"ab", "cd"}, nil, []string{"ab", "cd"}},
		{"the shared step nearest to the sink", []string{"abcx", "abcy"}, []string{"c abcx abcy"}, nil},
		{"the one behind most comes first", []string{"ax", "by", "bz", "bw", "av"}, []string{"b by bz bw", "a ax av"}, nil},
		{"a finding is counted once", []string{"abx", "aby", "abz", "bw", "bv", "au"}, []string{"b abx aby abz bw bv"}, []string{"au"}},
		{"a step that comes twice in a trace", []string{"abab", "ax", "cd"}, []string{"a abab ax"}, []string{"cd"}},
		{"no trace", []string{"", ""}, nil, []string{"", ""}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var findings []domain.Finding
			for _, letters := range tt.findings {
				f := domain.Finding{Message: letters}
				for _, l := range letters {
					f.Trace = append(f.Trace, domain.TraceStep{Message: string(l)})
				}
				findings = append(findings, f)
			}
			causes, rest := Causes(findings)
			var got, left []string
			for _, c := range causes {
				line := c.Step.Message
				for _, f := range c.Findings {
					line += " " + f.Message
				}
				got = append(got, line)
			}
			for _, f := range rest {
				left = append(left, f.Message)
			}
			if !slices.Equal(got, tt.want) || !slices.Equal(left, tt.rest) {
				t.Errorf("got %q and %q, want %q and %q", got, left, tt.want, tt.rest)
			}
		})
	}
}

// BenchmarkCauses splits a long report with many causes.
func BenchmarkCauses(b *testing.B) {
	var findings []domain.Finding
	for i := range 5000 {
		findings = append(findings, domain.Finding{Trace: []domain.TraceStep{
			{Message: fmt.Sprint("a", i%700)}, {Message: fmt.Sprint("b", i%1900)}, {Message: fmt.Sprint("c", i)},
		}})
	}
	for b.Loop() {
		Causes(findings)
	}
}
