/*
 * @file group.go
 * @brief Groups the findings that are one flaw seen at several places: data that one call hands to a file, and that
 * the code of that file uses more than once.
 * @author Santiago Caicedo
 */

package app

import "github.com/santyxswc/sink-php/internal/domain"

// group keeps one finding for each flaw. A database class that runs a query,
// and prepares it again after an error, has two sinks for the same data; the
// flaw is in the code that built the query. Findings of one rule are the same
// flaw when their data enters at the same place and reaches the file of the
// sink through the same call. The first one stays, and lists where the others
// end.
//
// Findings whose data enters in the file that uses it are left as they are,
// and so are the ones that reach different files.
func group(findings []domain.Finding) []domain.Finding {
	type flaw struct {
		rule, path  string
		entry, call domain.Location
		what        string // what enters: two sources may share a line
	}
	first := map[flaw]int{}
	kept := findings[:0:0]
	for _, f := range findings {
		call, ok := entryCall(f)
		if !ok {
			kept = append(kept, f)
			continue
		}
		k := flaw{rule: f.RuleID, path: f.Location.Path, entry: f.Trace[0].Location, call: call, what: f.Trace[0].Message}
		if i, again := first[k]; again {
			kept[i].Related = append(kept[i].Related, f.Location)
			continue
		}
		first[k] = len(kept)
		kept = append(kept, f)
	}
	return kept
}

// entryCall returns the last call of a trace that takes the data into the
// file of the sink from another one.
func entryCall(f domain.Finding) (domain.Location, bool) {
	for i := len(f.Trace) - 1; i >= 0; i-- {
		if step := f.Trace[i]; step.Location.Path != f.Location.Path {
			return step.Location, step.Call
		}
	}
	return domain.Location{}, false
}
