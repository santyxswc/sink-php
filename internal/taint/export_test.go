/*
 * @file export_test.go
 * @brief Analysis with a check of its own result, for the tests of the package.
 * @author Santiago Caicedo
 */

package taint

import (
	"context"
	"fmt"

	"github.com/santyxswc/sink-php/internal/domain"
	"github.com/santyxswc/sink-php/internal/ir"
)

// AnalyzeSettled is Analyze followed by one more analysis of every function:
// when the first one ended where nothing changes any more, each says again
// what it said. It returns an error for the first function that does not.
func AnalyzeSettled(ctx context.Context, model *Model, files []*ir.File, workers int) ([]domain.Finding, Stats, error) {
	eng := newEngine(ctx, model, files, workers)
	eng.run()
	for _, u := range eng.prog.units {
		if u.covered {
			continue // it is not analyzed
		}
		again := newAnalysis(eng, u).run()
		if !again.sum.equal(u.sum) {
			return nil, eng.stats, fmt.Errorf("the summary of %s in %s was not final", u.fn.Name, u.file.Path)
		}
		if len(again.found) != len(u.findings) {
			return nil, eng.stats, fmt.Errorf("the findings in %s in %s were not final: %d, then %d", u.fn.Name, u.file.Path, len(u.findings), len(again.found))
		}
	}
	return eng.findings(), eng.stats, nil
}
