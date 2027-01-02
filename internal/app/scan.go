/*
 * @file scan.go
 * @brief ScanProject use case and the ports it needs (Sources, Frontend, Worker, Reporter). Analyzes files in
 * parallel and returns a deterministic result.
 * @author Santiago Caicedo
 */

// Package app holds the use cases of the analyzer and the ports they need.
// Adapters implement the ports; main wires them together.
package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/santyxswc/sink-php/internal/domain"
	"github.com/santyxswc/sink-php/internal/ir"
	"github.com/santyxswc/sink-php/internal/taint"
)

// Sources lists and reads the files of a project.
type Sources interface {
	// List returns the PHP files under root in a stable order, plus the
	// entries it had to skip.
	List(ctx context.Context, root string) (files []string, skipped []Skipped, err error)
	// Read returns the content of one listed file.
	Read(path string) ([]byte, error)
}

// Frontend turns source files into analysis results. A Frontend is safe for
// concurrent use; the workers it creates are not.
type Frontend interface {
	NewWorker() (Worker, error)
}

// Worker analyzes one file at a time. It must be closed by the goroutine
// that created it.
type Worker interface {
	Analyze(ctx context.Context, path string, src []byte) (FileResult, error)
	Close()
}

// Reporter writes a scan result in one output format.
type Reporter interface {
	Report(w io.Writer, r Result) error
}

// FileResult is what a worker learned from one file.
type FileResult struct {
	Findings     []domain.Finding
	IR           *ir.File // the lowered file; nil when the frontend does not lower
	Lines        int
	ErrorNodes   int    // subtrees the parser could not understand
	MissingNodes int    // tokens the parser had to invent to recover
	Partial      string // why part of the file was left out of the analysis; empty when all of it was read
}

// Skipped records a file or directory that was not analyzed, and why.
type Skipped struct {
	Path   string
	Reason string

	// Excluded marks what was left out on purpose: the directories of
	// third-party code. The rest was meant to be analyzed and was not.
	Excluded bool
}

// Stats summarizes how much was scanned and how well it parsed.
type Stats struct {
	Files                 int
	Bytes                 int64
	Lines                 int
	FilesWithSyntaxErrors int
	ErrorNodes            int
	MissingNodes          int
	Functions             int // functions, methods, closures and top-level scripts lowered
	FunctionsWithOpaque   int // of those, how many contain a construct the frontend does not model
	OpaqueInstructions    int
	Taint                 taint.Stats // work done by the taint analysis
	Suppressed            int         // findings silenced by a comment in the source
	Baselined             int         // findings left out because the baseline has them
	Skipped               []Skipped
}

// Result is the outcome of scanning a project.
type Result struct {
	Rules    []domain.Rule
	Findings []domain.Finding
	Stats    Stats
}

// Scanner is the ScanProject use case.
type Scanner struct {
	Sources  Sources
	Frontend Frontend
	Workers  int // number of files analyzed in parallel; values below 1 mean 1

	// Model says what the sources, sinks and sanitizers are. Without one
	// the files are parsed and lowered, and only what the frontend itself
	// reports is returned.
	Model *taint.Model

	// Through asks the traces to say which functions of the program the
	// data came out of, for the report of candidates.
	Through bool

	// Baseline holds the fingerprints of findings that are already known.
	// They are counted and left out of the result.
	Baseline map[string]bool

	// NoSuppressions reports the findings that a sink-php:ignore comment
	// would silence. A scan of somebody else's change uses it: the author
	// of the change is the one who writes the comments.
	NoSuppressions bool
}

// Scan analyzes every PHP file under root. Problems with single files are
// recorded in Stats.Skipped; only failures that make the whole scan
// meaningless are returned as an error. The result is deterministic: the
// same input gives the same findings in the same order.
func (s Scanner) Scan(ctx context.Context, root string) (Result, error) {
	files, skipped, err := s.Sources.List(ctx, root)
	if err != nil {
		return Result{}, fmt.Errorf("list sources: %w", err)
	}

	workers := max(s.Workers, 1)
	workers = min(workers, max(len(files), 1))

	type outcome struct {
		res        FileResult
		bytes      int64
		skipped    string
		functions  int
		withOpaque int
		opaque     int
	}
	outcomes := make([]outcome, len(files))
	jobs := make(chan int)
	workerErrs := make([]error, workers)

	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			worker, err := s.Frontend.NewWorker()
			if err != nil {
				workerErrs[w] = err
				for range jobs { // drain so the producer never blocks
				}
				return
			}
			defer worker.Close()
			for i := range jobs {
				src, err := s.Sources.Read(files[i])
				if err != nil {
					outcomes[i].skipped = err.Error()
					continue
				}
				res, err := worker.Analyze(ctx, filepath.ToSlash(files[i]), src)
				if err != nil {
					outcomes[i].skipped = err.Error()
					continue
				}
				if res.IR != nil {
					for _, fn := range res.IR.Functions {
						if fn.Abstract {
							continue
						}
						outcomes[i].functions++
						if fn.Opaque > 0 {
							outcomes[i].withOpaque++
							outcomes[i].opaque += fn.Opaque
						}
					}
					if s.Model == nil {
						res.IR = nil // nothing will analyze it; keep memory flat
					}
				}
				outcomes[i].res = res
				outcomes[i].bytes = int64(len(src))
			}
		}()
	}

feed:
	for i := range files {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	if err := errors.Join(workerErrs...); err != nil {
		return Result{}, fmt.Errorf("start frontend: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	var result Result
	result.Stats.Skipped = skipped
	var program []*ir.File
	for i, o := range outcomes {
		if o.skipped != "" {
			result.Stats.Skipped = append(result.Stats.Skipped, Skipped{Path: filepath.ToSlash(files[i]), Reason: o.skipped})
			continue
		}
		result.Stats.Files++
		result.Stats.Bytes += o.bytes
		result.Stats.Lines += o.res.Lines
		result.Stats.ErrorNodes += o.res.ErrorNodes
		result.Stats.MissingNodes += o.res.MissingNodes
		result.Stats.Functions += o.functions
		result.Stats.FunctionsWithOpaque += o.withOpaque
		result.Stats.OpaqueInstructions += o.opaque
		if o.res.ErrorNodes+o.res.MissingNodes > 0 {
			result.Stats.FilesWithSyntaxErrors++
		}
		if o.res.Partial != "" {
			result.Stats.Skipped = append(result.Stats.Skipped, Skipped{Path: filepath.ToSlash(files[i]), Reason: o.res.Partial})
		}
		result.Findings = append(result.Findings, o.res.Findings...)
		if o.res.IR != nil {
			program = append(program, o.res.IR)
		}
	}

	if s.Model != nil {
		// The taint analysis sees the whole program at once: data that
		// enters in one file may reach a sink in another.
		result.Rules = s.Model.Rules
		found, stats := taint.AnalyzeWith(ctx, s.Model, program, s.Workers, taint.Options{Through: s.Through})
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		found = s.finish(found, &result.Stats)
		result.Findings = append(result.Findings, found...)
		result.Stats.Taint = stats
	}

	sort.SliceStable(result.Findings, func(i, j int) bool {
		a, b := result.Findings[i], result.Findings[j]
		if a.Location.Path != b.Location.Path {
			return a.Location.Path < b.Location.Path
		}
		if a.Location.Start != b.Location.Start {
			if a.Location.Start.Line != b.Location.Start.Line {
				return a.Location.Start.Line < b.Location.Start.Line
			}
			return a.Location.Start.Column < b.Location.Start.Column
		}
		return a.RuleID < b.RuleID
	})
	sort.SliceStable(result.Stats.Skipped, func(i, j int) bool {
		return result.Stats.Skipped[i].Path < result.Stats.Skipped[j].Path
	})
	return result, nil
}

// maxSnippetBytes bounds the source line shown with a finding.
const maxSnippetBytes = 200

// SuppressMarker is the text that silences findings when it appears in a
// comment on the line of a finding or on the line above it:
//
//	// sink-php:ignore php/sql-injection -- the table name comes from a constant list
//
// It may be followed by rule ids, separated by spaces or commas; without
// any, it silences every rule. Text after "--" is the reason and is not
// read. On the line above, the comment must be alone on its line.
const SuppressMarker = "sink-php:ignore"

// finish fills in the source line and the fingerprint of every finding and
// drops the findings that the source silences or the baseline already has.
// Files are read again here, and only the ones with findings: keeping every
// source in memory during the analysis would cost more than these few reads.
func (s Scanner) finish(findings []domain.Finding, stats *Stats) []domain.Finding {
	files := map[string][]string{}
	linesOf := func(path string) []string {
		lines, ok := files[path]
		if !ok {
			if src, err := s.Sources.Read(filepath.FromSlash(path)); err == nil {
				lines = strings.Split(string(src), "\n")
			}
			files[path] = lines
		}
		return lines
	}
	lineAt := func(loc domain.Location) (string, bool) {
		lines := linesOf(loc.Path)
		if n := loc.Start.Line; n >= 1 && n <= len(lines) {
			return lines[n-1], true
		}
		return "", false
	}

	kept := findings[:0:0]
	seen := map[string]int{}
	for _, f := range findings {
		line, ok := lineAt(f.Location)
		if !ok {
			kept = append(kept, f)
			continue
		}

		// The fingerprint: where the data enters and where it is used,
		// as text, so that lines moving up or down do not change it.
		parts := []string{f.RuleID, f.Location.Path, squeeze(line)}
		if len(f.Trace) > 0 {
			origin := f.Trace[0].Location
			text, _ := lineAt(origin)
			parts = append(parts, origin.Path, squeeze(text))
		}
		sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
		f.Fingerprint = hex.EncodeToString(sum[:12])
		// The same text twice in a file gives the same hash: number them
		// in report order, which is the order in the file. Silenced
		// findings are numbered too, so that silencing one does not
		// rename the others.
		seen[f.Fingerprint]++
		if n := seen[f.Fingerprint]; n > 1 {
			f.Fingerprint = fmt.Sprintf("%s-%d", f.Fingerprint, n)
		}

		if !s.NoSuppressions && silenced(line, f.RuleID, false) {
			stats.Suppressed++
			continue
		}
		if above, ok := lineAt(domain.Location{Path: f.Location.Path, Start: domain.Position{Line: f.Location.Start.Line - 1}}); ok && !s.NoSuppressions && silenced(above, f.RuleID, true) {
			stats.Suppressed++
			continue
		}
		snippet := strings.TrimSpace(line)
		if len(snippet) > maxSnippetBytes {
			snippet = snippet[:maxSnippetBytes]
		}
		f.Snippet = strings.ToValidUTF8(snippet, "\uFFFD")
		kept = append(kept, f)
	}
	// The baseline names flaws, so it is applied to them: the other places
	// of a known one are known too.
	flaws := group(kept)
	kept = flaws[:0]
	for _, f := range flaws {
		if s.Baseline[f.Fingerprint] {
			stats.Baselined++
			continue
		}
		kept = append(kept, f)
	}
	return kept
}

// squeeze removes all white space from a line, so that reformatting does
// not change a fingerprint.
func squeeze(line string) string {
	return strings.Join(strings.Fields(line), "")
}

// commentOpeners are the ways a line that holds only a comment may start,
// in PHP, in HTML and in Blade.
var commentOpeners = []string{"//", "#", "/*", "*", "<!--", "{{--", "<?php //", "<?php #", "<?php /*"}

// silenced reports whether a source line carries a marker that covers the
// rule. alone asks for a line that holds nothing but the comment: a marker
// at the end of a statement is about that statement, not the next one.
//
// The words after the marker that look like rule ids, with a "/" in them,
// name the rules silenced; any other word is taken as part of the reason,
// so that "sink-php:ignore the id is checked above" silences the line as
// its author meant.
func silenced(line, rule string, alone bool) bool {
	before, rest, found := strings.Cut(line, SuppressMarker)
	if !found {
		return false
	}
	if alone {
		before = strings.TrimSpace(before)
		opens := false
		for _, opener := range commentOpeners {
			if before == opener {
				opens = true
			}
		}
		if !opens {
			return false
		}
		// Nothing but the end of the comment may follow it.
		for _, end := range []string{"*/", "-->", "--}}"} {
			if _, tail, closed := strings.Cut(rest, end); closed {
				if tail = strings.TrimSpace(tail); tail != "" && tail != "?>" {
					return false
				}
				break
			}
		}
	}
	rest, _, _ = strings.Cut(rest, "--")
	rest, _, _ = strings.Cut(rest, "*/")
	rest, _, _ = strings.Cut(rest, "?>")
	ids := 0
	for _, word := range strings.FieldsFunc(rest, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' || r == '\r' }) {
		if !strings.Contains(word, "/") {
			continue
		}
		ids++
		if word == rule {
			return true
		}
	}
	return ids == 0
}
