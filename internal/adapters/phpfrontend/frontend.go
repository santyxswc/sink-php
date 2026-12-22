/*
 * @file frontend.go
 * @brief PHP frontend on tree-sitter: grammar loading, one parser per worker, parse time budget and syntax error
 * counting (ADR 0001).
 * @author Santiago Caicedo
 */

// Package phpfrontend parses PHP with tree-sitter and reports what it finds.
//
// It is the only package allowed to import the tree-sitter bindings. Trees,
// nodes and cursors hold C memory that the Go garbage collector does not
// manage, so none of them leaves this package: every file is reduced to
// plain Go data and its tree is closed before Analyze returns. See
// docs/adr/0001-php-parser.md.
package phpfrontend

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	ts "github.com/tree-sitter/go-tree-sitter"
	php "github.com/tree-sitter/tree-sitter-php/bindings/go"

	"github.com/santyxswc/sink-php/internal/app"
	"github.com/santyxswc/sink-php/internal/ir"
)

// DefaultParseBudget is the longest a single file may take to parse.
const DefaultParseBudget = 10 * time.Second

// loweringFields are the grammar fields the lowering reads.
var loweringFields = []string{
	"left", "right", "operator", "condition", "body", "alternative", "name", "object", "scope", "function",
	"arguments", "value", "type", "parameters", "reference_modifier", "static_modifier", "initialize", "update",
	"return_expression", "return_type", "conditional_expressions", "alias", "argument",
}

// Frontend implements app.Frontend. It is immutable after New and safe for
// concurrent use.
type Frontend struct {
	language    *ts.Language
	kindNames   []string          // grammar name of every symbol id
	kindNamed   []bool            // whether a symbol id is a named node
	fields      map[string]uint16 // field ids used by the lowering
	parseBudget time.Duration
}

var _ app.Frontend = (*Frontend)(nil)

// New loads the PHP grammar and resolves the symbol and field identifiers
// used during analysis. The binding functions that resolve names allocate C
// memory on every call, so they are called here once and never per node.
func New() (*Frontend, error) {
	language := ts.NewLanguage(php.LanguagePHP())
	if language == nil {
		return nil, errors.New("load PHP grammar")
	}

	f := &Frontend{language: language, parseBudget: DefaultParseBudget}
	count := language.NodeKindCount()
	f.kindNames = make([]string, count)
	f.kindNamed = make([]bool, count)
	for id := range f.kindNames {
		f.kindNames[id] = language.NodeKindForId(uint16(id))   // #nosec G115 -- as above
		f.kindNamed[id] = language.NodeKindIsNamed(uint16(id)) // #nosec G115 -- as above
	}
	f.fields = make(map[string]uint16, len(loweringFields))
	for _, name := range loweringFields {
		id := language.FieldIdForName(name)
		if id == 0 {
			return nil, fmt.Errorf("PHP grammar has no field %q", name)
		}
		f.fields[name] = id
	}
	return f, nil
}

// NewWorker creates a worker with its own parser. A parser must not be
// shared between goroutines.
func (f *Frontend) NewWorker() (app.Worker, error) {
	parser := ts.NewParser()
	if err := parser.SetLanguage(f.language); err != nil {
		parser.Close()
		return nil, fmt.Errorf("set parser language: %w", err)
	}
	return &worker{frontend: f, parser: parser}, nil
}

type worker struct {
	frontend *Frontend
	parser   *ts.Parser
}

func (w *worker) Close() {
	w.parser.Close()
}

// Analyze parses one file and returns its findings, its IR and parse
// statistics.
// Syntax errors are not failures: tree-sitter always returns a tree, and the
// parts it could not understand are counted. An error is returned only when
// the file could not be parsed within the time budget or ctx was cancelled.
func (w *worker) Analyze(ctx context.Context, path string, src []byte) (app.FileResult, error) {
	// A Blade template is analyzed as the PHP template it stands for. The
	// translation keeps every line on its line, so positions still point
	// into the file as written.
	if strings.HasSuffix(path, ".blade.php") {
		src = bladeToPHP(src)
	}
	deadline := time.Now().Add(w.frontend.parseBudget)
	overBudget := false
	options := &ts.ParseOptions{
		ProgressCallback: func(ts.ParseState) bool {
			if ctx.Err() != nil {
				return true
			}
			if time.Now().After(deadline) {
				overBudget = true
				return true
			}
			return false
		},
	}
	read := func(offset int, _ ts.Point) []byte {
		if offset >= len(src) {
			return nil
		}
		return src[offset:]
	}

	tree := w.parser.ParseWithOptions(read, nil, options)
	if tree == nil {
		w.parser.Reset() // a cancelled parse would otherwise resume on the next file
		if overBudget {
			return app.FileResult{}, fmt.Errorf("parsing took longer than %s", w.frontend.parseBudget)
		}
		if err := ctx.Err(); err != nil {
			return app.FileResult{}, err
		}
		return app.FileResult{}, errors.New("parser returned no tree")
	}
	defer tree.Close()

	file := &ir.File{Path: path, Lines: countLines(src)}
	file.ErrorNodes, file.MissingNodes = countErrors(tree.RootNode())
	lw := lowerer{fe: w.frontend, src: src, pos: positioner{src: src}, file: file}
	// The budget of the file covers lowering too: the tree of a file made
	// to be slow is large, and walking it is the longer half of the work.
	lw.stop = func() bool { return ctx.Err() != nil || time.Now().After(deadline) }
	lw.lowerFile(tree.RootNode())
	if lw.stopped {
		if err := ctx.Err(); err != nil {
			return app.FileResult{}, err
		}
		return app.FileResult{}, fmt.Errorf("parsing and lowering took longer than %s", w.frontend.parseBudget)
	}

	res := app.FileResult{
		IR:           file,
		Lines:        file.Lines,
		ErrorNodes:   file.ErrorNodes,
		MissingNodes: file.MissingNodes,
	}
	if lw.tooDeep {
		res.Partial = fmt.Sprintf("code nested deeper than %d levels was not analyzed", maxLowerDepth)
	}
	return res, nil
}

// countErrors returns how many subtrees the parser could not understand
// and how many tokens it had to invent. A tree without errors, the usual
// case, is not walked at all.
func countErrors(root *ts.Node) (errorNodes, missingNodes int) {
	if !root.HasError() {
		return 0, 0
	}
	cursor := root.Walk()
	defer cursor.Close()
	for {
		n := cursor.Node()
		switch {
		case n.IsError():
			errorNodes++
		case n.IsMissing():
			missingNodes++
		}
		// Only subtrees that contain an error are worth entering.
		if n.HasError() && cursor.GotoFirstChild() {
			continue
		}
		for !cursor.GotoNextSibling() {
			if !cursor.GotoParent() {
				return errorNodes, missingNodes
			}
		}
	}
}

// countLines returns the number of lines of a file.
func countLines(src []byte) int {
	n := bytes.Count(src, []byte{'\n'})
	if len(src) > 0 && src[len(src)-1] != '\n' {
		n++
	}
	return n
}
