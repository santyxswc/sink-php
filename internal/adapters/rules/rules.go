/*
 * @file rules.go
 * @brief Entry points of the rule loader: the embedded default pack, packs from any fs.FS and extra directories on
 * disk, all merged into one taint.Model.
 * @author Santiago Caicedo
 */

// Package rules loads rule files (ADR 0003) into a taint.Model. Loading is
// strict: the YAML is checked node by node before it is decoded, every entry
// is checked against the rest of the merge, and every problem is reported as
// file:line:column.
package rules

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/santyxswc/sink-php/internal/taint"
	rulepack "github.com/santyxswc/sink-php/rules"
)

// MaxFileSize is the largest rule file the loader reads. Larger files are
// rejected before parsing.
const MaxFileSize = 1 << 20

// defaultPackDir is the directory of the default pack inside rulepack.FS.
const defaultPackDir = "php"

// packDir is a directory of rule files: where to read it and how to name its
// files in error messages.
type packDir struct {
	fsys    fs.FS
	dir     string // directory inside fsys
	display string // prefix shown in errors, slash-separated
}

// Default loads the PHP pack that is embedded in the binary.
func Default() (*taint.Model, error) {
	m, err := load([]packDir{defaultPack()})
	if err != nil {
		return nil, err
	}
	addStores(m)
	return m, nil
}

// addStores names the variables of PHP that outlive a request. Version 1
// of the rule files has no key for them.
func addStores(m *taint.Model) {
	m.Stores = append(m.Stores, "_SESSION")
	// A table of the database is a store too: the sinks of the kind
	// "sql" are the calls that run a query.
	m.Database, _ = m.Kind("sql")
	// What is printed does harm as HTML only if it is sent as HTML.
	m.Response, _ = m.Kind("html")
}

// Builtin loads everything that ships with the tool, the PHP pack and the
// Laravel pack, merged with the rule files in each of the extra directories
// on disk. Identifiers must be unique across all of them.
func Builtin(extra ...string) (*taint.Model, error) {
	packs := []packDir{defaultPack(), {fsys: rulepack.FS, dir: laravelPackDir, display: "rules/" + laravelPackDir}}
	for _, d := range extra {
		if info, err := os.Stat(d); err != nil || !info.IsDir() {
			return nil, fmt.Errorf("%s is not a directory of rule files", d)
		}
		packs = append(packs, packDir{fsys: os.DirFS(d), dir: ".", display: filepath.ToSlash(d)})
	}
	m, err := load(packs)
	if err != nil {
		return nil, err
	}
	addStores(m)
	addLaravel(m)
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

// LoadFS loads and merges every *.yaml and *.yml file directly inside each of
// dirs in fsys, in name order, then checks the result as a whole. Errors name
// files by their path in fsys.
func LoadFS(fsys fs.FS, dirs ...string) (*taint.Model, error) {
	packs := make([]packDir, 0, len(dirs))
	for _, d := range dirs {
		packs = append(packs, packDir{fsys: fsys, dir: d, display: d})
	}
	return load(packs)
}

// LoadDirs loads the default pack merged with the rule files in each of the
// extra directories on disk. Identifiers must be unique across all of them.
func LoadDirs(extra ...string) (*taint.Model, error) {
	packs := []packDir{defaultPack()}
	for _, d := range extra {
		packs = append(packs, packDir{fsys: os.DirFS(d), dir: ".", display: filepath.ToSlash(d)})
	}
	return load(packs)
}

// defaultPack describes the embedded PHP pack.
func defaultPack() packDir {
	return packDir{fsys: rulepack.FS, dir: defaultPackDir, display: "rules/" + defaultPackDir}
}

// load reads every pack directory, parses each file and builds the model.
func load(packs []packDir) (*taint.Model, error) {
	if len(packs) == 0 {
		return nil, errors.New("no rule directories given")
	}
	var files []*ruleFile
	for _, p := range packs {
		fsFiles, err := readPack(p)
		if err != nil {
			return nil, err
		}
		files = append(files, fsFiles...)
	}
	return build(files)
}

// readPack parses the rule files directly inside one pack directory, sorted
// by name. A directory without rule files is an error, because it is almost
// always a wrong path.
func readPack(p packDir) ([]*ruleFile, error) {
	entries, err := fs.ReadDir(p.fsys, p.dir)
	if err != nil {
		return nil, fmt.Errorf("reading rule directory %s: %w", p.display, err)
	}
	var files []*ruleFile
	for _, e := range entries { // fs.ReadDir sorts by name
		ext := strings.ToLower(path.Ext(e.Name()))
		if e.IsDir() || (ext != ".yaml" && ext != ".yml") {
			continue
		}
		display := path.Join(p.display, e.Name())
		data, err := readFile(p.fsys, path.Join(p.dir, e.Name()), display)
		if err != nil {
			return nil, err
		}
		f, err := parseFile(display, data)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("rule directory %s holds no .yaml or .yml file", p.display)
	}
	return files, nil
}

// readFile reads one rule file, refusing anything that is not a regular file
// or is larger than MaxFileSize. The size is checked before reading and again
// while reading, in case the file grows in between.
func readFile(fsys fs.FS, name, display string) ([]byte, error) {
	info, err := fs.Stat(fsys, name)
	if err != nil {
		return nil, fmt.Errorf("reading rule file %s: %w", display, err)
	}
	if !info.Mode().IsRegular() {
		return nil, errorAt(display, 1, 1, "not a regular file")
	}
	if info.Size() > MaxFileSize {
		return nil, errorAt(display, 1, 1, "file is %d bytes; the limit is %d", info.Size(), MaxFileSize)
	}
	f, err := fsys.Open(name)
	if err != nil {
		return nil, fmt.Errorf("reading rule file %s: %w", display, err)
	}
	defer func() { _ = f.Close() }() // read only: nothing is lost if closing fails
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("reading rule file %s: %w", display, err)
	}
	if len(data) > MaxFileSize {
		return nil, errorAt(display, 1, 1, "file is larger than the limit of %d bytes", MaxFileSize)
	}
	return data, nil
}
