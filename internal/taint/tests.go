/*
 * @file tests.go
 * @brief Tells the tests of a program from the program itself.
 * @author Santiago Caicedo
 */

package taint

import (
	"path"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// findTests returns the files that hold the tests of a program. Only what
// comes after the directory that all the files share is looked at: a program
// may be kept in a directory named "test". When every file looks like a test,
// the tests are what is being scanned, and none is set apart.
func findTests(files []*ir.File) map[*ir.File]bool {
	names := make([]string, len(files))
	for i, file := range files {
		names[i] = path.Clean(file.Path)
	}
	shared := sharedDir(names)
	tests := map[*ir.File]bool{}
	for i, file := range files {
		if isTest(names[i][len(shared):]) {
			tests[file] = true
		}
	}
	if len(tests) == len(files) {
		return nil
	}
	return tests
}

// sharedDir returns the directory that all the paths start with, with its
// slash, or nothing.
func sharedDir(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	dir := paths[0][:strings.LastIndex(paths[0], "/")+1]
	for _, p := range paths[1:] {
		for !strings.HasPrefix(p, dir) {
			dir = dir[:strings.LastIndex(dir[:len(dir)-1], "/")+1]
		}
	}
	return dir
}

// isTest reports whether a path is that of a test: it is in a directory for
// them, or has the name that PHPUnit looks for, as in LoginTest.php. The case
// of the name matters: latest.php is not a test.
func isTest(name string) bool {
	if base := path.Base(name); strings.HasSuffix(base, "Test.php") && base != "Test.php" {
		return true
	}
	dir := "/" + strings.ToLower(name)
	return strings.Contains(dir, "/tests/") || strings.Contains(dir, "/test/")
}

// fromTests drops from the results of a test what it does to the rest of the
// program. No request runs a test: the objects it puts together and the calls
// it makes are not those of the application. The findings that begin or end in
// a test stay, because its file may be reached by its address.
func (p *program) fromTests(out *outcome) {
	inTest := func(name string) bool {
		file := p.paths[path.Clean(name)]
		return file != nil && p.tests[file]
	}
	var found []finding
	for _, f := range out.found {
		if inTest(f.loc.Path) || len(f.trace) > 0 && inTest(f.trace[0].Location.Path) {
			found = append(found, f)
		}
	}
	out.found = found
	for target := range out.entries {
		if !p.tests[target.file] {
			delete(out.entries, target)
		}
	}
	out.kept = nil
}
