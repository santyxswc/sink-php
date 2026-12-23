/*
 * @file contract_test.go
 * @brief What docs/compatibility.md promises about rule files: a file of version 1 keeps loading, and the ids of the
 * shipped entries stay.
 * @author Santiago Caicedo
 */

package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santyxswc/sink-php/internal/taint"
)

// entryIDs returns the ids of all the entries of a model.
func entryIDs(m *taint.Model) map[string]bool {
	ids := map[string]bool{}
	for _, e := range m.Sources {
		ids[e.ID] = true
	}
	for _, e := range m.ObjectSources {
		ids[e.ID] = true
	}
	for _, e := range m.Sinks {
		ids[e.ID] = true
	}
	for _, e := range m.Flows {
		ids[e.ID] = true
	}
	for _, e := range m.Guards {
		ids[e.ID] = true
	}
	return ids
}

func TestEveryKeyOfTheFormat(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "every-key.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "acme.yaml"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := Builtin(dir)
	if err != nil {
		t.Fatalf("a rule file of version 1 no longer loads: %v", err)
	}
	ids := entryIDs(m)
	for _, id := range []string{
		"acme.variable", "acme.call", "acme.method", "acme.search", "acme.print", "acme.echo", "acme.escape",
		"acme.filter", "acme.fill", "acme.add", "acme.allowed", "acme.matches", "acme.valid",
	} {
		if !ids[id] {
			t.Errorf("the entry %s was not read", id)
		}
	}
}

// TestShippedIDs reads the ids that version 1.0 shipped. New ones may come;
// none may go, since a pack of a project relies on them being taken.
func TestShippedIDs(t *testing.T) {
	m, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	ids := entryIDs(m)
	list, err := os.ReadFile(filepath.Join("testdata", "ids-1.0.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range strings.Fields(string(list)) {
		if !ids[id] {
			t.Errorf("the entry %s is gone", id)
		}
	}
	for id := range ids {
		if !strings.HasPrefix(id, "php.") && !strings.HasPrefix(id, "laravel.") {
			t.Errorf("the id %s has no prefix of a shipped pack", id)
		}
	}
}
