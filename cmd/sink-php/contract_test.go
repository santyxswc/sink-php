/*
 * @file contract_test.go
 * @brief What docs/compatibility.md promises about the command line: commands, flags, defaults and rule ids. A failure
 * here means that a change breaks somebody's script and belongs in the next major version.
 * @author Santiago Caicedo
 */

package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestStableCommands(t *testing.T) {
	root := newRootCommand(io.Discard, io.Discard)
	for _, path := range [][]string{{"scan"}, {"rules", "validate"}} {
		if cmd, rest, err := root.Find(path); err != nil || len(rest) != 0 || cmd.Hidden {
			t.Errorf("the command %v is gone: %v", path, err)
		}
	}
	scan, _, err := root.Find([]string{"scan"})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct{ kind, value, short string }{
		"baseline":        {"string", "", ""},
		"fail-on":         {"string", "any", ""},
		"format":          {"string", "text", ""},
		"no-suppressions": {"bool", "false", ""},
		"output":          {"string", "", "o"},
		"rules":           {"stringArray", "[]", ""},
		"stats":           {"bool", "false", ""},
		"strict":          {"bool", "false", ""},
		"workers":         {"int", "", ""}, // the default is the number of processors
	} {
		flag := scan.Flags().Lookup(name)
		if flag == nil {
			t.Errorf("--%s is gone", name)
			continue
		}
		if flag.Hidden || flag.Value.Type() != want.kind || flag.Shorthand != want.short || name != "workers" && flag.DefValue != want.value {
			t.Errorf("--%s changed: type %s, default %q, short %q", name, flag.Value.Type(), flag.DefValue, flag.Shorthand)
		}
	}
	for _, value := range []string{"any", "low", "medium", "high", "critical", "none"} {
		if _, ok := failThresholds[value]; !ok {
			t.Errorf("--fail-on %s is gone", value)
		}
	}
	if exitClean != 0 || exitFindings != 1 || exitError != 2 {
		t.Error("the exit codes changed")
	}
}

func TestStableReport(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a.php")
	if err := os.WriteFile(file, []byte("<?php\necho $_GET['q'];\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runCLI(t, "scan", "--format", "sarif", file)
	if code != 1 {
		t.Fatalf("exit code %d", code)
	}
	var report struct {
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct{ ID string }
				}
			}
			Results []struct {
				RuleID              string
				Locations           []any
				CodeFlows           []any
				PartialFingerprints map[string]string
			}
		}
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatal(err)
	}
	if report.Version != "2.1.0" || len(report.Runs) != 1 || len(report.Runs[0].Results) != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	r := report.Runs[0].Results[0]
	if r.RuleID != "php/reflected-xss" || len(r.Locations) != 1 || len(r.CodeFlows) != 1 || r.PartialFingerprints["sinkPhpFlow/v1"] == "" {
		t.Errorf("unexpected result: %+v", r)
	}
	var ids []string
	for _, rule := range report.Runs[0].Tool.Driver.Rules {
		ids = append(ids, rule.ID)
	}
	for _, id := range []string{
		"php/sql-injection", "php/reflected-xss", "php/command-injection", "php/file-inclusion", "php/path-traversal",
		"php/code-injection", "php/unsafe-deserialization",
	} {
		if !slices.Contains(ids, id) {
			t.Errorf("the rule %s is gone; the report has %v", id, ids)
		}
	}
}
