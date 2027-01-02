/*
 * @file cli.go
 * @brief Command line of sink-php: the scan command, its flags, the exit codes and the wiring of adapters into the
 * scan use case.
 * @author Santiago Caicedo
 */

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/santyxswc/sink-php/internal/adapters/fs"
	"github.com/santyxswc/sink-php/internal/adapters/phpfrontend"
	"github.com/santyxswc/sink-php/internal/adapters/report"
	"github.com/santyxswc/sink-php/internal/adapters/rules"
	"github.com/santyxswc/sink-php/internal/app"
	"github.com/santyxswc/sink-php/internal/ir"
)

// Exit codes of the command. They are part of its contract with CI.
const (
	exitClean    = 0 // the scan finished and reported nothing
	exitFindings = 1 // the scan finished and reported at least one finding
	exitError    = 2 // wrong usage, or the scan could not be completed
)

// version is set at build time with -ldflags "-X main.version=...".
var version = ""

func buildVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

// errFindings tells run that the scan succeeded and found something.
var errFindings = errors.New("findings reported")

// run executes the command line and returns the process exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	root := newRootCommand(stdout, stderr)
	root.SetArgs(args)
	err := root.ExecuteContext(ctx)
	switch {
	case err == nil:
		return exitClean
	case errors.Is(err, errFindings):
		return exitFindings
	default:
		fmt.Fprintf(stderr, "sink-php: %v\n", err)
		return exitError
	}
}

func newRootCommand(stdout, stderr io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:           "sink-php",
		Short:         "Taint analysis for PHP and Laravel",
		Long:          "sink-php finds injection flaws in PHP code and reports them as text or SARIF.",
		Version:       buildVersion(),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetVersionTemplate("sink-php {{.Version}}\n")
	root.AddCommand(newScanCommand(stdout, stderr))
	root.AddCommand(newDumpCommand(stdout))
	root.AddCommand(newRulesCommand(stdout))
	return root
}

// failThresholds maps the values of --fail-on to the lowest security
// severity that makes a scan fail. The bands are the ones GitHub code
// scanning uses for the same score: low above 0, medium from 4.0, high from
// 7.0, critical from 9.0. "none" never fails.
var failThresholds = map[string]float64{
	"any": 0, "low": 0.1, "medium": 4.0, "high": 7.0, "critical": 9.0, "none": math.Inf(1),
}

// fails reports whether a result has a finding whose rule is at least as
// severe as the threshold. A rule without a score counts for "any" only.
func fails(result app.Result, threshold float64) bool {
	severity := make(map[string]float64, len(result.Rules))
	for _, rule := range result.Rules {
		score, err := strconv.ParseFloat(rule.SecuritySeverity, 64)
		if err != nil {
			score = 0
		}
		severity[rule.ID] = score
	}
	for _, f := range result.Findings {
		if severity[f.RuleID] >= threshold {
			return true
		}
	}
	return false
}

// startProfiles starts the profiles asked for and returns the function that
// finishes them. Empty paths ask for nothing.
func startProfiles(cpuPath, memPath string) (stop func(), err error) {
	var cpuFile *os.File
	if cpuPath != "" {
		cpuFile, err = os.Create(cpuPath) // #nosec G304 -- the profile path is chosen by the user on the command line
		if err != nil {
			return nil, fmt.Errorf("create the CPU profile: %w", err)
		}
		if err := pprof.StartCPUProfile(cpuFile); err != nil {
			_ = cpuFile.Close() // the profile error is the one worth returning
			return nil, fmt.Errorf("start the CPU profile: %w", err)
		}
	}
	return func() {
		// A profile that cannot be written is not worth failing a scan
		// for: these errors are dropped on purpose.
		if cpuFile != nil {
			pprof.StopCPUProfile()
			_ = cpuFile.Close()
		}
		if memPath != "" {
			// Not collecting first: the profile then shows what the scan
			// still held at its end, garbage included in the totals.
			file, err := os.Create(memPath) // #nosec G304 -- the profile path is chosen by the user on the command line
			if err == nil {
				_ = pprof.Lookup("allocs").WriteTo(file, 0)
				_ = file.Close()
			}
		}
	}, nil
}

// readBaseline reads the fingerprints of an earlier SARIF report.
func readBaseline(path string) (map[string]bool, error) {
	file, err := os.Open(path) // #nosec G304 -- the baseline path is chosen by the user on the command line
	if err != nil {
		return nil, fmt.Errorf("open the baseline: %w", err)
	}
	defer func() { _ = file.Close() }() // read only: nothing is lost if closing fails
	known, err := report.ReadBaseline(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return known, nil
}

// newRulesCommand builds "rules validate" and "rules list".
func newRulesCommand(stdout io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Work with rule files",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "validate [dir...]",
			Short: "Check rule files together with the built-in ones",
			Long: "Load the rule files in the given directories on top of the built-in rules and\n" +
				"report the first problem as file:line:column. The checks are the ones a scan runs.",
			RunE: func(_ *cobra.Command, args []string) error {
				model, err := rules.Builtin(args...)
				if err != nil {
					return err
				}
				fmt.Fprintf(stdout, "ok: %d kinds, %d rules, %d sources, %d sinks, %d sanitizers and propagators, %d guards\n",
					len(model.KindNames), len(model.Rules), len(model.Sources), len(model.Sinks), len(model.Flows), len(model.Guards))
				return nil
			},
		},
		&cobra.Command{
			Use:   "list",
			Short: "List the rules a scan can report",
			Args:  cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error {
				model, err := rules.Builtin()
				if err != nil {
					return err
				}
				for _, r := range model.Rules {
					fmt.Fprintf(stdout, "%-32s CWE-%-4d %s\n", r.ID, r.CWE, r.Name)
				}
				return nil
			},
		},
	)
	return cmd
}

// newDumpCommand builds "dump ir" and "dump cfg", which print the
// intermediate representation of one file for inspection and debugging.
func newDumpCommand(stdout io.Writer) *cobra.Command {
	dump := &cobra.Command{
		Use:   "dump",
		Short: "Print the intermediate representation of a PHP file",
	}
	sub := func(use, short string, write func(file *ir.File, w io.Writer) error) *cobra.Command {
		return &cobra.Command{
			Use:   use + " <file>",
			Short: short,
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				file, err := lowerFile(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				for _, fn := range file.Functions {
					if err := fn.Verify(); err != nil {
						return fmt.Errorf("the lowered code breaks an invariant, please report it: %w", err)
					}
				}
				return write(file, stdout)
			},
		}
	}
	dump.AddCommand(
		sub("ir", "Print every function as three-address code in basic blocks",
			func(file *ir.File, w io.Writer) error { return file.WriteText(w) }),
		sub("cfg", "Print the control-flow graphs in Graphviz format (pipe to: dot -Tsvg)",
			func(file *ir.File, w io.Writer) error { return file.WriteDOT(w) }),
	)
	return dump
}

// lowerFile reads one file and lowers it to the IR.
func lowerFile(ctx context.Context, path string) (*ir.File, error) {
	src, err := (fs.Sources{}).Read(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	frontend, err := phpfrontend.New()
	if err != nil {
		return nil, err
	}
	worker, err := frontend.NewWorker()
	if err != nil {
		return nil, err
	}
	defer worker.Close()
	result, err := worker.Analyze(ctx, filepath.ToSlash(path), src)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return result.IR, nil
}

func newScanCommand(stdout, stderr io.Writer) *cobra.Command {
	var (
		format     string
		output     string
		stats      bool
		workers    int
		ruleDirs   []string
		baseline   string
		noSuppress bool
		strict     bool
		cpuProf    string
		memProf    string
		failOn     string
	)
	cmd := &cobra.Command{
		Use:   "scan <path>",
		Short: "Scan a PHP file or a directory tree",
		Long: "Scan a PHP file or every .php file under a directory.\n\n" +
			"Exit status: 0 when nothing is reported, 1 when there are findings,\n" +
			"2 on wrong usage or when the scan could not be completed. --fail-on\n" +
			"limits status 1 to findings of at least a severity; every finding is\n" +
			"reported either way.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var reporter app.Reporter
			switch format {
			case "text":
				reporter = report.Text{}
			case "sarif":
				reporter = report.SARIF{ToolVersion: buildVersion()}
			case "causes":
				reporter = report.Causes{}
			case "candidates":
				reporter = report.Candidates{}
			default:
				return fmt.Errorf("unknown format %q: use text, sarif, causes or candidates", format)
			}
			if workers < 1 {
				return fmt.Errorf("--workers must be at least 1")
			}
			threshold, ok := failThresholds[failOn]
			if !ok {
				return fmt.Errorf("unknown severity %q for --fail-on: use any, low, medium, high, critical or none", failOn)
			}
			stopProfiles, err := startProfiles(cpuProf, memProf)
			if err != nil {
				return err
			}
			defer stopProfiles()

			frontend, err := phpfrontend.New()
			if err != nil {
				return err
			}
			model, err := rules.Builtin(ruleDirs...)
			if err != nil {
				return fmt.Errorf("load the rules: %w", err)
			}
			var known map[string]bool
			if baseline != "" {
				if known, err = readBaseline(baseline); err != nil {
					return err
				}
			}
			scanner := app.Scanner{Sources: fs.Sources{}, Frontend: frontend, Workers: workers, Model: model, Baseline: known, NoSuppressions: noSuppress, Through: format == "candidates"}
			result, err := scanner.Scan(cmd.Context(), filepath.Clean(args[0]))
			if err != nil {
				return err
			}

			if err := writeReport(reporter, result, output, stdout); err != nil {
				return err
			}
			// A scan that could not read something must not look like a
			// scan that found nothing.
			skipped := 0
			for _, k := range result.Stats.Skipped {
				if !k.Excluded {
					skipped++
				}
			}
			cut := result.Stats.Taint.NotSolved + result.Stats.Taint.NotSettled
			if stats {
				if err := report.WriteStats(stderr, result.Stats); err != nil {
					return err
				}
			} else {
				if cut > 0 {
					fmt.Fprintf(stderr, "sink-php: the analysis of %d functions was cut short; their findings may be incomplete\n", cut)
				}
				if skipped > 0 {
					fmt.Fprintf(stderr, "sink-php: %d paths were skipped or analyzed only in part; run with --stats to list them\n", skipped)
				}
			}
			if strict && skipped+cut > 0 {
				// The report is written all the same: it says what was found
				// in the part that was analyzed.
				return fmt.Errorf("the scan is incomplete: %d paths skipped or analyzed only in part, %d functions cut short (--strict)", skipped, cut)
			}
			if fails(result, threshold) {
				return errFindings
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "output format: text, sarif, causes (the steps that most findings share), or candidates (user-defined functions that tainted data passes through)")
	cmd.Flags().StringVarP(&output, "output", "o", "", "write the report to this file instead of standard output")
	cmd.Flags().BoolVar(&stats, "stats", false, "print parse statistics to standard error")
	cmd.Flags().StringArrayVar(&ruleDirs, "rules", nil, "directory with more rule files, added to the built-in ones (repeatable)")
	cmd.Flags().StringVar(&failOn, "fail-on", "any", "exit with status 1 only for findings of at least this severity: any, low, medium, high, critical or none")
	cmd.Flags().StringVar(&baseline, "baseline", "", "SARIF report of an earlier scan: findings it already has are not reported")
	cmd.Flags().BoolVar(&strict, "strict", false, "exit with status 2 when a file was skipped or analyzed only in part, or the analysis of a function was cut short")
	cmd.Flags().BoolVar(&noSuppress, "no-suppressions", false, "report findings even where a sink-php:ignore comment silences them")
	cmd.Flags().StringVar(&cpuProf, "cpuprofile", "", "write a CPU profile of the scan to this file")
	cmd.Flags().StringVar(&memProf, "memprofile", "", "write a heap profile to this file when the scan ends")
	// The profiles are for working on the tool, not for using it.
	_ = cmd.Flags().MarkHidden("cpuprofile")
	_ = cmd.Flags().MarkHidden("memprofile")
	cmd.Flags().IntVar(&workers, "workers", runtime.GOMAXPROCS(0), "number of files and functions analyzed in parallel")
	return cmd
}

func writeReport(reporter app.Reporter, result app.Result, output string, stdout io.Writer) error {
	if output == "" {
		return reporter.Report(stdout, result)
	}
	// The report is often written inside the tree that was scanned, which
	// somebody else may have prepared: a symbolic link left at the output
	// path would make the tool overwrite the file it points to.
	if info, err := os.Lstat(output); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link: the report is not written through it", output)
	}
	f, err := os.Create(output) // #nosec G304 -- the output path is chosen by the user on the command line
	if err != nil {
		return err
	}
	if err := reporter.Report(f, result); err != nil {
		_ = f.Close() // the report error is the one worth returning
		return err
	}
	return f.Close()
}
