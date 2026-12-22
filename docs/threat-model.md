# Threat model

sink-php is a command line tool that parses PHP and Blade files and reports injection flaws as text or SARIF. It runs on developer machines and in CI, often on a pull request from someone else, with a token or other credentials in the same job. Its input is attacker-controlled by design: every scanned file, every file name, and, with `--rules`, the rule files of the scanned project.

The statements below were checked against the code of version 0.6.0 and, where noted, by running a binary built from it. Numbers are the constants in the code or measurements on one 16-thread Linux machine.

## Assets

- The machine or CI runner that executes the scan, and the credentials near it (the job token, other secrets, files outside the checkout).
- The integrity of the result. A finding that is missed or hidden is the worst outcome for a security tool.
- The availability of the pipeline: a scan that never ends or exhausts memory blocks every merge behind it.
- The trust of the people who read the report: text shown in a terminal or in the code scanning UI must come from the tool, not from the attacker.

## Trust boundaries

Trusted:

- The sink-php binary and the built-in rules embedded in it (`rules/embed.go`).
- The command line, including `--rules`, `--baseline`, `--output` and the paths given to `scan`.
- In the GitHub Action, the workflow file and its inputs.

Not trusted:

- Every file under the scan root, its name, its size and its content.
- Rule directories that live inside the scanned repository. A pull request can change them.
- A baseline file that lives inside the scanned repository.
- The shape of the file system under the scan root (symlinks, special files, permissions).

## What the tool never does

Each statement was checked with a search over the non-test Go files of this repository. The dependencies were not audited for these properties; `net/url` is imported only to escape path segments, and `syscall` only for `SIGTERM`.

- It does not run PHP, Composer or any program. No file imports `os/exec`, `plugin` or `unsafe`, and `os.StartProcess` is not used. The PHP source is parsed (`internal/adapters/phpfrontend/frontend.go`, `Analyze`) and lowered to data (`internal/ir`); nothing evaluates it.
- It does not use the network. No file imports `net` or `net/http`. The only URLs in the code are constants written into the SARIF output (`internal/adapters/report/sarif.go`, `sarifSchema`, `toolURI`).
- It writes only files named on the command line. The only `os.Create` calls are the report (`writeReport` in `cmd/sink-php/cli.go`, `--output`) and the two hidden profile files (`startProfiles`, `--cpuprofile`, `--memprofile`). There is no other write, rename, delete or directory creation.
- It reads only these files: the files under the scan root (`internal/adapters/fs/fs.go`, `Sources.Read`), the rule files of the given rule directories (`internal/adapters/rules/rules.go`, `readFile`) and the baseline (`readBaseline` in `cmd/sink-php/cli.go`). The repository code does not read environment variables. It opens no file because of a path found in PHP code: an `include` or `require` is matched against the set of already listed scanned files and is never opened (`internal/taint/include.go`, `prog.paths`, `prog.sortedPaths`).
- Rules are data. A rule file is YAML with a closed set of keys (sources, sinks, sanitizers, propagators, guards, kinds, rules). It names PHP functions, methods and constructs. It has no command, path, URL, script or code field (`rawFile` and the `raw*` structs in `internal/adapters/rules/parse.go`).

## Threats and mitigations

### Resource exhaustion

| Item | Detail |
| --- | --- |
| Attacker controls | The number, size and shape of PHP and Blade files. |
| Mitigation | One file is read only up to 5 MiB (`fs.DefaultMaxFileSize`), checked with `Lstat` and again while reading through `io.LimitReader`. Parsing and lowering share a budget of 10 s per file (`phpfrontend.DefaultParseBudget`): the tree-sitter progress callback checks it and the context, and lowering asks every 256 nodes (`lowerer.halted`). A file over budget is skipped and listed. Lowering stops recursing at depth 500 (`maxLowerDepth`) and copies a `finally` body at most 256 times per file (`maxFinallyCopies`); deeper code is left out and the file is reported as partly analyzed. The dataflow solver stops a function after 1000 visits per block (`dataflow.maxVisitsPerBlock`); a summary is recomputed at most 12 times (`taint.maxRunsPerUnit`). Summaries keep at most 16 sinks per input (`maxSinksPerInput`) and 24 trace steps (`maxTraceSteps`); include resolution gives up past 16 targets (`maxIncludeTargets`) and keeps the answer per pattern (`matchPaths`). The taint analysis takes the context and stops between two functions. Blade translation is a single pass. |
| Checked | 100000 nested parentheses and 100000 nested array literals: under 0.5 s and 100 MB. A concatenation of 160000 `$_GET["a"]` terms (2.0 MB): 2.7 s, 388 MB. The same with 400000 terms (5.0 MB): 6.5 s, 941 MB. One line of 200000 statements (1.0 MB): 2.3 s; 1040000 statements (5.0 MB): 10.7 s, 2.2 GB. 600000 statements on separate lines (4.6 MB): 6.4 s, 1.2 GB. The time grows linearly with the size in these runs. 200000 unmatched `@if(` or `{{ ` in a Blade file: under 0.05 s. SIGTERM sent 2, 6 and 9.5 s into the 5.0 MB single-line scan ended it with exit 2 after 0.6 to 1.7 s. 30000 files each with one dynamic `include` of the same pattern: 5.5 s (4.0 s for the same files without the include). |
| Residual | The taint analysis of one function is bounded by the state entries it copies, not by time, and a function past the bound is analyzed in part (gap 1). A function can also be analyzed once for each set of constants it is called with, at most 16 (`maxVariants`), and each of those counts its own 48 runs: a file of 197 KB written to abuse this, with 300 functions that pass three such parameters on and 60 methods that call each other in a ring, took 5.0 s and 194 MB against 0.7 s and 68 MB before, and reported 57 functions as not converged. Memory use is 230 to 430 times the size of the source and has no total cap (gap 2). Includes with many different patterns cost patterns times paths (gap 3). The 10 s budget was not reached by any of these runs, so its trigger was verified by reading the code only. |

### Path handling

| Item | Detail |
| --- | --- |
| Attacker controls | Symlinks, special files and file names under the scan root, and a symlink at the output path. |
| Mitigation | `filepath.WalkDir` does not follow symlinks; `List` records a symbolic link or a non-regular file with a PHP extension as skipped and never opens it (`fs.go`, `Sources.List`). `Read` uses `Lstat`, refuses non-regular files and then opens the path. A scan root that is itself a symlink or a FIFO is refused. Includes are resolved only among listed files and nothing is opened by an include path. The one regular expression built from scanned text uses `regexp.QuoteMeta` and Go's linear-time engine (`include.go`). The URI in SARIF has each segment escaped (`pathToURI`). `writeReport` runs `Lstat` on the output path and refuses a symbolic link there, including a dangling one. |
| Checked | A file symlink and a directory symlink pointing outside the root, a symlink to `..` and a symlink loop: none was read or followed. A FIFO named `fifo.php` is listed as "not a regular file"; as the scan root it is refused. A file and a directory with mode 000 are listed as "permission denied". `-o out.sarif` where `out.sarif` is a symlink (to an existing file or to a missing one): exit 2, `sink-php: out.sarif is a symbolic link: the report is not written through it`, the target is unchanged. |
| Residual | A symbolic link in a parent directory of the output path is followed: `-o dirlink/out.sarif` with `dirlink -> ../real` overwrote `../real/out.sarif` (gap 5). `Lstat` and `os.Create` are two calls, so a link created between them is followed; this was not tested. `Read` has the same shape: `Lstat`, then open by path without `O_NOFOLLOW`. Both races need write access to the tree during the scan. The refusal happens after the scan: the report is lost and the exit code is 2. |

### Output injection

| Item | Detail |
| --- | --- |
| Attacker controls | File names, source lines, and text copied from source into messages (for example the key in `$_GET["..."]`). |
| Mitigation | The text reporter passes paths, messages, snippets and trace messages through `printable` (`internal/adapters/report/text.go`), which replaces control characters, U+2028, U+2029 and bidirectional controls with U+FFFD and tabs with a space. Skipped paths and reasons in `--stats` go through it as well. Snippets are cut at 200 bytes (`app.maxSnippetBytes`) and made valid UTF-8, which also removes a raw C1 byte such as `0x9b`. Messages built from source text quote it with escapes (`\x1b`, `\a`). SARIF is written with `encoding/json`, so control characters become `\u00XX`; the SARIF file carries no snippets. Rule ids and names reject control characters and whitespace (`rules.name`); rule prose rejects control characters other than newline and tab (`rules.text`). |
| Checked | A file named with an ESC sequence and a newline, a source line with CSI, OSC, BEL, a right-to-left override and a raw `0x9b` byte, and `$_GET["a<ESC>[2J<ESC>]0;pwn<BEL>b"]`: in text output, run through `cat -v`, no raw ESC, BEL or newline from the input reached the output. In SARIF the file name is `ev%1B%5B2Jil%0Aname.php` and the message is escaped. A 3 MB key in `$_GET["..."]` gives a 528 byte text report. |
| Residual | Error messages on stderr print command line paths unchanged (`sink-php: list sources: lstat ...`). Those paths are trusted input. Rule files from the scanned project choose the rule name, description and help text, and the help text is sent as `help.markdown` (`sarif.go`). A hostile rule file can put links or Markdown in front of a reviewer in the code scanning UI. |

### Malicious rule files

| Item | Detail |
| --- | --- |
| Attacker controls | The content of any rule directory passed with `--rules`, when it lives in the scanned repository. |
| Mitigation | Each file must be a regular file of at most 1 MiB (`rules.MaxFileSize`), checked before and during reading. Exactly one YAML document, nesting at most 32 levels (`maxDepth`), and no anchors, aliases, merge keys, explicit tags or duplicate keys. These are rejected by `walk` on the node tree before anything is decoded, so an alias is never expanded. Unknown keys are rejected, `version: 1` is required, names are at most 256 bytes, argument indexes at most 255, and at most 20 errors are reported. A panic in the YAML library is turned into an error (`parseFile`). A rule cannot reuse the id of a built-in rule. |
| Checked | `rules validate` on a nine-level alias bomb: refused at the first anchor, 0.00 s. A 100000-level nested flow sequence: refused by the YAML library's own depth limit (10000), no crash. A 2 MiB file: refused. An explicit `!!python/object/apply` tag: refused. A FIFO named `r.yaml`: "not a regular file". |
| Residual | A rule file can change what is found. A sanitizer that removes all kinds from a project function silences every finding that flows through it. Checked: with `removes: all` for `my_innocent_helper`, the XSS finding for `echo my_innocent_helper($_GET["a"])` disappears. Rules are meant to be extended, so this cannot be refused by the loader (gap 6). `os.DirFS` and `fs.Stat` follow symlinks, so a symlinked `r.yaml` inside a rule directory is read, whatever it points to. Checked with a link to `/etc/passwd`: only a generic format error was printed, no content. A message that echoes a value is possible for a file that already starts with `version: 1` and has an unknown key, because the key name is quoted in the error. |

### Malicious baseline

| Item | Detail |
| --- | --- |
| Attacker controls | The content of the file given with `--baseline`, when it is stored in the repository. |
| Mitigation | `report.ReadBaseline` reads at most 256 MiB (`maxBaselineBytes`), decodes with `encoding/json` (maximum nesting 10000) and keeps only the `sinkPhpFlow/v1` fingerprints. The file is data: it is never executed or used as a path. |
| Checked | A 100000-level nested JSON: refused ("exceeded max depth"). A 21 MB baseline with 300000 fingerprints: 0.27 s, 186 MB RSS. |
| Residual | A baseline hides every finding whose fingerprint it lists, by design. A fingerprint is a truncated SHA-256 of rule id, path, whitespace-squeezed line and origin line, so an attacker who can edit the baseline can list the fingerprints of their own findings. Checked: a one-entry baseline with the fingerprint of a finding removes it from the report and counts it as `findings in baseline`. Memory use is about 9 times the file size, so the 256 MiB limit allows about 2.3 GB. |

### Hiding findings

| Item | Detail |
| --- | --- |
| Attacker controls | The code and the tree layout. |
| Mitigation | When paths are skipped or analyzed in part, standard error gets one line: `sink-php: N paths were skipped or analyzed only in part; run with --stats to list them`. `--stats` lists them with a reason: files over 5 MiB, unreadable files, non-regular files, symbolic links (`symbolic link, not followed`), files with code nested deeper than 500 levels (`code nested deeper than 500 levels was not analyzed`), files over the time budget, and the directories `vendor` and `node_modules` (`directory left out of the scan`). `.git` is left out without a mention. Files with extensions `.php`, `.phtml`, `.inc`, `.php3`, `.php4`, `.php5` and `.php7` are scanned, in any letter case (`fs.Extensions`). Suppression comments are counted (`findings suppressed` in `--stats`) and `--no-suppressions` reports the findings they silence. A syntax error does not stop analysis: tree-sitter recovers and files with errors are counted. |
| Checked | See the list below. |
| Residual | Gaps 4 to 8. |

Checked, with the result of each. The "line" is what a scan prints; the exit code is the one of the tool.

- A tree with a 6 MB file, a file of mode 000, a FIFO, a symlink, 600 nested `if` blocks around `echo $_GET["a"]`, and `vendor`, `node_modules` and `.git` directories each holding a vulnerable file: stderr is `sink-php: 5 paths were skipped or analyzed only in part; run with --stats to list them`; `--stats` lists 7 entries (the five above and the two excluded directories). The vulnerable files in the excluded directories and the nested one produce no finding. Exit code 1 when other files have findings.
- The same kind of tree with no finding elsewhere (an oversized file and a symlink only): `0 findings in 0 files`, the stderr line above, exit 0. Without `--strict` a skipped input does not change the exit code; with it the scan exits with 2. The SARIF report names each skipped path in `runs[0].invocations[0].toolExecutionNotifications`.
- With `--stats` the stderr line is not printed; the list replaces it. The excluded directories appear only in that list, never in the stderr line.
- Suppression, same line: `// sink-php:ignore` silences every rule. `// sink-php:ignore php/reflected-xss -- reason` silences that rule. `// sink-php:ignore php/sql-injection` does not silence the XSS finding. Words without a `/` are read as a reason, so `// sink-php:ignore the id is checked above` silences every rule. The marker is found anywhere on the line: `$s = "sink-php:ignore";` after the statement also silences it, because the text is not required to be a comment.
- Suppression, line above: the marker counts only when the comment is alone on its line (`// ...`, `# ...`, `<?php // ...`). A marker after a statement (`$x = 1; // sink-php:ignore`) or a block comment followed by code does not silence the next line.
- `--no-suppressions` reports all of the above again. In the GitHub Action it is the input `suppressions: "false"` (`action.yml`).
- Of ten files with a syntax error around `echo $_GET["a"]`, eight still reported the finding. Two did not: `$x = [1,2 echo $_GET["a"];` and `try { echo $_GET["a"]; } catch { }`. Their syntax errors are counted in `--stats` only. A file PHP itself cannot parse does not run, but the tree-sitter grammar may differ from PHP in other places.
- A rule file in the scanned repository can silence findings, and a baseline lists fingerprints to drop (see the two sections above).
- When the dataflow of a function does not converge (`NotSolved`) or a summary keeps changing (`NotSettled`), analysis continues with the partial state. The count is printed only with `--stats` (`not converged`). No experiment reached this bound.

### Memory safety of the C parser

The PHP parser is tree-sitter, C code reached through cgo (`github.com/tree-sitter/go-tree-sitter` and `github.com/tree-sitter/tree-sitter-php`). It parses attacker-controlled bytes in the process of the tool. A memory error in it is not caught by Go: it can crash the scan or, in the worst case, run attacker code with the privileges of the scan. Go's recover does not help; the only `recover` in the code is in the rule loader.

What limits the exposure: the tree-sitter objects never leave `internal/adapters/phpfrontend`, which closes every tree before `Analyze` returns (`tree.Close`); one parser per worker; the file size limit; the parse budget; the frontend is fuzzed in CI for 20 s per run (`FuzzAnalyze`, `.github/workflows/ci.yml`) and covered by corpus tests. None of the experiments above crashed it. The residual risk is that of any C parser and is accepted: the mitigation is to keep the dependencies current (Dependabot, `govulncheck` in CI) and to run the scan in a runner without secrets it does not need.

### Supply chain

- Go modules are fixed by `go.mod` and checked against `go.sum`. The direct dependencies are `spf13/cobra`, `tree-sitter/go-tree-sitter`, `tree-sitter/tree-sitter-php` and `go.yaml.in/yaml/v4`. CI runs `go mod tidy -diff`, `govulncheck`, CodeQL, a secret scan and Scorecard. Dependabot updates modules and actions weekly (`.github/dependabot.yml`).
- Every third-party action in the workflows and in `action.yml` is pinned to a full commit SHA with a version comment. Every `actions/checkout` sets `persist-credentials: false`. Workflows start with `permissions: contents: read`; the jobs that upload SARIF add `security-events: write` (checked in `ci.yml`, `codeql.yml`).
- The Action builds sink-php from its own source at `${{ github.action_path }}` with `go build -trimpath`. The build uses the action's `go.mod` and `go.sum`, not the scanned repository's, and needs `go` and a C compiler on the runner. Users who pin the Action by commit SHA get the code they reviewed. No binary is downloaded.
- Residual: the Go toolchain version comes from `go.mod` and is downloaded by `actions/setup-go`. The `go run golang.org/x/vuln/cmd/govulncheck@v1.11.0` step in `ci.yml` is pinned by version, not by hash.

### The GitHub Action

- Script injection: the inputs are passed to the shell as environment variables (`SCAN_PATH`, `RULES_DIR`, `SARIF_FILE`, `FAIL_ON`, `SUPPRESSIONS`, `STRICT`) and quoted when used; no input is expanded inside the script text. The path is passed after `--`, so a value that starts with `-` cannot become a flag. The input `upload` appears only in an `if:` expression, compared with `'true'`.
- Token permissions: the scan step needs `contents: read`. The upload step needs `security-events: write`. The Action does not request any permission itself; the calling workflow grants it.
- The Action never runs code of the scanned repository, so a pull request cannot get code execution by being scanned. The two inputs that point into the workspace, `rules` and `sarif`, are read from and written to the checkout, which the pull request controls. A symlink at the `sarif` path is refused; a symlink in a parent directory of it is followed (gap 5). A rule directory from the pull request can silence findings (gap 6).
- `pull_request` from a fork: the token is read-only and has no secrets, so the upload to code scanning fails. That is a loss of the report, not of security. Use `upload: "false"` for forks. With `pull_request_target`, a workflow that checks out the head of the pull request and sets `rules` to a path in it gives the pull request control of the rules while the job has a write token. Do not combine them.
- `fail-on` defaults to `none`: the step never fails because of findings, which is by design (code scanning shows them). A caller who relies on the step as a gate must set it. A value that is not one of `any`, `low`, `medium`, `high`, `critical`, `none` makes the tool exit with 2 (`failThresholds` in `cmd/sink-php/cli.go`).
- `suppressions` defaults to `"true"`: a pull request that adds `sink-php:ignore` comments is scanned with them honoured unless the workflow sets it to `"false"` (gap 7). The Action has no input for `--baseline`. A skipped or partly analyzed file does not fail the step.

## Known gaps

Ordered by how much they matter. Each states how to reproduce it or how it was measured, and what would close it. Timings were taken while other work used the machine; sizes and trends are what matter.

1. **The work on one function is bounded by room, not by time.** Every block of a function has a state with an entry for each live variable, so thousands of branches over thousands of variables need room for their product. A loop of `if ($cN) { $vN = $v; } else { $v = $vN; }` statements (`while ($c) { ...; }` around N of them, `$v = $_GET["x"]` before the loop) is the test. The analysis counts the state entries it copies and gives up on a function past `maxStateEntries` (two million; the largest function of the programs measured copies 460000). Measured: 1000, 2000 and 4000 of these statements (42, 87 and 177 KB) take 0.3 to 0.45 s and about 300 MB each, and standard error says `the analysis of 1 functions was cut short; their findings may be incomplete`. A function that is cut short keeps the findings found so far and may miss others, which is a way to hide a flow in a very large function. Without `--strict` the exit code does not change; the SARIF report carries the same message as a notification. A function that reads the session or a database table is analyzed again each time what another function stores there grows, and every function is analyzed at most `maxRunsPerUnit` (48) times; one still changing at that bound keeps the findings found so far and is counted in the same message. The context is checked between functions only, and the taint analysis has no time budget of its own. Fix: check the context inside the solver loop.
2. **No total memory limit.** The per-file limit is 5 MiB, but the process holds the lowered form of every file until the whole-program analysis: 4.6 MB of statements on separate lines used 1.2 GB, 5.0 MB of statements on one line 2.2 GB (about 430 times the size), a 5.0 MB concatenation 941 MB. Workers run in parallel (one per core by default), so several such files add up; that product was not run. Fix: a cap on the total size of the IR, reported as a skip, and a bound on instructions per file.
3. **Include resolution grows with patterns times paths.** Each different pattern is checked once against every scanned path, first by the constant text it holds and then by the pattern itself. Files that each include a different computed path (`include "lib/xN" . $p . ".php"`): 30000 files take 9 s. The same pattern in every file is answered once (30000 files: 5.5 s). The matching engine is linear, so this is not a regular expression denial of service, but the product still grows. Fix: index the scanned paths by their last segment.
4. **What was skipped does not change the exit code unless asked.** Oversized, unreadable, non-regular, symlinked, over-budget and partly analyzed files are named on standard error (one line), by `--stats` and as notifications in the SARIF report. `--strict`, or `strict: "true"` in the Action, makes such a scan exit with 2; it is not the default, so a scan with only skipped input exits 0 with no result, and code scanning does not show notifications as alerts. The directories `vendor` and `node_modules` (any depth, fixed list) are listed with `--stats` and in the SARIF notifications, are never counted in the stderr line and do not fail a strict scan; `.git` is never listed. Fix: list the excluded directories in the stderr line.
5. **The report path is not fully protected.** A symlink in a parent directory of the output path is followed, and the check and the creation are separate calls. In the Action the default `sink-php.sarif` lies in the checkout, which the pull request controls. Reproduction: `ln -s ../real dirlink; sink-php scan --format sarif -o dirlink/out.sarif a.php` overwrites `../real/out.sarif`. The effect is truncation or corruption of a file the runner user can write; the content is JSON that the attacker influences only in part. Fix: open the output with `O_NOFOLLOW` after resolving its directory (or write to a temporary file in a directory the tool created and rename it), and have the Action write to `${RUNNER_TEMP}`. The refusal of a link should also come before the scan, so that no work is lost.
6. **A project rule file can silence findings.** A sanitizer with `removes: all` for a project function removes every finding that flows through it (checked with `my_innocent_helper`); a rule file can also lower a level or change the message and the help text, which reaches the code scanning UI as Markdown. The loader cannot refuse this, since extending the rules is the purpose of the option. Symlinked rule files are read through `os.DirFS`. Fix: in CI, take `--rules` from the base branch, not from the head of a pull request, and print the loaded rule files at the start of the output.
7. **Suppression comments are accepted from whoever writes the code.** The marker silences a finding when it appears anywhere on the line, in a string as well as in a comment, with or without rule ids. `--no-suppressions`, or `suppressions: "false"` in the Action, reports them, but it is not the default. A baseline file in the repository has the same effect. Fix: a way to read the baseline from the base branch, and a count of suppressions in the default summary.
8. **Recovery from syntax errors and the nesting limit can lose findings.** Two of ten broken files lost the finding (see "Hiding findings"). Code nested deeper than 500 levels is not analyzed; the file is listed as partial, but the finding is absent and the exit code is unchanged. Fix: the notices of gap 4, and for syntax errors a notice for each file that has them.
9. **The parser is C code.** A memory error in tree-sitter cannot be recovered in Go and no experiment found one; the exposure is described under "Memory safety of the C parser". Fix: run scans of untrusted changes in a runner without secrets, and keep the grammar and the runtime up to date.

## Reporting

Report vulnerabilities as described in `SECURITY.md`.
