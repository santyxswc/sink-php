# Benchmark: sink-php, Psalm and Semgrep CE on DVWA

This directory runs three PHP taint analyzers on the same commit of DVWA
(Damn Vulnerable Web Application) and scores each one against the same hand
made list of vulnerable locations. The results and their reading are in
[docs/evaluation.md](../docs/evaluation.md#comparison-with-psalm-and-semgrep).

What is measured, per tool:

* True positives: known vulnerable locations the tool reports.
* False positives: reported locations that were read by hand and cannot be
  exploited. Each has a one-line reason in `dvwa-triage.csv`.
* Misses: known vulnerable locations the tool does not report.
* Precision, TP / (TP + FP), and recall, TP / known locations, overall and per
  CWE class.
* Wall time and peak memory of one scan, median of three runs.

Only the seven classes sink-php covers are scored: SQL injection (CWE-89),
XSS (CWE-79), command injection (CWE-78), file inclusion (CWE-98), path
traversal (CWE-22), code injection (CWE-94) and unsafe deserialization
(CWE-502). What the other tools report outside them is listed, with a count
per rule, and not scored.

## Running it

```sh
bench/run.sh
```

The script builds sink-php from this checkout, fetches DVWA at commit
`5c41a21910ff71d9aabfa356193c2fb9af035661`, installs Psalm, downloads the
Semgrep rule packs, runs the three tools three times each, and prints the
tables. Everything it downloads or writes goes to `bench/.work`, which git
ignores. Results are left in `bench/.work/results/`:

| File | Content |
|------|---------|
| `sink-php.sarif`, `psalm.json`, `semgrep.json` | Raw output of the last run of each tool |
| `findings.csv` | All findings in one shape: tool, CWE class, rule, file, line, end line, trace |
| `verdicts.csv` | The same findings with their verdict (TP, low impact, FP) and the entries they matched |
| `score.json` | The numbers of the printed tables |
| `time/` | `time -v` output of every run |
| `*.version`, `semgrep-rules.sha256` | Versions and rule pack hashes actually used |

Environment variables:

| Variable | Default | Meaning |
|----------|---------|---------|
| `BENCH_WORK` | `bench/.work` | Work directory |
| `BENCH_RUNS` | `3` | Timed runs per tool |
| `SEMGREP` | `semgrep` | Semgrep executable |
| `SEMGREP_ANY_VERSION` | unset | Set to `1` to accept a Semgrep other than the pinned version |

The script waits before each scan while the machine has less than 8 GB of
memory available, and Psalm's container is limited to 8 GB.

DVWA is only read. It is never executed, and no installer or Composer script
of it is run.

## Requirements

* Go, the version in `go.mod`, and a C compiler (the tree-sitter grammar is
  built with cgo).
* Docker, usable by the current user. Psalm runs in it.
* Semgrep 1.190.0 (`pip install semgrep==1.190.0`).
* git, curl, python3 and GNU time at `/usr/bin/time`.

## Tools and versions

| Tool | Version | How it is pinned | Configuration |
|------|---------|------------------|---------------|
| sink-php | this checkout | built by the script | Built-in rules. `sink-php scan . --format sarif` |
| Psalm | 7.44.0 | `psalm/composer.json` and `psalm/composer.lock`, installed with `--no-scripts --no-plugins` in the image `composer:2.11.4` (PHP 8.5.14), pinned by digest | `psalm/psalm.xml`; `psalm --taint-analysis --threads=4 --no-cache --output-format=json` |
| Semgrep Community Edition | 1.190.0 | the script checks the version | Registry packs `p/php` and `p/phpcs-security-audit`; `semgrep scan --metrics=off -j 4 --json` |

Psalm's configuration is the default with two additions: `allFunctionsGlobal`
and `allConstantsGlobal`. Psalm's own messages suggest them for code without
an autoloader ("consider enabling the allFunctionsGlobal config option if
scanning legacy codebases"); without them it does not know DVWA's helper
functions. No Psalm plugin is used. The `composer` image has no `pcntl`
extension, so Psalm runs on one process whatever `--threads` says.

Semgrep runs without login and with metrics off, so only Community Edition
rules and the Community Edition engine are used. Its taint analysis stays
inside one function: a value that crosses a function call or an included
file is not followed.

Registry packs are not pinned: semgrep.dev serves the current version of a
pack. The script downloads each pack once into the work directory, records
its SHA-256 in `results/semgrep-rules.sha256`, and warns when it differs from
`semgrep-rules.sha256`, the hashes of the packs the published numbers were
made with. The packs are not copied into this repository; semgrep.dev
distributes them under its own rules license.

### Rule classes

`normalize.py` maps each rule to a class by what its sinks are. Where a
registry rule's CWE metadata disagrees with its sinks, the sinks win:
`exec-use` (metadata CWE-94) and both `tainted-exec` rules are command
injection; `eval-use` (metadata CWE-78) is code injection;
`tainted-filename` (metadata CWE-918) has file functions as sinks and is path
traversal; `extract-user-data` (metadata CWE-502) reports `extract()` and is
out of scope. Psalm's `TaintedTextWithQuotes` is its HTML taint for values
that may hold quotes, so it counts as XSS.

## Ground truth and matching

`dvwa-truth.csv` lists every known vulnerable location: an id, the class, the
locations, optional shared sinks, the impact, the DVWA module and level it
belongs to, and where it comes from. Its origin is:

* `evaluation`: the 25 intended weaknesses of DVWA in scope and the other
  flaws found while triaging the 97 findings of sink-php, both from
  [docs/evaluation.md](../docs/evaluation.md).
* `psalm` or `semgrep`: a finding of that tool that matched no entry, was read
  in the DVWA source, and was judged real. All tools are then scored on it.

Findings of any tool that were read and judged not exploitable are in
`dvwa-triage.csv` with the reason. The scorer stops with an error when a
finding matches neither file, so every reported location has been read.

A location is `file:line` or `file:first-last`, relative to the DVWA root.
Tools report different lines of the same flaw: sink-php and Psalm report the
call that receives the value, Semgrep often reports the line that builds the
string (`$query = "... '$id'"` one line above `mysqli_query`). Each entry
therefore lists the sink statement and the statement that builds its
argument. A finding matches an entry when its class is one of the entry's
classes and its reported line range overlaps one of the locations.

Shared sinks are statements that many flows reach. Every DVWA page passes its
HTML to `dvwaHtmlEcho()`, so most XSS findings of sink-php and Psalm are
located at `dvwa/includes/dvwaPage.inc.php:389`. A finding located at a shared
sink matches an entry only when a step of its trace falls on one of the
entry's locations, which are in the module's own file. Semgrep gives no trace
in its JSON output, and it never reports at a shared sink.

One entry, `view_help.php:22`, accepts three classes: the file named by the
request is read and its contents are passed to `eval`, so it is path
traversal, file inclusion and code injection at once.

Counting:

* Several findings on the same entry count as one true positive.
* Entries of low impact (a real flow whose effect is not a meaningful
  vulnerability, as defined in the evaluation) are neither TP nor misses;
  findings on them are not false positives either.
* Each triage entry is one location and counts as one false positive. A tool
  that reports two flows to the same false location gets one FP.
* A wrong flow reported at a location that is a real vulnerability is not
  counted as an FP. Psalm reports `bac/source/medium.php:73` twice, once from
  `X-Forwarded-For` (real) and once from `user_id` (checked by `preg_match`);
  it gets one TP.
* A finding located at a shared sink is credited only for the entry its
  trace goes through. sink-php and Psalm keep one trace per source and sink,
  so a finding that stands for two pages counts for one: the flow from
  `change_user_details.php` to the `bac` profile is credited for the low
  page, and the medium page (`bac/source/medium.php:28-38`), which prints the
  same columns, is not a separate entry.

## Threats to validity

* One target. DVWA is small and written to be vulnerable, so most of what any
  tool reports is real. The precision numbers would be lower on ordinary code.
* The ground truth is made by the author of sink-php. The list started from
  the triage of sink-php's own findings, which favours flaws that sink-php can
  express. Flaws that no tool reports and that were not found by reading are
  absent: for example the `mysqli_error()` messages that several pages print
  were not reviewed. Every flaw found by Psalm or Semgrep was added, and
  sink-php is scored as missing it.
* Verdicts come from reading the code. DVWA was not run. The three XSS
  findings in SQLite error messages were checked by running the same SQLite
  calls in a separate PHP script, not in DVWA.
* Semgrep Community Edition is compared, not Semgrep Pro, whose engine follows
  values across functions and files. Only two registry packs are used;
  Semgrep users often write their own rules.
* Psalm runs without a framework plugin, with the default rules, and with the
  two configuration options above. DVWA has no autoloader and builds the path
  of each level's file at run time, which hurts Psalm more than it would on a
  Composer project.
* Default configurations for Psalm and Semgrep, and no rule written for DVWA
  in any tool. But `sink-php` was developed with DVWA in view: the quoting
  context, the session and table stores and the error messages of failed
  queries were each added after a version of this evaluation listed the miss
  they close, the last one after this benchmark showed that Psalm found it.
  Each is a general model, tested on other code, but the recall of `sink-php`
  here is that of a tool measured on the target it was improved against. The
  other two tools had no such chance.
* Counting by location hides how many findings a user reads. The `Findings`
  column gives the raw number per tool.
* Times were measured on a shared machine with other work running; they
  vary between runs, Psalm's most.
