# sink-php

**English** | [Español](README.es.md)

Interprocedural taint analysis for PHP and Laravel, shipped as a single Go binary, with SARIF output.

The name comes from taint analysis: a *sink* is the dangerous function that untrusted data must never reach.

> **Status: 1.0.** It follows untrusted data across functions, methods and files, understands Laravel and Blade, reports seven kinds of flaw with a full trace, and fits into CI through SARIF and a GitHub Action. Commands, rule files and SARIF output [stay compatible until 2.0](docs/compatibility.md).

![sink-php reports a stored XSS that crosses two files and a table, and reports nothing once the output is escaped](docs/demo/demo.gif)

A stored XSS that crosses two files and a database table, with its trace, and the scan after the fix. [How it works and what went wrong on the way](docs/writeup.md).

## Try it

Building needs Go and a C compiler, because the parser is linked through cgo.

```console
$ go build -o sink-php ./cmd/sink-php
```

Releases from v0.3.0 on also carry a Linux x86-64 binary, built by the release workflow, with its SHA-256, a CycloneDX bill of materials and signed attestations of both. To check a download against the workflow that built it:

```console
$ sha256sum --check --ignore-missing checksums.txt
$ gh attestation verify sink-php_<version>_linux_amd64.tar.gz --repo santyxswc/sink-php
```

Take a small file, `demo.php`:

```php
<?php
function find_user($db, $name) {
    return mysqli_query($db, "SELECT * FROM users WHERE name = '" . $name . "'");
}
$db = mysqli_connect('localhost', 'app', 'secret', 'shop');
find_user($db, $_GET['name']);
```

```console
$ ./sink-php scan demo.php
demo.php:3:12: Untrusted data from `$_GET["name"]` reaches `mysqli_query()` [php/sql-injection]
    return mysqli_query($db, "SELECT * FROM users WHERE name = '" . $name . "'");
      1. demo.php:6  user input enters through `$_GET["name"]`
      2. demo.php:6  passed to `find_user()`
      3. demo.php:3  reaches `mysqli_query()`

1 finding in 1 file
```

The finding is at the sink and the numbered trace walks back to the source, through the call.

The exit status is 0 when nothing is reported, 1 when there are findings and 2 when the scan could not run. Other options:

```console
$ ./sink-php scan --format sarif -o results.sarif --stats path/to/project
```

`--format sarif` writes SARIF 2.1.0, `--format causes` shows [the steps that most findings share](docs/design.md#causes), which is where to start on a large project, `--format candidates` lists as JSON [the project's own functions that the data of the findings came out of](docs/design.md#candidates), which a tool can then test, `-o` writes the report to a file and `--stats` prints parse and analysis statistics to standard error. `--fail-on high` keeps exit status 1 for findings of high or critical severity only; the report still lists every finding. `--no-suppressions` reports the findings that `sink-php:ignore` comments silence, which is useful when you scan somebody else's change. Files ending in `.php`, `.phtml`, `.inc`, `.php3`, `.php4`, `.php5` and `.php7` are scanned. Symbolic links and the `vendor` and `node_modules` directories are not entered. Standard error says how many paths were skipped, `--stats` and the SARIF report list them, and `--strict` makes a scan that skipped any of them exit with status 2. Run `./sink-php scan --help` for the rest.

## What it finds

```console
$ ./sink-php rules list
php/sql-injection                CWE-89   SQL injection
php/reflected-xss                CWE-79   Reflected cross-site scripting
php/command-injection            CWE-78   OS command injection
php/file-inclusion               CWE-98   File inclusion
php/path-traversal               CWE-22   Path traversal
php/code-injection               CWE-94   Code injection
php/unsafe-deserialization       CWE-502  Unsafe deserialization
```

Every finding carries its trace, from the source through each propagation step to the sink.

## What it understands

- **Across code.** Functions, methods and static calls, within a file and between files. `include` and `require` are followed when the path is constant or has a constant directory.
- **Kinds of taint.** A value can be safe for HTML and still dangerous for SQL. `htmlspecialchars` clears the HTML kind and leaves the SQL kind; `intval` clears both.
- **Sanitizers.** Escaping and casting functions clear the kinds they protect. Prepared statements are not sanitizers: concatenating into `prepare()` is still injection.
- **SQL quoting context.** `mysqli_real_escape_string` and `addslashes` protect a value between quotes only. `"WHERE n = '$id'"` is clean and `"WHERE id = $id"` is reported, with a trace step that says the value was placed outside quotes.
- **Validation guards.** On the branch where a check passed, the value is treated as safe: `is_numeric` and the other type checks, `in_array` against a trusted list, an anchored regular expression, a comparison with constants.
- **Fields.** Array elements and object properties are tracked one level deep.
- **Laravel.** Request input, `DB::` raw SQL and the `*Raw` query builder methods, controller action parameters, and the data passed to views.
- **Blade.** Templates are translated to PHP line by line, so `{!! !!}` is traced back to the request that produced the value.

A Laravel example from `testdata/cases/laravel_app`:

```php
// ProfileController.php
return view('profile.show', ['bio' => $request->input('bio')]);
```

```blade
{{-- show.blade.php --}}
<div class="bio">{!! $bio !!}</div>
```

```console
$ ./sink-php scan testdata/cases/laravel_app
...
testdata/cases/laravel_app/resources/views/profile/show.blade.php:6:28: Untrusted data from `->input()` reaches `echo` [php/reflected-xss]
    <div class="bio">{!! $bio !!}</div> {{-- expect: php/reflected-xss --}}
      1. testdata/cases/laravel_app/app/Http/Controllers/ProfileController.php:17  user input is returned by `->input()`
      2. testdata/cases/laravel_app/resources/views/profile/show.blade.php:6  reaches `echo`
```

## Using it in a project

**Suppress a finding.** Put a comment on the line of the finding or the line above it. The reason after `--` is for readers:

```php
// sink-php:ignore php/sql-injection -- the table name comes from a constant list
```

Without rule ids it silences every rule on that line. `--no-suppressions` ignores these comments.

**Report only new findings.** Pass the SARIF report of an earlier scan:

```console
$ ./sink-php scan --format sarif -o old.sarif .
$ ./sink-php scan --baseline old.sarif .
```

Findings already in the baseline are not reported. Fingerprints do not depend on line numbers, so a finding that moved is still recognized.

**Add project rules.** `--rules dir` loads rule files on top of the built-in ones and can be repeated. A custom sink:

```yaml
version: 1
sinks:
  - id: app.run-report
    function: run_report
    arg: 0
    kind: sql
```

Check the files with `./sink-php rules validate path/to/rules`, which reports the first problem as `file:line:column`. The built-in packs in `rules/` show the other entries: sources, sanitizers and guards.

**GitHub Action.** It builds the analyzer on the runner, scans the repository and uploads the SARIF to code scanning. Pin a commit or a tag, not a branch.

```yaml
name: sink-php
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: santyxswc/sink-php@<commit-or-tag>
```

Inputs: `path` (default `.`), `rules` (project rules directory), `sarif` (report path, default `sink-php.sarif`), `upload` (default `true`), `fail-on` (`any`, `low`, `medium`, `high` or `critical`; the default, `none`, never fails the step) and `suppressions` (`false` reports findings that `sink-php:ignore` comments silence, for scans of pull requests from outside) and `strict` (`true` fails the step when a file was skipped or its analysis was cut short). Outputs: `sarif` and `findings`, the number of findings.

## Why another analyzer

- CodeQL, the engine behind GitHub's native code scanning, does not support PHP.
- Semgrep Community Edition limits taint tracking to a single function.
- Psalm performs whole-program taint analysis for PHP and is the reference this project is measured against.

sink-php does not claim to be first. Its goals are narrower:

- One binary, with no PHP runtime and no Composer install needed to scan a project.
- A Laravel model that connects controllers to Blade views, so `{!! $name !!}` is traced back to the request that produced it.
- Findings that explain themselves: the whole source-to-sink path, in the terminal and in Code Scanning.
- A reproducible benchmark that publishes where the tool fails, not only where it succeeds.

## How it works

```mermaid
flowchart LR
    A[PHP and Blade files] --> B[Frontend<br/>tree-sitter,<br/>Blade to PHP]
    B --> C[Three-address IR]
    C --> D[CFG per function]
    D --> E[Taint engine<br/>summaries, call graph,<br/>includes]
    R[YAML rules] --> E
    E --> F[Filters<br/>suppressions, baseline]
    F --> G[Text and SARIF]
```

The decisions that shape the analysis:

- **Taint has kinds.** A value is tainted for `sql`, for `html`, or for both. `htmlspecialchars` clears `html` and leaves `sql`; `intval` clears both. A single "sanitized" flag would miss `htmlspecialchars($_GET['q'])` inside a SQL query.
- **Sinks are argument positions.** In `prepare($sql)` the query string is a sink and the bound parameters are not.
- **Function summaries.** Each function is summarized once (which parameter reaches which sink or the return value) and the summary is applied at every call site, bottom-up over the call graph.
- **Blade compiles to PHP.** Templates are lowered to PHP with line numbers preserved and analyzed by the same pipeline. A view is analyzed as file-level code that receives the keys of the data passed to `view()` as variables.
- **Rules are data.** Sources, sinks, sanitizers and guards live in YAML. Adding a CWE should not require touching the engine.

## Results

Every finding on DVWA was reviewed by hand. Precision, recall and the cause of each miss are published in [docs/evaluation.md](docs/evaluation.md). For performance, the Laravel framework sources (3,217 files, about 590,000 lines) are scanned in about 2.5 seconds using about 950 MB on an 8-core desktop, with 0 findings.

Psalm 7.44.0 and Semgrep Community Edition 1.190.0 were run on the same DVWA commit and scored against one list of 65 vulnerable locations, read by hand. Precision and recall: sink-php 84.9% and 95.4%, Psalm 53.2% and 38.5%, Semgrep CE 71.4% and 30.8%. Neither Psalm nor Semgrep CE reports a listed location that sink-php misses; the three that sink-php misses are DOM XSS, which no tool here reports. One scan of DVWA takes 0.08 s with sink-php, 2.1 s with Semgrep CE and 8.6 s with Psalm (median of three runs). DVWA is also the target sink-php was improved against, version after version, so its recall there is an upper bound; the other two tools ran with their defaults. The benchmark runs with one command, `bench/run.sh`; the tables and the reading are in [docs/evaluation.md](docs/evaluation.md#comparison-with-psalm-and-semgrep).

The analyzer is also run on eight published and fixed vulnerabilities in open-source PHP projects: Pheditor, PrivateBin, YOURLS, Codiad, TorrentPier (two), MantisBT and Admidio. The flow of the advisory is reported in all 8 of the vulnerable releases. In 1 of them (Codiad) it is named after the wrong source. The fixed release is silent on that flow in 5 of 8; in the other three the fix is a check or a text replacement that the analyzer does not understand, or another field of the request still reaches the same command. The cases were chosen among flaws the analyzer could plausibly reach, so these numbers describe flows it is meant to handle and are not an estimate of its recall. The reproductions run as tests, and the corpus lists each cause: [testdata/cves/README.md](testdata/cves/README.md).

## Limitations

sink-php is not sound and does not claim to be. No findings does not mean the code is safe. Known gaps:

- Second-order flows are followed through `$_SESSION` and through database tables whose `INSERT`, `UPDATE` and `SELECT` are written in the code. Prepared statements are followed inside one function. Query builders, ORMs and files are not followed.
- No DOM XSS or JavaScript analysis.
- HTML context is not tracked. SQL quoting context is read only where a string is built with `.`, `.=` or interpolation: `sprintf`, `str_replace` and `strtr` are not read, so a value escaped for a quoted string and placed by them is treated as safe. Only single and double quotes count, and SQL comments are not parsed.
- Validation is understood when it is a check of PHP or a function of the program that checks a parameter or an element of the request, also when the answer is kept in a variable. An answer kept in a property or an array is not followed.
- Dynamic features are approximated: `$$x`, `eval`, reflection, dynamic calls, and includes without a constant directory.
- References and aliasing (`&$x`) are not tracked, except for parameters passed by reference and `foreach` by reference.
- Laravel is the only framework modeled.
- Of an object that comes from a container of services, only what its constructor takes from the request is seen.
- Precision on large applications is low. In random samples of findings on two real projects, each checked in the code, none of 60 was real in v0.5.0, 3 of 60 midway to v0.6.0 and 11 of 60 (18%) after it. Those two projects were also used to improve the tool. On four others that were not, none of 120 was real: 60 in FreshRSS and Piwigo, and 60 in Cacti and osTicket. The findings went from 1,459 to 35 on one project and from 721 to 56 on the other; what is left is still mostly noise, [with its causes](docs/evaluation.md#large-real-projects).

See [docs/design.md](docs/design.md) and [docs/evaluation.md](docs/evaluation.md) for the full list.

## Roadmap

Done:

- CLI, tree-sitter parsing, SARIF output and the first Code Scanning upload (v0.1.0).
- Three-address IR, control-flow graphs and taint analysis across functions, methods and files, with traces.
- Seven rules, validation guards and project rule packs.
- Laravel sources and sinks, Blade translation and controller-to-view flows.
- Suppression comments, baseline, fingerprints and the GitHub Action.
- Evaluation on DVWA.
- SQL quoting context for escaping functions.
- Benchmark against Psalm and Semgrep CE on DVWA and on the CVE reproductions.
- Second-order flows through the session and through database tables, with prepared statements.
- Releases with checksums, a bill of materials and signed attestations.
- Commands, rule format and SARIF output that stay compatible until 2.0 (v1.0.0).

Next:

- Benchmark against Psalm and Semgrep CE on the released source of the CVE projects.
- Second-order flows through query builders.
- Precision on large applications.

## Documentation

- [docs/writeup.md](docs/writeup.md): how the tool works, in one read, with the mistakes made on the way.
- [docs/design.md](docs/design.md): the IR and the taint analysis.
- [docs/evaluation.md](docs/evaluation.md): results on DVWA and the comparison with Psalm and Semgrep.
- [bench/README.md](bench/README.md): the comparison benchmark, how to run it and how it scores.
- [docs/rules.md](docs/rules.md): how to write rule files.
- [docs/compatibility.md](docs/compatibility.md): what stays the same until version 2.0, and what may change in any release.
- [docs/threat-model.md](docs/threat-model.md): what the tool trusts, what it does with hostile input, and what it does not protect against.
- [testdata/cves/README.md](testdata/cves/README.md): the corpus of published vulnerabilities, with results and the cause of each miss.
- [docs/adr/](docs/adr/): architecture decision records.
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [SECURITY.md](SECURITY.md)

## Responsible use

Run sink-php on code you own or are authorized to assess. Reproduce any finding only in your own environment, report it privately to the maintainers, and do not publish details before a fix is available. Testing systems without authorization may be a crime; in Colombia, Ley 1273 de 2009 covers unauthorized access and data interception.

## License

Apache-2.0. See [LICENSE](LICENSE).
