# Compatibility

sink-php follows [semantic versioning](https://semver.org) from version 1.0 on. This page says what a script, a CI job or a rule pack can rely on until version 2.0, and what may change in any release. `cmd/sink-php/contract_test.go` and `internal/adapters/rules/contract_test.go` fail when a change breaks what is promised here.

## What does not change before 2.0

| Surface | What is kept |
| --- | --- |
| Commands | `sink-php scan <path>` and `sink-php rules validate <dir>`. |
| Flags of `scan` | `--baseline`, `--fail-on`, `--format`, `--no-suppressions`, `--output` (`-o`), `--rules`, `--stats`, `--strict` and `--workers`, with the values they accept and their defaults. New flags may be added. |
| Exit status | 0, 1 and 2, as [the design document](design.md#exit-codes) defines them. |
| Rule files | A file with `version: 1` that loads today keeps loading and keeps its meaning. New keys may be added. A change that is not compatible gets `version: 2`, and version 1 is still read until 2.0. |
| Rule ids | The `php/...` ids of the shipped rules. New rules may be added, so a scan with `--fail-on any` may start to fail. |
| Ids of shipped entries | They are not removed or reused, since a project pack must not repeat one. New ids start with `php.` or `laravel.`. A pack that starts its ids, and the names of its kinds, with a prefix of its own (`acme-ldap`) never collides with a later release. |
| SARIF | Version 2.1.0, with the rule id, the location, the code flow and the fingerprint `sinkPhpFlow/v1` of each finding. A baseline written by 1.x is read by every later 1.x. |
| Suppressions | The comment `sink-php:ignore`. |
| GitHub Action | The inputs `path`, `rules`, `sarif`, `upload`, `fail-on`, `suppressions` and `strict`, and the outputs `sarif` and `findings`. |

## What may change in any release

- **The findings.** A release may report flaws that the one before missed, and stop reporting false positives. When that must not break a build, pin the version, or use a baseline and `--fail-on`.
- The reports `text` and `causes`, which are written for people. Programs should read the SARIF report.
- The wording of messages, of traces and of what `--stats` prints.
- `sink-php dump`, a tool to look inside the analyzer, and any flag that `--help` does not list.
- The Go packages. They are all under `internal/` and are not a library.
- Speed and memory use.

A finding keeps its fingerprint while the flow it describes stays the same. When a release follows a flow another way, its fingerprint may change, and a finding of the baseline then appears as new once.
