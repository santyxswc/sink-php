---
status: accepted
date: 2026-12-22
---

# Speed up the engine in Go, by order and parallelism, before considering another language

## Context and Problem Statement

A scan of the Laravel framework (3217 files, 590,000 lines) took about 6 seconds with v0.6.0. Every change that makes the analysis more precise makes it do more work, and a scan that is slow does not run on every pull request. Would rewriting the engine in Rust, or parts of it, be the way to make it fast?

## Decision Drivers

* The decision has to rest on a profile, not on the reputation of a language.
* The same input gives the same report, whatever the machine. A report that changes between runs is of no use in a baseline.
* `go install` keeps working, with a C compiler as the only extra.
* One person maintains the project.

## What the Profile Says

Of the 5.8 seconds of a profiled run:

* 4.6 seconds were the taint engine on **one** core. The files are parsed on all of them, and take about one second.
* The parser is tree-sitter, which is C already.
* The engine analyzed each function 2.7 times on average (123,547 analyses of 46,405 functions), because it took them in the order of the files and went back to a function each time one it calls changed.
* A sixth of all processor time was the Go binding of tree-sitter, which routes every `malloc` and `free` of the C library through Go and back to C.

## Considered Options

1. Order the functions by the call graph, analyze independent ones at the same time, and fix what the profile shows
2. Rewrite the taint engine in Rust and call it through a C interface
3. Rewrite the whole tool in Rust

## Decision Outcome

Chosen option: 1. The time went into repeated work and idle cores. A faster language would have repeated the same work on the same one core.

* The call graph is built before the analysis, and its strongly connected components give the order: callees first, and a group of functions that call each other until it settles.
* Functions that do not depend on each other form a batch. Each is analyzed against what was known before the batch, and the results are merged in the order of the program, so the number of workers cannot change the report.
* Traces share their tails between summaries, and are written out only for findings.
* On Linux the parser uses the memory functions of C directly.

Median of three runs, AMD Ryzen 7 5700G (8 cores, 16 threads), against the published v0.6.0 binary:

| Project | v0.6.0 | Now |
| --- | --- | --- |
| Laravel framework | 6.12 s | 1.38 s |
| Admidio 5.0.8 | 3.93 s | 0.93 s |
| TorrentPier 2.8.8 | 1.82 s | 0.42 s |
| DVWA | 0.11 s | 0.07 s |
| Hostile file of 197 KB (see the threat model) | 3.38 s | 0.33 s |

The changes to precision that followed (fields across calls, validators of the program) cost about 18% on the Laravel framework: 1.39 s before them and 1.64 s after, median of five interleaved runs with other programs running.

### Consequences

* Good, because the analysis of a function runs 1.1 times on average on Laravel.
* Good, because each test of the engine now also checks that the result is final, by analyzing every function once more, and that one worker and four give the same report. The first run of that check found a real defect: a summary that gained a new source was taken for unchanged when the kinds of taint were the same, and some flows were lost depending on the order.
* Neutral, because on one core the gain on Laravel is small (6.8 s with one worker against 1.4 s with sixteen): there, parsing dominates.
* Bad, because code that runs inside an analysis must not write to shared state. The race detector runs over the tests in CI.
* Bad, because the memory functions are set through a weak C symbol, on Linux only.

### When to Reconsider

If a profile shows the lowering or the engine limited by the garbage collector or by calls into C. Today the collector takes about 9% of the processor time.

## More Information

The schedule is in `internal/taint/schedule.go`, the batches in `internal/taint/engine.go`, and the memory functions in `internal/adapters/phpfrontend/alloc_linux.go`.
