# Architecture decision records

Decisions that shape sink-php, written in the [MADR](https://adr.github.io/madr/) format. Each record states the problem, the options that were considered, the choice and what it costs.

| ADR | Decision |
| --- | --- |
| [0001](0001-php-parser.md) | Parse PHP with the tree-sitter grammar on its C runtime |
| [0002](0002-intermediate-representation.md) | Lower PHP to a non-SSA three-address IR over basic blocks |
| [0003](0003-rule-format.md) | Describe taint knowledge as YAML models joined to finding rules by taint kind |
| [0004](0004-engine-performance.md) | Speed up the engine in Go, by order and parallelism, before considering another language |

A record is not edited once accepted, except to fix errors. A decision that changes gets a new record that supersedes the old one.
