# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub with the [report form](https://github.com/santyxswc/sink-php/security/advisories/new) (the repository's **Security** tab, **Report a vulnerability**). Do not open a public issue or pull request for a security problem.

Include the sink-php version or commit, how you ran it, and a minimal input that reproduces the problem. A crashing PHP file or rule file is the best report.

This is a personal project maintained on a best-effort basis. You will get an acknowledgement within 7 days. Fix timelines depend on severity and complexity, and I will keep you informed in the private advisory.

## Supported versions

Only the latest release, and the current `main` branch, receive security fixes.

## Scope

What the tool does with input it does not trust, and the gaps that are known, is described in the [threat model](https://github.com/santyxswc/sink-php/blob/main/docs/threat-model.md).

In scope:

- Crashes, hangs or unbounded resource use (memory, CPU, disk) when scanning malicious or malformed PHP input.
- Escape-sequence or control-character injection into terminal output, for example through file names or source snippets in reports.
- Path traversal or reads outside the scanned directory through a crafted repository, such as symbolic links.
- Malicious rule files that cause code execution, file access outside the intended paths, or the problems listed above.

Out of scope:

- False negatives and false positives of the analysis. These are ordinary bugs; please open a normal issue.
- Vulnerabilities in the PHP code that sink-php is scanning.
- Issues that need an attacker to already control the machine or the command line running sink-php.
