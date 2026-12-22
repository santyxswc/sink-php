# Regression corpus of published vulnerabilities

Each directory holds a minimal reproduction of one published and fixed flaw in an open-source PHP project. `vulnerable/` has the data-flow shape of the affected release, and `fixed/` has the shape after the fix. The files are written from scratch. They copy the shape of the flow (the source, the helpers, the objects, the includes and the sink), not the code of the project.

Markers, as trailing comments on the line where a finding is located:

* `expect: <rule-id>`: the analyzer reports this flow, and must keep reporting it.
* `todo: <rule-id> -- <cause>`: the flaw is real, the analyzer misses it.
* `fp: <rule-id> -- <cause>`: in a `fixed/` file, the analyzer still reports a flow that the fix closed. A file in `fixed/` without a marker must give no finding.

Date of the study: 2026-12-17. Analyzer: `sink-php` built from the commit that follows this study.

## Results

"Real" is the scan of the released source of the project. "Repro" is the scan of the files in this directory. Paths in "Vulnerable code" are relative to the root of the vulnerable release.

| ID | Project | Affected, fix | CWE | Vulnerable code | Real, vulnerable | Real, fixed | Repro | Cause of every "no" |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CVE-2026-48030 ([GHSA-jvc5-6g7q-c843](https://github.com/advisories/GHSA-jvc5-6g7q-c843)) | Pheditor | 2.0.1 to 2.0.3, fixed in 2.0.4 by [62b43df](https://github.com/pheditor/pheditor/commit/62b43df7cb8956a9b0deb9bec278ca8676c890c5) | CWE-78 | `pheditor.php:586` (`$_POST['dir']` read at :555) | yes: `pheditor.php:586:27`, source `$_POST["dir"]` at :555 | yes (the `$_POST["dir"]` finding is gone) | vulnerable: yes; fixed: silent | none |
| CVE-2025-64714 ([GHSA-g2j9-g8r5-rg82](https://github.com/advisories/GHSA-g2j9-g8r5-rg82)) | PrivateBin | 1.7.7 to 2.0.2, fixed in 2.0.3 by [4434dbf](https://github.com/PrivateBin/PrivateBin/commit/4434dbf73ac53217fda0f90d8cf9b6110f8acc4f) | CWE-98 | `lib/View.php:57` (`$_COOKIE['template']` read at `lib/TemplateSwitcher.php:124`) | yes: `lib/View.php:57:9`, source `$_COOKIE["template"]` at `TemplateSwitcher.php:124` | yes (the `$_COOKIE` finding is gone) | vulnerable: yes; fixed: silent | none; see note 1 on the trace |
| CVE-2026-62858 ([GHSA-f8ff-652m-j5rx](https://github.com/advisories/GHSA-f8ff-652m-j5rx)) | YOURLS | up to 1.10.4, fixed in 1.10.5 by [4e85972](https://github.com/YOURLS/YOURLS/commit/4e85972160a96e03a419a442d5bd8f21f2f02ddb) | CWE-98 | `includes/functions.php:1353` (`require_once`), reached from `yourls-loader.php:28` and `includes/functions-html.php:944` | yes: `includes/functions.php:1353:13`, source `$_SERVER["REQUEST_URI"]` at `includes/functions.php:1040` | no: still `includes/functions.php:1487:13` | vulnerable: yes; fixed: reported (`fp:`) | Fixed version: the fix is `str_replace(['../', '..\\'], '', ...)` in `yourls_get_request()`, a propagator, and `str_contains()` checks inside `yourls_is_page()`, a function of the program. Neither is a sanitizer or a guard. See note 2. |
| CVE-2017-11366 ([GHSA-jccv-3h4x-35mv](https://github.com/advisories/GHSA-jccv-3h4x-35mv)) | Codiad | up to 2.8.1, fixed in 2.8.3 by [b3645b4](https://github.com/Codiad/Codiad/commit/b3645b4c6718cef6de7003f41aafe7bfcc0395d1) | CWE-78 | `components/filemanager/class.filemanager.php:243` (fields set at :74 and :77 from `$_POST`) | yes: `class.filemanager.php:243:23`, but the only finding is named `$_GET` (`controller.php:56`); there is no `$_POST` finding | no: still `class.filemanager.php:243:23` | vulnerable: yes; fixed: silent | Vulnerable version: the `$_POST` flow is folded into the `$_GET` finding. Fixed version: fields of `$this` are not told apart. The object built at `controller.php:56` also holds `$_GET['path']`, which reaches the same `shell_exec` unquoted in 2.8.3. See note 3. |
| CVE-2024-40624 ([GHSA-fg86-4c2r-7wxw](https://github.com/advisories/GHSA-fg86-4c2r-7wxw)) | TorrentPier | up to 2.4.3, fixed in 2.4.4 by [ed37e6e](https://github.com/torrentpier/torrentpier/commit/ed37e6e522f345f2b46147c6f53c1ab6dec1db9e) | CWE-502 | `library/includes/functions.php:58` | yes: `functions.php:58:44`, source `$_COOKIE[$c_name]` | yes | vulnerable: yes; fixed: silent | none; see note 4 |
| CVE-2025-64519 ([GHSA-4rwr-8c3m-55f6](https://github.com/advisories/GHSA-4rwr-8c3m-55f6)) | TorrentPier | up to 2.8.8, fixed in 2.8.9 by [6a0f649](https://github.com/torrentpier/torrentpier/commit/6a0f6499d89fa5d6e2afa8ee53802a1ad11ece80) | CWE-89 | `modcp.php:77` and `:105` into `DB()->fetch_row()` at :115, run at `src/Database/Database.php:179` | yes: `src/Database/Database.php:179:29`, source `$_REQUEST[POST_TOPIC_URL]` at `modcp.php:77` | yes | vulnerable: yes; fixed: silent | none; see note 5 on the trace |
| CVE-2026-52881 ([GHSA-vcrw-4xvv-jh49](https://github.com/advisories/GHSA-vcrw-4xvv-jh49)) | MantisBT | up to 2.28.3, fixed in 2.28.4 by [297773f](https://github.com/mantisbt/mantisbt/commit/297773fbb238c39a153bd888431b41a176132098) | CWE-79 | `admin/install.php:766` (`printf` of `${'f_' . $t_key}`, written at :267) | yes: `admin/install.php:766:3`, source `$_GET[$p_var_name]` at `core/gpc_api.php:62` | yes (since v0.8.0) | vulnerable: yes; fixed: silent | none; see note 7 |
| CVE-2026-41655 ([GHSA-m3vp-3jjm-gpmx](https://github.com/advisories/GHSA-m3vp-3jjm-gpmx)) | Admidio | up to 5.0.8, fixed in 5.0.9 by [8d00eed](https://github.com/Admidio/admidio/commit/8d00eedfeb8bb2149a8ecc023941664b307c4a01) | CWE-22 | `src/Photos/ValueObject/ECard.php:77` (`$_POST` at `modules/photos/ecard_preview.php:34`) | yes: `ECard.php:77:24`, source `$_POST` at `ecard_preview.php:34` | no: still `ECard.php:77:24` | vulnerable: yes; fixed: reported (`fp:`) | The fix is a check inside `FormPresenter::validate()` (`src/UI/Presenter/FormPresenter.php:2137`): `in_array($fieldValues[$element['id']], array_column($element['values'], 'id'))`, then `throw`. Guards do not cross functions, the checked element has a computed key, and the list comes from the object. See note 6. |

Summary: the flow of the advisory is reported in 8 of 8 real vulnerable releases. In 1 of them (Codiad) it is named after the wrong source. The fixed release is silent on that flow in 5 of 8. The 3 fixed releases that are still reported fail for these reasons: another field of the same request reaches the same command (Codiad, plausibly a real flaw, see note 3), a text replacement is not a sanitizer (YOURLS), and a check on an element with a computed key is not followed (Admidio).

## Notes

1. **PrivateBin, trace.** The finding is right, but the trace shown is not the path of the exploit. It goes through `$page->assign('TEMPLATESELECTION', ...)` and `extract($this->_variables)` at `lib/View.php:56`, which adds the taint to the wildcard entry, so `$path` is read as tainted. The real path is the argument of `draw()` at `lib/Controller.php:493` into `getTemplateFilePath()`. Both have the same source location, so only the first trace found is kept. With the `extract()` line removed from a scratch copy, the finding stays and the trace follows the argument. The same `extract()` call gives four more findings at `View.php:57` (sources `$_GET` twice, `$_SERVER["HTTP_HOST"]`, `$_SERVER["REQUEST_URI"]`) in both releases. They are false positives: the array passed to `extract()` has fixed keys, none of them `path`. In 2.0.3 the cookie finding is silenced by `basename()` in `TemplateSwitcher::getTemplate()`, a sanitizer of the model, not by the whitelist `isTemplateAvailable()`, which is a check inside a callee.
2. **YOURLS.** In both releases `preg_match('@^(.+?)(\+(all)?)?/?$@', $request, $matches)` at `yourls-loader.php:28` taints `$matches`, and the trace reads `yourls_get_request()` → `yourls-loader.php:28 written to $matches by preg_match()` → `yourls-go.php:15 yourls_page()` → `yourls_include_file_sandbox()` → `require_once`. The fixed release is reported at `includes/functions.php:1487:13` with the same trace. The fix removes `../` and `..\` with `str_replace()`, which the model treats as a propagator, and refuses them with `str_contains()` inside `yourls_is_page()`, which is not a guard because it is inside a function of the program.
3. **Codiad.** The vulnerable release has no finding named `$_POST` at :243, although the injected values come from `$_POST`. `new Filemanager($_GET, $_POST, $_FILES)` brings both sources in on one line, and the taint reaches the sink as one item named after `$_GET`. The same happens in plain code: `$x = $_GET['a'] . $_POST['b']; echo $x;` gives one finding, named `$_GET["a"]`, while the two reads on separate lines give two findings. In the fixed release, `$this->path` comes from `$_GET['path']` through `cleanPath()`, which removes `../` only, and the controller checks it with `checkPath()`, a prefix test with `strpos(...) === 0`. It is joined unquoted into the same command at :243. The remaining finding is therefore plausibly a true positive that the CVE fix did not address. It was not verified by execution. The reproduction keeps only the fields that the fix changed, so its fixed file is silent.
4. **TorrentPier 2.4.4.** The fixed release has new findings from source `$_COOKIE` at `library/includes/ucp/bonus.php:18`, `:19`, `admin/admin_board.php:90`, `:91`, `:106`, `:107`, `search.php:330` and `tracker.php:328`. They are false positives, and all start where `library/config.php:452` stores `array_keys($_COOKIE)` three levels deep in `$bb_cfg['whoops']`. In `bonus.php`, `array_merge()` at `library/includes/init_bb.php:392` returns the join of all fields, so every key of `$bb_cfg`, such as `bonus_upload`, is tainted. In the other files, `$bb_cfg` is passed to `new Dbs()` at `common.php:106`, the database object is tainted as a whole, and the rows that `DB()->fetch_row()` returns carry the taint of the receiver.
5. **TorrentPier 2.8.8, trace.** The trace of the modcp finding takes one detour before the sink: `Database.php:179 passed to ->query()`, `Database.php:211 passed to ->sql_query()`, then `Database.php:179 reaches ->query()`. `$this->connection->query()` has a receiver of unknown class, so the callee is guessed by name, and `Database::query()` (line 211, which calls `sql_query()`) is one of the candidates. The connection is a Nette object, so the step through line 211 is not a path that runs.
6. **Admidio.** Both releases also report `ECard.php:77:24` from `modules/photos/ecard_send.php:35`. The advisory states that this path is not vulnerable: `admFuncVariableIsValid($_POST, 'ecard_template', 'file', ...)` refuses a name whose `basename()` differs from itself. That check is inside a function of the program, so it is not a guard.
7. **MantisBT.** `${'f_' . $t_key} = gpc_get(...)` writes a variable whose name starts with `f_`. Until v0.7.0 such a write tainted every variable, so the finding went through `$t_key`, the wrong argument, and the fixed release was reported too. Since v0.8.0 only the variables that start with `f_` are tainted. The trace shown for the vulnerable release names one of them, `$f_admin_password`, because the name read is known only by its start.

## Running the reproductions as tests

The directories are part of the test suite:

```sh
go test ./cmd/sink-php -run TestPublishedVulnerabilities
```

The test scans each `vulnerable/` and `fixed/` directory and compares the findings with the markers:

* a line marked `expect:` or `fp:` must be reported with that rule;
* a line marked `todo:` must not be reported, so that a new detection is noticed and the marker is updated;
* a line without a marker must not be reported.

## Reproducing the scans of the real projects

Build the analyzer, then clone each release into its own empty directory. The projects are only read, never run.

```sh
go build -o sink-php ./cmd/sink-php
mkdir cve && cd cve

git clone --depth 1 --branch 2.0.3 https://github.com/pheditor/pheditor pheditor-2.0.3
git clone --depth 1 --branch 2.0.4 https://github.com/pheditor/pheditor pheditor-2.0.4

git clone --depth 1 --branch 2.0.2 https://github.com/PrivateBin/PrivateBin privatebin-2.0.2
git clone --depth 1 --branch 2.0.3 https://github.com/PrivateBin/PrivateBin privatebin-2.0.3

git clone --depth 1 --branch 1.10.4 https://github.com/YOURLS/YOURLS yourls-1.10.4
git clone --depth 1 --branch 1.10.5 https://github.com/YOURLS/YOURLS yourls-1.10.5

git clone --depth 1 --branch v.2.8.1 https://github.com/Codiad/Codiad codiad-2.8.1
git clone --depth 1 --branch v.2.8.3 https://github.com/Codiad/Codiad codiad-2.8.3

git clone --depth 1 --branch v2.4.3 https://github.com/torrentpier/torrentpier tp-v2.4.3
git clone --depth 1 --branch v2.4.4 https://github.com/torrentpier/torrentpier tp-v2.4.4
git clone --depth 1 --branch v2.8.8 https://github.com/torrentpier/torrentpier tp-v2.8.8
git clone --depth 1 --branch v2.8.9 https://github.com/torrentpier/torrentpier tp-v2.8.9

git clone --depth 1 --branch release-2.28.3 https://github.com/mantisbt/mantisbt mantis-2.28.3
git clone --depth 1 --branch release-2.28.4 https://github.com/mantisbt/mantisbt mantis-2.28.4

git clone --depth 1 --branch v5.0.8 https://github.com/Admidio/admidio admidio-v5.0.8
git clone --depth 1 --branch v5.0.9 https://github.com/Admidio/admidio admidio-v5.0.9

for d in */; do ../sink-php scan --stats "$d" > "${d%/}.txt" 2> "${d%/}.err"; done
```

Each scan is a whole release. The largest, Admidio (297 files analyzed) and TorrentPier 2.4.x (240 and 238), take under 4 seconds of wall time each; the others take under 1.3 seconds. Find the finding of each row with, for example:

```sh
grep -A4 'pheditor.php:586:27: Untrusted data from `$_POST\["dir"\]`' pheditor-2.0.3.txt
grep -A10 'Database.php:179:29: Untrusted data from `$_REQUEST\[POST_TOPIC_URL\]`' tp-v2.8.8.txt
grep -A15 'REQUEST_URI"\]` reaches `require_once`' yourls-1.10.4.txt
```

The reproductions are scanned the same way, one directory at a time:

```sh
sink-php scan testdata/cves/CVE-2026-48030/vulnerable
sink-php scan testdata/cves/CVE-2026-48030/fixed
```

## How the cases were chosen

The candidates came from the GitHub Advisory Database (Composer ecosystem, CWE-78, 89, 22, 98, 94, 79 and 502), filtered by hand to small and medium projects in plain PHP with a public fix commit or tag. Each candidate was kept only after reading the vulnerable code and the fix diff. The selection is biased: cases were chosen among flaws that the analyzer could plausibly reach, meaning a source and a sink of its model with plain PHP in between. Large frameworks, CMS plugins with their own APIs, stored flows and flaws without a request source were left out. The results therefore say how the analyzer behaves on flows it is meant to handle. They do not estimate its recall on published PHP vulnerabilities in general.

Candidates examined and discarded:

* **RaspAP, CVE-2026-24788** (fix [f514f5a](https://github.com/RaspAP/raspap-webgui/commit/f514f5a12ef0c34853b5370ef55d630b499f977d)): the value goes through `$_SESSION['locale']` to `putenv()`. The session is followed, but `putenv` is not a sink of the model.
* **phpPgAdmin, CVE-2025-60797, CVE-2025-60798, CVE-2021-47853**: no fix commit and no fixed release.
* **OpenSTAManager, CVE-2025-69214**: no patched version and no fix commit in the advisory.
* **AVideo, CVE-2026-29058**: the advisory links no fix commit, and the repository is large.
* **TorrentPier, CVE-2024-1651**: no fixed version in the advisory. It overlaps CVE-2024-40624.
* **Pheditor, CVE-2026-54540 and CVE-2026-55578**: same sink as CVE-2026-48030, through `$_POST['command']`. They were left out as separate rows. The scans of 2.0.3 and 2.0.4 report `$_POST["command"]` at `pheditor.php:586:27`, which matches them. Their fixes, in 2.0.5 and 2.0.6, are allowlist and metacharacter checks and were not scanned.

## What was not verified

* No project was run, and no flaw was exploited. Whether a finding is real rests on reading the code and the advisory.
* Whether the `$this->path` flow in Codiad 2.8.3 (note 3) is exploitable.
* Whether the remaining `$_POST["command"]` finding in Pheditor 2.0.4 is closed by the fixes of 2.0.5 and 2.0.6.
