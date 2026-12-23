# Evaluation

This document measures the precision and recall of `sink-php` on DVWA (Damn
Vulnerable Web Application), a public PHP application built to be vulnerable
for training.

What was measured:

* Precision: every finding of one scan was reviewed by hand against the DVWA
  code along its trace, and classified.
* Recall: for every DVWA module whose intended weakness falls under one of the
  seven rules, each of the low, medium and high levels was read to decide
  whether the weakness is present in that level's code, and whether the scan
  reported it.
* Comparison: Psalm and Semgrep Community Edition were run on the same commit
  and scored against the same list of vulnerable locations, with the time and
  memory of each tool. See
  [Comparison with Psalm and Semgrep](#comparison-with-psalm-and-semgrep).

| Item | Value |
|------|-------|
| Tool | `sink-php` v0.6.0 |
| Target | DVWA, upstream `master`, commit `5c41a21910ff71d9aabfa356193c2fb9af035661` (2026-12-11) |
| Date | 2026-12-22 |
| Command | `sink-php scan . --stats -o dvwa-eval.txt`, run from the DVWA root |
| Rules | the built-in pack: `php/sql-injection`, `php/reflected-xss`, `php/command-injection`, `php/file-inclusion`, `php/path-traversal`, `php/code-injection`, `php/unsafe-deserialization` |
| Sources | `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`; the request-controlled keys of `$_SERVER` (`HTTP_*`, `REQUEST_URI`, `PHP_SELF`, ...); `$_FILES[...]['name']`, `['type']` and `['full_path']`; `file_get_contents('php://input')` and `fopen('php://input')` |
| Scan statistics | 176 files, 13562 lines, 0 syntax errors, 364 functions lowered and analyzed, 0 opaque instructions, 0 not converged |

How findings were judged. Each finding is one (source, sink) pair. A finding
is a **TP** when an attacker who controls the source can cause the effect the
rule names at that sink. It is **true flow, low impact** when the data does
reach the sink unchanged but the effect is not a meaningful vulnerability (the
reason is given). It is an **FP** when the flow cannot be exploited. DVWA was
not run: every verdict comes from reading the code. Where a verdict depends on
runtime behaviour, the row says so.

Limits. This is one application of 176 files. It is small, and most of its
code is written to be vulnerable, which favours a high hit rate. Several
findings come in pairs that only differ by an OS branch (`ping` on Windows or
Unix) or a database branch (MySQL or SQLite); only one of each pair runs in a
given installation, and both are counted. The numbers below say how the tool
behaves on this code, not on PHP applications in general.

## Summary

Precision (97 findings):

| Verdict | Count |
|---------|-------|
| TP | 72 |
| True flow, low impact | 12 |
| FP | 13 |
| **Total** | **97** |
| Precision, TP only | 72 / 97 = 74.2% |
| Precision, TP and true flows | 84 / 97 = 86.6% |

Recall (in-scope intended weaknesses, module x level, low/medium/high only):

| Item | Count |
|------|-------|
| In-scope units | 25 |
| Detected | 22 |
| Missed | 3 |
| **Recall** | **22 / 25 = 88.0%** |
| Recall without DOM XSS (out of scope by design, 3 units) | 22 / 22 = 100.0% |

Scope: a unit is in scope when the module's intended weakness is an injection
flaw that one of the seven rules names, and the attacker's data reaches the
sink by taint from a modelled source, within one request, through the
session (`sqli` high) or through a database table (`xss_s`). The 25 units are:
`exec`, `fi`, `sqli`, `sqli_blind`, `xss_r`, `xss_s`, `xss_d` and `csp` at
three levels each (24), and `api` at high (1). The 3 misses are `xss_d` low,
medium and high (see [Misses](#misses)).

Real flaws that are not the intended weakness of their module are not counted
in recall. Many TPs are of this kind: SQL injection in `brute`, `bac` and
`authbypass`; XSS in `brute`, `captcha`, `upload`, `api`, `cryptography`,
`sqli` and the helper pages; stored XSS in the `bac` access log and in
`authbypass/get_user_data.php`; path traversal in the help and source viewers.

## Findings

Paths are relative to the DVWA root. "Location" is the sink, as reported.
`dvwaHtmlEcho`, `dvwaHelpHtmlEcho` and `dvwaSourceHtmlEcho` are the page
renderers in `dvwa/includes/dvwaPage.inc.php` (sinks at lines 389, 461 and
497). Every module page builds `$page['body']` and passes it to one of them,
so most XSS findings are located there; the source column names the page.

When a source sits inside a string literal that spans several lines, the
reported source line is the first line of the statement, not the line of the
source itself (for example `cryptography/source/low.php:52` for a
`$_SERVER['PHP_SELF']` on line 56).

### php/reflected-xss (58)

| Location | Source | Verdict | Reason |
|----------|--------|---------|--------|
| dvwaPage.inc.php:389 | `$_COOKIE['theme']` (dvwaPage.inc.php:194) | True flow, low impact | Cookie printed raw into `<body class="...">`. Needs the victim to carry a planted cookie; no page sets it from request data. |
| dvwaPage.inc.php:461 | `$_COOKIE['theme']` | True flow, low impact | Same cookie, help page renderer. |
| dvwaPage.inc.php:497 | `$_COOKIE['theme']` | True flow, low impact | Same cookie, source page renderer. |
| dvwaPage.inc.php:389 | `$_COOKIE['security']` (dvwaPage.inc.php:205) | FP | dvwaPage.inc.php:22 resets the cookie to a fixed level unless it is in `array('low','medium','high','impossible')`. |
| dvwaPage.inc.php:389 | `$_COOKIE['user_role']` (bac/source/low.php:89) | True flow, low impact | Broken Access Control, low. Cookie printed raw; same cookie-planting condition as `theme`. |
| dvwaPage.inc.php:389 | `$_GET['username']` (brute/source/low.php:5) | TP | Brute Force, low. The name is printed after a successful login, and the SQL injection in the same query makes the login succeed with markup in the name (`admin' #<script>...`). |
| dvwaPage.inc.php:389 | `$_GET['username']` (brute/source/medium.php:5) | FP | Brute Force, medium. Printed only when the escaped value equals an existing user name. |
| dvwaPage.inc.php:389 | `$_GET['username']` (brute/source/high.php:8) | FP | Brute Force, high. Same condition. |
| dvwaPage.inc.php:389 | `$_POST['username']` (brute/source/impossible.php:8) | FP | Brute Force, impossible. Same condition, with a prepared statement. |
| dvwaPage.inc.php:389 | `$_POST['password_new']`, `$_POST['password_conf']` (captcha/source/low.php:8-9) | TP (2) | Insecure CAPTCHA, low. Printed raw into `value="..."` of hidden inputs. Needs a valid reCAPTCHA token in the POST, which the attacker can solve and embed; no anti-CSRF token. |
| dvwaPage.inc.php:389 | `$_POST['password_new']`, `$_POST['password_conf']` (captcha/source/medium.php:8-9) | TP (2) | Insecure CAPTCHA, medium. Same as low. |
| dvwaPage.inc.php:389 | `$_POST['include']` (csp/source/low.php:14) | TP | CSP Bypass, low. Intended weakness: the value becomes a `<script src>`. |
| dvwaPage.inc.php:389 | `$_POST['include']` (csp/source/medium.php:15) | TP | CSP Bypass, medium. Intended weakness: raw HTML, CSP allows a known nonce. |
| dvwaPage.inc.php:389 | `$_POST['include']` (csp/source/high.php:9) | TP | CSP Bypass, high. Raw HTML; a `<script src="source/jsonp.php?callback=...">` passes `script-src 'self'`. |
| dvwaPage.inc.php:389 | `$_POST['include']` (csp/source/impossible.php:10) | True flow, low impact | CSP Bypass, impossible. Still printed raw, and `jsonp.php` still accepts a callback. At this level the session cookie is `SameSite=Strict` (dvwaPage.inc.php:50-52), so a cross-site POST arrives logged out; only self-injection remains. A real defect hidden by browser settings. |
| dvwaPage.inc.php:389 | `$_REQUEST['id']` (sqli/source/low.php:5) | TP | SQL Injection, low. `{$id}` is printed in each result row; `' OR 1=1 #<script>...` returns rows. |
| dvwaPage.inc.php:389 | `$_POST['id']` (sqli/source/medium.php:5) | TP | SQL Injection, medium. `mysqli_real_escape_string` does not touch `<>`; `1 #<script>alert(1)</script>` returns a row and is printed. |
| dvwaPage.inc.php:389 | `$_GET['name']` (xss_r/source/low.php:8) | TP | Reflected XSS, low. No filter. |
| dvwaPage.inc.php:389 | `$_GET['name']` (xss_r/source/medium.php:8) | TP | Reflected XSS, medium. Removes only the literal `<script>`. |
| dvwaPage.inc.php:389 | `$_GET['name']` (xss_r/source/high.php:8) | TP | Reflected XSS, high. The regex only removes `<script`; `<img onerror>` passes. |
| dvwaPage.inc.php:389 | `$_FILES['uploaded']['name']` (upload/source/low.php:6) | TP | File Upload, low. `basename()` of the client file name is printed raw in `<pre>` after the move succeeds. A name such as `<img src=x onerror=alert(1)>.jpg` has no `/` and is a valid file name on Linux. No anti-CSRF token; a cross-site multipart POST can set the file name. Not the module's intended weakness. |
| dvwaPage.inc.php:389 | `$_FILES['uploaded']['name']` (upload/source/medium.php:6) | TP | File Upload, medium. Same; the type check uses the client-sent MIME type. |
| dvwaPage.inc.php:389 | `$_FILES['uploaded']['name']` (upload/source/high.php:6) | TP | File Upload, high. Same; the name must end in `.jpg`, `.jpeg` or `.png` and the content must be a real image, both chosen by the attacker. |
| dvwaPage.inc.php:389 | `$_FILES['uploaded']['name']` (upload/source/impossible.php:8) | FP | File Upload, impossible. Only the extension reaches the output, and line 26 accepts it only when `strtolower($uploaded_ext)` is `jpg`, `jpeg` or `png`. |
| dvwaPage.inc.php:389 | `$_SERVER['REQUEST_URI']` (api/source/low.php:9) | TP | API, low. The URI is placed inside a JavaScript string, `const url = '...'` (line 47). A `'` in the path is sent unencoded by browsers and ends the string: `index.php/';alert(1)//`. Depends on the server passing path info to `index.php`; not verified by running. Not the module's intended weakness. |
| dvwaPage.inc.php:389 | `$_SERVER['REQUEST_URI']` (api/source/medium.php:3) | TP | API, medium. Same construct (lines 31 and 51). Same condition. |
| dvwaPage.inc.php:389 | `$_SERVER['PHP_SELF']` (api/source/medium.php:78) | TP | API, medium. Printed raw in `<form action="...">` (line 83). `PHP_SELF` includes the decoded path info, so `index.php/"><script>...` breaks out of the attribute. Depends on the server passing path info; not verified by running. |
| dvwaPage.inc.php:389 | `$_SERVER['PHP_SELF']` (cryptography/source/low.php:52) | TP | Cryptography, low. Same `<form action>` construct (line 56). Same condition. |
| dvwaPage.inc.php:389 | `$_SERVER['PHP_SELF']` (cryptography/source/low.php:101) | TP | Cryptography, low. Second form (line 102). |
| dvwaPage.inc.php:389 | `$_SERVER['PHP_SELF']` (cryptography/source/medium.php:99) | TP | Cryptography, medium. Same construct (line 100). |
| dvwaPage.inc.php:497 | `$_POST['username']` (csrf/test_credentials.php:12) | TP | CSRF helper page. The name is printed in `Wrong password for '...'`; escaping for SQL does not touch `<>`; no anti-CSRF token. |
| dvwaPage.inc.php:497 | `$_POST['id']` (sqli/session-input.php:12) | TP | SQL Injection helper page. The value is stored in the session and printed raw in the same response. |
| dvwaPage.inc.php:389 | `$_POST['id']` (sqli/session-input.php:12), read back from `$_SESSION['id']` (sqli/source/high.php:5) | TP | SQL Injection, high. The id kept in the session is printed in each result row (line 20). `1' UNION SELECT 1,2 #<script>...</script>` returns a row. The value is set by a POST to `session-input.php`, which has no anti-CSRF token, and below impossible the session cookie has no `SameSite` attribute. |
| dvwaPage.inc.php:497 | `$_GET['id']`, `$_GET['security']` (view_source.php:12-13) | TP (2) | Source viewer, any level. Both printed raw in `<h2>` (line 88). |
| vulnerabilities/csp/source/jsonp.php:12 | `$_GET['callback']` | TP | CSP Bypass, high. JSONP callback: served as `application/json`, so not HTML, but loaded as a script it runs attacker JavaScript under `script-src 'self'`. This is the intended gadget. |
| api/src/HealthController.php:184 | `php://input` (HealthController.php:46) | FP | API `health/echo`. The value is passed through `json_encode` and the response is `Content-Type: application/json` (api/public/index.php:12). Not rendered as HTML, and a JSON object is not valid as a script. |
| api/src/OrderController.php:334 | `php://input` (OrderController.php:185) | FP | API `order` create. Same: JSON-encoded, served as JSON. |
| api/src/OrderController.php:334 | `php://input` (OrderController.php:245) | FP | API `order` update. Same. |
| api/src/UserController.php:295 | `php://input` (UserController.php:161) | FP | API `user` create. Same. |
| api/src/UserController.php:295 | `php://input` (UserController.php:215) | FP | API `user` update. Same. |
| dvwaPage.inc.php:389 | `$_POST['mtxMessage']` (xss_s/source/low.php:5), stored in `guestbook` (line 17) | TP | Stored XSS, low. The message is only escaped for SQL, stored, read back by `dvwaGuestbook()` (dvwaPage.inc.php:612) and printed raw (line 626). |
| dvwaPage.inc.php:389 | `$_POST['txtName']` (xss_s/source/low.php:6), stored in `guestbook` | TP | Stored XSS, low. Same path for the name. |
| dvwaPage.inc.php:389 | `$_POST['txtName']` (xss_s/source/medium.php:6), stored in `guestbook` (line 19) | TP | Stored XSS, medium. `str_replace('<script>', ...)` at line 14; `<img onerror>` passes. The message goes through `htmlspecialchars` at line 11 and is not reported. |
| dvwaPage.inc.php:389 | `$_POST['txtName']` (xss_s/source/high.php:6), stored in `guestbook` (line 19) | TP | Stored XSS, high. The regex at line 14 removes only `<script`. |
| dvwaPage.inc.php:389 | `$_SERVER['HTTP_X_FORWARDED_FOR']` (bac/source/low.php:77), stored in `bac_log` (line 81) | TP | Broken Access Control. The header is stored in `bac_log.ip_address`, read back at bac/index.php:58 and printed raw in the access log (line 71), shown at every level. The column holds 50 characters, enough for `<img src=x onerror=alert(1)>`. |
| dvwaPage.inc.php:389 | `$_SERVER['HTTP_X_FORWARDED_FOR']` (bac/source/medium.php:69), stored in `bac_log` (line 73) | TP | Same, written by the medium level. |
| dvwaPage.inc.php:389 | `$_SERVER['HTTP_X_FORWARDED_FOR']` (bac/source/high.php:92), stored in `bac_log` (line 97) | TP | Same, written by the high level with a prepared statement. It stops the SQL injection of the lower levels, but the header is stored as it was sent. |
| dvwaPage.inc.php:389 | `$_SERVER['HTTP_X_FORWARDED_FOR']` (bac/source/impossible.php:188 and :223), stored in `bac_log` (lines 211 and 257) | TP (2) | Same, written by two functions of the impossible level, also with prepared statements: the level has a stored XSS. |
| dvwaPage.inc.php:389 | `php://input` (authbypass/change_user_details.php:26), stored in `users` (line 48) | TP | Broken Access Control, low. Names written through `change_user_details.php:47` are read back at bac/source/low.php:36 and printed raw in the profile (line 44); the profile is shown when the `user_id` cookie equals the id asked for, both set by the attacker. `bac/source/medium.php:28-38` prints the same columns raw and is part of the same finding; the trace shows the low page. `bac/source/high.php` escapes them with `htmlspecialchars`. |
| authbypass/get_user_data.php:40 | `php://input` (authbypass/change_user_details.php:26), stored in `users` (line 48) | TP | Authorisation Bypass. Names written through `change_user_details.php` are printed by `json_encode` without a `Content-Type` header, so as `text/html`; `json_encode` leaves `<` and `>` intact. |
| sqli/test.php:12 | `php://input` (authbypass/change_user_details.php:26), stored in `users` (line 48) | FP | Leftover test script. See [False positives](#false-positives). |
| sqli/source/low.php:36 | `$_REQUEST['id']` (line 5), in the message of the failed query | TP | SQL Injection, low (SQLite branch). The page echoes `$e->getMessage()` raw, and SQLite quotes the bad token of the query: `unrecognized token: "x'<img src=x onerror=alert(1)>'"`. |
| sqli/source/medium.php:32 | `$_POST['id']` (line 5), in the message of the failed query | TP | SQL Injection, medium (SQLite branch). Same. The escape does not touch `[`, `]`, `<` or `>`: `1 AND [<img src=x onerror=alert(1)>]` gives `no such column: <img src=x onerror=alert(1)>`. |
| sqli/source/high.php:33 | `$_POST['id']` (sqli/session-input.php:12), read back from `$_SESSION['id']` (line 5), in the message of the failed query | TP | SQL Injection, high (SQLite branch). Same as low. |

### php/sql-injection (16)

| Location | Source | Verdict | Reason |
|----------|--------|---------|--------|
| authbypass/change_user_details.php:48 | `php://input` (line 26) | TP | Authorisation Bypass, low to high. `first_name`, `surname` and `id` from the JSON body are concatenated into an `UPDATE`. Not the module's intended weakness. |
| bac/source/low.php:81 | `$_SERVER['HTTP_X_FORWARDED_FOR']` (line 77) | TP | Broken Access Control, low. The header is placed in a quoted string of an `INSERT` into `bac_log`. Not the module's intended weakness. |
| bac/source/medium.php:73 | `$_SERVER['HTTP_X_FORWARDED_FOR']` (line 69) | TP | Broken Access Control, medium. Same. |
| brute/source/low.php:13 | `$_GET['username']` | TP | Brute Force, low. Quoted string built from raw input. Not the module's intended weakness, but real. |
| sqli/source/low.php:11 | `$_REQUEST['id']` | TP | SQL Injection, low (MySQL branch). |
| sqli/source/low.php:34 | `$_REQUEST['id']` | TP | SQL Injection, low (SQLite branch). |
| sqli/source/medium.php:12 | `$_POST['id']` (line 5) | TP | SQL Injection, medium (MySQL branch). `mysqli_real_escape_string` at line 7, then `WHERE user_id = $id` without quotes at line 11: `1 OR 1=1` has nothing to escape and returns every row. |
| sqli/source/medium.php:30 | `$_POST['id']` (line 5) | TP | SQL Injection, medium (SQLite branch). Same query text, same escape, on the SQLite connection. |
| sqli/source/high.php:11 | `$_POST['id']` (sqli/session-input.php:12), read back from `$_SESSION['id']` (line 5) | TP | SQL Injection, high (MySQL branch). Intended weakness: the id is kept in the session by `session-input.php` in one request and placed in a quoted string in the next. |
| sqli/source/high.php:31 | same | TP | SQL Injection, high (SQLite branch). |
| sqli_blind/source/low.php:13 | `$_GET['id']` | TP | Blind SQL Injection, low (MySQL branch). |
| sqli_blind/source/low.php:34 | `$_GET['id']` | TP | Blind SQL Injection, low (SQLite branch). |
| sqli_blind/source/medium.php:15 | `$_POST['id']` (line 5) | TP | Blind SQL Injection, medium (MySQL branch, the default). Escaped at line 10, used without quotes at line 13. |
| sqli_blind/source/medium.php:36 | `$_POST['id']` | TP | Blind SQL Injection, medium (SQLite branch). The escape at line 10 is inside the MySQL `case` only, so nothing is escaped here. |
| sqli_blind/source/high.php:13 | `$_COOKIE['id']` | TP | Blind SQL Injection, high (MySQL branch). The attacker sets the cookie through `cookie-input.php`. |
| sqli_blind/source/high.php:35 | `$_COOKIE['id']` | TP | Blind SQL Injection, high (SQLite branch). |

`bac` medium reads `$_GET['user_id']` into three queries (lines 21, 28 and
71) only after `preg_match('/^\d+$/', ...)` passed; none of them is reported.

### php/command-injection (7)

| Location | Source | Verdict | Reason |
|----------|--------|---------|--------|
| exec/source/low.php:10, :14 | `$_REQUEST['ip']` | TP (2) | Command Injection, low. No filter. |
| exec/source/medium.php:19, :23 | `$_REQUEST['ip']` | TP (2) | Command Injection, medium. Only `&&` and `;` are removed; `|` and `&` pass. |
| exec/source/high.php:26, :30 | `$_REQUEST['ip']` | TP (2) | Command Injection, high. `'| '` (with a space) is removed, `|` followed by a command is not. |
| api/src/HealthController.php:88 | `php://input` (line 84) | TP | API, high. Intended weakness: `target` from the JSON body is appended to `ping -c 4 `. |

`exec` impossible is not reported: each octet passes `is_numeric()` before the
address is rebuilt.

### php/file-inclusion (3)

| Location | Source | Verdict | Reason |
|----------|--------|---------|--------|
| fi/index.php:36 | `$_GET['page']` (fi/source/low.php:4) | TP | File Inclusion, low. No filter. |
| fi/index.php:36 | `$_GET['page']` (fi/source/medium.php:4) | TP | File Inclusion, medium. Non-recursive `str_replace`; `....//` and absolute paths pass. |
| fi/index.php:36 | `$_GET['page']` (fi/source/high.php:4) | TP | File Inclusion, high. `fnmatch("file*", ...)` accepts `file:///etc/passwd`. |

`fi` impossible is not reported: the value is checked with `in_array` against
four fixed names.

### php/path-traversal (13)

| Location | Source | Verdict | Reason |
|----------|--------|---------|--------|
| view_help.php:20 | `$_GET['id']` | True flow, low impact | `file_get_contents(".../{$id}/help/help.php")`, then `eval`. Fixed suffix `/help/help.php`. |
| view_help.php:22 | `$_GET['id']`, `$_GET['locale']` | TP (2) | `file_get_contents(".../{$id}/help/help.{$locale}.php")`, and the contents are passed to `eval`: any local file ending in `.php` can be chosen and is executed (local file inclusion). Reaching files outside `help/` assumes PHP resolves `..` after the non-existent `help.<locale>` segment textually, which plain-file paths do; not verified by running. |
| view_source.php:66 | `$_GET['id']`, `$_GET['security']` | TP (2) | `security=../../../config/config.inc` with `id=fi` prints `config/config.inc.php`, which holds the database password. Any `.php` file can be read as source. |
| view_source.php:71 | `$_GET['id']`, `$_GET['security']` | True flow, low impact (2) | Same, but only files ending in `.js` can be read. |
| view_source_all.php:14, :18, :22, :26 | `$_GET['id']` | True flow, low impact (4) | Only files named `source/low.php`, `source/medium.php`, `source/high.php` or `source/impossible.php` can be reached. |
| upload/source/impossible.php:43 | `$_FILES['uploaded']['name']` (line 8) | FP | File Upload, impossible. The path holds a random name plus the extension, which line 26 restricts to `jpg`, `jpeg` or `png`. The extension is cut after the last `.`, and PHP removes directory parts from the client file name, so it cannot hold a `/` either. |
| upload/source/impossible.php:54 | `$_FILES['uploaded']['name']` (line 8) | FP | Same path, passed to `unlink()`. |

### php/code-injection (0)

No findings. The two `eval` calls in `view_help.php` run the contents of a
file chosen by the request, not request data; the path is reported by
`php/path-traversal` at the same lines.

### php/unsafe-deserialization (0)

No findings. DVWA has no `unserialize()` call on request data.

## Coverage of DVWA modules

"Present" means the level's code contains the intended weakness, read by
hand. Weak filters that can still be bypassed count as present.

| Module | Level | Present | Reported | Note |
|--------|-------|---------|----------|------|
| exec | low | yes | yes | |
| exec | medium | yes | yes | Blacklist of `&&` and `;`. |
| exec | high | yes | yes | Blacklist misses `|` without a space. |
| fi | low | yes | yes | |
| fi | medium | yes | yes | Non-recursive `str_replace`. |
| fi | high | yes | yes | `fnmatch("file*")` allows `file://`. |
| sqli | low | yes | yes | |
| sqli | medium | yes | yes | Both branches. `mysqli_real_escape_string` on a value used without quotes; the trace says it is placed outside quotes. |
| sqli | high | yes | yes | Both branches. Value read from `$_SESSION`, kept there by `session-input.php` in an earlier request; followed by the session store. |
| sqli_blind | low | yes | yes | |
| sqli_blind | medium | yes | yes | Both branches. The MySQL branch (the default) escapes a value used without quotes; the SQLite branch does not escape. |
| sqli_blind | high | yes | yes | Cookie source. |
| xss_r | low | yes | yes | |
| xss_r | medium | yes | yes | |
| xss_r | high | yes | yes | |
| xss_s | low | yes | yes | Stored XSS through the `guestbook` table; message and name. |
| xss_s | medium | yes | yes | Stored XSS: `name` field, `str_replace('<script>')`. |
| xss_s | high | yes | yes | Stored XSS: `name` field, regex filter. |
| xss_d | low | yes | **no** | DOM XSS in JavaScript. |
| xss_d | medium | yes | **no** | DOM XSS; the PHP check on `<script` does not stop `</option><img onerror>`. |
| xss_d | high | yes | **no** | DOM XSS; the server allow-list is bypassed with a `#` fragment. |
| csp | low | yes | yes | |
| csp | medium | yes | yes | |
| csp | high | yes | yes | Both the raw `include` and the `jsonp.php` callback are reported. |
| api | high | yes | yes | Command injection in `HealthController::checkConnectivity`; source is the JSON request body. |
| api | low, medium | n/a | n/a | Out of scope: old API version and mass assignment (authorization). A side XSS through `REQUEST_URI` and `PHP_SELF` is reported as TP. |
| brute | all | n/a | n/a | Out of scope: missing rate limiting. A side SQL injection in low is reported as TP. |
| csrf | all | n/a | n/a | Out of scope: missing anti-CSRF token. |
| captcha | all | n/a | n/a | Out of scope: CAPTCHA logic. A side XSS in low and medium is reported as TP. |
| upload | all | n/a | n/a | Out of scope: unrestricted file type. No rule models writing an uploaded file into the web root. A side XSS through the file name in low, medium and high is reported as TP. |
| weak_id | all | n/a | n/a | Out of scope: predictable session ids. |
| javascript | all | n/a | n/a | Out of scope: client-side token logic. |
| authbypass | all | n/a | n/a | Out of scope: missing authorization. A side SQL injection through the JSON body is reported as TP. |
| bac | all | n/a | n/a | Out of scope: broken access control. A side SQL injection through `X-Forwarded-For` in low and medium is reported as TP. |
| open_redirect | all | n/a | n/a | Out of scope: none of the seven rules models a `Location` header. |
| cryptography | all | n/a | n/a | Out of scope: weak cryptography. A side XSS through `PHP_SELF` in low and medium is reported as TP. |
| ai | all | n/a | n/a | Out of scope: prompt injection. Output is HTML-encoded. |

The `$_SERVER`, `$_FILES` and `php://input` sources add no in-scope unit.
Apart from `api` high, which was already counted, the flaws they reach are not
the intended weakness of their module.

## False positives

13 findings, from five causes.

### A check that comes after the value was copied (3 findings)

The tool learns from a check about the variable, element or property that is
checked, and from that point on. In `upload` impossible the extension is
copied into `$random_name` first and checked afterwards. The check clears
`$uploaded_ext`, but the copy made earlier keeps its taint. This gives one XSS
and two path-traversal findings.

```php
// vulnerabilities/upload/source/impossible.php:9, 19, 26
$uploaded_ext  = substr( $uploaded_name, strrpos( $uploaded_name, '.' ) + 1);
...
$random_name   =  bin2hex( random_bytes(16) ) . '.' . $uploaded_ext;
...
if( ( strtolower( $uploaded_ext ) == 'jpg' || strtolower( $uploaded_ext ) == 'jpeg' || strtolower( $uploaded_ext ) == 'png' ) &&
```

Feature that would address it: remember which values were derived from which,
so that a check on one also clears what was built from it. That is a
relational analysis; the taint analysis here tracks each value on its own.

### A check in one function, a read in another (1 finding)

The `security` cookie is checked against an allow-list at the top of
`dvwaPage.inc.php`, and the failing branch replaces it with a constant inside
`dvwaSecurityLevelSet()`. The value is read again from `$_COOKIE` inside
`dvwaSecurityLevelGet()`. What a check proves is kept inside the function
where the check is, so the read in the other function is tainted.

```php
// dvwa/includes/dvwaPage.inc.php:21-22
$security_levels = array('low', 'medium', 'high', 'impossible');
if( !isset( $_COOKIE[ 'security' ] ) || !in_array( $_COOKIE[ 'security' ], $security_levels ) ) {
```

```php
// dvwa/includes/dvwaPage.inc.php:204-206
if (isset($_COOKIE['security'])) {
	return $_COOKIE[ 'security' ];
}
```

Feature that would address it: carry the guards on superglobal elements
established in top-level code into the functions called after the check.

### Output only after a match against stored data (3 findings)

In `brute` medium, high and impossible, the user name is printed only when the
login succeeds, which requires the escaped name to equal a user name stored in
the database. No stored name contains markup. The tool has no way to know
that the condition limits the value.

```php
// vulnerabilities/brute/source/medium.php:14-23
$query  = "SELECT * FROM `users` WHERE user = '$user' AND password = '$pass';";
...
if( $result && mysqli_num_rows( $result ) == 1 ) {
	...
	$html .= "<p>Welcome to the password protected area {$user}</p>";
```

This is hard to address in a taint analysis. A user would mark it as
reviewed. In real code the same echo is a weakness the day a user name with
markup is allowed.

### Output that is not HTML (5 findings)

The API controllers echo a JSON-encoded body that holds request data, and the
front controller sets `Content-Type: application/json` for every response.
The rule treats every `echo` as HTML output.

```php
// vulnerabilities/api/public/index.php:12
header("Content-Type: application/json; charset=UTF-8");
```

```php
// vulnerabilities/api/src/HealthController.php:48-51
$words = $input['words'];
...
$response['body'] = json_encode (array ("reply" => $words));
```

Feature that would address it: track the `Content-Type` set with `header()`
in the request, and drop the `html` kind at `echo` when the response is
declared as JSON or plain text. Modelling `json_encode` as removing the `html`
kind would be wrong: without `JSON_HEX_TAG` it leaves `<` and `>` intact, and
its output is often placed in an HTML page.

### Code that cannot run (1 finding)

`vulnerabilities/sqli/test.php` is a leftover script that calls
`mssql_connect()`, removed in PHP 7.0, so it stops at line 6. It also reads an
MSSQL server at a fixed address, not the MySQL `users` table that
`change_user_details.php` writes. The tool matches tables by name only.

## Misses

### Escaped values placed by a format string (not in DVWA, not counted)

A value escaped for a quoted literal and placed outside quotes is reported
when the string is built with `.`, `.=` or interpolation. It is not reported
when `sprintf`, `vsprintf`, `str_replace` or `strtr` places it: those calls
are not read as building a string, so the value keeps its escaped state and
`$q = sprintf('... WHERE id = %d', $id)` is clean. DVWA does not do this. The
other limits of the quoting context are in
[Quoting context](design.md#quoting-context).

### Session: what the store does not cover (not in DVWA, not counted)

`sqli` high was a miss until v0.3.0: the id comes from `$_SESSION['id']`,
which `sqli/session-input.php` sets from `$_POST['id']` in an earlier request.
v0.4.0 keeps request data written to a session key and follows it to the
reads of that key in other scripts, so both branches of `sqli` high are
reported, with a trace from `session-input.php:12`. The store has limits that
DVWA does not exercise: a function that stores one of its parameters keeps
nothing, the order of requests is not known (a value is reported even if the
script that keeps it can only run after the one that reads it), an object
kept in the session is one value, and the session helpers of frameworks are
not followed. See [Includes and globals](design.md#includes-and-globals).

### Database tables: what the store does not cover

`xss_s` low, medium and high, the stored XSS of `bac/index.php:71` and that of
`authbypass/get_user_data.php:40` were misses until v0.4.0. v0.5.0 reads the
text of each query at a SQL sink, keeps the request data that an `INSERT` or
`UPDATE` writes by table and column, and gives the result of a `SELECT` what
its columns hold. What remains:

* Prepared statements were a miss of v0.5.0; v0.6.0 reads the values bound to
  them inside one function. `bac/source/high.php:92-97`
  writes `X-Forwarded-For` into `bac_log` this way. A statement prepared in
  one function and run in another is still a miss.
* Tables are matched by name, whatever the connection, so a script that reads
  another server's table of the same name is linked (`sqli/test.php:12`, an
  FP).

### DOM XSS (xss_d low, medium, high)

The sink is `document.write` in JavaScript emitted by the page. No PHP value
reaches it; the data comes from `document.location` in the browser.

```php
// vulnerabilities/xss_d/index.php:52-53
var lang = document.location.href.substring(document.location.href.indexOf("default=")+8);
document.write("<option value='" + lang + "'>" + $decodeURI(lang) + "</option>");
```

Feature that would address it: a JavaScript analysis. Out of scope for a PHP
analyzer.

### Code chosen through a file path (not counted)

`view_help.php` passes the contents of a file chosen by the request to `eval`.
`file_get_contents` is modelled as returning file data whose taint does not
come from the path, so `php/code-injection` does not report the two `eval`
calls. The flaw is still reported, by `php/path-traversal` on the
`file_get_contents` call of the same lines. Reporting it under
`php/code-injection` as well would need a model of "code read from a path the
request chose", which is a file inclusion in all but name.

## Changes since the first run

The first run of this evaluation used an earlier state of the tool, before
validation guards and before the sources beyond the four request arrays, with
the same DVWA commit. The columns "v0.2.0" to "v0.6.0" are the tags of those
names; v0.3.0 adds quoting context, v0.4.0 the session store, v0.5.0 the
database tables and the messages of failed queries, and v0.6.0 prepared
statements, the properties of objects and constant arguments.

| Item | First run | v0.2.0 | v0.3.0 | v0.4.0 | v0.5.0 | v0.6.0 |
|------|-----------|--------|--------|--------|--------|--------|
| Findings | 66 | 76 | 79 | 82 | 94 | 97 |
| TP | 41 | 52 | 55 | 58 | 69 | 72 |
| True flow, low impact | 13 | 12 | 12 | 12 | 12 | 12 |
| FP | 12 | 12 | 12 | 12 | 13 | 13 |
| Precision, TP only | 62.1% | 68.4% | 69.6% | 70.7% | 73.4% | 74.2% |
| Precision, TP and true flows | 81.8% | 84.2% | 84.8% | 85.4% | 86.2% | 86.6% |
| Detected units | 16 / 25 | 17 / 25 | 18 / 25 | 19 / 25 | 22 / 25 | 22 / 25 |
| Recall | 64.0% | 68.0% | 72.0% | 76.0% | 88.0% | 88.0% |
| Recall without stored and DOM XSS (19 units) | 84.2% | 89.5% | 94.7% | 100.0% | 100.0% | 100.0% |

* Validation guards (`is_numeric`, `in_array` with a constant list, anchored
  `preg_match`): 7 FPs removed (`bac` medium 4, `exec` impossible 2, `fi`
  impossible 1).
* `file_get_contents` no longer passes the taint of its path to its result,
  and `highlight_string` removes the `html` kind: 1 FP removed
  (`view_source_all.php`), and the 3 `php/code-injection` findings in
  `view_help.php` removed (2 TP, 1 true flow, low impact).
* `$_SERVER` sources: 8 TPs added (6 XSS through `REQUEST_URI` and
  `PHP_SELF`, 2 SQL injection through `X-Forwarded-For`).
* `$_FILES` source: 3 TPs added (`upload` low, medium, high) and 3 FPs added
  (`upload` impossible).
* `php://input` source: 2 TPs added (`api` high command injection, which
  turns that unit into detected, and `authbypass` SQL injection) and 5 FPs
  added (JSON API responses).
* Quoting context: 3 TPs added, all SQL
  injection. `sqli` medium (MySQL and SQLite branches, lines 12 and 30) and
  `sqli_blind` medium (MySQL branch, line 15) escape the id with
  `mysqli_real_escape_string` and use it without quotes. `sqli` medium and
  `sqli_blind` medium turn into detected. The other 76 findings and their
  verdicts are the same.
* Session store: 3 TPs added. Two SQL injections in `sqli` high
  (`sqli/source/high.php:11` and `:31`, MySQL and SQLite branches) and one
  XSS at `dvwaPage.inc.php:389`, the same id printed at
  `sqli/source/high.php:20`. All three start at `sqli/session-input.php:12`.
  `sqli` high turns into detected. The other 79 findings and their verdicts
  are the same.
* Database tables: 8 TPs and 1 FP added, all XSS. Four flows through the
  `guestbook` table (`xss_s` low twice, medium, high), two through
  `bac_log` (from the low and medium levels to the access log at
  `bac/index.php:71`), and two through `users`, to
  `authbypass/get_user_data.php:40` and to the profile of `bac` low. The FP
  also comes through `users`: `sqli/test.php`, which cannot run. `xss_s` low,
  medium and high turn into detected.
* Messages of failed queries: 3 TPs added, all XSS, in the SQLite branches of
  `sqli` low, medium and high (`sqli/source/low.php:36`, `medium.php:32`,
  `high.php:33`). The page echoes `$e->getMessage()`, and SQLite quotes the
  bad token of the query in it. This benchmark showed them first: Psalm
  reported them and `sink-php` did not. The model was added afterwards
  ([Exceptions carry no taint, with one exception](design.md#what-the-analysis-does-not-do)). The
  other 91 findings and their verdicts are the same.
* Prepared statements: 3 TPs added, all XSS through the `bac` access log, from
  `bac/source/high.php:97` and `bac/source/impossible.php:211` and `:257`. The
  other 94 findings and their verdicts are the same.
* Properties of objects and constant arguments: no change on DVWA, which has
  few classes. Their effect is on [large projects](#large-real-projects).

## Large real projects

DVWA is small and written to be vulnerable. To see what a user of a large
application gets, findings on TorrentPier 2.8.8 and Admidio 5.0.8 were sampled
at random, and each was read in the code along its trace. Nothing was run.

| Sample | Code | Findings (TorrentPier / Admidio) | Read | TP | Low impact | FP |
|--------|------|----------------------------------|------|----|------------|----|
| First, seed 20261222 | v0.5.0 | 1459 / 721 | 30 + 30 | 0 | 0 | 60 |
| Second, seed 20261223 | during v0.6.0, with properties told apart and constant arguments | 310 / 254 | 30 + 30 | 3 | 1 | 56 |
| None | v0.6.0 | 135 / 234 | | | | |
| Third, seed 20261224 | during v0.7.0, with fields followed across calls | 88 / 155 | 30 + 30 | 11 | 1 | 47 |
| None | v0.7.0, with the causes of the third sample marked below | 76 / 113 | | | | |
| Fourth, seed 20261225, **two other projects**: FreshRSS 1.31.0 / Piwigo 16.5.0 | during v0.8.0 | 223 / 920 | 30 + 30 | 0 | 4 | 56 |
| Fifth, seed 20261226, **two other projects again**: Cacti 1.2.31 / osTicket 1.18.5 | during v0.8.0, with the causes of the fourth sample fixed as marked below | 2083 / 3559 | 30 + 30 | 0 | 0 | 60 |
| None, Cacti / osTicket | v0.8.0, with the causes of the fifth sample fixed as marked below | 400 / 675 | | | | |
| None | v0.8.0 | 35 / 56 | | | | |
| None, Cacti / osTicket | v1.0.0, see below | 526 / 681 | | | | |
| None, Cacti / osTicket | after v1.0.0, see below | 333 / 681 | | | | |
| Sixth, seed 20261227, **two other projects again**: Kanboard 1.2.60 / phpBB 3.3.20 | after v1.0.0 | 25 / 0 | 25 (all) | 0 | 0 | 25 |
| Seventh, seed 20261228, **two other projects again**: OpenEMR 8.6.0 / MyBB 1.8.41 | during v1.2.0 | 387 / 1542 | 30 + 30 | 1 | 1 | 58 |
| None, OpenEMR / MyBB | v1.2.0, with the causes of the seventh sample fixed as marked below | 291 / 366 | | | | |
| Eighth, seed 20261229, **two other projects again**: phpMyAdmin 5.2.3 / BookStack 26.12.1 | during v1.3.0 | 1050 / 7 | 30 + 7 (all) | 1 | 3 | 33 |
| None, phpMyAdmin / BookStack | v1.3.0, with the causes of the eighth sample fixed as marked below | 252 / 0 | | | | |

One finding of the third sample could not be decided, because it ends in a
library that is not in the repository.

**Most of what the tool reports on these projects is still noise, though much
less.** Precision was 0 in 60 in the first sample, 3 in 60 (5%) in the second
and 11 in 60 (18%) in the third; the 95% interval of the last goes from 11% to
30%. The changes made after the third sample remove 14 of its 47 false
positives and keep its 11 real flows and the one of low impact. No precision
is given for that version, since it was improved on the same sample.

The fourth sample answers another question: how the tool does on code that was
never used to improve it. **None of its 60 findings was real**; 4 are real
flows of low impact. The 95% interval goes from 0% to 6%. So the 18% of the
third sample says how far the tool got on the two projects it was improved
on, and must not be expected on others. The causes, one for each of the 56
false positives:

| Cause in the fourth sample | Findings |
|----------------------------|----------|
| One key of a global array or one property taints the others. 10 of the 17 fixed afterwards | 17 |
| A constant, a default or the type of an argument picks a branch of a helper. 11 of the 12 fixed afterwards | 12 |
| A validator of the program gets an array and the name of a key, and ends the request. Fixed afterwards | 8 |
| A method is found by its name alone, in a class that has nothing to do with it. Fixed afterwards | 5 |
| An escape function that calls itself for arrays, or encodes each part of a URL. 3 of the 4 fixed afterwards | 4 |
| A validator of the program that answers true or false. Fixed afterwards | 3 |
| All the superglobals are escaped when the program starts. Fixed afterwards | 3 |
| Others | 4 |

The fifth sample asks the same question again, once most causes of the fourth
were fixed, on two applications that the tool had never seen. **The answer did
not change: none of its 60 findings was real**, and the 95% interval goes from
0% to 6%. Each unknown code base has brought causes of its own, and a few of
them explain most of its findings:

| Cause in the fifth sample | Findings |
|---------------------------|----------|
| The key of a session element is put together (`'page_' . $id`) or comes in a parameter, and was taken for any key: what one page kept there came out of the user name. Fixed afterwards; the keys that come inside an array of options, after v1.0.0 | 38 |
| An escape function of the program was not recognized: its tests declare another one with that name that does nothing, or a `catch` that nothing reaches returns the text. Fixed afterwards | 8 |
| Text printed into an output buffer that the function returns. Fixed afterwards | 4 |
| One property taints the whole object | 3 |
| A constant or a default picks a branch of a helper. Fixed afterwards for the ones that stand for a number | 3 |
| Others: a function nobody calls, a list of allowed values, `%d`, a table of functions | 4 |

After those changes, 34 of the 60 are gone, 17 are still reported on the same
line from another source, and 9 are as they were. The two projects went from
5,642 findings to 1,075. No precision is given for that version: it was
improved on this sample.

In v1.0.0 the analysis learned two things that pull in opposite directions.
It reads checks of the request made in another function, and what a function
keeps in the session or in a table from its parameters. On Cacti the first
removes the findings of 50 lines; 12 of them were read, and each has a check of
the same element earlier in its file. The second adds no new line there, but it lists more sources for the
lines that were already reported: 339 lines become 289, and 400 findings become
526. osTicket goes from 287 lines to 289, and FreshRSS from 34 to 42.

After v1.0.0 the keys of the session that come in an array of options or from
the caller are worked out. It was the largest open cause of the fifth sample.
Cacti goes from 526 findings on 289 lines to 333 on 259, with no new line. Ten
of the 30 lines that are gone were read, chosen at random: in each, the filter
of a list came out of an element that the function never writes, such as
`$_SESSION['sess_user_id']`. The other ten projects used for measuring give the
same report. Of the 333, 185 start in the installer, which writes one setting
over the array of all of them.

The sixth sample was too small to say much about precision, and showed other
things instead. The two projects were drawn from a list of 20 that was fixed
before any scan.

- **v1.0.0 could not scan Kanboard at all.** It ended with a panic, because of
  an array key with a control character. Fixed afterwards.
- **24 of its 25 findings went through its unit tests**, which build the
  objects and call the application. No request runs a test. Fixed afterwards:
  one finding is left, a search text kept in the session that selects what is
  shown and is not shown itself.
- **The 0 of phpBB does not mean that it is clean.** The analysis does not see
  its input. phpBB reads the request with `$GLOBALS[$name]`, which is
  understood now, inside an object that comes from a container of services,
  which was not in v1.1.0. Kanboard gets its request from a container too, so
  its single finding said as little.

After v1.1.0 the analysis knows what a constructor takes from the request, also
when nothing shows the object being made. phpBB goes from 0 findings to 33, and
Kanboard from 1 to 6. At first phpBB had 112: most were gone once the default
value of a read decided its type through two functions, as in
`variable('id', 0)`, and once the variables that an event gets and gives back
were not taken for any variable. No precision is given, since the tool was
improved on them. Nine of the other eleven projects have as many findings as
before; Cacti goes from 333 to 347, and osTicket from 681 to 688.

The seventh sample was drawn from a list of 18 projects, fixed before any
scan. **One of its 60 findings was real**, and one more is a flow of low
impact, both in OpenEMR. The 95% interval goes from 0% to 9%, in line with the
three samples before it: on a large project that the tool has never seen, most
of what it reports is noise. What the false positives had in common:

| Cause in the seventh sample | State |
|-----------------------------|-------|
| A constant of a class says what a function returns, as in `get_input('id', MyBB::INPUT_INT)`. More than half of the findings of MyBB | Fixed in v1.2.0 |
| A method that reads its arguments with `func_get_args()` was taken for one that is not known, so its result held the whole object. Most of the others of MyBB | Fixed in v1.2.0 |
| `json_encode()` inside a script of the page. 9 of OpenEMR | Fixed in v1.2.0 |
| Text for debugging, printed only when a property is set that no request sets. 6 of OpenEMR | Open |
| The message of a payment service was taken to repeat what was sent to it. 3 of OpenEMR | Open |
| A check that comes after the value was copied, escaping that depends on the element of an array, and others seen once or twice | Open |

With them fixed, 29 of the 58 false positives are gone, and the two other
findings are still reported. OpenEMR goes from 387 findings on 188 lines to 291
on 122, and MyBB from 1,542 on 609 lines to 366 on 146. `func_get_args()` was
also a blind spot: what goes through it is now reported, 14 findings more in
Piwigo, 10 in osTicket, 8 in YOURLS and 7 in Cacti.

The eighth sample was drawn in the same way, from another list of 18 projects.
**One of its 37 findings was real**, in phpMyAdmin. Three more are of low
impact: they run the SQL that the user typed, which is what phpMyAdmin is for.
The 95% interval goes from 0% to 14%. What the false positives had in common:

| Cause in the eighth sample | State |
|----------------------------|-------|
| The function that escapes for SQL returns the text as it is when there is no connection to the database. No query can run then | Fixed in v1.3.0 |
| The name of a table put between backticks, with the ones it has doubled | Fixed in v1.3.0 |
| An element of the session is copied to itself, or its key is a setting of PHP or a property of the object, and it was taken for any element. 255 findings of phpMyAdmin | Fixed in v1.3.0 |
| The method of an enum that gives one of its cases, the class asked to a container, `@inject` in a template, the column of `orderBy()`. The findings of BookStack | Fixed in v1.3.0 |
| `http_build_query()` was not known to encode what it is given. Most of the findings of phpMyAdmin that end in the message of an SQL error | Fixed in v1.3.0 |
| The keys of an array, given to a function that only joins its elements | Fixed in v1.3.0 |

With them fixed, 30 of the 33 false positives are gone, and the other four
findings are still reported. phpMyAdmin goes from 1,050 findings on 56 lines to
252 on 40. All its queries run on one line, which has most of them:
`--format causes` says so.

v1.3.0 is about large projects. What each of them gives with it and with the
version before, as findings and the lines they are on:

| Project | v1.2.0 | v1.3.0 |
|---------|--------|--------|
| phpMyAdmin 5.2.3 | 1,060 on 63 | 252 on 40 |
| MantisBT | 692 on 331 | 90 on 37 |
| osTicket 1.18.5 | 698 on 279 | 459 on 211 |
| MyBB 1.8.41 | 366 on 146 | 303 on 114 |
| Cacti 1.2.31 | 342 on 268 | 345 on 266 |
| OpenEMR 8.6.0 | 291 on 122 | 290 on 125 |
| Piwigo 16.5.0 | 320 on 48 | 379 on 48 |
| FreshRSS 1.31.0 | 120 on 41 | 116 on 40 |
| YOURLS | 76 on 36 | 75 on 35 |
| Admidio 5.0.8 | 56 on 26 | 54 on 24 |
| TorrentPier 2.8.8 | 36 on 11 | 34 on 11 |
| BookStack 26.12.1 | 7 on 5 | 0 |
| phpBB 3.3.20 | 34 on 34 | 34 on 34 |
| Kanboard 1.2.60 | 7 on 4 | 7 on 4 |

Piwigo has more because the tool now knows the class of the objects that a
program keeps in global variables, and follows what goes through them. The
tool was improved on all of these projects, so the table says how much noise
is gone and not how precise it is on others: for that, see the samples.

A finding counts as true when the code lets request data reach the sink in a
harmful form. None was confirmed by running the application. The real flows
are not described here because they may not be public.

The causes found, and what was done:

| Cause | State |
|-------|-------|
| The object was one value in the summary of a method: what one property stored came out of another. 54 of the 60 in the first sample | Fixed in v0.6.0 |
| A function that cleans its input has a branch that does not, chosen by a constant argument or a default | Fixed in v0.6.0 for literals |
| `->fetch()` on the result of a query was taken for a method of the program with that name. 17 of the 60 in the second sample | Fixed in v0.6.0 for the methods of the database classes |
| `print_r($x, true)` as output, `echo` of a function that returns a status | Fixed in v0.6.0 |
| Arrays and objects lose their fields when they are returned or passed as an argument. 10 in the second sample | Fixed in v0.7.0 |
| The taint of the values of an array reaches its keys after a write with a computed key. 6 in the second sample | Fixed in v0.7.0 |
| Cleaning by reference (`settype()`, an array walked by reference) is lost to the caller. 5 in the second sample | Fixed in v0.7.0 for assignments and loops; `settype()` with the type of a scalar default fixed in v0.8.0, with that of an array default open |
| Validators that throw, or that belong to a library, are not guards. 4 in the second sample | Fixed in v0.7.0 for `filter_var()`, UUID classes and functions that never return; functions of the program that answer true or false, or throw, are read too |
| `preg_replace()` that leaves only safe characters | Fixed in v0.8.0 for one negated class, as `/[^a-z0-9]/` |
| `array_map()` with the name of a function, and other callbacks | Fixed in v0.8.0 when the code names the callback |
| A method of a library class was taken for one of the program with the same name, although the type was declared | Fixed in v0.7.0 |
| The class of a result was not used when the object was not known, so another method with the same name was taken. 10 in the third sample | Fixed in v0.7.0 |
| `(array) $x` mixed the keys of an array with its values. 4 in the third sample | Fixed in v0.7.0 |
| One key or property that is computed taints the others of an object or a configuration array. 8 in the third sample | Partly fixed in v0.8.0: a function that returns the element it is asked for is analyzed for each key |
| `$$name` is read as any variable. 3 in the third sample | Fixed in v0.8.0 when the name, a list it is taken from or its start is in the code. 2 of the 3 |
| What is stored in a table is not told apart by column in every query. 3 in the third sample | Fixed in v0.8.0: the taint of a row remembers its column |
| A loop that removes the elements that fail a check was not a guard | Fixed in v0.8.0 |
| The fields of a row were mixed when the row went through a list | Fixed in v0.8.0 |
| Output with a type that is not HTML | Fixed in v0.8.0 when `header()` is called in the same file or in a function it calls |
| A second query that runs only after a certain error of the first is reported as well. 3 in the third sample | Open |
| An escape function of the program, built on `PDO::quote()`. 2 in the third sample | Open |

DVWA keeps every finding through these changes, and the eight
[published vulnerabilities](../testdata/cves/README.md) are still reported.

## Comparison with Psalm and Semgrep

`sink-php`, Psalm and Semgrep Community Edition were run on the same DVWA
commit and scored against one list of vulnerable locations. The benchmark is
in [bench/](../bench/README.md) and runs with one command, `bench/run.sh`. It
builds the tool, fetches DVWA, installs the pinned tools, runs each one three
times, and prints the tables below.

| Tool | Version | Configuration |
|------|---------|---------------|
| `sink-php` | v0.6.0; v1.0.0 was scored again on the same list, with the same result | Built-in rules |
| Psalm | 7.44.0, PHP 8.5.14 in the `composer:2.11.4` image | `--taint-analysis`; default configuration plus `allFunctionsGlobal` and `allConstantsGlobal`, which Psalm's own messages suggest for code without an autoloader; no plugin |
| Semgrep CE | 1.190.0 | Registry packs `p/php` and `p/phpcs-security-audit`, no login, metrics off. Taint analysis inside one function only |

### Ground truth and counting

The list, [bench/dvwa-truth.csv](../bench/dvwa-truth.csv), has 74
locations. 69 come from this document: the intended weaknesses of the
[Coverage](#coverage-of-dvwa-modules) table and the flaws found while triaging
the findings above. 5 were added because Psalm reported them, the code was
read, and they are real (see below); since v0.5.0 all five are also findings
of `sink-php`. Semgrep reported no real flaw outside the
list. 9 locations are of low impact ("true flow, low impact", defined at the
top of this document) and are not scored. Every other
finding of the three tools was read; the 32 locations judged not exploitable
are in [bench/dvwa-triage.csv](../bench/dvwa-triage.csv), each with its
reason.

The unit here is a location, not a finding: several findings on the same
location count once, for TPs and for FPs alike. A location lists the sink
statement and the statement that builds its argument, because Semgrep reports
the line where a query string is built and the other two report the call.
XSS findings at the page renderer (`dvwaPage.inc.php:389`) are told apart by
the trace. The details are in [bench/README.md](../bench/README.md#ground-truth-and-matching).

Counted by location, the 97 findings of `sink-php` are 62 TPs, 11 FPs and 9
locations of low impact. The 72 TP findings of the [Summary](#summary) become
62 because some pairs share a location (the two hidden inputs of `captcha`
low and medium, the two parameters of `view_help.php:22`, `view_source.php:66`
and `view_source.php` printing both parameters, the message and the name of
`xss_s` low, and the levels that write the `bac` access log); the 13 FP
findings become 11 because the `order` and `user` API controllers echo two
flows each.

### Results

| Tool | Findings | TP | FP | Misses | Precision | Recall |
|------|----------|----|----|--------|-----------|--------|
| `sink-php` | 97 | 62 | 11 | 3 | 62 / 73 = 84.9% | 62 / 65 = 95.4% |
| Psalm | 79 | 25 | 22 | 40 | 25 / 47 = 53.2% | 25 / 65 = 38.5% |
| Semgrep CE | 54 | 20 | 8 | 45 | 20 / 28 = 71.4% | 20 / 65 = 30.8% |

65 locations of high impact. "Findings" is the raw number in the seven
classes, before grouping by location.

Per class, TP / FP / misses:

| Class | Locations | `sink-php` | Psalm | Semgrep CE |
|-------|-----------|------------|-------|------------|
| SQL injection (CWE-89) | 16 | 16 / 0 / 0 | 10 / 2 / 6 | 10 / 4 / 6 |
| XSS (CWE-79) | 37 | 34 / 9 / 3 | 6 / 10 / 31 | 1 / 0 / 36 |
| Command injection (CWE-78) | 7 | 7 / 0 / 0 | 7 / 2 / 0 | 7 / 2 / 0 |
| File inclusion (CWE-98) | 3 | 3 / 0 / 0 | 0 / 0 / 3 | 0 / 0 / 3 |
| Path traversal (CWE-22) | 2 | 2 / 2 / 0 | 2 / 8 / 0 | 2 / 2 / 0 |
| Code injection (CWE-94) | 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| Deserialization (CWE-502) | 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |

Intended weaknesses (the 25 module and level units of the
[Coverage](#coverage-of-dvwa-modules) table), detected when one of their
locations is reported:

| Tool | Detected | Missed |
|------|----------|--------|
| `sink-php` | 22 / 25 (88.0%) | `xss_d` at all levels |
| Psalm | 11 / 25 (44.0%) | `xss_r` and `fi` at all levels, `csp` low and medium, `xss_s` and `xss_d` at all levels |
| Semgrep CE | 9 / 25 (36.0%) | the same as Psalm, plus `sqli` medium and high |

Outside the seven classes, not scored: Psalm reports `TaintedHardcodedSecret`
(14), `TaintedSSRF` (9), `TaintedUrlScheme` (5), `TaintedRedirect` (4),
`TaintedTimingComparison` (3) and `TaintedCookie` (1); Semgrep reports
`weak-crypto` (21) and `phpinfo-use` (1).

Time and peak memory of one scan of DVWA, median of three runs, measured with
v0.5.0. The engine is faster since; [ADR 0004](adr/0004-engine-performance.md)
has the numbers:

| Tool | Wall time | Range of the three runs | Peak memory (RSS) |
|------|-----------|-------------------------|-------------------|
| `sink-php` | 0.08 s | 0.08 to 0.08 s | 40 MB |
| Psalm | 8.60 s | 8.56 to 8.61 s | 160 MB |
| Semgrep CE | 2.14 s | 2.13 to 2.17 s | 169 MB |

Machine: AMD Ryzen 7 5700G (8 cores, 16 threads), 39 GB of RAM, Linux. The
runs were made while other work was running on the machine, so the times are
approximate; an earlier run of v0.3.0 under heavier load gave medians of
0.12 s, 20.6 s and 7.2 s. Times are measured with `time -v`: for Psalm inside its container,
so Docker's start-up is not counted, and it runs on one process because the
image has no `pcntl`. Peak memory is that of the largest single process.

### Reading

**Flows across files and functions.** Every DVWA module builds `$html` in a
level file that `index.php` includes through a path made from a variable, and
prints it through `dvwaHtmlEcho()`:

```php
// vulnerabilities/xss_r/index.php:32
require_once DVWA_WEB_PAGE_TO_ROOT . "vulnerabilities/xss_r/source/{$vulnerabilityFile}";
```

`sink-php` resolves includes whose directory is a constant and follows the
value into the renderer, which gives most of its 34 XSS locations. Psalm does not
follow this include, so the value built in `xss_r/source/low.php:8` never
reaches an `echo` it knows about, and the `$file` read by
`include( $file )` at `fi/index.php:36` has no source: Psalm misses all
`xss_r`, `fi` and most module XSS. Semgrep CE stays inside one function. Of
35 XSS locations it reports one, `csp/source/jsonp.php:12`, where
`$_GET['callback']` is echoed in the same statement.

**Escaping in the wrong quoting context.** `sqli/source/medium.php:11`
escapes the id with `mysqli_real_escape_string` and places it without quotes.
`sink-php` and Psalm report it (Psalm says "tainted SQL outside of quotes").
Semgrep's `tainted-sql-string` lists `mysqli_real_escape_string` as a
sanitizer whatever the context, so it misses `sqli` medium (both branches)
and `sqli_blind` medium (MySQL branch).

**Checks.** `exec/source/impossible.php:22` and `:26` run `ping` only after
each octet passed `is_numeric()`. `sink-php` reads the check as a guard;
Psalm and Semgrep report both lines. Semgrep also reports
`bac/source/low.php:22` and `:35`, where the id passed
`preg_match('/^\d+$/')` and `intval()`, and both tools report the two
queries of `bac/source/medium.php` (lines 21-22 and 28-29) built after the
same `preg_match`.

**The session.** Both `sink-php` and Psalm link the write of
`$_SESSION['id']` in `sqli/session-input.php:12` to its read in
`sqli/source/high.php:5`, in a later request, and report the intended SQL
injection of `sqli` high at line 11. `sink-php` also reports the SQLite branch
(line 31) and the XSS of the same id printed at line 20; Psalm reports neither.
Semgrep CE reports none of the three.

**Database tables.** Both `sink-php` and Psalm follow request data through
tables, by reading the queries. They agree on two stored XSS:

* `bac/index.php:71`. `X-Forwarded-For` is written into `bac_log.ip_address`
  and printed raw in the access log of every level. The column holds 50
  characters, enough for `<img src=x onerror=alert(1)>`. `sink-php` follows
  the writes of every level; Psalm follows the prepared statement of
  `bac/source/high.php:92-97`.
* `authbypass/get_user_data.php:40`. Names written by
  `change_user_details.php:47` are printed as JSON without a `Content-Type`
  header, so as `text/html`. The trace of `sink-php` starts at that
  `UPDATE`. Psalm's trace is wrong: it starts at the `bac_log` insert of
  `bac/source/low.php:81`, which it links to a read of the `users` table
  (`database[P:]` in place of a named column). The sink is real.

Only `sink-php` reports the guestbook, `xss_s` low, medium and high: the name
and message are stored by `xss_s/source/*.php` and printed by
`dvwaGuestbook()` (`dvwaPage.inc.php:612-626`) through the renderer. Psalm does
not report it. Only `sink-php` reports the profile of `bac` low
(`bac/source/low.php:44`), which prints the names stored through
`authbypass/change_user_details.php:47` raw; the same finding covers the
profile of `bac` medium, which its trace does not show. Following tables also
gives `sink-php` one FP: `sqli/test.php:12`, a script that cannot run and
reads another server ([False positives](#false-positives)).

**Error messages.** Both `sink-php` and Psalm report three XSS in the SQLite
branches:

* `sqli/source/low.php:36`, `medium.php:32` and `high.php:33`.
  `dvwaPage.inc.php:595` turns on SQLite exceptions and the page echoes
  `$e->getMessage()` raw. SQLite quotes the bad token in its message: running
  the same calls in a separate PHP script gives
  `unrecognized token: "x'<img src=x onerror=alert(1)>'"` for the quoted
  levels and `no such column: <img src=x onerror=alert(1)>` for
  `1 AND [<img src=x onerror=alert(1)>]` in medium, where the escape does not
  touch `[`, `]`, `<` or `>`.

Psalm found them first. They were Psalm-only in the first v0.5.0 run of this
benchmark, and the model of `sink-php` was changed after they were
read: the message of the exception caught around a query holds the request
data placed in the text of that query
([Exceptions carry no taint, with one exception](design.md#what-the-analysis-does-not-do)). Psalm
treats every `Exception::getMessage()` as tainted; the same model gives it
two FPs at `cryptography/source/check_token_high.php:24` and
`check_token_impossible.php:24`, whose exceptions carry fixed text.
`sink-php` does not report those two.

**Psalm's other false positives and misses.** Five XSS and one path
traversal are in `cryptography/source/oracle_attack.php`, a command-line
script whose data comes from `getopt()`. Three path traversals are
`move_uploaded_file()` in `upload/source/low.php:9`, `medium.php:18` and
`high.php:20`, where `basename()` keeps the file in the upload folder (the
module's real flaw is an unrestricted file type, which none of the seven
classes covers). Psalm misses every SQLite branch, for example
`sqli/source/low.php:34`: `$sqlite_db_connection` is a `global` with no
known type, so `->query()` is not a sink.

**Speed.** On DVWA `sink-php` is the fastest by two orders of magnitude.
These times are for 176 files; the Laravel scan in the
[README](../README.md#results) is a better measure of scale.

In short, on this target `sink-php` has the highest recall and precision.
No location of the list is found by Psalm or Semgrep CE and missed by
`sink-php`. Semgrep CE finds what fits in one function. The
three locations `sink-php` misses are DOM XSS (`xss_d`), which no tool here
reports.

### Published vulnerabilities

The three tools were also run on the vulnerable reproductions of
[testdata/cves](../testdata/cves/README.md). A tool reports the advisory's
flow when it reports the class of the advisory on the line marked
`expect:`.

| Advisory | Class | Sink | `sink-php` | Psalm | Semgrep CE |
|----------|-------|------|------------|-------|------------|
| CVE-2017-11366 (Codiad) | CWE-78 | `Finder.php:25` | yes | yes | yes, by `exec-use`, which flags every non-constant command |
| CVE-2024-40624 (TorrentPier) | CWE-502 | `tracks.php:20` | yes | yes | no |
| CVE-2025-64519 (TorrentPier) | CWE-89 | `Database.php:17` | yes | no | no; reports the query string at `modcp.php:12`, where it is built |
| CVE-2025-64714 (PrivateBin) | CWE-98 | `lib/Page.php:12` | yes | yes | no |
| CVE-2026-41655 (Admidio) | CWE-22 | `Card.php:12` | yes | no | no |
| CVE-2026-48030 (Pheditor) | CWE-78 | `terminal.php:23` | yes | yes | yes |
| CVE-2026-52881 (MantisBT) | CWE-79 | `install.php:20` | yes | no | no |
| CVE-2026-62858 (YOURLS) | CWE-98 | `functions.php:27` | yes | yes | no |
| **Total** | | | **8 / 8** | **5 / 8** | **2 / 8** |

Under the matching rules used for DVWA, which accept the statement that
builds the query, Semgrep would also be credited with CVE-2025-64519 (3 / 8).
These reproductions were written for `sink-php`'s test suite, and the cases
were chosen among flaws it could plausibly reach. The table shows what the
other tools do on the same shapes; it is not a fair recall test of them.

## Reproducing

```sh
# Build the tool.
git clone https://github.com/santyxswc/sink-php.git
git -C sink-php checkout v0.6.0
cd sink-php
go build -o sink-php-eval ./cmd/sink-php
cd ..

# Get DVWA at the evaluated commit.
git clone https://github.com/digininja/DVWA.git
git -C DVWA checkout 5c41a21910ff71d9aabfa356193c2fb9af035661

# Scan. Exit status 1 means findings were reported.
cd DVWA
../sink-php/sink-php-eval scan . --stats -o dvwa-eval.txt
../sink-php/sink-php-eval scan . --format sarif -o dvwa-eval.sarif

# Inspect the IR of one file when checking a miss.
../sink-php/sink-php-eval dump ir vulnerabilities/sqli/source/medium.php
```

The report should list 97 findings in 176 files. Building the tag `v0.4.0`
instead gives the 82 findings without the nine of the database tables and the
three of the messages of failed queries,
`v0.3.0` the 79 without the three of the session store, and
`v0.2.0` the 76 without the three of quoting context. Every finding was
reviewed by hand.
