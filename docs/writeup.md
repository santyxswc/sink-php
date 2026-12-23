# Following a value through a PHP application

**English** | [Español](writeup.es.md)

By Santiago Caicedo, December 2026. Written for sink-php 1.0.0.

Here is a sign-up form and a list of members:

```php
<?php // shop/signup.php
$db = new mysqli('localhost', 'app', 'secret', 'shop');
$name = $db->real_escape_string($_POST['name']);
$db->query("INSERT INTO members (name) VALUES ('$name')");
```

```php
<?php // shop/members.php
$db = new mysqli('localhost', 'app', 'secret', 'shop');
$rows = $db->query("SELECT name FROM members");
while ($row = $rows->fetch_assoc()) {
    echo "<li>" . $row['name'] . "</li>";
}
```

Each file looks fine alone. The first escapes its input, so there is no SQL injection. The second reads no input at all. Together they are a stored cross-site scripting flaw: escaping for SQL does nothing to `<script>`, and the database gives the text back as it was sent.

![sink-php reports the stored XSS with its trace, and reports nothing once the output is escaped](demo/demo.gif)

To report this, a tool has to know that a name escaped for SQL is still dangerous in HTML, and that a table connects two files that never call each other. This is how `sink-php` does it, and what went wrong on the way.

## The pipeline

1. **Parse.** tree-sitter reads the PHP. It always returns a tree, even for broken code, and Blade templates are translated to PHP first.
2. **Lower.** Each function becomes a graph of blocks of simple instructions: `$a = b($c) . $d` turns into a call, a concatenation and an assignment. The rest of the program never sees PHP syntax.
3. **Analyze.** Every variable holds a set of facts such as "comes from `$_POST['name']` at line 3, dangerous for HTML and for shell". Instructions move facts around until nothing changes. Each function gets a summary, so its callers do not analyze it again.
4. **Report.** A fact that reaches a function that must not receive it becomes a finding, with every step it took.

[design.md](design.md) describes all of it.

## Taint is not yes or no

The simplest design marks a value as tainted or clean, and a sanitizer cleans it. That design misses the bug above: `real_escape_string` would clean the name for good.

So a fact carries the *kinds* of danger that remain. `real_escape_string` removes the SQL kind and leaves the HTML one. `htmlspecialchars` does the reverse. A sink asks only about its own kind.

Even that was not enough. DVWA has this in its medium level, shortened here:

```php
$id = mysqli_real_escape_string($db, $_POST['id']);
$query = "SELECT first_name FROM users WHERE user_id = $id;";
```

There are no quotes around `$id`, so `1 OR 1=1` passes through the escape untouched. An escaped value is safe only between quotes. The analysis now tracks whether the string being built has an open quote where the value lands, and restores the SQL kind when it does not.

## Data that outlives the request

A web application is many short programs that share a session and a database. Following calls and includes stops at the end of each one.

For the session, a write to `$_SESSION['id']` in any file is kept under that key, and a read of the key in any other file gets it back. Real applications rarely write it that plainly. The key is often put together, as in `'page_' . $id`, so what the key starts with is kept too. And the write is often inside a helper such as `remember($value)`, so the summary of a function says what it stores for its callers.

For the database, the analysis reads the text of the queries. An `INSERT` or `UPDATE` keeps the facts it writes by table and column; a `SELECT` returns what its columns hold. SQL escaping is undone on the way in, because the database stores the original text.

This is an approximation. It does not know which request came first, or whether the row was deleted. It assumes that what can be stored can be read, which is the useful assumption when looking for flaws. It does not read query builders or ORMs, and it follows a prepared statement only inside one function.

## Four mistakes

**A correct finding with the wrong trace.** One DVWA finding was first marked as a false positive because its trace went through `htmlspecialchars`. The flaw was real. Two paths led to the same line, one escaped and one not, and when they joined, the analysis kept the explanation of the wrong one. A trace that does not hold up gets a real flaw dismissed, so this was as serious as missing it.

**One precise idea applied too widely.** A database quotes the failing part of a query in its error, so printing `$e->getMessage()` can print the request back. The first version marked the whole exception as tainted. It found the three cases in DVWA and added 550 findings to Admidio, whose database class catches every query and passes the exception on. Only the message, in the function that catches, is tainted now: the three cases stay and the 550 are gone.

**A limit that was fine until it was not.** Arrays are tracked by key up to a fixed number of keys, and then treated as one value. For a local array that rarely matters. For the session of a large application it meant that one tainted key tainted all of them. The session needed its own store without that limit.

**Measuring where I had been looking.** After several rounds of fixes on two real projects, a random sample of findings on them had 11 real flaws in 60. It was tempting to call that the precision of the tool. Then I sampled two projects it had never seen, and none of 60 was real. I fixed what I found, sampled two more, and again none was. The first number was true and said little: it measured how well I had fixed those two projects.

The second and the third never showed up in small tests. They appeared when scanning real projects before and after each change and reading what differed.

## What the numbers say, and what they do not

Every finding on DVWA was read by hand, and Psalm and Semgrep CE were scored against the same list of 65 vulnerable locations. The first row was measured again with version 1.0.0, and has not changed since 0.5.0:

| Tool | Found | False positives | Precision | Recall |
|---|---|---|---|---|
| sink-php 1.0.0 | 62 | 11 | 84.9% | 95.4% |
| Psalm 7.44.0 | 25 | 22 | 53.2% | 38.5% |
| Semgrep CE 1.190.0 | 20 | 8 | 71.4% | 30.8% |

Read this with care:

- DVWA is the application `sink-php` was improved against, version after version. Its first run found 16 of the 25 intended weaknesses; this one finds 22. The other two tools ran with their defaults and had no such chance.
- Three of the locations were found by Psalm first. The model for them was written after seeing that.
- DVWA is old-style PHP without a framework or an autoloader, which hurts Psalm more than a modern project would.

Two other checks. The tool reports the flow of the advisory in 8 of 8 published vulnerabilities, in the real releases of seven PHP projects, and stops reporting it in 5 of the 8 fixed releases. On the Laravel framework, 3,222 files with no intended flaw, it reports nothing.

### On large applications it is mostly noise

DVWA is small. To see what somebody with a large application gets, I took random samples of 60 findings and read each one in the code:

| Sample | Projects | Version | Real flaws |
|---|---|---|---|
| 1 | TorrentPier, Admidio | 0.5.0 | 0 of 60 |
| 2 | the same | on the way to 0.6.0 | 3 of 60 |
| 3 | the same | on the way to 0.7.0 | 11 of 60 |
| 4 | FreshRSS, Piwigo, never seen before | on the way to 0.8.0 | 0 of 60 |
| 5 | Cacti, osTicket, never seen before | on the way to 0.8.0 | 0 of 60 |

Most false positives come from a few simplifications, and each one explains many findings. In the first sample it was one: a method saw the object it runs on as a single value, so what one property stored came out of another. In Cacti it was the session: a key that the tool could not work out was taken for any key, so what one page kept came out of the user name.

Fixing causes like these took TorrentPier from 1,459 findings to 36 and Admidio from 721 to 56 between 0.5.0 and 1.0.0. But every new project brings causes of its own. Version 1.0.0 has not been sampled, so I give no precision for it. Expect most of its findings on a large application to be false, and use it to look at what a change adds rather than to audit everything at once. [The causes, fixed and open](evaluation.md#large-real-projects), are listed.

[evaluation.md](evaluation.md) has every verdict, and `bench/run.sh` reproduces the comparison.

## What it still misses

- **DOM XSS**, the three weaknesses it misses in DVWA. They live in JavaScript.
- **Query builders and ORMs.** Only queries whose text is in the code are read.
- **Aliases.** References (`&$x`) are not tracked.
- **Dynamic code.** `eval`, `$$name` and calls through a variable are approximated.
- **Flaws that are not about data flow**: missing authorization, weak cryptography, race conditions.

Version 1.0 is a promise about the interface and not about any of this: commands, rule files and the SARIF report [stay compatible until 2.0](compatibility.md). What it finds will keep changing.

A clean scan means that no flow of the seven kinds it knows was found. It does not mean the application is safe.

## Try it

```console
$ go install github.com/santyxswc/sink-php/cmd/sink-php@v1.0.0
$ sink-php scan path/to/project
```

The two files above are in [docs/demo/shop](demo/shop).
