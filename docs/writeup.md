# Following a value through a PHP application

**English** | [Español](writeup.es.md)

By Santiago Caicedo, December 2026. Written for sink-php 0.6.0; the comparison table was measured with 0.5.0 and is the same with 0.6.0.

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

For the session, a write to `$_SESSION['id']` in any file is kept under that key, and a read of the key in any other file gets it back.

For the database, the analysis reads the text of the queries. An `INSERT` or `UPDATE` keeps the facts it writes by table and column; a `SELECT` returns what its columns hold. SQL escaping is undone on the way in, because the database stores the original text.

This is an approximation. It does not know which request came first, or whether the row was deleted. It assumes that what can be stored can be read, which is the useful assumption when looking for flaws. It does not read query builders or ORMs, and it follows a prepared statement only inside one function.

## Three mistakes

**A correct finding with the wrong trace.** One DVWA finding was first marked as a false positive because its trace went through `htmlspecialchars`. The flaw was real. Two paths led to the same line, one escaped and one not, and when they joined, the analysis kept the explanation of the wrong one. A trace that does not hold up gets a real flaw dismissed, so this was as serious as missing it.

**One precise idea applied too widely.** A database quotes the failing part of a query in its error, so printing `$e->getMessage()` can print the request back. The first version marked the whole exception as tainted. It found the three cases in DVWA and added 550 findings to Admidio, whose database class catches every query and passes the exception on. Only the message, in the function that catches, is tainted now: the three cases stay and the 550 are gone.

**A limit that was fine until it was not.** Arrays are tracked by key up to a fixed number of keys, and then treated as one value. For a local array that rarely matters. For the session of a large application it meant that one tainted key tainted all of them. The session needed its own store without that limit.

The last two never showed up in small tests. They appeared when scanning real projects before and after each change and reading what differed.

## What the numbers say, and what they do not

Every finding on DVWA was read by hand, and Psalm and Semgrep CE were scored against the same list of 65 vulnerable locations:

| Tool | Found | False positives | Precision | Recall |
|---|---|---|---|---|
| sink-php 0.5.0 | 62 | 11 | 84.9% | 95.4% |
| Psalm 7.44.0 | 25 | 22 | 53.2% | 38.5% |
| Semgrep CE 1.190.0 | 20 | 8 | 71.4% | 30.8% |

Read this with care:

- DVWA is the application `sink-php` was improved against, version after version. Its first run found 16 of the 25 intended weaknesses; this one finds 22. The other two tools ran with their defaults and had no such chance.
- Three of the locations were found by Psalm first. The model for them was written after seeing that.
- DVWA is old-style PHP without a framework or an autoloader, which hurts Psalm more than a modern project would.
- On large real projects the result is much worse. In a random sample of 60 findings of version 0.5.0 on TorrentPier and Admidio, read by hand, none was real. Most came from one simplification: a method saw the object it runs on as a single value, so what one property stored came out of another. Fixing that and three smaller causes took TorrentPier from 1,459 findings to 135 and Admidio from 721 to 234 in version 0.6.0. A second sample, taken midway, had 3 real flaws in 60. After that, following each field across calls and using declared types took the projects to 76 and 113 findings; a third sample, taken on the way, had 11 real in 60. That is progress and still mostly noise; [the open causes](evaluation.md#large-real-projects) are listed.

The Laravel framework is the check in the other direction: 3,217 files of code with no intended flaw, and 0 findings.

[evaluation.md](evaluation.md) has every verdict, and `bench/run.sh` reproduces the comparison.

## What it still misses

- **DOM XSS**, the three weaknesses it misses in DVWA. They live in JavaScript.
- **Aliases.** References (`&$x`) are not tracked.
- **Dynamic code.** `eval`, `$$name` and calls through a variable are approximated.
- **Flaws that are not about data flow**: missing authorization, weak cryptography, race conditions.

A clean scan means that no flow of the seven kinds it knows was found. It does not mean the application is safe.

## Try it

```console
$ go install github.com/santyxswc/sink-php/cmd/sink-php@v0.6.0
$ sink-php scan path/to/project
```

The two files above are in [docs/demo/shop](demo/shop).
