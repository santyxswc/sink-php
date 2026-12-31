# Writing rule files

A rule file tells the analysis which calls bring in untrusted data, which calls must not receive it, which calls clean it, and which checks make it harmless. The engine knows no PHP names; everything in this document is data. The shipped packs are in `rules/php` and `rules/laravel`. This document is for a project that wants to add its own pack with `--rules`.

The reasons behind the format are in [ADR 0003](adr/0003-rule-format.md). How the engine uses the entries is in [Taint analysis](design.md#taint-analysis).

## Packs and files

A pack is a directory. The loader reads every `.yaml` and `.yml` file directly inside it, in name order. It does not descend into subdirectories and ignores other files. A directory with no rule file is an error, and so is a path that is not a directory (`nodir is not a directory of rule files`), because it is almost always a wrong path.

```console
$ sink-php scan --rules ./security/rules src/
$ sink-php rules validate ./security/rules
```

`--rules` can be repeated. The model is built from the PHP pack, the Laravel pack and then each `--rules` directory in the order given. All files are merged into one model. Nothing is loaded from the project under scan unless it is named with `--rules`.

Every file is a YAML mapping that starts with `version: 1`. All sections are optional, and a file may hold any of them:

```yaml
version: 1

kinds:        # taint kinds
rules:        # what a finding is
sources:      # where untrusted data enters
sinks:        # where it must not arrive
sanitizers:   # calls that remove kinds
propagators:  # calls that move taint without removing any
guards:       # checks that make a value harmless on the branch where they pass
```

A file may use kinds declared in another file, of the same pack or of another. Kinds are collected first, then rules, then the rest.

## Kinds and rules

A kind is a name for a class of weakness. Taint is a set of kinds. A sink of kind `sql` fires when `sql` is still in the set of the value it receives.

```yaml
kinds:
  - id: ldap
    description: Reaches an LDAP filter

rules:
  - id: acme/ldap-injection
    kind: ldap
    message: Request data is used to build an LDAP filter
    help: Escape the value with ldap_escape before it reaches the filter.
    cwe: CWE-90
    security-severity: "7.5"
```

`kinds`:

| Key | Required | Value |
| --- | --- | --- |
| `id` | yes | Lower case letters, digits, `-` and `_`, starting with a letter. |
| `description` | no | Prose. |

A model has at most 16 kinds.

`rules`, one per kind:

| Key | Required | Value and default |
| --- | --- | --- |
| `id` | yes | The rule id shown in reports, such as `php/sql-injection`. |
| `kind` | yes | A declared kind. At most one rule reports a kind. |
| `message` | yes | One-line summary. It is also the default of `name` and `description`. |
| `help` | yes | Remediation text. Markdown. |
| `cwe` | yes | `CWE-<number>`, such as `CWE-89`. |
| `security-severity` | yes | A quoted decimal from `"0.0"` to `"10.0"` with at most one decimal place. It must be quoted. |
| `name` | no | Short title. Default: `message`. |
| `description` | no | Longer explanation. Default: `message`. |
| `precision` | no | `very-high`, `high`, `medium` or `low`. Default `high`. |
| `level` | no | `error`, `warning` or `note`. Default `error`. |

A kind used by a sink needs a rule. A kind that no sink uses may have none. A rule is the only place that holds reporting metadata. Entries of the model carry none.

## Matchers

Sources, sinks, sanitizers, propagators and guards select calls with one matcher key. An entry names exactly one.

| Matcher | Selects |
| --- | --- |
| `function: name` | A global function. A namespaced name is allowed: `App\helper`. |
| `method: { class: C, name: m }` | A method of class `C`, and of every class that extends or implements it. It covers instance calls, static calls `C::m()` and `new C`, where the method is `__construct`. |
| `construct: c` | A language construct: `echo`, `print`, `exit`, `eval`, `include`, `include_once`, `require`, `require_once` or `shell_exec`. |

Names compare the way PHP resolves them: case-insensitive, leading backslash ignored. A `function` or `class` name is a PHP name. The method name has no namespace. A guard accepts `function` and, for a static method, `method`.

`unknown-receiver: match` is the one option of a method matcher. It is written next to `method`, not inside it:

```yaml
sinks:
  - id: acme.db.run
    method: { class: Acme\Db, name: run }
    unknown-receiver: match
    arg: 0
    kind: sql
```

Without it, a method entry applies only when the class of the receiver is known: `$this`, a typed parameter, a variable that is only ever assigned `new C`, or a named class in a static call. With it, the entry also applies when the receiver is unknown. Use it for a distinctive method name such as `whereRaw`. Do not use it for `query`, which many unrelated classes have. `unknown-receiver` with `function` or `construct` is an error. It is the only accepted value: `match`.

The model applies to calls the program does not declare. If a scanned file declares a function with the same name as an entry, the engine uses the summary of that function and ignores the entry.

## Positions

A position is a part of a call.

| Written | Means | Accepted in |
| --- | --- | --- |
| `arg: N` | Argument `N`, counted from 0 (up to 255). The receiver is not an argument. | `arg` of a sink, a call source and a guard. Also `trusted` and `safe-pattern`. |
| `arg: all` | Every argument. Written without quotes. | `arg` of a sink. |
| `arg[N]` | Argument `N`. | `from` and `to`. |
| `arg[*]` | Every argument. | `from`. |
| `receiver` | The object a method is called on. | `from` and `to`. |
| `return` | The value the call returns. | `to`. |

Integers are plain decimals. `arg: "0"`, `arg: -1` and `arg: 0x1` are errors, as is a quoted `"all"`.

A sink also accepts `param`, the name of the parameter without `$`. It lets a named argument reach the same sink: `new Conn(dsn: $x)` for `param: dsn`.

## Sources

A source is a variable or a call. It taints for every declared kind unless `kinds` narrows it.

```yaml
sources:
  - id: php.superglobals
    variable: [$_GET, $_POST, $_REQUEST, $_COOKIE]

  - id: php.server
    variable: $_SERVER
    keys: [HTTP_*, REQUEST_URI, QUERY_STRING]

  - id: php.request-body
    function: file_get_contents
    arg: 0
    equals: php://input

  - id: laravel.request.input
    method: { class: Illuminate\Http\Request, name: input }
    unknown-receiver: match
```

| Key | Required | Value and default |
| --- | --- | --- |
| `id` | yes | Unique, see [Merging](#merging-packs). |
| `variable` | one of `variable` or a matcher | One name or a list. Names start with `$`. A read of the variable or of any element is tainted. |
| `keys` | no | Only with `variable`. A non-empty list. Limits the source to reads with one of these string keys written in the code. A key that ends in `*` matches by prefix. |
| `function`, `method`, `construct` | see above | The return value of the matched call is tainted. |
| `unknown-receiver` | no | With `method`. |
| `arg`, `equals` | no | Only with a call, and only together. The call is a source when argument `arg` is a string literal equal to `equals`, compared without regard to case. |
| `kinds` | no | `all` or a non-empty list of kinds. Default `all`. |

With `keys`, a read of the variable with a key that is not in the list is clean, and so is a read with a computed key or without a key. Copying the variable first (`$s = $_SERVER`) loses the source.

Several sources may name the same variable. A read uses the first source, in load order, whose `keys` match it, so shipped sources come first. A pack can add keys to a variable that the shipped pack limits, as `X_ACME_USER` for `$_SERVER`. It cannot narrow a source that is already there: a second source for `$_GET` with `kinds: [sql]` leaves `$_GET` tainted for every kind.

## Sinks

A sink says that an argument of a call must not receive data tainted for one kind.

```yaml
sinks:
  - id: php.mysqli-query
    function: mysqli_query
    arg: 1
    kind: sql
  - id: php.echo
    construct: echo
    arg: all
    kind: html
```

| Key | Required | Value |
| --- | --- | --- |
| `id` | yes | Unique. |
| matcher | yes | Exactly one of `function`, `method`, `construct`. |
| `arg` | yes | An index or `all`. |
| `kind` | yes | One declared kind. A sink has one kind. For two kinds, write two sinks. |
| `param` | no | A parameter name, for named arguments. |
| `unknown-receiver` | no | With `method`. |
| `unless-true` | no | The index of an argument that, given as a literal `true`, makes the function return its text instead of printing it. The call is then not a sink. `print_r` has it at 1. |
| `result` | no | `rows` says that the function answers with data of its own and not with the text it was given, as a query does. Without it, a call that no other entry describes returns whatever its arguments hold. |

## Sanitizers and propagators

Both describe a flow: taint moves from one position to another. A sanitizer removes kinds on the way. A propagator removes none.

```yaml
sanitizers:
  - id: php.htmlspecialchars
    function: htmlspecialchars
    from: arg[0]
    removes: [html]
  - id: php.intval
    function: intval
    removes: all

propagators:
  - id: php.sprintf
    function: sprintf
    from: arg[*]
    to: return
```

| Key | Sanitizer | Propagator |
| --- | --- | --- |
| `id`, matcher, `unknown-receiver` | as above | as above |
| `removes` | required: `all` or a non-empty list of kinds | not accepted |
| `within` | optional: `quotes` or `script` | not accepted |
| `when` | optional: see below | not accepted |
| `declared` | optional: `true` when the entry is about a function that the program declares | not accepted |
| `from` | `arg[N]`, `arg[*]` or `receiver`. Default `arg[*]`. | Same, but required. |
| `to` | `return`, `receiver` or `arg[N]`. Default `return`. | Same. Default `return`. |

A flow to `receiver` is a weak write: it adds taint to the receiver and removes nothing from it.

**A function of the program.** The entries above describe code that the program does not have: the functions of PHP, a library that is not scanned. A function that the program declares is analyzed from its body, and an entry about it is not used. `declared: true` says that the entry is about such a function and holds whatever the analysis finds in its body: what the function returns of the argument named in `from` loses the kinds in `removes`.

```yaml
sanitizers:
  - id: acme.clean
    function: clean_input
    from: arg[0]
    removes: [html]
    declared: true
```

With this entry `echo clean_input($_GET['name'])` is not reported, and `echo clean_input($fallback, $_GET['name'])` still is: the entry is about the first argument only. The rest stays as analyzed from the body: what the function returns of its other arguments, what it returns on its own account (a cookie that it reads itself), the sinks that its arguments reach inside it, what it stores and what it changes through references. A method is named with its class, the one that declares it. An entry with `declared: true` takes no `within` and no `when`.

The entry is a claim that the analysis does not check. It is meant for functions whose behaviour was established by other means, such as tests that run them on attack inputs in the place where the program writes their result. A function that is safe in one place of a page and not in another (between tags, but not in an attribute without quotes) cannot be described: the entry holds wherever the result goes.

**Escaping for a quoted literal.** `mysqli_real_escape_string` makes a value safe between quotes and nowhere else: `"WHERE id = $id"` is an injection whatever was escaped. A sanitizer with `within: quotes` says so. The kinds in `removes` are then removed only where the result is placed between quotes in a string that is being built. Where it is placed outside quotes, or reaches a sink without being placed in any string, it is tainted as before.

```yaml
sanitizers:
  - id: php.mysqli-real-escape-string
    function: mysqli_real_escape_string
    from: arg[1]
    removes: [sql]
    within: quotes
```

`within: script` is for a function such as `json_encode()`, whose result is safe in a script of the page, outside quotes, and nowhere else.

Single and double quotes count; backticks do not. Any other value is an error, and so is `within` on a propagator, a guard or any other entry:

```console
$ sink-php rules validate bad
sink-php: bad/a.yaml:7:13: within is quotes or script, found "tags"
```

The shipped SQL pack marks `mysqli_real_escape_string`, `mysql_real_escape_string`, `mysql_escape_string`, `addslashes`, `pg_escape_string`, `sqlite_escape_string`, `mysqli::real_escape_string`, `mysqli::escape_string` and `SQLite3::escapeString`. `pg_escape_literal` and `PDO::quote` add the quotes themselves and are plain sanitizers. How the engine reads the string, and what it does not see, is in [Quoting context](design.md#quoting-context).

**Depending on a constant.** What `filter_var` does is chosen by its second argument. `when` restricts an entry to the calls where argument `arg` is one of the constants in `is`, written as names of constants or as text and compared without regard to case. Other calls are treated as if the entry did not exist.

```yaml
sanitizers:
  - id: php.filter-var.validate
    function: filter_var
    from: arg[0]
    when: { arg: 1, is: [FILTER_VALIDATE_INT, FILTER_VALIDATE_IP] }
    removes: all
```

A flow to `arg[N]` is for a function that fills an argument passed by reference. The argument at that position, when it is a variable, is written with the taint of the `from` position. `arg[*]` is not accepted as `to`. The PHP pack describes four such functions:

```yaml
propagators:
  - id: php.preg-match.matches
    function: preg_match
    from: arg[1]
    to: arg[2]
  - id: php.parse-str.result
    function: parse_str
    from: arg[0]
    to: arg[1]
```

After `preg_match($re, $_GET['p'], $m)`, `$m` holds the taint of `$_GET['p']`, and `mysqli_query($db, $m[1])` is reported. The same holds for `preg_match_all`, `parse_str` and `mb_parse_str`. A rule that ends at `arg[*]` is refused:

```console
$ sink-php rules validate bad
sink-php: bad/bad.yaml:6:9: to is return, receiver or arg[N]
```

Two points about the engine's default for calls that no entry describes. Such a call returns the join of the taint of its arguments and receiver. An entry that only names the call as a sink leaves this default as it is. An entry that is a source or a flow replaces it: the result is only what the entries say. A function that returns a number, such as `count`, is therefore written as a sanitizer with `removes: all`. A sanitizer with `from: arg[0]` also stops the other arguments from reaching the result.

## Guards

A guard is a function that returns true only for a harmless value. On the branch where the call is true, its argument loses the kinds listed.

```yaml
guards:
  - id: php.guard.is-numeric
    function: is_numeric
    arg: 0
    removes: all
  - id: php.guard.in-array
    function: in_array
    arg: 0
    trusted: [1]
    removes: all
  - id: php.guard.preg-match
    function: preg_match
    arg: 1
    safe-pattern: 0
    removes: all
```

| Key | Required | Value |
| --- | --- | --- |
| `id` | yes | Unique. |
| `function` or `method` | yes | A function, or a static method: `method: { class: Ramsey\Uuid\Uuid, name: isValid }`. `unknown-receiver` is not accepted. |
| `arg` | yes | The argument that is checked. |
| `removes` | yes | `all` or a non-empty list of kinds. |
| `trusted` | no | A non-empty list of other argument positions that must carry no taint from a source for the check to count. `in_array($x, $list)` says nothing when the request chose `$list`. A list held in a parameter or a property is trusted. |
| `safe-pattern` | no | The argument that holds a regular expression. The check counts only when it is a literal text, or one put together from constants, that matches the whole value. When it allows nothing but letters, digits, `_`, `-`, `.` and `@`, the check removes all that `removes` says. When it allows more, but no quote, `<`, `>` or `=`, it removes only the kind of the response. |
| `when` | no | The check counts only for some values of another argument, as in a sanitizer. |

What a guard teaches the analysis, and what it cannot see, is described in [Validation guards](design.md#validation-guards).  List in `removes` only the kinds the check really excludes: a check that proves a value is a number does not make it safe for a kind that numbers can carry.

## Merging packs

The files of all packs are merged into one model. These must be unique across the merge:

| What | Scope |
| --- | --- |
| Kind ids | All kinds. |
| Rule ids | All rules. |
| Entry ids | Sources, sinks, sanitizers, propagators and guards share one namespace. |

A duplicate is reported with the place of the first one. A pack can add kinds, rules and entries. It cannot remove or change a shipped entry.

Files are checked in this order: the loader parses every file, then declares kinds, then rules, then the entries of each file. A kind that a sink uses must have a rule, wherever the rule is declared. At most 20 errors are reported in one run.

## What the loader refuses

The loader is strict. It checks each file as a tree before it reads any value, so that a hostile file cannot do anything before it is rejected. Rule files can come from a repository under scan.

* More than one YAML document in a file.
* Anchors, aliases, merge keys (`<<`) and explicit tags (`!!str`, `!!binary`).
* Duplicate keys in a mapping, and mapping keys that are not plain strings.
* Keys that the section does not define.
* Nesting deeper than 32 levels.
* A file larger than 1 MiB (1,048,576 bytes), or one that is not a regular file.
* A missing `version`, a version other than `1`, or one that is not a plain integer. `version: "1"` is refused.
* A number, boolean or null where a name is expected. `id: 123` and `kinds: yes` are errors. This closes YAML's habit of turning `yes`, `no` and `on` into booleans, which is why no key of the format is a boolean.
* Names with whitespace or control characters, and names longer than 256 bytes.

Every error has the form `file:line:column: message`. A file inside a `--rules` directory is named by the path given on the command line. A shipped file is named `rules/php/core.yaml`. `sink-php rules validate <dir>` runs the loader and nothing else:

A sink with a misspelled key:

```yaml
version: 1
sinks:
  - id: acme.db.run
    function: acme_run
    arg: 0
    knd: sql
```

```console
$ sink-php rules validate e1
sink-php: e1/r.yaml:6:5: unknown key "knd"; expected one of id, arg, param, kind, function, method, construct, unknown-receiver
```

A sink that reuses the id of a shipped one (`id: php.echo`, otherwise the same):

```console
$ sink-php rules validate e2
sink-php: e2/r.yaml:3:9: id "php.echo" is already used at rules/php/html.yaml:8
```

Both exit with status 2. When there are several problems, each is printed on its own line.

## A complete example

A project has a framework with `acme_input('name')` for request data and `$db->run($sql)` to run a query. `acme_clean()` escapes a value, and `acme_is_id()` checks that a value is a valid id. `security/acme.yaml`:

```yaml
# Project pack for the Acme framework.
version: 1

sources:
  - id: acme.input
    function: acme_input            # acme_input('name') returns request data
    kinds: [sql, html]

sinks:
  - id: acme.db.run
    method: { class: Acme\Db, name: run }
    arg: 0
    kind: sql
    unknown-receiver: match

sanitizers:
  - id: acme.clean
    function: acme_clean
    from: arg[0]
    removes: [sql, html]

guards:
  - id: acme.guard.is-id
    function: acme_is_id
    arg: 0
    removes: all
```

The pack uses the kind `sql` of the PHP pack, so it declares none. A file to scan, `t.php`:

```php
<?php
$name = acme_input('name');
$db->run("SELECT * FROM t WHERE n = '$name'");
$db->run("SELECT * FROM t WHERE n = '" . acme_clean($name) . "'");
$id = acme_input('id');
if (acme_is_id($id)) {
    $db->run("SELECT * FROM t WHERE id = $id");
}
echo $name;
```

```console
$ sink-php rules validate security
ok: 7 kinds, 7 rules, 38 sources, 102 sinks, 193 sanitizers and propagators, 21 guards
$ sink-php scan --rules security t.php
t.php:3:1: Untrusted data from `acme_input()` reaches `->run()` [php/sql-injection]
    $db->run("SELECT * FROM t WHERE n = '$name'");
      1. t.php:2  user input is returned by `acme_input()`
      2. t.php:2  assigned to `$name`
      3. t.php:3  reaches `->run()`
t.php:9:1: Untrusted data from `acme_input()` reaches `echo` [php/reflected-xss]
    echo $name;
      1. t.php:2  user input is returned by `acme_input()`
      2. t.php:2  assigned to `$name`
      3. t.php:9  reaches `echo`

2 findings in 1 file
```

The counts of `rules validate` include the shipped packs. The query on line 4 is clean because `acme_clean` removes `sql`. The query on line 7 is clean because the branch passed `acme_is_id`. The `echo` on line 9 is tainted for `html`, which `acme_input` is a source of. Without `--rules`, the same file gives `0 findings in 1 file`.

A new weakness class is one kind, one rule and some sinks. Declare the kind and the rule in the pack, as in the `ldap` example above, and sinks of that kind start to report.

## What the format cannot express

Version 1 has no key for these. The Laravel pack needs them, so they are written in Go next to the loader, in `internal/adapters/rules/laravel.go`:

* **Templates.** A call that renders a template file with data, such as `view('users.show', [...])`, with the names of the directories and extensions to look in.
* **Entry points.** A class whose public instance methods the framework calls with request data in their parameters, such as controller actions.
* **Functions that never return.** Functions that throw or end the request, such as `abort()` and `dd()`. The code after a check whose failing branch calls one is reached only when the check passed. A user pack has no way to add one.
* **Object sources.** A class whose properties and elements hold request data, such as `$request->name`.
* **Stores.** A variable that outlives the request, so that what one script keeps in it another script reads. `$_SESSION` is the only one, named in `internal/adapters/rules/rules.go`. The same file says that the sinks of the kind `sql` are the calls whose query text is read to follow data through database tables; a pack with another name for that kind does not get this. The same goes for the kind `html`, whose sinks do nothing when the [response is not HTML](design.md#calls-and-summaries).

Besides these, a user pack cannot disable or change a shipped entry, cannot make a sanitizer depend on the value of an argument (`htmlspecialchars($x, ENT_NOQUOTES)`), cannot name any context other than quotes and scripts (`within` takes no other value, so there is no way to say that a value is safe in an HTML attribute but not in a script), cannot undo a sanitizer (`html_entity_decode`). See [ADR 0003](adr/0003-rule-format.md) for the full list.

Two things the ADR describes are not in the tool yet: the `sink-php rules test` command with its `// expect:` fixtures, and the JSON Schema for editors. The only checker today is `sink-php rules validate`. The ADR also says that findings that rely on `unknown-receiver: match` carry a lower confidence. Findings do not carry one yet.
