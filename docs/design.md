# Design

This document describes the intermediate representation (IR) the analysis runs on, how the PHP frontend lowers a syntax tree into it, the taint analysis that runs on the IR, how Laravel and Blade templates are handled, and how findings become reports. The reasons behind the IR are in the architecture decision records under [`docs/adr`](adr/), in particular [ADR 0002](adr/0002-intermediate-representation.md). The format of the rule files is in [Writing rule files](rules.md).

Source references: the IR is in `internal/ir`, the lowering is in `internal/adapters/phpfrontend` (`lower.go`, `lower_stmt.go`, `lower_expr.go`). The golden files in `testdata/ir` pair PHP input with the printed IR.

## Intermediate representation

### Units

Lowering one source file produces an `ir.File`. It holds a list of functions, a list of classes, and parse counters (`ErrorNodes`, `MissingNodes`).

An `ir.Function` is the unit of analysis. Its `Kind` is one of:

| Kind | Source |
| --- | --- |
| `FuncMain` | The top-level code of the file. It is always `Functions[0]` and is named `{main}`. |
| `FuncNamed` | `function f() {}`, named with its namespace. |
| `FuncMethod` | A method of a class, interface, trait or enum, named `Class::method`. |
| `FuncClosure` | `function () use (...) {}`, named `{closure:LINE:COL}`. |
| `FuncArrow` | `fn () => expr`, named like a closure. |

A function also records its parameters (name, by-reference, variadic, declared type, promoted), its captures, the enclosing class, `Static`, `Abstract` (declared without a body, so `Blocks` is empty), `Generator` (contains `yield`), the number of temporaries and merge locals, and `Opaque`, the number of `opaque` instructions after `Finish`.

An `ir.Class` records the kind (class, interface, trait, enum), the parent, the interfaces, the traits, the indexes of its methods in `File.Functions` and its declared properties. All names are resolved.

### Values

An operand is a `Value`: a constant or a place that is read.

Constants have a kind: string (decoded value), int and float (text as written), bool, null, and name. A name constant is a named constant or a class reference such as `Foo::BAR`, kept as resolved text.

A place is a storage location written as an access path: a root followed by accessors. A place is a value when read and a destination when written. Writes never go through temporaries.

| Root | Printed | Meaning |
| --- | --- | --- |
| var | `$name` | A variable the programmer wrote. `$this` and the superglobals are variables. |
| temp | `t0` | A temporary. Assigned exactly once. |
| merge | `m0` | A merge local, see below. |
| class | `Name` | A resolved class name, the root of a static property. |

| Accessor | Printed | Meaning |
| --- | --- | --- |
| index | `[key]` | Array element. The key is any value. |
| append | `[]` | Push, only on the left of an assignment. |
| prop | `->name`, `->{key}` | Property. `{key}` when the name is computed. |
| static prop | `::$name`, `::${key}` | Static property. |

Keys and property names are kept even where the analysis does not use them yet. Reading a variable or an access path emits no instruction: the place is the operand. The instruction that uses it reads it at that point.

A value that is not a place, such as the result of a call, cannot start an access path. It is first assigned to a temporary, and the path starts at the temporary (`t1["k"] = 11`).

### Temporaries and merge locals

A temporary holds the result of one instruction and is assigned once. Numbering is per function. Gaps are normal: a temporary created in code that `Finish` removed leaves no instruction behind.

A merge local `m0` is a compiler-made local that several branches assign and that is read after they join. It exists because a temporary cannot be assigned on two paths. These constructs, used as a value, produce one:

* the ternary `a ? b : c` and the short ternary `a ?: b`;
* `a ?? b`;
* `match`;
* `&&`, `||`, `and` and `or`.

```php
$t = $cond ? 'yes' : 'no';
echo $t;
```

```text
b0:
  branch $cond -> b1, b2
b1:
  m0 = "yes"
  jump b3
b2:
  m0 = "no"
  jump b3
b3:
  $t = m0
  echo($t)
  return
```

Merge locals behave like named variables: they may be assigned on several paths, and the analysis joins their state at the merge point. `??=` and `.=` do not use one, because they assign directly to the target.

### Blocks and terminators

A function body is a list of basic blocks. `Blocks[0]` is the entry. A block holds instructions that run in sequence and exactly one terminator.

| Terminator | Printed | Successors |
| --- | --- | --- |
| jump | `jump b3` | One. |
| branch | `branch v -> b1, b2` | Two: true, then false. |
| return | `return [v]` | None. |
| throw | `throw v`, `rethrow` | None. Without a value it re-raises the exception in flight. |
| exit | `exit` | None. The script ends. |

### Exceptional edges

A block may list handlers: blocks control can reach if an instruction of the block throws. They print as `b1: (on throw: b4 b6)`. A handler is a predecessor edge like any other, but it is kept apart from the terminator's successors so the analysis can treat it as an edge taken before the block's effects, not after them. A block inherits the handlers of every try region open where it is created.

How `try` produces them is described under [Lowering PHP](#lowering-php). The model is coarse, see [Approximations and limits](#approximations-and-limits).

### Instructions

Every instruction has an operation, an optional destination, operands, and a source span. In the table, `d` is the destination, `a` an operand.

| Operation | Printed | Meaning |
| --- | --- | --- |
| `OpAssign` | `d = a` | Copy a value into a place. |
| `OpAssignRef` | `d =& a` | `d` becomes an alias of the place `a`. |
| `OpConcat` | `d = concat(a, ...)` | String concatenation of one or more parts. Always n-ary. |
| `OpBinary` | `d = a op b` | Binary operator: arithmetic, comparison, bitwise, `<=>`, `instanceof`. The operator is the PHP text, lower case. |
| `OpUnary` | `d = op a` | Unary operator such as `!`, `-`, `~`. |
| `OpCast` | `d = (int) a` | Cast. The type name is lower case. |
| `OpArray` | `d = array(k => v, v, ...v)` | Array literal. A key is absent for positional elements. `...v` is an unpacked element. |
| `OpCall` | `d = call f(a)` | Function call. |
| | `d = call r->m(a)` | Method call. `?->` for null-safe. |
| | `d = call C::m(a)` | Static call. `C` may be `self`, `parent`, `static`. |
| | `d = new C(a)` | Object creation. A call that returns the object. |
| | `d = call {v}(a)` | Dynamic call: the callee is a value. |
| | `{v}` in a name | A computed class, method or class name. |
| | `name: v`, `...v` | Named and spread arguments. |
| | `call f(...)` | First-class callable syntax. Creates a closure and calls nothing. |
| `OpConstruct` | `[d =] echo(a, ...)` | A language construct that is not a function: `echo`, `print`, `exit`, `eval`, `isset`, `empty`, `unset`, `clone`, `shell_exec`. |
| `OpInclude` | `d = include(a)` | `include`, `include_once`, `require`, `require_once`. The path is the operand. |
| `OpGlobal` | `global $x` | Bind `$x` to the global variable. |
| `OpStatic` | `static $x [= a]` | Bind `$x` to the function's static variable, with an optional initial value. |
| `OpClosure` | `d = closure #N use(a, ...)` | Create a closure from `File.Functions[N]`. The operands are the captured variables, read in the enclosing scope. |
| `OpIter` | `d = iter valid(a)` | One step of a `foreach`. The name is `valid`, `key`, `value`, `key-ref` or `value-ref`. The operand is the iterated value. |
| `OpYield` | `d = yield(v, k)` | `yield`. The result is the value sent in. The key is optional. The `from` form of `yield from` is not printed. |
| `OpCatch` | `d = catch A\|B` | First instruction of a catch handler. Binds the exception to `d`. Destination absent when the catch names no variable. |
| `OpVarRead` | `d = var-read(a)` | Read a variable by computed name: `$$n`, `${expr}`, and `compact()` with non-literal names. |
| `OpVarWrite` | `var-write variable(n, v)` | Write a variable by computed name. |
| | `var-write extract(null, a)` | `extract()`: write unknown names from an array. |
| `OpOpaque` | `[d =] opaque kind(a, ...)` | A construct the frontend does not model. It keeps its operands. |

A `call` carries a `Call` record: the kind (function, method, static, new, dynamic), the resolved name, the receiver or callee value, the class and the `self`/`parent`/`static` word if one was written, the null-safe and partial flags, and the argument flags. For an unqualified function call inside a namespace it also carries `NSName`, the candidate in the current namespace. The printed form shows only `Name`.

### Invariants and the finishing pass

A frontend calls `Function.Finish` once per function. `Function.Verify` then checks the result. The test suite and the fuzz target run it on every lowered function. It reports these violations:

* a block id that differs from its index;
* a block without a terminator, or a terminator with the wrong number of successors (jump 1, branch 2, return, throw and exit 0);
* a branch without a condition;
* an edge to a block that does not exist, or predecessor lists that disagree with the edges;
* an instruction or terminator without a source span;
* an instruction whose operands do not fit its operation: missing destination, wrong operand count, a `nil` operand, array keys that do not match the values, call argument flags that do not match the arguments, `assign-ref` from something that is not a place;
* a temporary that is out of range or assigned more than once;
* a temporary used on some path before it is assigned. This is a forward must-analysis. A handler edge can be taken before the block ran, so a handler may rely only on what held at the entry of the block that lists it;
* an abstract function that has blocks, or a concrete one that has none.

`Finish` does four things, in order:

1. **Jump threading.** Every edge skips blocks that only jump onwards, because lowering creates many such join blocks. A block is skipped only if it has the same handlers as the block that jumps to it. A branch whose two targets become the same block turns into a jump.
2. **Pruning.** A depth-first search from the entry, following successors and handlers, marks the reachable blocks. The others are dropped. Code after `return`, `throw`, `goto` or `break` goes to such blocks.
3. **Reverse postorder.** The remaining blocks are renumbered in reverse postorder. A block precedes its successors except along back edges. For a branch, the true successor comes first, so "then" comes before "else" and a loop body before the loop exit.
4. **Predecessors.** Each block gets its predecessor list, including edges from handlers. `Function.Opaque` is recounted.

Every block of a function that is not abstract ends with a terminator. A block left open at the end of lowering gets a bare `return` at the end of the function's span.

## Lowering PHP

The lowering walks the tree-sitter syntax tree of one file and builds one `ir.Function` at a time. It never fails: a node it does not model becomes an `opaque` instruction whose operands are still lowered.

The tables describe the shape of the output. Instruction names are those of the table above.

### Statements

| PHP construct | How it is lowered |
| --- | --- |
| Top-level code | The body of `{main}`. |
| Inline HTML, `<?php`, `?>`, empty statement | Nothing. |
| `<?= expr ?>` | `echo(expr)`. The grammar has no node for the echo, so the statement is an echo when the bytes before it, ignoring whitespace, end with `<?=`. |
| `<?= $a, $b ?>` | One `echo` with both operands, see limits. |
| `echo a, b` | One `echo` construct with every operand. |
| Alternative syntax (`if: endif`, `foreach: endforeach`, `while: endwhile`, `for: endfor`, `switch: endswitch`) | Same lowering as the braced form. |
| Expression statement | The expression is lowered and its value dropped. |
| `if / elseif / else` | The condition is lowered as control flow (see below). Each arm jumps to a common block. Without `else`, the false edge of the last test goes to that block. |
| `while` | Blocks: head, body, exit. The head evaluates the condition. `continue` goes to the head. |
| `do { } while` | Blocks: body, test, exit. `continue` goes to the test. |
| `for (init; cond; update)` | The initializer runs in the current block. Blocks: head, body, update, exit. In `a, b, c` only the last expression decides the condition, the others are evaluated first. An empty condition jumps to the body. `continue` goes to the update. |
| `foreach ($e as $v)` | `$e` is evaluated once before the loop. The head has `t = iter valid($e)` and a branch. The body starts with `$v = iter value($e)`. |
| `foreach ($e as $k => $v)` | As above, with `$k = iter key($e)` before the value. |
| `foreach ($e as &$v)` | `$v = iter value-ref($e)`. |
| `foreach ($e as [$a, $b])` | `t = iter value($e)`, then the destructuring of `t`. |
| `foreach` with a target that is not a plain place | The iter result goes to a temporary, which is then stored in the target. |
| `switch` | The subject is evaluated once. The case values are tested in order with `==`, each test a branch to the case body or to the next test. `default` is the target when no test matches, or the exit when there is none. Bodies are laid out in source order and each falls through into the next. The last one goes to the exit. |
| `break`, `continue` inside `switch` | Both go to the exit, as in PHP. |
| `break N`, `continue N` | A jump to the target of the Nth enclosing loop or switch. If there are fewer, the statement is dropped. Finally bodies of the try regions left on the way are lowered first. |
| `goto L`, `L:` | A block per label, created at the first mention. `goto` jumps to it. The label statement jumps to it and continues there. |
| `return v` | `v` is lowered, any finally bodies pending between here and the function are lowered inline, then `return v`. If a finally body is pending and `v` is a variable or another non-temporary place, it is first copied to a temporary, so the finally body cannot change the returned value. |
| `exit`, `die` as a statement | `exit(args)` construct, then an `exit` terminator. |
| `throw e` | A `throw` terminator with the value. As an expression it lowers the same way and its value is `null`, so `$x ?? throw ...` works. |
| `try / catch / finally` | See below. |
| `unset(a, b)` | One `unset` construct with the places as operands. An operand that is not a place is lowered for its effects. |
| `global $a, $b` | One `global` instruction per variable. |
| `static $a = v, $b` | One `static` instruction per variable. The initial value is an operand. |
| `declare(...)` | The directive is ignored. Nested statements are lowered. |
| `namespace N;` and `namespace N { }` | Sets the current namespace and clears the imports. The braced body is lowered in place. |
| `use A\B as C`, `use function`, `use const`, group `use A\{B, C as D}` | Recorded for name resolution. No instruction. |
| `const X = ...` | Nothing. |
| Any other statement | `opaque` with the grammar name of the node. |

**Conditions.** `cond` lowers an expression as branches. `!e` swaps the targets. `a && b` and `a and b` test `a` and go on to a block that tests `b`. `a || b` is the dual. The result is a chain of branches, one per operand, with no value computed. Any other expression is lowered normally and the block ends in `branch value -> true, false`.

**try / catch / finally.** The lowering creates these blocks and regions.

1. An `after` block. With a `finally`, also a `join` block and a `rethrow` block.
2. An outer region. With a `finally`, its handler is the `rethrow` block. It also records the finally body, so that leaving the region by `return`, `break` or `continue` can run it.
3. One catch entry block per `catch` clause, and an inner region whose handlers are those entries.
4. An empty entry block for the try body, followed by a first block. The entry exists so that the handlers see the state before any statement of the body ran. An exception can be thrown before anything was assigned.

Every block created while a region is open lists that region's handlers. Inside a region, each statement of a body starts in a new block once the current block has instructions. A handler therefore sees the state after some statement and not only the state at the end of the body.

The try body ends with a jump to `join`, or to `after` if there is no `finally`. Each catch entry starts with `catch T1|T2` bound to the catch variable, then the catch body, then a jump to the same target. Catch bodies are lowered with only the outer region open, so an exception inside a catch reaches the `rethrow` block but not the sibling catches.

The finally body is lowered once per way out. `join` gets a copy followed by a jump to `after`. `rethrow` gets a copy followed by a `rethrow` terminator. A `return`, `break` or `continue` that leaves the region gets a copy inline, innermost region first, before its own jump. Copies are lowered outside the region they belong to. A label inside a finally body belongs to the copy that holds it. The copies do not share labels, so the code after a label in one copy is not reached from another.

```php
function f($x) {
    try {
        return work($x);
    } finally {
        cleanup();
    }
}
```

```text
b0:
  jump b1
b1: (on throw: b3)
  jump b2
b2: (on throw: b3)
  t0 = call work($x)
  t1 = call cleanup()
  return t0
b3:
  t3 = call cleanup()
  rethrow
```

`b1` is the empty entry block. `b2` returns after its own copy of `cleanup()`. `b3` is the `rethrow` block. The normal exit to `join` is unreachable here, so `Finish` removed it with its copy of the finally body, which is why `t2` is missing.

### Expressions

| PHP construct | How it is lowered |
| --- | --- |
| Variable, `$a[k]`, `$a[]`, `$o->p`, `$o?->p`, `C::$p`, `$c::$p` | A place. No instruction. `?->` in a property read is lowered like `->`. |
| `$$n`, `${expr}` read | `t = var-read(n)`. Inside a string, `"${name}"` is the variable `name`. |
| Integer, float, bool, null | A constant. |
| Bare name (`FOO`, `\A\B`) | A name constant, as written without a leading backslash. |
| Single-quoted string | A string constant. Only `\\` and `\'` are decoded. |
| Double-quoted string | Escape sequences are decoded (`\n`, `\x41`, octal, `\u{...}`). Interpolated parts are operands of one `concat`. Adjacent constants are merged and empty ones dropped. If one part remains, no `concat` is emitted. |
| `"$a[key]"`, `"{$a['k']}"`, `"$o->p"`, `"{$o->m()}"` | The access path or the call result is an operand of the `concat`. In `"$a[key]"` the key is a string. |
| Heredoc | Lowered like a double-quoted string. The line breaks between content nodes are restored as constants. |
| Nowdoc | A string constant, without interpolation. |
| `` `cmd $x` `` | `t = concat(...)`, then `shell_exec(t)`. |
| `a . b . c` | The left-leaning chain is walked iteratively and lowered as one `concat(a, b, c)`. Constant neighbours are merged. |
| Other binary operator | `t = a op b`, with the operator in lower case. |
| `-a`, `!a`, `~a`, `+a` | `t = op a`. |
| `(int) a` and other casts | `t = (int) a`. |
| `@expr`, `(expr)` | The inner expression. |
| `a, b` | Both are lowered. The value is the last. |
| `clone a`, `print a` | A `clone` or `print` construct with a result. |
| `include`, `include_once`, `require`, `require_once` | `t = include(path)` (or the matching name). |
| `Foo::BAR` | A name constant `Resolved\Foo::BAR`. |
| `Foo::class`, `self::class`, `parent::class` | A string constant with the resolved class name. |
| `static::class` | A name constant `Class::class`. |
| `$obj::BAR` and other computed classes | The class expression is lowered for its effects. The value is the name constant `?::BAR`. |
| `a instanceof C` | `t = a instanceof C`, with the class resolved. A computed class is lowered as a value. |
| `[a, 'k' => b, ...c]` | `t = array(a, "k" => b, ...c)`. |
| `a ? b : c` | Condition as control flow, then each branch assigns a merge local. The result is the merge local. |
| `a ?: b` | Branch on the value of `a`. The true edge assigns `a` itself to the merge local. |
| `a ?? b` | `s = isset(a)`, branch. True assigns `a`, false assigns `b`. The right side runs only on the false path. A chain `a ?? b ?? c` nests. |
| `a && b`, `a \|\| b`, `and`, `or` as a value | The condition chain described above, then one block assigns `true` and one `false` to a merge local. |
| `match (s) { ... }` | Each arm condition is tested with `===` against the subject, in order. A matching arm assigns its result to a merge local and jumps to the join. `default` is the final else. Without a default, the fallthrough creates `new UnhandledMatchError` and throws it. |
| `$a = v` | The right side is lowered, then `place = v`. The value of the expression is `v`. |
| `$a =& $b` | `$a =& $b`. `=& f()` and `=& new C` have nothing to alias and are plain assignments. |
| `$a op= v` | `t = $a op v`, then `$a = t`. For `.=`, `t = concat($a, v)`. |
| `$a ??= v` | `t = isset($a)`. If set, skip. Otherwise `$a = v`. No merge local. |
| `++$a`, `--$a` | `t = $a + 1`, `$a = t`. The value is `t`. |
| `$a++`, `$a--` | `old = $a`, `t = $a + 1`, `$a = t`. The value is `old`. |
| `[$a, , $b] = v`, `list(...) = v`, `['k' => $a, ...] = v` | One assignment per element from `v[index]` or `v["k"]`. A skipped slot advances the index. Nested patterns recurse. A `&` in a pattern is ignored. If `v` is not a place it is first copied to a temporary. |
| `$$n = v`, `${expr} = v` | `var-write variable(n, v)`. |
| An assignment target that is not a location (a call, for example) | `opaque assign:kind` with the target's operands and `v`. |
| `yield v`, `yield k => v`, `yield`, `yield from e` | `t = yield(v, k)`. `yield from e` is `yield` with the name `from`. The function is marked as a generator. |
| `throw e` | See statements. |

Statements that lower to control flow inside an expression (`?:`, `??`, `match`, `&&`) end the current block, so an expression can span blocks. Operands lowered before the construct stay in the earlier block.

### Calls

**Name resolution.** The lowering follows PHP's rules for the current namespace and imports. A name with a leading backslash is absolute. A name that starts with `namespace\` is relative to the current namespace. Otherwise the first segment is looked up in the `use` imports and replaced, else the namespace is prepended. Class names also handle `self`, `static` and `parent`: the resolved class is the enclosing class (or its parent) and the word is kept in `Relative`.

An unqualified function name follows PHP's fallback. If the name was imported with `use function`, it is the imported name. Outside a namespace it is the name as written. Inside a namespace the call has two candidates: `Name` is the global name and `NSName` is `Namespace\name`. The analysis tries the namespaced one first.

| PHP construct | How it is lowered |
| --- | --- |
| `f(a, b)` | `t = call f(a, b)` |
| `\f(a)`, `A\f(a)`, `namespace\f(a)` | The name is resolved as a qualified name. No second candidate. |
| `$f(a)` | A dynamic call, `call {$f}(a)`. |
| `'f'(a)` | A function call to `f`, not a dynamic call. A string that contains `::` stays dynamic. |
| `[$o, 'm'](a)` | `t = array($o, "m")`, then a dynamic call on `t`. |
| `$o->m(a)` | `call $o->m(a)`. The receiver is a value. |
| `$o?->m(a)` | The same, with the null-safe flag. |
| `$o->$m(a)` | The method name is a value: `call $o->{$m}(a)`. |
| `C::m(a)`, `self::m()`, `parent::m()`, `static::m()` | A static call with the resolved class and the relative word. |
| `$c::m()`, `C::{$n}()` | A computed class or a computed method name, held as a value. |
| `new C(a)` | `t = new C(a)`. |
| `new $c(a)` | The class is a value. |
| `new class(a) extends B { ... }` | The class is declared with the synthetic name `class@anonymous:LINE:COL`. Its methods are lowered. `new` uses that name. |
| `f(name: v)` | The argument flag holds the name. |
| `f(...$args)` | The argument flag marks a spread. |
| `f(...)`, `$o->m(...)`, `C::m(...)` | A call with the partial flag. Printed `call f(...)`. It has no operands. |
| `a \|> f(...)` | A direct call `f(a)`, with the same name resolution. |
| `a \|> expr` | A dynamic call of `expr` with `a` as the only argument. |
| `isset(a, b)`, `empty(a)`, `eval(a)` | `isset`, `empty`, `eval` constructs with the operands. |
| `exit(a)`, `die(a)` | The `exit` construct, then an `exit` terminator. In `a or die()` the construct sits on the false path of the condition. |
| `compact('a', 'b')` | `t = array("a" => $a, "b" => $b)`, when every argument is a non-empty string literal. |
| `compact($names)` | `t = var-read(null, $names)`. |
| `extract($arr)` | `var-write extract(null, $arr)`. The value of the expression is `0`. |
| `func_get_args()` | `t = array($a, $b, ...$rest)`, with every parameter. A function without a variadic parameter gets one for it, named `func_get_args()`, which takes the arguments past the last one. `func_get_arg(1)` is the parameter or the element at that position. |

An argument is lowered as a value. Whether the callee takes it by reference is not recorded in the call.

### Declarations

| PHP construct | How it is lowered |
| --- | --- |
| `function f() {}` | A new `FuncNamed` function. It is lowered where it is declared, and nothing is emitted at that point. A function declared inside another function or a method is a separate function, not part of the class. |
| Parameters | Name, by-reference flag, variadic flag and the type text. Default values are not lowered. |
| Constructor promotion | Each promoted parameter adds `$this->name = $name` at the start of the constructor, and `Promoted` is set. |
| `function () use ($a, &$b) {}` | A new `FuncClosure` function. The parent emits `t = closure #N use($a, $b)`, which reads the captured variables. The captures record which are by reference. |
| `fn ($x) => expr` | A new `FuncArrow` function whose body is `return expr`. Captures are computed after the body is lowered: every variable the body reads or writes that is not a parameter, `$this` or a superglobal, by value, sorted by name. A nested arrow function's captures count as uses in the outer one, so they propagate outwards. |
| `static function` and `static fn` | The function is marked static. |
| `class`, `interface`, `trait`, `enum` | A class record. Parent is the first `extends` name of a class. For an interface, `extends` names are its interfaces. `implements` adds interfaces. `use T;` in the body adds traits. Properties are recorded with their static flag. |
| Methods | A `FuncMethod` function named `Class::method`. `$this` is the variable `this`. A method without a body (abstract, interface) is lowered as abstract. |
| `abstract function m();` | `Abstract` is set and there are no blocks. |
| Anonymous class | See calls. |
| `global $x` | See statements. Writes to `$GLOBALS['x']` are ordinary index accesses on the variable `GLOBALS`. |
| Generators | Any function containing `yield` is marked `Generator`. A `yield` is an ordinary instruction and the function body is lowered as straight-line code with its normal control flow. |
| References | `=&` becomes `assign-ref`. By-reference parameters, captures and `foreach` targets are flagged on the function or the `iter` name. |
| Variable variables | `var-read` and `var-write`, see expressions. |

Closures and classes inside a `finally` body that is lowered several times are declared once.

## Approximations and limits

* **Exceptional control flow is coarse.** Every block inside a try body lists every catch of every try that is open at that point as a handler. There is no matching of exception types: a `catch (A)` handler is reachable from any block of the body even when the code can only throw `B`. Blocks that cannot throw also list handlers. The `catch` type is kept on the `catch` instruction as text.
* **Evaluation order is simplified.** A place is the operand of the instruction that uses it and is read there, not where it appears in the source. In `f($i, $i++)` the first argument is read after the increment. Operands that are not places (calls, concatenations) are computed in source order.
* **Property hooks are not lowered.** Class members other than methods, property declarations and trait uses are ignored. Class constants and enum cases are not recorded in the class.
* **Several expressions are never lowered.** This covers constant declarations, attribute arguments, default parameter values and property default values. Taint cannot flow through them in this model.
* **`declare` directives are ignored.** Statements inside a `declare` block are lowered.
* **Names are resolved at lowering time only.** Constants are kept as written, with the leading backslash dropped. They are not resolved against the namespace.
* **Nullsafe property reads are plain reads.** The null-safe flag exists only on method calls.
* **`break N` beyond the nesting is dropped.** The lowering does not report it.
* **References are marked, not tracked.** `assign-ref` records the alias, and by-reference parameters and captures are flagged. An argument passed to a by-reference parameter is not distinguished at the call site, and a `&` inside a destructuring pattern is ignored.
* **Generators are not unrolled.** A `yield` does not split the function into resumption points.
* **Depth limit.** The recursion over nested statements and expressions stops at `maxLowerDepth` (500). Deeper code becomes an `opaque` instruction named after the node kind, and its operands are not lowered. The file is listed under `skipped` in `--stats` with the reason `code nested deeper than 500 levels was not analyzed`.
* **Finally budget.** Each way out of a `try ... finally` copies the finally body. Nested statements multiply the copies. After `maxFinallyCopies` (256) copies in one file, further exits get an `opaque finally()` instruction in place of the body.
* **Opaque instructions are counted.** `--stats` prints the number of opaque instructions and the functions that contain one, so coverage is measured and not assumed.
* **Parse errors become opaque instructions.** tree-sitter recovers from syntax errors and leaves `ERROR` nodes. The lowering turns each into an `opaque ERROR(...)` with the expressions found inside it. The counts are in `File.ErrorNodes` and `File.MissingNodes`.
* **`<?= $a, $b ?>`.** This is valid PHP that the grammar reports as an error. The lowering recovers it as one `echo`, but the operand split follows the parser's error recovery and is not exact. `testdata/ir/templates.ir` shows the result for `<?= $item['name'], ' ', $item['price'] ?>`.
* **Heredoc indentation.** The closing marker's indentation is not removed from the constant parts, so the constant keeps leading spaces that PHP strips.

## Inspecting the IR

`sink-php dump ir <file>` prints the IR of every function in a file. Each function starts with `# N func name(params):`, where N is its index in `File.Functions`. A `closure #N` instruction refers to that index.

`sink-php dump cfg <file>` prints the control-flow graphs in Graphviz format, one cluster per function. Exceptional edges are dashed. Render it with:

```sh
sink-php dump cfg app.php | dot -Tsvg > cfg.svg
```

Example, the one from the ADR.

```php
$id  = $_GET['id'];
$sql = "SELECT * FROM users WHERE id = $id";
if ($admin) {
    $sql .= " AND active = 1";
}
$db->query($sql);
```

`sink-php dump ir` prints:

```text
# 0 func {main}():
b0:
  $id = $_GET["id"]
  t0 = concat("SELECT * FROM users WHERE id = ", $id)
  $sql = t0
  branch $admin -> b1, b2
b1:
  t1 = concat($sql, " AND active = 1")
  $sql = t1
  jump b2
b2:
  t2 = call $db->query($sql)
  return
```

The golden files that the test suite compares against are in `testdata/ir`, one pair of `.php` and `.ir` files per area: control flow, exceptions, expressions, calls, functions, places and templates.

## Taint analysis

The taint analysis is a forward dataflow analysis over the IR. It analyzes every function of the scanned files, writes a summary of what each function does with its inputs, and uses the summaries at call sites, so taint is followed across functions, methods, closures and `include` statements. Which APIs are sources, sinks, sanitizers and propagators comes from a model loaded from rule files ([ADR 0003](adr/0003-rule-format.md)); the engine knows nothing about PHP names. A finding is one source reaching one sink of a kind that the data is still tainted for.

Source references: the solver is `internal/dataflow/solve.go`. The analysis is in `internal/taint`: `model.go` (the model), `fact.go` (abstract values), `constant.go` (constant propagation), `transfer.go` (one function), `guard.go` (validation checks), `store.go` and `column.go` (tables and the session), `engine.go` (summaries and the fixpoint), `program.go` (the index of the program) and `include.go` (includes and globals). `engine_test.go` states the guaranteed behaviour as PHP snippets with the findings they must produce.

### The dataflow solver

`dataflow.Solve` is generic in the state it propagates. An `Analysis[F]` provides `Entry` (the state on entry to the function), `Join` (merge an incoming state into the one a block has, and say whether it changed) and `Transfer` (the state after a block, given the state before).

Blocks are numbered in reverse postorder. The worklist is a heap that yields the lowest block id first, so predecessors are visited before successors except around loops. A block is analyzed again only when the join into it changed its state. The result is the state on entry to every block and, for each block, whether any path reaches it. Unreachable blocks keep the zero state and are not reported on.

States are values. The solver gives the same state to several blocks, so `Join` and `Transfer` return new states and never change their inputs. An exceptional edge carries the state after the block, like a normal edge. This matches the IR, where every block of a `try` body lists its handlers ([Exceptional edges](#exceptional-edges)).

An analysis may also implement `Refiner`. Its `Refine(block, succ, out)` returns the state that flows along one edge, in place of the state after the block. For a branch, successor 0 is the edge taken when the condition holds. The taint analysis uses it to learn from checks ([Validation guards](#validation-guards)). Exceptional edges are not refined: a handler may be reached before the check ran. An analysis may also implement `Stopper`, to say that control never leaves a block the normal way, for a block that calls a function that never returns. The state after such a block goes to its handlers and to no other successor.

Termination needs a join that is monotone over a lattice of finite height. As a defence the solver stops after 1000 visits per block of the function and returns an error. The taint analysis counts such functions in `Stats.NotSolved` and uses the states reached so far.

### Abstract values

**Kinds.** `Kinds` is a 64-bit set. A model has at most 16 kinds (`MaxKinds`), and each kind has three bits in the set: the kind itself, the kind escaped for a quoted literal, and the kind escaped and placed outside quotes ([Quoting context](#quoting-context)). A set of kinds says what a value is still tainted for. Sanitizers remove the first bit, or, for a sanitizer that escapes for quotes, move it to the second.

**Items and facts.** An `item` is taint from one origin: a label, an origin, a set of kinds and a provenance chain. A `fact` is the taint of one value, a small set of items with at most one item per label and origin. A nil fact is clean. Facts are immutable.

| Label | Meaning |
| --- | --- |
| `labelSource` | Real taint: data read from a source of the model. |
| `labelThis` | `$this` on entry to the function being analyzed. |
| `labelParam + i` | Parameter `i` on entry. |
| below zero | One field of `$this` or of a parameter on entry. |

The last three are symbolic. They stand for "whatever the caller passes" and exist to build the summary of the function ([Calls and summaries](#calls-and-summaries)). Only `labelSource` items become findings.

**Origins.** An origin is the file and span of the instruction that read the source, plus, inside an included file, the code that included it ([Includes and globals](#includes-and-globals)). Real taint from two origins stays in two items, so a sink that two sources reach is reported once for each. Two sources read by the same instruction share an origin and are one item: `echo $_GET['a'], $_GET['b']` gives one finding, which names the first.

A fact tells at most 8 origins apart per label. Taint from a further origin is added to the kinds of the first item with that label. It is still tracked, but it is reported under the first origin.

Joining two facts unites the kinds of items with the same label and origin and keeps the provenance of the item that was there first.

**Cells and fields.** A `cell` is the taint of one variable: a `whole` fact for the value as a whole, and a list of fields written one by one. The analysis tells apart three levels of fields, so `$this->page->options['title']` has a field of its own.

| Accessor | Treated as |
| --- | --- |
| `$o->name` | field `->name` |
| `Class::$name` | field `::name` |
| `$a['key']`, `$a[3]` with a constant key | field `[key`, `[3` |
| `$a[$k]`, `$a[]` | the element under a key that is not known |
| the keys of `$a`, as `foreach` and `array_keys()` read them | the field of the keys not known |
| `$o->$p` | no field: the whole value |
| `$this->db->name`, `$rows[0]['id']`, `$_SESSION['user']->name` | the second step nested in the field of the first, and a third in it |
| any deeper path | the last field above that the path goes through: what is deeper adds to it |

Reading a field returns the whole fact joined with the fact of that field, so taint that belongs to the array as a whole is seen through every key. Reading with a computed key returns the taint of every element, and reading an element with a fixed key includes what was written under computed ones. Neither includes the keys: after `$d['a'] = $_GET['a']`, `foreach ($d as $k => $v)` gives a tainted `$v` and a clean `$k`; after `$d[$_GET['k']] = 1` it is the other way round. The keys written in the code are constants, so only computed ones are kept.

Writing to a field replaces it, unless its name is not known or the path is deeper than three levels, in which case it adds. A write through a key that is not known, as in `$rows[$i]['name'] = $v`, reaches the field `name` of every element, and `$rows[0]['name']` reads it. A field written after the value it is in is marked as its own: after `$row = $_POST; $row['id'] = 1;` the element `id` is clean although the whole is not. Where two paths join, the mark stays only if the field stands apart on both. Writing to the whole variable replaces the cell.

Assigning an object to a field, or a field that holds an object to a variable, keeps its properties apart; the stores that outlive a request keep them too. Reading a field that holds an object, as one value, returns the taint of all its properties. The same goes for an array, and for the elements of a list, so the fields of a row survive a trip through `$rows[]` and a loop:

```php
<?php
$rows[] = ['id' => 1, 'name' => $_GET['name']];
foreach ($rows as $row) {
    echo $row['id'];    // clean
    echo $row['name'];  // reported
}
```

The text of an array is `Array`, so its keys are left out where a value is turned into text: `echo`, `.`, `(string)` and the functions of PHP that work on text, such as `trim()` (`textFunctions` in `internal/taint/transfer.go`). Functions such as `json_encode()` and `print_r()` do print them. Tainted keys of an array four levels deep are not followed when it is stored in another one.

A cell tracks at most 64 fields. Past that bound they fold from the deepest level up until they fit: the elements of a level into the element whose key is not known, then the level into the one it is in, and at last everything into the whole fact.

**State.** A `state` maps a variable to its cell. Only tainted variables have an entry. Keys are `$name` for variables, `t<N>` and `m<N>` for temporaries and merge locals, `c:class::name` for static properties, and `*` for the wildcard entry ([Transfer functions](#transfer-functions)). Keys that start with `g:` are not taint: they are validation guards, and a state joins them by a different rule ([Validation guards](#validation-guards)).

Most entries are temporaries and merge locals, which are read once and never again. They are taken out of the state where the block that reads them last ends (`temporary.go`), since each of the states that follow would be a copy with them. In a function with more than 100 blocks the ones that several blocks use are followed through the graph, by a liveness analysis: more than half of the entries of the largest functions were merge locals. In a smaller one, only those that a single block uses are taken out. The ones that a check may be about under another name stay, because whether they are tainted is looked up when the other one is checked. A function that runs a query keeps them all: the text of a query is put together again from the values that made it, in any block.

**Finite height.** Within one function the keys of a state come from the program text, a cell has at most 64 fields, a fact has at most 8 origins per label, and a kind set has at most 64 bits. Joining only adds to taint, and it only removes from guards, so each part moves one way. The lattice is therefore finite and the solver reaches a fixpoint.

### Transfer functions

`transfer.go` applies one instruction at a time. A place that is a temporary does not get a trace step; a variable or a static property does.

| Instruction | Effect on taint |
| --- | --- |
| `assign`, `assign-ref` | Copy. Between two whole variables or temporaries the cell is copied with its fields. Any other form assigns the flat taint of the value read. `assign-ref` is a copy too: the alias is not tracked. |
| `concat` | The join of the taint of all operands. When the model has a sanitizer with `within: quotes`, each operand that is not the first is also read where it stands, outside quotes or between them ([Quoting context](#quoting-context)). |
| `opaque` | The join of the taint of all operands. |
| binary | Clean. This covers arithmetic, comparison, bitwise, `<=>` and `instanceof`. It also covers `+` on arrays, which joins their elements in PHP. That is a known miss. |
| unary | Clean, except the error suppression `@`, which keeps the taint of its operand. |
| cast | `(string)`, `(binary)`, `(array)` and `(object)` keep the taint. `(int)`, `(float)`, `(bool)` and the others give clean data. |
| array literal | Elements with a constant key become fields. Positional elements are numbered `0, 1, ...`. After an explicit integer key, a spread (`...$x`), or a computed key, positional elements and spread elements go into the whole fact. The taint of a computed key also goes into the whole fact. |
| call | See [Sources, sinks and flows](#sources-sinks-and-flows) and [Calls and summaries](#calls-and-summaries). `f(...)` is a closure creation and gives clean data. |
| `echo`, `print`, `exit`, `eval`, `shell_exec` | Sinks of the model. The result is clean. |
| `isset`, `empty` | Clean. |
| `unset` | Removes the cell of a variable, or the field of `$a['x']` and `$o->x`. A deeper path is ignored. |
| `clone` | The flat taint of the operand. |
| `include` | The path is checked as a sink of the `include` construct, then the included files are followed ([Includes and globals](#includes-and-globals)). The result is clean. |
| `global $x` | The variable gets what the global store holds for it, replacing what was there ([Includes and globals](#includes-and-globals)). |
| `static $x = a` | The taint of `a`. |
| closure | Records what the closure captures. The result is clean. The closure is summarized over its parameters, and a call through a variable that holds it uses that summary ([Calls and summaries](#calls-and-summaries)). |
| `iter` | `valid` is clean. `key` is the taint of the keys: for a variable that holds an array the program built, the whole fact only, so the keys are clean unless the whole array is tainted; for a source such as `$_GET`, or an access with a path, all the taint. Any other step is the taint of the iterated value. |
| `yield` | The yielded value is recorded in the summary as returned. The key is ignored. The value sent in is clean. |
| `catch` | The exception variable is clean. Exceptions do not carry taint. |
| `var-read` (`$$n`) | The join of the taint of every variable in scope, and of the wildcard entries. The name is unknown, so it may be any of them; when its start or its end is known, any of the ones that start and end so. |
| `var-write` (`$$n = v`, `extract($a)`) | The taint of the value is added to the wildcard entry `*`, or to `*` and the pattern of the name when its start or its end is known. |

Every read of a named place consults the guards about it, and every write to a place forgets them ([Validation guards](#validation-guards)). The table leaves this out.

The wildcard entry is never cleared, and every read of a named variable includes it, and the ones with a pattern that its name matches. After `extract($_GET)` or `$$name = ...`, a read of any variable is tainted, including one that was assigned a constant afterwards. The trace then shows the `extract()` step:

```php
<?php
extract($_GET);
$title = 'safe';
echo $title;
```

```text
a.php:4:1: Untrusted data from `$_GET` reaches `echo` [php/reflected-xss]
    echo $title;
      1. a.php:2  user input enters through `$_GET`
      2. a.php:4  reaches `echo`
```

Fields and keys behave as follows:

```php
<?php
$row = ['id' => 7, 'name' => $_GET['n']];
echo $row['id'];
echo $row['name'];
echo $row[$k];
$a = ['safe', $_GET['q']];
echo $a[0];
echo $a[1];
```

```text
ex.php:4:1: Untrusted data from `$_GET["n"]` reaches `echo` [php/reflected-xss]
    echo $row['name'];
      1. ex.php:2  user input enters through `$_GET["n"]`
      2. ex.php:2  assigned to `$row`
      3. ex.php:4  reaches `echo`
ex.php:5:1: Untrusted data from `$_GET["n"]` reaches `echo` [php/reflected-xss]
    echo $row[$k];
      1. ex.php:2  user input enters through `$_GET["n"]`
      2. ex.php:2  assigned to `$row`
      3. ex.php:5  reaches `echo`
ex.php:8:1: Untrusted data from `$_GET["q"]` reaches `echo` [php/reflected-xss]
    echo $a[1];
      1. ex.php:6  user input enters through `$_GET["q"]`
      2. ex.php:6  assigned to `$a`
      3. ex.php:8  reaches `echo`
```

`$row['id']` and `$a[0]` are clean. `$row[$k]` is read with a computed key, so it sees every field.

### Sources, sinks and flows

The model has sources, sinks, flows and guards, written in rule files ([Writing rule files](rules.md)), and three kinds of entries that only code can state ([Laravel and Blade](#laravel-and-blade)). A matcher selects the calls an entry applies to: a function by name, a method by class and name, or a construct. Names compare in lower case without a leading backslash.

**Sources by variable.** A read of a variable named by a source, such as `$_GET`, `$_GET['id']` or `$_GET['a']['b']`, is tainted for the kinds of the source. The taint cells of the state are not consulted, and a write to such a variable adds no taint. Only guards apply to it ([Validation guards](#validation-guards)). The first trace step is `user input enters through` followed by the expression.

Several sources may name the same variable. Each applies with its own `keys`, and a read is a source if any of them matches. A variable source may list `keys`. The read is then a source only if the path has a string key written in the code that is in the list. A key that ends in `*` matches by prefix. `$_SERVER` holds request headers next to values that the server sets, so its source lists `HTTP_*`, `REQUEST_URI`, `QUERY_STRING` and a few more. `$_FILES` lists `name`, `type` and `full_path`, and not `tmp_name` or `size`. Any key of the path counts, so `$_FILES['f']['name']` matches. A read with a computed key, a read of the whole variable and a copy of it are not sources:

```php
<?php
echo $_SERVER['HTTP_USER_AGENT'];
echo $_SERVER['SERVER_NAME'];
echo $_SERVER[$k];
$s = $_SERVER;
echo $s['HTTP_HOST'];
echo $_FILES['f']['name'];
echo $_FILES['f']['tmp_name'];
```

```text
s.php:2:1: Untrusted data from `$_SERVER["HTTP_USER_AGENT"]` reaches `echo` [php/reflected-xss]
    echo $_SERVER['HTTP_USER_AGENT'];
      1. s.php:2  user input enters through `$_SERVER["HTTP_USER_AGENT"]`
      2. s.php:2  reaches `echo`
s.php:7:1: Untrusted data from `$_FILES["f"]["name"]` reaches `echo` [php/reflected-xss]
    echo $_FILES['f']['name'];
      1. s.php:7  user input enters through `$_FILES["f"]["name"]`
      2. s.php:7  reaches `echo`
```

`$s['HTTP_HOST']` on line 6 is a miss: the copy of `$_SERVER` is a clean array.

**Sources by call.** The return value of a matched call is tainted. The step is `user input is returned by`. A call source may be limited to a call whose argument is a given string literal, compared without regard to case. The shipped model uses it for the request body: `file_get_contents('php://input')`, `fopen('php://input', ...)` and `file('php://input')` are sources, and the same functions on any other path are not. The step shows the literal, as in ``user input is returned by `file_get_contents("php://input")` ``. A stream opened on `php://input` is tainted, so what `fgets` reads from it is too, by the rule for unknown code.

The functions that read a file do not pass the taint of the path to what they return. `file_get_contents($_GET['p'])` is a sink for the `path` kind, and its result is clean. The model lists `file_get_contents`, `file`, `file_exists`, `is_file`, `is_dir` and `filesize` as flows that remove every kind. What a file holds is a second-order source, which the analysis does not follow ([What the analysis does not do](#what-the-analysis-does-not-do)).

```php
<?php
$body = file_get_contents('php://input');
echo $body;
echo file_get_contents($_GET['p']);
```

```text
b.php:3:1: Untrusted data from `file_get_contents("php://input")` reaches `echo` [php/reflected-xss]
    echo $body;
      1. b.php:2  user input is returned by `file_get_contents("php://input")`
      2. b.php:2  assigned to `$body`
      3. b.php:3  reaches `echo`
b.php:4:6: Untrusted data from `$_GET["p"]` reaches `file_get_contents()` [php/path-traversal]
    echo file_get_contents($_GET['p']);
      1. b.php:4  user input enters through `$_GET["p"]`
      2. b.php:4  reaches `file_get_contents()`
```

The path reaches the sink of `file_get_contents`, and the `echo` of its result is not reported.

**Sinks.** A sink says which argument position of a matched call must not receive data tainted for one kind. The position is an index or all arguments. A position is matched against the arguments of the call as follows.

* A positional argument at the index.
* A named argument whose name equals the `param` of the sink, compared without regard to case.
* An unpacked argument `...$x` that comes at or before the index, because it may fill that position.

Constructs are sinks the same way. For `include` the path is the checked argument.

**Flows.** A flow moves taint from a position (an argument, all arguments or the receiver) to the return value, to the receiver or to another argument, removing some kinds on the way. A sanitizer is a flow that removes kinds. A sanitizer with `within: quotes` removes them only between quotes ([Quoting context](#quoting-context)). A propagator removes none. A flow to the receiver is a weak write: it adds to the receiver and removes nothing from it. A flow to `arg[N]` is for a function that fills an argument passed by reference, such as `preg_match($re, $text, $found)`. The argument at that position, when it is a variable, is written with the taint of the source position, so `$found` holds what the function took from `$text`. The write replaces what the variable held. The step is `written to` the variable `by` the call. The PHP pack uses it for `preg_match`, `preg_match_all`, `parse_str` and `mb_parse_str`. A call whose callee is a function of the program is not affected: it is handled by its summary.

**Elements with fields.** When an element or a property that holds an array or an object is returned or passed as an argument, its own fields stay apart. After `$core->user['lang'] = $_GET['l']`, a function with `return $core->user` gives back an array whose element `lang` is tainted, and `name` is not.

**Connections.** Where a connection goes to is not part of what its queries return. The rule files say so with sanitizers for `new PDO()`, `new mysqli()`, `mysqli_connect()`, `ADONewConnection()` and the like. Without them, the installer of an application, which reads the type of the database from the request, tainted every row that the application reads.

**Rows.** What a query returns is made of the rows of the database, not of the text of the query. A sink with `result: rows` in the rule files gives a result without the taint of its arguments; the receiver still counts. When the text can be changed by the request, the injection is reported at the query. An attacker can then choose the rows too, but the pages that print them are not reported for it: the flaw is one, and it is in the query. What earlier requests stored in the columns a query reads is another matter, and is followed ([Includes and globals](#includes-and-globals)).

**Unknown code.** A call that no function of the program declares and that no entry of the model sources or flows is unknown code. Its result is the join of the taint of every argument and of the receiver. The step is `returned by`. A call whose callee is computed (`$obj->$m()`, or `$f($x)` where `$f` does not hold exactly one known closure) is unknown code. Arguments and the receiver are not changed by the call. An entry that only names the call as a sink does not stop the default, so `$db->query($x)` gives a tainted result when `$x` is tainted. An entry that is a source or a flow does stop it: the result is only what the entries say. This is why a function that is modelled as returning a number, such as `count`, is listed in the model as a flow that removes every kind.

**Method matching.** The receiver class of a call is known in these cases only:

* `$this` inside a method of a class.
* A parameter with a declared class that is not by-reference or variadic.
* A variable, or a temporary, that every assignment in the function sets to `new C` for one class `C`. `null` and `false` do not count.
* The result of a function that declares the class it returns, and of the ones of PHP and ADOdb that open a connection: `mysqli_connect()`, `ADONewConnection()`.
* A global variable that every assignment of the program sets to an object of one class, as `$db` often is (`internal/taint/shared.go`). It counts in the functions with `global $db` and in the files that use it without assigning it.
* The class that a container is asked for: `app(Mailer::class)`, `$container->get(Mailer::class)` (`internal/taint/library.go`). In the same file: `Status::from($x)` and `Status::tryFrom($x)` of an enum of the program give one of its cases, which is not text of the request.
* A static call `C::m()` or `new C`, where `C` is named.

`inferTypes` makes the decisions about variables without following the flow, so a variable assigned `new A` in one branch and anything else in another has no known class. A class is accepted only if the program declares it or the model names it.

With a known class, a model entry for a method applies when the class is, extends or implements the class of the entry. The hierarchy comes from the classes of all files of the program, through parents, traits and interfaces. A built-in class that the program does not declare, such as `PDO`, is a name only: `class Db extends PDO` makes `Db` match entries for `PDO`.

With an unknown receiver, an entry applies only when it has `unknown-receiver: match`. The rule packs use it for the methods of the SQL classes that have common names (`query`, `exec`, `prepare`). Findings from such a match are less certain, as the receiver may be a class that is not a database.

The model applies when the program does not declare the callee. If it does, the summary is used and the entries of the model for that name are not consulted. The exception is a callee guessed from the method name, below.

### Validation guards

A branch condition tells something about a value on one of its two edges. On the edge where `is_numeric($id)` held, `$id` is a number. The analysis keeps what it understands of this and drops it again when the value changes or the paths join. The code is `internal/taint/guard.go`, the hook in the solver is `Refiner`, and the functions that count as checks are the `guards` of the rule files (`rules/php/guards.yaml`).

```php
<?php
$id = $_GET['id'];
if (is_numeric($id)) {
    echo $id;
}
echo $id;
```

```text
ga.php:6:1: Untrusted data from `$_GET["id"]` reaches `echo` [php/reflected-xss]
    echo $id;
      1. ga.php:2  user input enters through `$_GET["id"]`
      2. ga.php:6  reaches `echo`
```

The `echo` on line 4 is clean. The one on line 6 is reported, because the paths that skipped the `if` also reach it.

**Which conditions are understood.** When a function is created, `findGuards` looks at every block that ends in a branch on a temporary and at the instruction that computed it. Four shapes count.

| Condition | What it says |
| --- | --- |
| A call to a guard of the model, `is_numeric($x)`, `Uuid::isValid($x)` | On the true edge, argument `arg` is harmless for the kinds in `removes`. |
| Such a call compared with `true`, `false` or `1`, as in `filter_var($x, FILTER_VALIDATE_IP) === false` | The same, on the edge where the call said yes. |
| `$x == c`, `$x === c`, and the other order | On the edge where they are equal, `$x` is the constant. It is clean for every kind. An empty array, `[]`, counts as one. |
| `$x != c`, `$x !== c`, `$x <> c` | The same, on the false edge. |

A call to a function of the program is a check too, when the summary of that function says so ([Validators of the program](#validators-of-the-program)).

The checked operand must be a variable, a property, a static property or an element with a key written in the code: `$id`, `$row['id']`, `$o->age`, `$_GET['id']`. A temporary, a computed key (`$a[$k]`) or a call result is not checkable.

The operand may also be a case-folded copy. `strtolower($ext) == 'jpg'` is a check on `$ext`, and so is `in_array(strtolower($ext), [...])`. The functions are `strtolower`, `strtoupper`, `mb_strtolower`, `mb_strtoupper`, `lcfirst` and `ucfirst`, and the copy must be made in the same block as the check, with no write to the argument in between.

A comparison pins the value only when the constant leaves no room for PHP's loose rules. `===` pins to any string, integer or float constant. `==` pins only to a string that does not look like a number. A string that starts with a digit, a sign or a dot, once white space is trimmed, is treated as a number, and so is the empty string. Loose comparison with a number, `true`, `false` or `null` never pins. Before PHP 8, `"1 OR 1=1" == 1` is true, `"abc" == 0` is true, and any non-empty string equals `true`. A numeric string compares as a number, so `$x == '10'` also holds for `"1e1"`. `$d == 1` therefore teaches nothing:

```php
<?php
$d = $_GET['d'];
if ($d == 1) {
    echo $d;
}
$e = $_GET['e'];
if ($e === 1 || $e === 'x') {
    echo $e;
}
```

```text
cmp.php:4:5: Untrusted data from `$_GET["d"]` reaches `echo` [php/reflected-xss]
    echo $d;
      1. cmp.php:2  user input enters through `$_GET["d"]`
      2. cmp.php:4  reaches `echo`
```

Compound conditions need no code of their own, because the lowering already turns them into edges ([Conditions](#statements)). `!` swaps the targets, `a && b` tests `a` and then `b`, `a || b` is the dual. Each operand is a branch, so each gets its own refinement. `a ? b : c` and `while` use the same conditions.

```php
<?php
$page = $_GET['page'];
if ($page !== 'home' && $page !== 'about') {
    exit;
}
echo $page;
```

```text
0 findings in 1 file
```

The fall-through is reached on two edges, one where `$page === 'home'` and one where `$page === 'about'`. Each edge cleans the variable, and the union of two clean states is clean. `switch` tests each case value with `==` against the subject, so `case 'a': case 'b':` reaches its body from two tests, and `case '1':` pins nothing. The one place where `!` survives as an instruction is a branch on its value, as in `!is_numeric($id) ?: ...`. `findGuards` follows such a chain of `!` up to 4 deep (`maxNegations`).

**Two mechanisms.** What the analysis does with a refinement depends on the place.

1. A **whole variable** loses the kinds on that edge. `Refine` rewrites the cell of `$id` for the edge, taking the kinds out of every item of the fact. Nothing is left that a later join could bring back. This works also for the labels of a parameter, so a function that returns early on `!is_numeric($id)` has no sink for `$id` in its summary.
2. An **element, a property or an element of a source** gets a guard. A cell cannot lose the taint of `$row['id']`, because that taint may also be part of `$row` as a whole, and `$_GET['id']` is tainted by definition. The state gets the key `g:` plus the place as written (`g:$row["id"]`, `g:$_GET["id"]`), whose cell holds the kinds the check covers. Every read of that place subtracts them. Reading `$copy = $row['id']` takes the guarded value, so `$copy` is clean.

```php
<?php
if (ctype_digit($_GET['id'])) {
    echo $_GET['id'];
    echo $_GET['name'];
}
$row = ['id' => $_GET['i'], 'name' => $_GET['n']];
if (is_numeric($row['id'])) {
    echo $row['id'];
    echo $row['name'];
    $row['id'] = $_GET['again'];
    echo $row['id'];
}
```

```text
gc.php:4:5: Untrusted data from `$_GET["name"]` reaches `echo` [php/reflected-xss]
    echo $_GET['name'];
      1. gc.php:4  user input enters through `$_GET["name"]`
      2. gc.php:4  reaches `echo`
gc.php:9:5: Untrusted data from `$_GET["n"]` reaches `echo` [php/reflected-xss]
    echo $row['name'];
      1. gc.php:6  user input enters through `$_GET["n"]`
      2. gc.php:6  assigned to `$row`
      3. gc.php:9  reaches `echo`
gc.php:11:5: Untrusted data from `$_GET["again"]` reaches `echo` [php/reflected-xss]
    echo $row['id'];
      1. gc.php:10  user input enters through `$_GET["again"]`
      2. gc.php:11  reaches `echo`
```

**Joins.** Taint is united at a join and guards are intersected. A path brings taint if any path brings it. A guard is a statement about every path: a check must have passed on all of them, or the value may be unchecked. `joinStates` therefore keeps a guard only for the kinds both states have, and drops it when none are shared. The first state to reach a block is taken as it is, so a guard only ever shrinks as more paths arrive, and the analysis still terminates. A whole variable needs no guard for this: the path that checked it has the taint removed, the other path has it, and the union has it.

```php
<?php
$_GET['page'] = 'home';
echo $_GET['page'];
if ($cond) {
    $_GET['lang'] = 'en';
}
echo $_GET['lang'];
```

```text
gd.php:7:1: Untrusted data from `$_GET["lang"]` reaches `echo` [php/reflected-xss]
    echo $_GET['lang'];
      1. gd.php:7  user input enters through `$_GET["lang"]`
      2. gd.php:7  reaches `echo`
```

A clean value stored in an element of a source replaces what the request sent: it sets a guard for all kinds on that element. Storing a tainted value there clears the guard. The guard on `$_GET['page']` holds on line 3 because every path to it stored the constant. The one on `$_GET['lang']` is lost at the join.

**What forgets a guard.** A write to the whole variable, or through a key that is only known at run time, forgets every guard about the variable. A write to one element named in the code forgets only the guards about that element, and about the elements and properties inside it: after `$row['name'] = 'x'` the guard on `$row['id']` stays, after `$row = $_GET` it is gone. Writes are assignments, `foreach` targets and every other instruction that stores a result in the variable, and the weak writes of a call that may have changed an object. Guards on elements do not cross a function, a closure or an include: they are not part of what a closure captures, or of what an included file starts from.

**`trusted` arguments.** `in_array($x, $list)` says nothing if the request chose `$list`. A guard may name `trusted` arguments, and the check counts only when each of them carries no taint on that edge. The check is made with the raw taint of the argument, with the guards of that argument left out. Only taint that comes from a source makes the list untrusted. A list held in a parameter or in a property (`$this->sortable`) is trusted: what it holds is the caller's business, and allow-lists are usually kept there. A local array literal and a class constant are trusted too.

```php
<?php
$x = $_GET['x'];
if (in_array($x, ['a', 'b'])) {
    echo $x;
}
$y = $_GET['y'];
if (in_array($y, $_GET['allowed'])) {
    echo $y;
}
```

```text
ge.php:8:5: Untrusted data from `$_GET["y"]` reaches `echo` [php/reflected-xss]
    echo $y;
      1. ge.php:6  user input enters through `$_GET["y"]`
      2. ge.php:8  reaches `echo`
```

**The pattern of `preg_match`.** A guard with `safe-pattern` counts only if that argument is a string literal, or a text put together from literals and constants. `letThrough` (`internal/taint/pattern.go`) returns the characters that a text may have when the pattern matches all of it. If they are only letters, digits, `_`, `-`, `.` and `@`, the check removes every kind that the rule names. If they have none of `<`, `>`, `"`, `'`, `` ` `` and `=`, as in `/^[\d :-]+$/`, it removes only the one for the response. The reader errs on the side of no. It accepts a pattern when all of these hold.

* It has delimiters (any non-word character, with `()`, `{}`, `[]` and `<>` as pairs) and its flags are only `i`, `D`, `u`, `A`, `S` and `U`. `m`, `s` and `x` are refused.
* The body starts with `^` or `\A` and ends with `$`, `\z` or `\Z`.
* The body uses only characters, the escapes `\d`, `\w`, `\s`, `\n`, `\r`, `\t` and `\xHH`, escaped punctuation, the quantifiers `+`, `*`, `?` and `{n}`, `{n,}`, `{n,m}`, the groups `(...)` and `(?:...)`, alternatives inside a group, and classes `[...]`, negated or not.

It refuses `|` outside a group, an unescaped `.`, `\S`, a reference to a group, `(?=...)`, and a pattern that is not anchored at both ends. `/^[a-z0-9_]+$/i`, `/^(asc|desc)$/`, `/^\w{1,32}$/` and `/\A[a-z]+\z/` let through only harmless text. A range has all that is between its ends: `[.-z]` has `<` and `/`, and `[A-z]` has `` ` `` and `\`. The test `guard_test.go` lists patterns of both sorts, and a fuzz test compares the reader with the regular expressions of Go.

```php
<?php
$z = $_GET['z'];
if (preg_match('/^[a-z0-9_]+$/i', $z)) {
    echo $z;
}
$w = $_GET['w'];
if (preg_match('/^.+$/', $w)) {
    echo $w;
}
```

```text
pm.php:8:5: Untrusted data from `$_GET["w"]` reaches `echo` [php/reflected-xss]
    echo $w;
      1. pm.php:6  user input enters through `$_GET["w"]`
      2. pm.php:8  reaches `echo`
```

#### Answers kept in a variable

`$ok = ctype_digit($id); if ($ok)` tests a variable and not a call. For each variable that a branch tests and each place that a check is about, the state keeps the kinds for which "if the variable is true, the place has passed" holds (`internal/taint/flag.go`). It holds for all the kinds after `$ok = false`, so it is still there where two ways join:

```text
$ok = true;
if (!ctype_digit($id)) { $ok = false; }   // on one way $id has passed, on the other $ok is false
if ($ok) { echo $id; }                    // no finding
```

`&&`, `&=` and a copy of the variable keep what is known. `||` and `|=` do not. A write to either of the two forgets it.

**Limits of guards.**

* **A check kept in a variable has to be close to it.** `$ok = is_numeric($a); if ($ok)` is followed ([Answers kept in a variable](#answers-kept-in-a-variable)), and an answer kept in a property or an element is not.
* **A validator of the program must check the parameter itself.** One that checks a changed copy or a parameter it assigns again, or that is a method guessed from its name, teaches nothing to the caller.
* **A check on a transformed copy checks the copy**, unless the transformation is a case fold. `(int) $k === 5` says nothing about `$k`, and neither does `trim($k) == 'x'`.
* **A value derived before the check keeps its taint.** After `$name = 'x.' . $b; if (strtolower($b) == 'jpg')`, `$name` is still tainted. A plain copy is not ([Checks on a copy](#calls-and-summaries)).
* **`$` matches before a final line break.** `/^[a-z]+$/` accepts `"abc\n"`. The check accepts this. Use the `D` flag or `\z` where a trailing newline matters.
* **Only paths that end are cut.** A branch that ends in `return`, `throw`, `exit`, `die`, `break` or `continue` leaves the rest of the code with the check passed. So does a call to a function that never returns: the model lists `abort` and `dd` for Laravel. A function with that name that the program declares is an ordinary call. Functions of the program that never return are found ([Calls and summaries](#calls-and-summaries)). One that is neither declared nor in the model, for instance `wp_die()` when only a plugin is scanned, is an ordinary call, so the code after `if (!is_numeric($c)) { wp_die(); }` is reached by the failing path.
* **`match (true)` is not understood.** Its arms are compared with `===` against `true`, which pins nothing.
* **More than 4 `!` in a row** (`!!!!!is_numeric($b) ?: ...`) are not followed.
* **A copy of a whole array loses the guards of its elements.** After `ctype_digit($row['id'])`, `$copy = $row` makes `$copy['id']` tainted again.

```php
<?php
$a = $_GET['a'];
$ok = is_numeric($a) || $force;
if ($ok) {
    echo $a;
}
$b = $_GET['b'];
$name = 'x.' . $b;
if (strtolower($b) == 'jpg') {
    echo $name;
}
$c = $_GET['c'];
if (preg_match('/^[A-z]+$/', $c)) {
    echo $c;
}
```

```text
gl.php:5:5: Untrusted data from `$_GET["a"]` reaches `echo` [php/reflected-xss]
    echo $a;
      1. gl.php:2  user input enters through `$_GET["a"]`
      2. gl.php:5  reaches `echo`
gl.php:10:5: Untrusted data from `$_GET["b"]` reaches `echo` [php/reflected-xss]
    echo $name;
      1. gl.php:7  user input enters through `$_GET["b"]`
      2. gl.php:8  assigned to `$name`
      3. gl.php:10  reaches `echo`
gl.php:14:5: Untrusted data from `$_GET["c"]` reaches `echo` [php/reflected-xss]
    echo $c;
      1. gl.php:12  user input enters through `$_GET["c"]`
      2. gl.php:14  reaches `echo`
```

A check on a case-folded copy, a function that never returns and a write to another element do not lose the guard:

```php
<?php
$ext = $_GET['ext'];
if (strtolower($ext) !== 'jpg') {
    abort(422);
}
echo $ext;
$row = ['id' => $_GET['i'], 'name' => $_GET['n']];
if (is_numeric($row['id'])) {
    $row['name'] = 'x';
    echo $row['id'];
    $row = $_GET;
    echo $row['id'];
}
```

```text
gk.php:12:5: Untrusted data from `$_GET` reaches `echo` [php/reflected-xss]
    echo $row['id'];
      1. gk.php:11  user input enters through `$_GET`
      2. gk.php:12  reaches `echo`
```

### Validators of the program

The code is `internal/taint/check.go`. Programs write their checks as functions, in two shapes:

```php
<?php
function is_word($v) { return is_string($v) && preg_match('/^[a-z]+$/D', $v) === 1; }
function need_id($v) { if (!ctype_digit($v)) { throw new Exception('bad id'); } }

$w = $_GET['w'];
if (is_word($w)) {
    echo $w;
}
$id = $_GET['id'];
need_id($id);
echo $id;
```

```text
0 findings in 1 file
```

At each `return`, the analysis records for every parameter which kinds its value may still carry when the function answers something true, and which when it answers something false (`answer`). The two are joined over all the returns:

* `return true` and `return false` add to one side only. A plain `return` answers false.
* `return is_numeric($v)`, also negated, compared or converted to `bool`, adds to each side what the check leaves there.
* `return a && b` is lowered to one block that several paths reach. `splitReturns` gives each path its own `return`, so the answer stays next to the check it comes from.
* Any other value adds to both sides.

The caller uses it twice. In a condition, the edge where the call answered true removes the kinds that no true answer leaves, and the other edge likewise. After any call, the kinds that neither side leaves are gone, because a function that throws for a bad value returned only for a good one. When several functions may run, all of them must agree. A `catch` around the call receives the value unchecked.

### Quoting context

`mysqli_real_escape_string` makes a value safe inside a quoted SQL literal and nowhere else. `"WHERE id = $id"` is an injection whatever was escaped. A sanitizer in a rule file may say `within: quotes` ([Sanitizers and propagators](rules.md#sanitizers-and-propagators)). What it `removes` is then removed only where the result ends up between quotes in a string that is being built. The code is `internal/taint/quote.go`. The engine does this work only when the model has such a sanitizer.

```php
<?php
$id = mysqli_real_escape_string($db, $_GET['id']);
mysqli_query($db, "SELECT a FROM t WHERE n = '$id'");
mysqli_query($db, "SELECT a FROM t WHERE id = $id");
$q = "SELECT a FROM t WHERE n = '";
$q .= $id;
$q .= "'";
mysqli_query($db, $q);
$n = (int) $id;
mysqli_query($db, "SELECT a FROM t WHERE id = $n");
```

```text
q.php:4:1: Untrusted data from `$_GET["id"]` reaches `mysqli_query()` [php/sql-injection]
    mysqli_query($db, "SELECT a FROM t WHERE id = $id");
      1. q.php:2  user input enters through `$_GET["id"]`
      2. q.php:2  assigned to `$id`
      3. q.php:4  placed outside quotes, where the escaping does not protect
      4. q.php:4  reaches `mysqli_query()`

1 finding in 1 file
```

Line 3 puts the value between quotes. Lines 5 to 8 open the quote in one statement and close it in another, and the value is between them. Line 10 uses a number. Only line 4 is reported.

**Three states.** Each kind has three bits in an item. The first is the kind itself: the data is dangerous wherever it goes. The second says that the data was escaped for a quoted literal and that nothing was seen yet of where it is put. The third says that the escaped data was put outside quotes: at a sink it counts like the first bit. A sink fires on the first or the third bit. A sanitizer with `within: quotes` moves the kind from the first bit to the second.

**Building a string.** A `concat` reads its operands left to right and follows the quote state of the constant text before each one: outside quotes, inside `'...'` or inside `"..."`. A backslash inside a literal skips the next character. Backticks are not followed, because they quote names, and escaping for a literal does not protect a name. A value that stands outside quotes moves from the second bit to the third, and the trace gets the step `placed outside quotes, where the escaping does not protect`. A value that stands between quotes loses the second and the third bit: it is safe. This also applies to a fragment that was built earlier. In `$w = 'id = ' . $id; "... WHERE n = '$w'"` the fragment has the third bit when it is built, and placing it between quotes clears it. The first operand is left as it is: nothing stands before it, so where it ends up is decided by whoever uses the result.

**Quotes opened in another statement.** The quote state a variable ends in is worked out for the whole function, without following the flow (`findEnds`). In the example, `$q` ends inside a literal after line 6 and outside after line 7, and a variable that is given texts that end in different states is unknown. A value placed after an unknown state is left alone: it is neither moved to the third bit nor made safe. A parameter, or a variable of another scope, is taken to be whole: every quote it opens it closes.

**Joins.** Taint is united bit by bit, as for any kind. A value that is escaped on one path and plain on another is plain and escaped, and the sink fires on the plain part.

**Summaries.** A parameter starts with the first two bits of every kind. A summary entry then says what the function does with a value that was not escaped and with one that was: the first bit comes out as it is, the second comes out with nothing new known about it or the function escapes the value itself, and the third means the function places the value outside quotes. A caller maps what it passes through the entry (`carry`). A function that wraps its parameter in quotes has the first bit only, so an escaped value that goes through it is safe for good. A function that builds a condition (`'id = ' . $v`) places the value outside quotes, so its result carries the third bit for an escaped argument and the caller's query is reported. A function that runs the query with `$v` outside quotes has a sink for the third bit, and a caller that passes an escaped value is reported:

```php
<?php
function byId($db, $v) {
    mysqli_query($db, "SELECT a FROM t WHERE id = $v");
}
function byName($db, $v) {
    mysqli_query($db, "SELECT a FROM t WHERE n = '$v'");
}
$id = mysqli_real_escape_string($db, $_GET['id']);
byId($db, $id);
byName($db, $id);
```

```text
h.php:3:5: Untrusted data from `$_GET["id"]` reaches `mysqli_query()` [php/sql-injection]
    mysqli_query($db, "SELECT a FROM t WHERE id = $v");
      1. h.php:8  user input enters through `$_GET["id"]`
      2. h.php:8  assigned to `$id`
      3. h.php:9  passed to `byId()`
      4. h.php:3  reaches `mysqli_query()`
```

The trace of a finding that crosses a call has no step for the placement.

**Guards and casts.** A guard on the true edge and a cast to a number clear all three bits, like any other taint ([Validation guards](#validation-guards)). `(int) $id` on line 9 of the first example is clean.

**Limits.** Each of these was checked by running the scanner. `$id` is a value escaped with `mysqli_real_escape_string`.

* Format strings are not read. `sprintf("... WHERE id = %d", $id)`, `vsprintf`, `str_replace('X', $id, $template)` and `strtr($template, [':i' => $id])` give a result that keeps the escaped state, so the query is not reported. The same call on unescaped input is reported.
* A query that starts with an escaped value is not reported: `mysqli_query($c, $id . ' AND 1')`, because the first operand is left as it is. It is reported when the fragment is placed in a larger query: `$w = $id . ' AND 1'; mysqli_query($c, "... WHERE $w")`.
* A query whose quote is opened in one branch and not in the other is left alone: the state is unknown, and `$q .= $id` is neither reported nor made safe.
* Quotes opened and closed in separate statements are followed for whole variables only. A query kept in a property or an array element, as in `$o->q = "... n = '"; $o->q .= $id;`, is of unknown state: what is appended to it is left as it is, so an escaped value appended outside quotes is not reported.
* SQL comments are not parsed. A quote inside `-- ...` counts as a quote.
* `LIKE` wildcards (`%`, `_`) are not escaped by `mysqli_real_escape_string`. A value between quotes in a `LIKE` pattern is safe here.
* Only single and double quotes count for a value escaped as a literal. A backtick-quoted name that holds one is reported.
* Across calls and containers the state is followed. An outside-quotes use is reported, and the same use between quotes is not, in each of these: a value escaped in the caller and placed in the callee, a value escaped in the callee and placed in the caller (`$e = esc($c, $x); "... id = $e"`), an array element (`$a = ['k' => $id]; "... id = " . $a['k']`), an object property (`$o->p = $id; "... id = " . $o->p`), a property set by a constructor and read by a method, `implode(',', $ids)` with an escaped element, and a heredoc.

**Names between backticks.** `` "SELECT * FROM `" . str_replace('`', '``', $table) . "`" `` is how MySQL quotes the name of a table. A backslash means nothing there, so a name whose backticks were doubled, or taken out, cannot end before the last one. It is clean for SQL when both backticks are written next to it in the same text, and nowhere else (`quotedName` in `internal/taint/quote.go`). The quotes may be in variables, as long as their value is known.

**Keys that stay behind.** `array_map('esc', $_GET['ids'])` escapes the elements of an array and leaves its keys, which are request data too. A text made of the array, or `implode()`, holds none of them. The same goes for a function that does no more than that with its parameter, or only hands it to one that does not: what it is given counts without its keys (`internal/taint/textual.go`). `array_keys()`, a loop over the keys, `serialize()` or `http_build_query()` let them out.

**Escaping without a connection.** `if (!$this->db) { return $text; } return $this->db->real_escape_string($text);` returns the text as it is when there is no connection. No query runs then, so that branch is left out before the analysis (`internal/taint/connection.go`). All of this must hold:

* The branch only returns a parameter that the function does not change, and is taken when a place is missing: `!$x`, `$x === null`, `!isset($x)`, `is_null($x)`, `empty($x)`.
* Another `return` of the function escapes the same parameter, and that place is the object or an argument of the call.
* The call needs a connection: it is a method of a class of the model that also runs queries, a function that takes the connection first, or a method of the program that does nothing but call one of them.

A filter that is optional, as in `if (!$this->filter) { return $text; } return htmlspecialchars($text);`, is not one of these: the text is printed either way.

**Functions that never return.** `if (!ctype_digit($id)) { fail('bad id'); }` protects what follows only if `fail()` ends the request. Before the analysis, `findDeadEnds` (`internal/taint/schedule.go`) works out which functions throw, exit or call another one that does on every path; control does not go past a call to one of them, except to the `catch` blocks around it. Functions that the program does not declare are taken to return, unless the model names them, like `abort()`. A method guessed from its name is taken to return as well. `trigger_error($text, E_USER_ERROR)` ends the script, as it does in PHP unless the program sets a handler that goes on.

### Request variables escaped at the start

Many older programs escape everything that comes in, in a file that all the others include:

```text
function esc(&$v, $k) { $v = addslashes($v); }
if (is_array($_GET)) { array_walk_recursive($_GET, 'esc'); }
```

Before the taint analysis, `liftSources` (`internal/taint/lift.go`) works out where this holds. It runs only when the program assigns to a whole request variable, which is also what `array_walk()` and `array_map()` become once their callback is known.

* It is a forward problem that keeps what holds on every way. For each request variable it knows which kinds are gone and which are escaped for a quoted literal. The escaping function is followed, also when it calls itself for the arrays inside.
* What a unit does is a pair for each variable: what holds at the end if nothing did at the entry, and if everything did. From that, the effect of an include or a call is applied without solving the unit again.
* A unit starts with what holds at all the calls and includes of it that are known. A file that a front controller includes under a computed name counts here even when more than 16 files match, up to 512. A function that nothing is seen to call starts with what its file does, if the file is included. Anything else starts with nothing.
* An empty variable, or one that is no array, has nothing to escape, and where `get_magic_quotes_gpc()` is true PHP has done it already.
* The keys are not escaped. `stripslashes()` takes the escaping away.

After that, `$_GET['id']` is read as data that was escaped: harmless between quotes in a query, and as dangerous as before outside them or in a page.

Two limits. A file that is included with the escaping done could also be asked for directly, without it. And `stripslashes()` on a parameter of a function is not seen by the caller.

### Constant propagation

The code is `internal/taint/constant.go`. Before the taint analysis, each function is rewritten with what is known of its values without running it. It is a forward dataflow problem on the same solver, with this lattice, from most to least known:

| Known | Example |
| --- | --- |
| The value | `$n = 'id'` |
| One of up to 32 texts | `$n = $c ? 'id' : 'name'`, or the variable of `foreach (['id', 'name'] as $n)` |
| How the text starts | `$n = 'list_' . $c` |
| That it is an array without elements | `$options = []` |
| The type | `(int) $x`, an array literal |
| Nothing | |

Two paths that join keep what they have in common. What is known is then written into the code:

* A branch on a known condition becomes a jump. `==` counts only when its result does not depend on the version of PHP.
* A function is also analyzed apart for each key it is asked for, when the key picks an element of something that is not its own: a global variable, a superglobal, a static or a property. After `function conf($k) { global $conf; return $conf[$k]; }`, `conf('dir')` does not return what is in `$conf['name']`, and a finding names the parameter of the request, `$_POST["email"]`, not `$_POST[$name]`.
* A variable with a known value becomes the constant, also as a key: `$row[$k]` with `$k = 'id'` is `$row['id']`, and a pattern of `preg_match()` kept in a variable is read.
* `$$n` becomes the variable, or a read or write of one of several. When only the start is known, `${'f_' . $k} = $v` taints the variables whose names start with `f_`, and no other. In the same way `$n = $sort . '_sort'; $$n = $v` taints the ones that end with `_sort`. A call to a function may change a global variable, and `$n` is then no longer known, unless it is a function of PHP that runs no code of the program, such as `strtolower()`.
* `$fn($x)` with `$fn = 'intval'` becomes `intval($x)`.
* `settype($x, 'integer')` becomes `$x = (int) $x`, and `gettype()` and `is_array()` of a known type are constants. In `get_var('start', 0)`, a function that converts a parameter of the request to the type of its default, the result is a number.
* `isset()`, `empty()` and an element of `null` or of an array without elements are constants. In `function show($v, $options = [])`, a call without options does not take the branch of `isset($options['raw'])`. As soon as something may add an element, nothing is known.

Deciding a branch may settle other values, so this is done again until nothing changes, at most 4 times.

A variable is not followed when something else may change it: bound by reference, `static`, `global`, or captured by reference. It is forgotten at a call that takes it by reference, at an `include`, at `eval` and `extract()`, and, in the top-level code of a file, at every call when a function of the program declares it `global`. A `catch` block forgets what the code of its `try` writes, since any of the writes may be the last one.

### Calls and summaries

**Labels.** At the entry of a function or method every parameter gets a `labelParam + i` item with all kinds, and `$this` gets a `labelThis` item. A closure or an arrow function starts from what it captures, and its parameters get labels like those of a function. Top-level code starts from what it captures.

**Entry points.** A method of a class that the framework calls gets real taint on its parameters as well, with the step `request data enters through the parameter`. See [Controller actions](#controller-actions).

**Summary.** After the fixpoint of its own dataflow, the analysis walks every reachable block once more, with `report` set. Sinks are checked and the summary is built in that pass. A summary records:

| List | Meaning |
| --- | --- |
| `moves` | Taint of one field of an input that comes out in one field of an output, with the kinds that survive. |
| `gifts` | Real taint that the function puts in a field of an output on its own. |
| `drains` | The sinks that a field of an input reaches, with the trace from the entry of the function to the sink. A sink inside a callee is included. |

The inputs are `$this` and the parameters. The outputs are the return value, `$this` and the parameters passed by reference. A place in one of them is a `slot`: the value and the name of the field, empty for the value as a whole. The code is `internal/taint/flow.go`.

`return` and `yield` count as returning. `$this` is read at every `return` and `throw`.

**Fields across calls.** On entry `$this` carries `labelThis` and a parameter its own label. Reading `$this->name` or `$row['id']` turns it into a label of that field, so the summary says which field a sink or a result depends on. The empty name stands for the value as a whole: a property chosen at run time (`$this->$k`), or the value passed on. A parameter that the function assigns again as a whole is no longer the value of the caller, and is not narrowed. A caller reads and writes the same fields of the receiver and of the arguments: `save($row)` that uses `$row['id']` in a query says nothing about `$row['name']`, and what `assign_vars()` stores in `$this->vars` does not come out of `$this->files`:

```php
<?php
class Template {
  function assign($k, $v) { $this->vars[$k] = $v; }
  function load($h) { return file_get_contents($this->files[$h]); }
  function show($k) { echo $this->vars[$k]; }
}
$t = new Template;
$t->assign('name', $_GET['name']);
$t->load('index');
$t->show('name');
```

Only the `echo` is reported. Two things keep an object whole:

* A class with `__get()` or `offsetGet()`, its own or inherited, for the reads that run them. PHP calls `__get()` only for a property that is not declared, so declared ones are still told apart. Any other property, and any element, may return what every property holds.
* An object more than one level inside another: `$this->db->a` and `$this->db->b` are told apart, `$this->app->db->a` and `$this->app->db->b` are both `$this->app->db`.

**Applying a summary.** At a call, for each target function:

* Each move takes the taint of its field from the receiver or from the argument bound to the parameter, keeps the kinds that survive, and puts it in the field of the output. Gifts are added. A function that returns a parameter as it was gives back its fields too.
* The field at the start of each drain is checked against its sinks. A tainted value that reaches one is a finding when its taint is real, or a sink in the summary of the caller when it carries a label.
* What the callee leaves in `$this` is written to the same properties of the receiver with a weak write, with the step `stored in the object by`.
* What it leaves in a parameter passed by reference replaces the variable of the caller, with the step `changed by`: after `clean($id)`, where `clean(&$v)` is `$v = (int) $v`, `$id` is clean. When the callee was guessed, it adds to the variable. A function that never writes to such a parameter leaves the variable alone.
* For `new C(...)`, the value of the call is what the constructor stored. A class of the program without a constructor gives clean data.

**Constant arguments.** The code is `internal/taint/variant.go`. A parameter often picks a branch:

```php
<?php
function esc($v, $raw = false) {
  if ($raw) { return $v; }
  return htmlspecialchars($v);
}
echo esc($_GET['a']);
echo esc($_GET['b'], true);
```

One summary for both calls would say that `$v` comes back as it was. When a call gives a literal to such a parameter, or leaves out one with a literal default, it uses a summary of the function with that value written in ([Constant propagation](#constant-propagation)). Only the second `echo` is reported.

The parameters that get this treatment are the ones whose value decides a branch or names a function, a variable or a type, directly or through what is computed from them, and the ones with a literal default that the function passes on, as in a wrapper. A parameter without a default that is only passed on counts as much as in the function that gets it: in `function variable($name, $default) { return $this->read($name, $default); }` it is `read()` that looks at the type of `$default`, so `variable('id', 0)` is a number. If only the type of a parameter is tested (`is_int($v)`), only its type tells the calls apart: the many texts a function like `quote()` is called with are one case. If only its elements are tested (`$options['raw']`), what tells the calls apart is whether it has none.

A constant that stands for a number is known by its value (`internal/taint/number.go`): the ones that the program defines once with `define()`, those of its classes (`const INT = 1`, also when they are inherited), and the `FILTER_*` of PHP. So `$filter == FILTER_VALIDATE_INT` is decided when the call gives another filter, or leaves the default. A constant to which a class below gives another value is not known, since `static::INT` may be either.

A function has at most 32 such summaries, or 256 when the constants name elements of an array. The ones that count only because the function passes them on have bounds of their own, of the same size, so that they do not take the place of the others. Past a bound, a call uses a summary that says less, and in the end the general one. Usually they only serve callers: findings inside the function, and what it leaves in the session or in tables, come from the general analysis.

The general analysis is left out when every call of the function goes to one of those summaries. It would add what no call does: `function save($key = 'last') { $_SESSION[$key] = $_GET['v']; }` would write to every element of the session. Then the findings and the stores come from the summaries. A function keeps its general analysis when a call may be hidden: its name is a text somewhere in the program, a method of that name is called on an object that is not known, or its class calls `$this->$name()` with enough arguments. A branch that no call takes is not reported.

**Output buffers.** The code is `internal/taint/buffer.go`. Between `ob_start()` and `ob_get_clean()`, `echo` and `print` do not reach the page. Before the analysis, they are rewritten to add to a variable, which `ob_get_contents()`, `ob_get_clean()` and `ob_get_flush()` return and `ob_end_flush()` prints. The function is left as it is when a path ends with the buffer open, since PHP prints it then, when the number of open buffers depends on the path, or when `ob_start()` gets a callback. What other functions print meanwhile is still reported.

**Catches that nothing reaches.** The code is `internal/taint/catch.go`. The functions of PHP that work on text throw no `Exception`, only an `Error`. A `catch (Exception $e)` around nothing else is dropped, so that `try { return htmlspecialchars($v); } catch (Exception $e) { return $v; }` always escapes.

**Binding arguments to parameters.** A named argument goes to the parameter of that name. A positional argument goes to the parameter at its position, or to the variadic parameter if it is past the last one. An unpacked argument may fill every parameter from its position on.

**Resolving the targets.**

| Call | Targets |
| --- | --- |
| `f()` | Functions of the program with that name. In a namespace the namespaced candidate comes first, then the global one. If several files declare the name, those of the calling file win, and code outside the tests does not call the ones in `tests/`, `test/` or `*Test.php`. |
| `C::m()`, `new C`, receiver of known class | The method of the class or, failing that, the nearest inherited one. |
| `$f()`, where `$f` is a variable that is only ever assigned one closure of the function, or the temporary that creates it | That closure. |
| receiver whose class is an interface, an abstract class without the method, or a class that the program does not declare | The methods with that name of the classes of the program that inherit from it, if there are at most 3; those of the tests of the program are left out. The callee is guessed, unless the program declares the class and only one implements it. |
| `$x->m()`, class unknown | Every method of the program called `m`, if there are at most 3 and the name does not start with `__`. Static methods and those that take fewer arguments are left out. The callee is guessed, so the model is applied as well. |

The class of a receiver is known when it is `$this`, a variable that only ever holds one class, a property with a declared type, or the result of a function or method that declares what it returns. When the object is not known, the result still has a class if every method of the program with that name declares the same one, except for the methods that the database classes of PHP have too. This follows chains: with `function DB(): Database`, `DB()->query($q)` runs `Database::query()` and no other `query()`. A property declared as `Nette\Database\Connection`, which is not in the program, is not taken for a class of the program with the same methods. The result of a `prepare()` that the program does not declare is a statement.

**Lists of allowed characters.** `preg_replace('/[^a-z0-9]+/i', '', $x)` takes out what is not in a list, so the code (`internal/taint/charset.go`) works out which characters may be left, with the ones of the replacement. If they are only letters, digits, `_`, `-` and `.`, the result is clean. Without `<`, `>`, quotes, backticks and `=` it is clean for HTML. Without quotes and backslashes it is escaped for SQL: safe between quotes, and still reported outside them, because `1 OR 1` needs none. The expression must be one negated class with nothing else, and the replacement a text without `$` or `\`.

**Type of an argument.** A function that does one thing for arrays and another for text is analyzed for the type of what it is given, not only for constants. The code (`internal/taint/kind.go`) finds the variables that only ever hold one type: a concatenation, a conversion, an array literal, a function of PHP that returns text, a parameter with a declared type. `esc('/x' . $id)` takes the branch for text. After an `include`, only the variables that the included file uses may have changed, when the file is known.

**Neither text nor an array.** In `if (is_array($v)) { ... } elseif (is_string($v)) { ... } else { return $v; }`, what gets to the last branch is a number, a boolean, null or an object, and it is taken as clean. The second test must come right after the first one, with no other way in and no write to the variable. The cost: an object with tainted properties that goes through such a function is lost.

**Groups of a match.** `preg_match('/^(\d+)-(.*)$/', $x, $m)` fills `$m` with one text for each group. When the pattern is a constant, the code (`internal/taint/capture.go`) reads what each group can hold: `$m[1]` is only digits and is clean, `$m[2]` and the whole match `$m[0]` keep the taint. A pattern with something the reader does not follow (named groups, references, inline options) leaves everything in `$m` tainted, as before.

**Keys of a list.** Where `isset($list[$x])` holds, `$x` is one of the keys of `$list` and is clean. The list must be a variable of the function whose keys carry no request data and do not come from a parameter. A property, a global variable, the session or the request do not count: code that is not seen here may write their keys.

**Checks of the request in another function.** The request is the same everywhere, so `check_id(); echo $_GET['id'];` is safe when `check_id()` ends the script unless `$_GET['id']` is a number. The summary of a function says three things about the elements of the request with a key fixed in the code (`internal/taint/settle.go`):

* What every return leaves checked, told apart by whether the function returns something true or something false. The caller applies it as a check of its own, to what it reads and to what other functions read for it: after `filter('id')`, `get('id')` returns the checked value.
* Which elements it gives request data to again. The caller forgets what it knew of them.
* Which elements it gives the value of a parameter to, as `function set($n, $v) { $_GET[$n] = $v; }` does. The caller treats the call as that assignment.

A value that an earlier request kept is not covered by a check of this one. An element whose key is not a constant, once the constants of the call are written in, is not followed.

**Empty values.** On the ways where `empty($x)`, `!$x`, `!isset($x)` or `$x == ''` holds, `$x` is clean: `""`, `"0"`, `0`, `false`, `null` and `[]` do no harm.

**Checks on a copy.** After `$v = $_GET['id']`, a check on one of them counts for the other until either is written. The state keeps, for each such pair, whether "what `$v` passes, `$_GET['id']` passes" holds. It also holds where `$_GET['id']` is not set, so `$v = null; if (isset($_GET['id'])) { $v = $_GET['id']; }` keeps it after the two ways join. The code is `internal/taint/copy.go`.

**Loops that stop.** `foreach ($ids as $id) { if (!ctype_digit($id)) { exit; } }` checks every element of `$ids`. A pair of the element and the array says what the elements seen so far have passed, and it is read where the loop ends by itself; a `break` leaves by another way. Only the elements are taken as checked, not the keys, while the array stays in the same variable. A copy of the array, or what a function returns, is taken as clean as a whole.

**Checks by name.** The summary of a function says which elements of its parameters every return has seen checked. With the function analyzed for each name it is given, `check('id', $_GET, '/^\d+$/')` makes `$_GET['id']` clean and no other. A function is analyzed for up to 256 names. After that, the calls are told apart by the rest of their constants only.

**Patterns in constants.** A constant of the program that holds a regular expression, declared with `define()` or `const`, is written where it is used. Other constants are not: many are settings, and `define('DB', 'mysql')` must not turn the code for other databases into code that never runs. A constant with two values is not used either.

**Constants of a class.** A class constant that holds a text, `User::KEY`, is written where it is the key of an element or an argument of a call (`internal/taint/label.go`), so that `$_SESSION[User::KEY]` is one element and not any of them. It is left as a name when a class below gives it another value, since `static::KEY` may be either.

**Arrays out of arrays.** `array_merge($page, ['id' => $id])` keeps the fields of its arguments apart, and so do `array_replace()`, `array_filter()`, `array_unique()`, `array_slice()`, `array_reverse()` and the functions for the difference and the intersection (`keepers` in `internal/taint/array.go`). Where PHP numbers the elements again, a key that is a number becomes one that is not known. When the array is a parameter of the function that calls them, its fields are not known there, and the result has the taint of all of it.

**Declared scalars.** A parameter, a property or a result declared `int`, `float`, `bool` or a union of those is clean: PHP converts the value or throws.

**Loops that rewrite an array.** The code is `internal/taint/loop.go`. After this loop, `$ids` holds numbers:

```php
foreach ($ids as $k => $id) {
    $ids[$k] = (int) $id;
}
```

A write under a computed key only adds to an array, so the loop is recognized by its shape: every path through the body writes or unsets the current element, nothing else changes the array or the key, and there is no `break`. The elements written are then gathered in a new array that replaces the old one where the loop ends. `foreach ($ids as &$id)` is handled the same way.

A loop may also remove what does not pass a check and leave the rest:

```php
foreach ($ids as $k => $id) {
    if (!Uuid::isValid($id)) {
        unset($ids[$k]);
    }
}
```

On the ways through the body that leave the element as it was, the copy in `$id` goes to the new array, with what the check said about it. This needs `$id` to be still the element: a body that assigns it, or passes it by reference, is not read this way. Only the blocks that come back to the head of the loop count, so a `try` around the whole page does not matter: its `catch` sees the array as it was.

**Arrays as text.** PHP writes an array in a text as `Array`, so `echo $a` and `'x' . $a` print none of its elements. This matters for helpers that take text or arrays: `esc($v)`, which cleans text and calls `array_map()` for an array, gives clean text. An object that is used as an array may have a `__toString()` that shows its elements. If the program has a class like that, the rule only holds for what is known to be an array.

**Callbacks.** The code is `internal/taint/callback.go`. PHP calls a function on behalf of the code in `array_map('trim', $list)`. Before the analysis, such a call is replaced by the ones that PHP makes, so the summaries, the rules and the checks apply as in any other call:

The functions that add elements to an array in place are written out in the same way (`internal/taint/append.go`): `array_push($a, $v)` and `array_unshift($a, $v)` are `$a[] = $v`, and `array_splice()` adds each element of its last argument.

```text
t1 = array()
t2 = iter key($list)
t3 = iter value($list)
t4 = call trim(t3)
t1[t2] = t4
```

| Function | What it becomes |
| --- | --- |
| `array_map` | A new array with what the callback returns. The keys stay when there is one array. |
| `array_walk`, `array_walk_recursive` | A call with the value and the key. The array is rewritten when the callback takes the value by reference. |
| `array_filter` | A call with each element. If the callback is a check, what is left passed it. |
| `array_reduce` | Two calls, the second one with the result of the first. |
| `usort`, `uasort`, `uksort`, `array_find`, `array_any`, `array_all` | A call with the elements, or with the keys, next to the original. |
| `preg_replace_callback` | A call with the matches. The result has the text and what the callback returns. |
| `call_user_func`, `call_user_func_array`, `register_shutdown_function` | The call itself. |

The callback may be a name (`'trim'`, `'Text::clean'`), an array (`[$this, 'clean']`), a closure, an arrow function, `clean(...)`, or a variable that is assigned one of those once. With any other value the call stays as it was, and the entries of the rules for that function apply. A class named in a text without its namespace is taken for the only class of the program with that name, as an alias would make it.

**The type of the response.** The code is `internal/taint/response.go`. What is printed after `header('Content-Type: application/json')` is not run as HTML, so the sinks of the kind `html` are not reported there. The types that count are JSON, plain text, CSV, calendars and contacts, PDF, archives and office files, images that are not SVG, audio, video and fonts. XML and SVG do not count, because a script in them runs.

It is kept like a [guard](#validation-guards), so it must hold on every path that reaches the `echo`. The summary of a function says whether it always leaves such a type, and whether it may set another one, in which case what it prints is reported as usual. The type is forgotten after a `header()` whose text is not known, after `header_remove()` and after an `include`. One output is reported in spite of its type: a value followed by a parenthesis, as in `echo $callback . '(' . $json . ')'`. Another page loads that response as a script, and the value chooses what runs. A type set by the script that includes a file is not seen inside that file.

**JSON in a script of the page.** The code is `internal/adapters/phpfrontend/script.go` and `internal/taint/quote.go`. What `json_encode()` gives is a value of JavaScript, with every `/` written `\/`, so it cannot end the script that it is in. Printed in the HTML around it, it is as dangerous as before:

```php
<script>var name = <?= json_encode($_GET['name']) ?>;</script>
<p><?= json_encode($_GET['name']) ?></p>
```

Only the second one is reported. The frontend marks an `echo` or `print` when every value in it, other than its constants, stands in a script and outside quotes; it goes by the tags and quotes in the HTML before the code and in the constants that are printed with it. The rest is the machinery of the [quoting context](#quoting-context): `json_encode()` moves the kind `html` to its second bit, and an `echo` without the mark moves it to the third, where it counts. So a function that wraps `json_encode()` is safe in a script too. With `JSON_UNESCAPED_SLASHES` and without `JSON_HEX_TAG`, or with flags that are not known, the call removes nothing. When what is printed before the code is not known, the `echo` is not marked.

**Array functions.** `implode`, `array_values`, `reset`, `end` and similar give back the values of an array, `array_keys` and `key` the keys (`internal/taint/array.go`). `(array) $x` keeps the elements and the keys of an array apart.

A property without a declared type has the class of what it is given: after `$this->smtp = new SMTP()`, a call on `$this->smtp` runs a method of `SMTP`. All the writes in the class, in its family and on objects of unknown class must agree; `null` and `false` do not count (`internal/taint/receiver.go`). A type such as `PDOStatement|false` names one class.

A guess is weak for the methods that the database classes of PHP have too, such as `fetch()`: `$rows->fetch()` is more likely a read of a result than the one method `fetch()` of the program. For those names (`driverMethods` in `internal/taint/object.go`) the taint of the object as a whole, which is where the rows of a query are, does not reach the sinks of the guessed method. A property that was stored by name still does. For the same reason such a guess does not move the taint of the rows into the properties of the object.

When the callee was guessed, a sink that a summary already reported for the call is not reported again through the model entry of the same kind. A wrapper such as `Db::query($sql)` that calls `$this->pdo->query($sql)` is reported once, at the inner call:

```php
<?php
class Db {
  function query($sql) {
    return $this->pdo->query($sql);
  }
}
function find($db) {
  $db->query('SELECT ' . $_GET['c']);
}
```

```text
w.php:4:12: Untrusted data from `$_GET["c"]` reaches `->query()` [php/sql-injection]
    return $this->pdo->query($sql);
      1. w.php:8  user input enters through `$_GET["c"]`
      2. w.php:8  passed to `->query()`
      3. w.php:4  reaches `->query()`
```

An object keeps its taint across calls:

```php
<?php
class Greeting {
  private $name;
  function __construct($name) { $this->name = $name; }
  function render() {
    echo $this->name;
  }
}
$g = new Greeting($_GET['n']);
$g->render();
```

```text
g.php:6:5: Untrusted data from `$_GET["n"]` reaches `echo` [php/reflected-xss]
    echo $this->name;
      1. g.php:9  user input enters through `$_GET["n"]`
      2. g.php:9  assigned to `$g`
      3. g.php:10  passed to `->render()`
      4. g.php:6  reaches `echo`
```

**Fixpoint over the program.** Before the analysis, `resolve` (`internal/taint/schedule.go`) works out which functions each call may run and which files each include may load. This does not depend on the flow, so the call graph is complete from the start, with a unit for each set of constants a function is called with. `run` then analyzes every unit, and compares its new summary with the old one. Traces are not compared, because they explain a flow and do not change it. If the summary changed, every unit that uses it is analyzed again. The same happens to the files and closures that a unit hands taint to, when their captured state grows, and to the readers of the global store when it grows. Summaries only grow, so the process ends. As a defence, a unit is analyzed at most 48 times; a unit that is still waiting after that keeps its last results and is counted in `Stats.NotSettled`.

**What a constructor takes from the request.** The code is `internal/taint/maker.go`. An application often gets its objects from a container of services, or makes them with `new $class()`:

```php
class Request {
  function __construct() { $this->get = $_GET; }
  function param($name) { return $this->get[$name]; }
}
echo $container->get('request')->param('q');
```

No caller can tell what is in the object. But a constructor always runs before the methods, so on entry to a method `$this` also holds the real taint that the summary of the constructor says it puts in each property. The trace says so in a step of its own. What the constructor stores from its parameters is not known, and adds nothing. The taint is marked with the property that it is in, so that a method that leaves it there is not taken for one that puts it there. An object that is followed from its `new` holds the same data from the same source, and is reported once.

**Variables that go through an event.** The code is `internal/taint/event.go`. In `extract($events->trigger('name', compact('a', 'b')))` an application lets its extensions change some of its variables. The `extract()` is left out: `$a` and `$b` keep what they had, and no other variable is written. What a listener adds from the request on its own is lost.

**Tests of the program.** The code is `internal/taint/tests.go`. A unit test builds the objects of an application and calls its methods, and that joins parts that no request joins that way. So what a test does to other files does not count: the findings that its calls bring about, what it keeps in the session, in tables or in globals, and the variables that a file it includes starts with. A finding that begins or ends in the file of the test is reported, because that file may be reached by its address.

A test is a file in a directory `test` or `tests`, or with a name such as `LoginTest.php`. The directory that all the scanned files share does not count, so a program kept in `/srv/test/` is not taken for tests. When all the files are tests, none is set apart. What is lost: a real flow that is only seen through a test, because the application joins the same objects in a way that the analysis does not follow, such as a container of services.

**Order.** The strongly connected components of the call graph give each unit a rank: a function comes after the ones it calls. Functions that call each other are repeated until they settle, before their callers are looked at. Most functions are then analyzed once.

**Batches.** The units of one rank are analyzed at the same time, on as many goroutines as `--workers` says. An analysis reads what was known before the batch and writes only to its own result; `merge` adds the results one by one, in the order of the program. The report is therefore the same for any number of workers. Recursion needs no special case: the first analysis of a callee sees an empty summary, and the caller is analyzed again when it grows. Why this design, and why in Go, is in [ADR 0004](adr/0004-engine-performance.md).

The tests of the engine check both properties on every case: they analyze each function once more after the end, which must change nothing, and they compare one worker with four.

**Closures.** A closure is analyzed once, from what it captures at the point that creates it (its `use` variables and `$this`), and its parameters carry labels, so it has a summary like a function. Only real taint is passed on from the creating function: a closure runs for several callers, so taint that depends on the inputs of the creating function is left out.

A call `$f($x)` uses the summary of the closure when the callee is certain: `$f` is the temporary that created the closure, or a variable of the same function that is assigned that closure and nothing else, and is not a parameter. Sinks inside the closure are then reported for the argument, and sanitizers inside it are honoured. Any other dynamic call is unknown code.

```php
<?php
$show = function ($m) { echo $m; };
$show($_GET['a']);
$clean = fn($v) => htmlspecialchars($v);
echo $clean($_GET['b']);
```

```text
c.php:2:25: Untrusted data from `$_GET["a"]` reaches `echo` [php/reflected-xss]
    $show = function ($m) { echo $m; };
      1. c.php:3  user input enters through `$_GET["a"]`
      2. c.php:3  passed to `$show()`
      3. c.php:2  reaches `echo`
```

### Includes and globals

This section covers the ways data moves between scripts: an include, a global variable, the session and a database table.

An included file runs in the scope of the `include` statement, so the top-level code of the file is analyzed once, as a unit, for everything that includes it.

**Resolution of the path.** The path operand is flattened through the concatenations that built it into pieces that are constant text or unknown. The pieces become a pattern: constant text must match as written, and an unknown piece stands for one path segment (any text without `/`). What comes before the first constant piece says where the path starts, which is not known, so the pattern may match at any directory boundary. Leading `/`, `./` and `../` of the first constant piece are dropped for the same reason.

| Path | Files followed |
| --- | --- |
| One literal (`'lib.php'`, `'inc/db.php'`) | The file at that path relative to the including file, if the program has it. Otherwise every file whose path is the text or ends with `/` and the text. |
| `__DIR__ . '/lib/db.php'`, `ROOT . 'lib/db.php'` | Every file whose path is `lib/db.php` or ends with `/lib/db.php`. |
| `ROOT . 'pages/' . $name` | The files directly inside a directory `pages`. |
| `'pages/' . $page . '.php'` | The `.php` files directly inside a directory `pages`. |
| `$base . 'db.php'` | Every file named `db.php`, in any directory. Once the unknown start is dropped, the path is one literal. |
| `$dir . 'x' . $page . '.php'`, `include $page` | None. The constant text fixes no directory, so the pattern would match every file. The include is not followed. |
| `$dir . $page . '.php'` | In effect none. Only a file named `.php` matches. |

An include is followed to at most 16 files; a pattern that matches more is not followed at all. The including file itself is never a target.

**What is handed over and what is taken back.** The included file starts from the real taint of the variables of the including code (and its static properties), with each origin marked with the including unit. When the file ends, it leaves back only the variables its code writes, directly or through its own includes. The includer takes back the taint that started inside the file, and the taint that the includer itself brought in. What other includers brought into the shared file is not returned. Without the mark, a page that sets `$html` from user input would make the shared `lib.php` return tainted `$html` to a page that set it to a constant.

```php
<?php
$title = $_GET['t'];
require __DIR__ . '/view.php';
```

```php
<?php
echo "<h1>$title</h1>";
```

```text
view.php:2:1: Untrusted data from `$_GET["t"]` reaches `echo` [php/reflected-xss]
    echo "<h1>$title</h1>";
      1. index.php:2  user input enters through `$_GET["t"]`
      2. view.php:2  reaches `echo`
```

The finding is at the sink, in `view.php`; the first trace step is in `index.php`.

A script also hands back what a call changes in a variable that it does not assign: the object in `$lang->set($_GET['l'])`, or what is passed by reference. Only the script that includes it sees that. The store of the global variables does not get it, because every function that uses a shared object would then read what any script passed to one of its methods.

**Checks.** What the including code has checked before the include is still checked after it, unless the file, or one that it includes, writes to the variable.

**The request under another name.** The code is `internal/taint/superglobal.go`. `$GLOBALS` holds the arrays of the request too, so `$GLOBALS['_GET']['q']` is written as `$_GET['q']` before the analysis, and checks, filters and traces work as usual. In `$GLOBALS[$name]` and `$$name`, the names are looked for in the function: a constant, a list that a loop goes over, or the default value of a property, as in `protected $sources = ['_POST', '_GET']`. When the name is a parameter, the function is analyzed for each constant that callers give. Only the names of the superglobals count, and a name that is not found adds nothing.

**Globals.** `global $x` in a function reads a store of the variables of the global scope. The store is the join of the state at the end of the top-level code of every file, without the taint that came in through an include. Which script ran before is not known inside a function, so any file may have set the variable. The store is not written by functions. When it grows, the functions that read it are analyzed again.

### Findings and traces

A finding is located at the sink: the `echo` or the call that reaches it. When the source is in a caller or another file, the finding is still at the sink, and the first step of the trace is where the data entered.

A finding is one source and one sink. The key is the location of the sink, the rule, the location of the first trace step and the variable the data came from, without its keys (`$_GET`, `$_POST`). Two sources that are read by one instruction are one item and one finding ([Abstract values](#abstract-values)). A flow found through several callers, or through the model and a summary, is reported once. A trace does not repeat a step: when data goes round a recursion, each place appears once, at its first visit. The same sink reached by several sources is reported once for each. A kind that the model has no rule for is not reported.

The message is ``Untrusted data from `$_GET["name"]` reaches `echo` ``. It names the expression of the first step, as the code wrote it, with `...` where a key is computed: `$_COOKIE[$name]` is shown as `$_COOKIE[...]`. It is `Untrusted data reaches ...` when the first step has none.

A trace is a chain of steps, from the source to the sink. A step is added when:

| Event | Step text |
| --- | --- |
| A source variable is read, or a property of a request object | `user input enters through` the expression |
| A source call returns | `user input is returned by` the call |
| A parameter of a controller action is read | `request data enters through the parameter` the name |
| A value is assigned to a variable or a static property | `assigned to` the place |
| A flow of the model moves it | `passes through` the call |
| A flow stores it in the receiver | `stored in the object by` the call |
| A flow writes it to an argument | `written to` the variable `by` the call |
| Unknown code, or a summary, returns it | `returned by` the call |
| A summary stores it in the receiver | `stored in the object by` the call |
| A summary says the argument reaches a sink | `passed to` the call, followed by the steps of the callee |
| `extract` or a computed variable name is written | `spread into variables by` `extract()`, or `written to a variable chosen at run time` |
| The sink | `reaches` the sink |

Assignments to temporaries add no step. A step at the same file and span as the previous one is not added, so the lines of one statement collapse. Steps are never reordered; they follow the one path along which the item was first found. When facts join, the provenance of the item that was there first stays, so the trace of a finding that two paths could produce shows one of them.

A provenance chain holds at most 40 steps, which keeps loops from growing it. The trace that a summary carries for one sink, joined with the steps of the caller, is cut to 24 steps, keeping the first 12 and the last 12.

The findings are sorted by file, line, column, rule and then the location of the source, so a run on the same input gives the same output.

```php
<?php
function show($msg) {
  $html = "<p>$msg</p>";
  echo $html;
}
show($_POST['m']);
```

```text
callee.php:4:3: Untrusted data from `$_POST["m"]` reaches `echo` [php/reflected-xss]
    echo $html;
      1. callee.php:6  user input enters through `$_POST["m"]`
      2. callee.php:6  passed to `show()`
      3. callee.php:3  assigned to `$html`
      4. callee.php:4  reaches `echo`
```

### What the analysis does not do

* **Path sensitivity is limited to validation checks.** A condition changes the state only when it is one of the shapes that [Validation guards](#validation-guards) lists. Any other test of a value, including a check that the program wraps in its own function, does not change the state.
* **Quoting context is read only where a string is built.** `.`, `.=` and interpolation place an escaped value; `sprintf`, `vsprintf`, `str_replace` and `strtr` do not. The other limits are in [Quoting context](#quoting-context).
* **`+` on arrays is clean.** Binary operators give clean data, although `+` joins arrays.
* **No aliasing.** `$b =& $a` is a copy at that point. A later write through one name is not seen through the other. Assigning an object copies its cell.
* **What an object is given outside its constructor, when nothing shows it being made.** Of an object from a container of services, only what its constructor takes from the request is known ([Calls and summaries](#calls-and-summaries)). What another method puts in it (`$request->setParams($_GET)`) is known only where the object is followed.
* **Three levels of fields.** `$a['w']['x']['y']['z']` and `$a['w']['x']['y']['t']` are one field ([Abstract values](#abstract-values)).
* **Callbacks that are not named in the code.** A closure kept in an array or a property, or received as a parameter, is not followed ([Callbacks](#calls-and-summaries)), and neither is one given to a method of a library, such as `$collection->map()`. Data a closure captures that depends on the parameters of the creating function is dropped.
**The session.** `$_SESSION` outlives the request: one script keeps a value in it and another script, run by a later request, reads it. The analysis has a store for it, with one entry for each element and one for the variable as a whole. Request data written to `$_SESSION['k']`, in any function of any file, goes to the entry `k`. A read of `$_SESSION['k']` sees what the code before it wrote in the same function, joined with the entry `k` of the store; a read with a key that is not written in the code sees every entry. The trace goes from the source in the script that kept the value to the sink in the script that read it. An element that is read, looked at and written back in the same function under the same key, as in `$s = $_SESSION[$k]; ...; $_SESSION[$k] = $s;`, moves nothing to another one, whatever the key is (`fromElsewhere`). The key must be a variable that the function does not change. A key may also be a property, as in `$_SESSION[$this->id]`: it is what the program gives that property, when a constructor does and nothing changes it in a way that is not followed (`internal/taint/spellprop.go`). The settings of PHP that name an element, as `ini_get('session.upload_progress.prefix')`, count with the value PHP has for them.

```php
<?php
session_start();
if (isset($_POST['id'])) {
    $_SESSION['id'] = $_POST['id'];
    $_SESSION['n'] = (int) $_POST['n'];
}
```

```php
<?php
session_start();
$id = $_SESSION['id'];
$n = $_SESSION['n'];
$other = $_SESSION['other'];
mysqli_query($c, "SELECT a FROM t WHERE id = '$id'");
mysqli_query($c, "SELECT a FROM t WHERE n = '$n'");
mysqli_query($c, "SELECT a FROM t WHERE o = '$other'");
```

```text
use.php:6:1: Untrusted data from `$_POST["id"]` reaches `mysqli_query()` [php/sql-injection]
    mysqli_query($c, "SELECT a FROM t WHERE id = '$id'");
      1. set.php:4  user input enters through `$_POST["id"]`
      2. use.php:3  read back from `$_SESSION["id"]`, where an earlier request kept it
      3. use.php:6  reaches `mysqli_query()`
```

The store only grows, and the units that read it are analyzed again when it does. Unlike a variable, it has no bound on the elements it tells apart: an application keeps many values in its session, and one of them must not taint the rest. When a key is put together and its start is known, as in `$_SESSION['page_' . $id]` or `sprintf('page_%d', $id)`, the entry is kept under that start. It is read by the keys that start so and by the ones that are not known, and not by `$_SESSION['user']`.

**Keys from somewhere else.** Large applications give the key to a helper, often inside an array of options:

```php
function store($filters, $prefix) {
    foreach ($filters as $name => $options) {
        $key = isset($options['session']) ? $options['session'] : $prefix . '_' . $name;
        $_SESSION[$key] = $_GET[$name];
    }
}
store(['page' => ['default' => 1]], 'list');
```

Taken for any key, that write would reach `$_SESSION['user']`. So the texts that the program gives to such a key are looked for (`internal/taint/spelling.go`), going back from it through assignments, concatenations, loops, the elements of arrays, what functions return and the arguments of every call. The search asks for a path of steps, here "the element `session` of any element of `$filters`", and does not follow the order of the code: every assignment of a variable counts. In the example the only key is `list_page`. A text that is put together in a loop counts as the start of a key.

The key is any key, as before, when something on the way is not known: it comes from the request, a property, a global that a function writes or a variable passed by reference, or the function may be called in a way that is not seen. More than 256 texts are any key too. Two things are left out on purpose, and may hide a key:

* **What a plugin adds.** `$filters = $plugin($filters)`, where the function is not in the program, is taken to return what it was given.
* **Classes that the program never names.** The calls inside their methods do not count: they are there for other programs.

The same search finds the variables that `$$name = $v` may write in an included file, but only to answer these questions.

**What a function keeps.** `function remember($v) { $_SESSION['v'] = $v; }` keeps whatever its callers give it. The summary of the function has a list of deposits (`internal/taint/deposit.go`): an input, the element of the session or the column of the table where it ends, and the kinds that are left. Each call puts there what it passes, and a caller that only passes on its own parameter gets the deposit in its own summary. At most 128 deposits are kept for one function (`maxDeposits`).

Its limits:

* What a function keeps from its parameters (below) reaches the store only when the element is known. `function set($k, $v) { $_SESSION[$k] = $v; }` counts for a call that gives the key as a constant, and not for one that computes it: it would make every element hold what one caller gave.
* The order of requests is not known. A value kept by a script that can only run after the one that reads it is reported all the same, and `unset($_SESSION['k'])` in another script removes nothing.
* An object kept in the session is one value. If any request data is stored in the object, every read of the object from the session is tainted.
* The session helpers of a framework, such as `session()` and `$request->session()` in Laravel, are not part of the store.

**Database tables.** A table is a store of the same kind, with one entry for each column. The analysis has no model of the database: it reads the text of the queries. At every call that is a sink of the `sql` kind, the query argument is followed back through the concatenations and the variables that built it, to constant text with a mark where each run-time value stands. Three shapes are understood:

| Query | Effect |
| --- | --- |
| `INSERT INTO t (a, b) VALUES (x, y)`, `REPLACE INTO ...` | The request data in `x` goes to the entry `t.a`, that in `y` to `t.b`. Without a column list, or with several rows, it goes to an entry that every read of `t` sees. |
| `UPDATE t SET a = x, b = y WHERE ...` | The same, for each assignment. What stands after `WHERE` selects rows and is not stored. |
| `SELECT a, b FROM t JOIN u ...` | The result of the call holds what the entries `a` and `b` of `t` and of `u` hold. `*`, an expression or a function in the list takes every column of the tables. |

The data is kept as the database keeps it: escaping for a quoted literal is undone, so a value that went through `mysqli_real_escape_string` on its way in is dangerous again for SQL when it comes out, and it was never safe for HTML. A value the code made harmless before the query, with a cast or a hash, stores nothing.

```php
<?php
$message = mysqli_real_escape_string($c, $_POST['msg']);
$name = mysqli_real_escape_string($c, $_POST['name']);
$age = (int) $_POST['age'];
$query = "INSERT INTO guestbook ( comment, name, age ) VALUES ( '$message', '$name', $age );";
mysqli_query($c, $query);
```

```php
<?php
function book($c) {
    $query = "SELECT name, comment FROM guestbook";
    $result = mysqli_query($c, $query);
    while ($row = mysqli_fetch_row($result)) {
        echo "<b>{$row[0]}</b>";
    }
    $r2 = mysqli_query($c, "SELECT age FROM guestbook");
    $row = mysqli_fetch_assoc($r2);
    echo $row['age'];
    $r3 = mysqli_query($c, "SELECT title FROM posts");
    echo mysqli_fetch_assoc($r3)['title'];
}
```

```text
show.php:6:9: Untrusted data from `$_POST["msg"]` reaches `echo` [php/reflected-xss]
    echo "<b>{$row[0]}</b>";
      1. add.php:2  user input enters through `$_POST["msg"]`
      2. add.php:6  stored in the table `guestbook`
      3. show.php:4  read back from the table `guestbook`, where an earlier request stored it
      4. show.php:4  assigned to `$result`
      5. show.php:5  returned by `mysqli_fetch_row()`
      6. show.php:5  assigned to `$row`
      7. show.php:6  reaches `echo`
show.php:6:9: Untrusted data from `$_POST["name"]` reaches `echo` [php/reflected-xss]
    echo "<b>{$row[0]}</b>";
      1. add.php:3  user input enters through `$_POST["name"]`
      2. add.php:6  stored in the table `guestbook`
      3. show.php:4  read back from the table `guestbook`, where an earlier request stored it
      4. show.php:4  assigned to `$result`
      5. show.php:5  returned by `mysqli_fetch_row()`
      6. show.php:5  assigned to `$row`
      7. show.php:6  reaches `echo`

2 findings in 2 files
```

`age` was cast to a number and `posts` is another table, so the last two `echo` are not reported. A variable such as `$query` is given one text after another in the same function; a call runs the text given last before it in its block, and when the block gives none, any of the texts of the function. Its limits:

* The table must be written in the text. A table name built from a prefix variable, a query made by a query builder or an ORM, and a query whose text comes from another function are not read.
* Prepared statements are followed inside one function, from the variable that holds the statement (below). A statement kept in a property, or prepared in one function and run in another, stores nothing.
* A column read by number (`$row[0]`) may be any of the columns read.
* Columns are matched by name, without the schema: two tables of the same name are one.
* As with the session, the order of requests is not known and nothing is ever removed.

**Columns.** The code is `internal/taint/column.go`. A row is one value for the analysis, and it goes through functions, lists and objects before a page prints one element of it. So the column is not kept in the value but in the taint: an item read back from a table remembers its column, and reading an element with another name leaves it out.

```php
<?php
$row = mysqli_fetch_assoc(mysqli_query($db, 'SELECT id, name AS title FROM users'));
echo $row['id'];     // what was stored in users.name is not here
echo $row['title'];  // but it is here
```

The keys of a row are the names of the columns, which the request does not choose, so `foreach ($row as $k => $v)` gives a clean `$k`. The column is forgotten as soon as the keys may have other names, and the item is then read under any of them: a text made of the value, a function that the program does not declare (except the ones that fetch rows and the array functions that keep the keys), a computed key such as `$out['user_' . $k]`, `extract()`, an expression, a union or an inner query in the select list, and the fetch modes that make keys out of values. A property with another name keeps the item, as the object may be a result that has its row in it (`$result->fields['name']`).

A query is often put together by a function, `'UPDATE t SET ' . set($data)`. The columns are then the keys of the array given to it. An item that is in two elements, or in the array as a whole, goes to the entry that every read of the table sees.

**Prepared statements.** The text of a prepared `INSERT` or `UPDATE` has placeholders where the values go, and the values come in another call. `internal/taint/prepared.go` puts them together: each placeholder outside quotes (`?`, `:name`, `$1`) becomes a value mark like the ones of concatenated values, and a call on the statement says what fills it.

| Call | Fills |
| --- | --- |
| `execute([...])`, `mysqli_stmt_execute($s, [...])` | Each placeholder with the element of its position or name. |
| `bindValue($k, $v)` | The placeholder `$k`, which must be a constant. |
| `bindParam($k, $v)`, `bind_param($types, ...)`, `mysqli_stmt_bind_param($s, $types, ...)` | The same, by reference: the variable is read at this call and again when the statement runs. |
| A SQL sink with an argument after the query, such as `DB::insert($sql, [...])` | Each placeholder with the element of that array. |

```php
<?php
$stmt = $db->prepare("INSERT INTO posts (title, views) VALUES (:title, :views)");
$stmt->bindParam(':title', $title);
$title = $_POST['title'];
$stmt->execute();
```

There is no SQL injection here, and none is reported. But the title goes to the entry `posts.title` as it was sent, and a page that prints it without escaping is reported. A prepared `SELECT` needs nothing special: its text is read at `prepare()`, and the rows are taken from the statement. Values added in a loop over an array with computed keys are not told apart by placeholder.

* **Objects changed by a callee.** What a function stores in an object that it receives as an ordinary parameter is lost to the caller. The receiver of a method and the parameters passed by reference are updated.
* **Functions do not write globals.** `global $x; $x = ...` in a function does not reach the store. Static properties are tracked inside one function and through includes, not between functions.
* **Exceptions carry no taint, with one exception.** The variable of a `catch` is clean. The message of the exception of a failed query is not: a database quotes in its error the part of the query it did not understand, so `$e->getMessage()` holds whatever the request put in the text of the queries of the `try` block. It counts as it was sent: escaping for a quoted literal does not make it safe to print. Only `getMessage()` on the variable of the `catch`, in the function that catches, is given this taint; the exception object, passed on or thrown again, is clean.

  ```php
  <?php
  $q = "SELECT a FROM t WHERE id = '" . $_GET['id'] . "'";
  try {
      $r = $db->query($q);
  } catch (Exception $e) {
      echo 'Caught exception: ' . $e->getMessage();
      exit();
  }
  ```

  ```text
  page.php:4:10: Untrusted data from `$_GET["id"]` reaches `->query()` [php/sql-injection]
      $r = $db->query($q);
        1. page.php:2  user input enters through `$_GET["id"]`
        2. page.php:2  assigned to `$q`
        3. page.php:4  reaches `->query()`
  page.php:6:5: Untrusted data from `$_GET["id"]` reaches `echo` [php/reflected-xss]
      echo 'Caught exception: ' . $e->getMessage();
        1. page.php:4  user input enters through `$_GET["id"]`
        2. page.php:6  quoted in the error message of `->query()` when the query fails
        3. page.php:6  reaches `echo`
  
  2 findings in 1 file
  ```
* **No second-order flows through a file.** Data read from a file is not a source, unless the model names the call that reads it. The session and the database tables whose queries are written in the code are followed ([Includes and globals](#includes-and-globals)).
* **Dynamic includes with no constant part are not followed**, and neither is a path that ends in constant text that matches no file.
* **Views are found by constant names only.** `view('pages.' . $page)` hands nothing to any template ([Laravel and Blade](#laravel-and-blade)).
* **Other dynamic calls are unknown code.** `$obj->$m()`, and `$f($x)` where `$f` may hold several values, give the join of the arguments and do not use summaries or sinks.
* **Summaries do not depend on the caller.** A function has one summary for all of its callers, parametric in its inputs, and one more for each set of [constant arguments](#calls-and-summaries). A method guessed from its name may be the wrong one.
* **Bounds.** Each one makes the analysis lose precision and not stop.

| Bound | Value | Past it |
| --- | --- | --- |
| Origins per fact and label | 8 | Taint of further origins joins the first item. It is reported under that origin. |
| Fields per cell | 64 | Fields fold into each other, and at last into the whole value. |
| Moves between fields in a summary | 256 | From then on the summary of that function speaks of whole values. |
| Visits per block in the solver | 1000 | The function is counted in `Stats.NotSolved`. The states so far are used. |
| Runs per function | 48 | The last results are kept, and the function is counted in `Stats.NotSettled`. |
| Sinks per input in a summary | 16 | The first 16 by file, line and column are kept. Callers do not see the others. |
| Candidates per method name | 3 | The call is unknown code. |
| Include targets | 16 | The include is not followed. |
| Pieces of an include path | 64 | The rest of the path counts as unknown. |
| Steps in a provenance chain | 40 | The chain stops growing. |
| Steps in a summary trace | 24 | The middle is dropped. |
| Taint kinds in a model | 16 | The model is rejected. |
| Negations followed in a condition | 4 | The condition is not understood as a check. |
| Template files per view call | 16 | The first 16 found are used. |

## Laravel and Blade

The rule file format of version 1 has no key for four things a Laravel application needs. They are model entries written in Go, in `internal/taint/model.go` (the types) and `internal/adapters/rules/laravel.go` (the Laravel values), next to the loader. The engine treats them like the entries that come from rule files, and knows nothing about Laravel.

| Entry | What it says | Laravel values |
| --- | --- | --- |
| `Template` | A call renders a template file. The keys of its data array become variables of the template. | `view()`, `View::make()`, and `__blade_include()`, which the Blade translation writes for `@include` and `@extends`. |
| `EntryPoint` | The framework calls the methods of the subclasses of a class, and fills their parameters from the request. | `Illuminate\Routing\Controller` and `App\Http\Controllers\Controller`. |
| `ObjectSource` | The properties and elements of an object of this class hold request data. | `Illuminate\Http\Request` and `Illuminate\Foundation\Http\FormRequest`. |
| `NoReturn` | A function that never returns, because it throws or ends the request. | `abort` and `dd`. |

`NoReturn` is a list of function names. A block that calls one does not pass its state to its successors, so after `if (!is_numeric($c)) { abort(422); }` only the edge where the check passed reaches the code that follows. The solver asks for this through the optional `Stopper` interface. Exception handlers of the block still get the state. A function of the program with the same name is an ordinary call.

The classes of the framework live in `vendor`, which a scan does not read. The model therefore names the classes an application extends, and the analysis cannot see that `FormRequest` is a kind of request.

### Views

A `Template` has the argument with the template name (`NameArg`), the argument with the data (`DataArg`, or none), the name of a method that adds data (`With`, `with` for Laravel), whether the template also sees the variables in scope at the call (`Scope`), the directories to look in and the extensions to try. Laravel looks in `resources/views`, for `.blade.php` and then `.php`. Dots in the name are directories: `profile.show` is `profile/show.blade.php`.

When `render` in `transfer.go` handles such a call:

1. The name must be a string literal. A name that contains `::` or `..` is not resolved. `templateFiles` looks for `resources/views/profile/show.blade.php` and `resources/views/profile/show.php`, and failing both, for any scanned file whose path ends in that name. The configured directory wins over a match anywhere else. At most 16 files are used.
2. `variablesOf` turns the data into the variables of the template. A key written in the code (`['bio' => $x]`) becomes `$bio`, with the taint of that element. Taint that is not tied to a key goes into the wildcard entry, so any variable of the template may hold it. That is the case for `view('x', $request->all())`, for data that is a call result such as `array_merge(...)`, and for an array built with a computed key.
3. `handData` adds those variables to what the template starts from. The template file is one unit of top-level code. It runs once for all the calls that render it, from the join of all the data they hand over. When that join grows, the template is analyzed again, as for an `include` ([Includes and globals](#includes-and-globals)). Only real taint is handed over, as for an include. A template that nobody renders is analyzed too, with no variables.
4. The call returns a clean value, and remembers which template files the value stands for.

`->with('key', $value)` and `->with([...])` add data to the templates of the call they are chained to, in the same expression. `compact('a', 'b')` is lowered to an array literal, so it behaves like one.

```php
return view('profile.list', ['count' => count($rows)])->with('term', $term);
```

The hand-over adds no step to a trace. A finding in a template shows where the data entered, in the controller, and then the `echo` in the template file.

### Controller actions

A public instance method of a class that extends a controller is an entry point. The class need not be in the program: `class ProfileController extends Controller` in the namespace `App\Http\Controllers` resolves to `App\Http\Controllers\Controller`, which the model names. A controller that extends a base class that the program does not declare and the model does not name is not an entry point. Constructors and the other methods whose name starts with `__` are not. The declared visibility is read from the method, so `private function g($x)` is a helper.

Which parameters count as request data:

| Parameter | Request data |
| --- | --- |
| No type, `string`, `array`, `mixed`, `iterable`, `?string`, or a union with one of those (`string\|int`) | Yes. One part that can hold text is enough. |
| `int`, `float`, `bool`, also nullable, or a union of those (`int\|float`) | No. They cannot carry text. |
| `object`, a class (`Request`, `User`, `?User`, `User\|null`, a form request) | No. A class-typed parameter is injected, or is a model bound from the route. |

The first row is a route parameter, which the framework takes from the URL. The parameter gets a source of every kind of the model, with the step `request data enters through the parameter`, placed at the declaration. Only public instance methods count. A private, protected or static helper is not an action. A closure given to `Route::get()` is not a method, so its parameters are not.

### Request objects

An object whose class is `Illuminate\Http\Request`, a form request, or a subclass of either that the program declares, holds request data in its properties and elements: `$request->name`, `$request['body']`, `$request->query`, `$request->headers`. The class of the variable must be known: a parameter with that class, or a variable that is only assigned `new C`. `$this` inside the class itself is not a source, as `$this->name` is the object's own state.

The methods of the request that return input are sources in `rules/laravel/laravel.yaml`: `input`, `get`, `query`, `post`, `all`, `only`, `except`, `string`, `str`, `json`, `cookie`, `header`, `route`, `segment`, `path`, `fullUrl`, `getContent`, `validated`, `validate` and `safe`. Validation checks the shape of data, not what it may carry, so `validated()` is a source. Some of the same names through the `Request` and `Input` facades, and the helpers `request()` and `old()`, are sources. `$request->user()`, `->ip()`, `->session()` and `->file()` are not.

Facades are matched by the name the call resolves to, as `use` and the namespace say. `DB::select()` and `Illuminate\Support\Facades\DB::select()` match the same entry, and so does `Database::select()` after `use Illuminate\Support\Facades\DB as Database`. The facade classes are not looked up, so a facade reached another way is not known: `app('request')->query('x')` and `$this->request->query('x')`, with a property typed through constructor promotion, are missed. `->input()` is found on any receiver, because its entry has `unknown-receiver: match`.

### Blade

A file whose name ends in `.blade.php` is translated to the PHP it stands for before it is parsed (`bladeToPHP` in `internal/adapters/phpfrontend/blade.go`). The translation keeps lines: every construct of the template is replaced by text with the same number of line breaks, so a line of the translation is the line of the template. Other `.php` files under `resources/views` are plain PHP templates.

| Template | Becomes |
| --- | --- |
| `{{ expr }}` | `<?php echo e(expr); ?>`. `e()` is a sanitizer for `html`. |
| `{!! expr !!}` | `<?php echo expr; ?>`. |
| `{{-- comment --}}` | Nothing. |
| `@if`, `@elseif`, `@else`, `@endif` | `if`, `elseif`, `else`, `endif` in the alternative syntax. `@unless`, `@isset` and `@empty(expr)` are `if (!(...))`, `if (isset(...))` and `if (empty(...))`. |
| `@foreach`, `@for`, `@while`, `@forelse` with `@empty` | The matching loop. A `forelse` gets an extra `if` for the empty case. |
| `@switch`, `@case`, `@default`, `@break`, `@continue` | `switch` with its labels. |
| `@auth`, `@guest`, `@can`, `@env`, `@error`, `@session` and the like | `if ($__cond)`. The condition is unknown, and its arguments are dropped. |
| `@include`, `@includeIf`, `@includeFirst`, `@extends` | `echo __blade_include(args)->render()`. |
| `@includeWhen`, `@includeUnless` | `if (cond) echo __blade_include(rest)->render()`. |
| `@each('v', $items, 'item')` | `echo view('v', ['item' => $items])->render()`. |
| `@component(args)` | `echo view(args)->render()`. |
| `@php(code)` and `@php ... @endphp` | `<?php code; ?>`. |
| `@json(x)`, `@js(x)` | `echo json_encode(x)`. It is safe in a script of the page and nowhere else. |
| `@lang`, `@choice`, `@section('k', v)`, `@yield('k', v)` | `echo e(...)`. |
| `@inject('name', 'Class')` | `<?php $name = app('Class'); ?>`. |
| `@unset(x)`, `@dd(x)`, `@dump(x)` | `unset(x)` and `dump(x)`. |
| `@section`, `@yield('k')`, `@push`, `@slot`, `@class`, `@checked`, `@csrf`, `@props` and the other directives that print static text or mark a block | Nothing. Their arguments are dropped, and the content between a pair of them is translated where it stands. |
| `<?php ... ?>` and `<?= ... ?>` in the template | Kept as they are. |
| `@verbatim ... @endverbatim`, `@{{ x }}`, `@@name` | Text. |
| Anything else that starts with `@`, a directive the table does not list, `<x-alert />`, `{{ }}` with no content or no closer | Text. |

A word before the `@` (an e-mail address) stops it from being a directive. The translation of `{{ }}` and `{!! !!}` looks for the closer outside PHP strings, as Blade does.

`@include` and `@extends` are written as calls to `__blade_include`, which is a `Template` with `Scope`. A template rendered this way sees the variables of the one that renders it, as in Blade, and also the data in the second argument. So a layout sees the variables of the view that extends it, and a partial included without data sees the variables of its parent.

```blade
{{-- a comment --}}
<h1>{{ $title }}</h1>
<div>{!! $body !!}</div>
@if ($user)
  <p>@{{ literal }} {{ $user->name }}</p>
@else
  <p>guest</p>
@endif
@foreach ($items as $item)
  @include('partials.row', ['row' => $item])
@endforeach
@php($n = 1)
@auth <b>in</b> @endauth
@json($data)
@unknown('x')
```

```console
$ sink-php dump ir t.blade.php
# 0 func {main}():
b0:
  t0 = call e($title)
  echo(t0)
  echo($body)
  branch $user -> b1, b2
b1:
  t1 = call e($user->name)
  echo(t1)
  jump b2
b2:
  t2 = iter valid($items)
  branch t2 -> b3, b4
b3:
  $item = iter value($items)
  t3 = array("row" => $item)
  t4 = call __blade_include("partials.row", t3)
  t5 = call t4->render()
  echo(t5)
  jump b2
b4:
  $n = 1
  jump b5
b5:
  t6 = call json_encode($data)
  echo(t6)
  return
```

The lines of a finding are the lines of the template. The columns are not: they are columns of the translated text, which is longer than the template line. `{{ $x }} {!! $x !!}` is reported at column 30, and the snippet is the original line.

### A worked example

`testdata/cases/laravel_app` is a small application. This is its controller, with the comments and the imports left out:

```php
class ProfileController extends Controller
{
    public function show(Request $request)
    {
        return view('profile.show', [
            'bio' => $request->input('bio'),
            'name' => $request->input('name'),
            'visits' => 3,
        ]);
    }

    public function search(Request $request, string $term)
    {
        $rows = DB::select("SELECT * FROM users WHERE name LIKE '%$term%'");
        $sorted = User::where('active', 1)->orderByRaw($request->query('sort'))->get();
        $exact = User::where('name', $request->input('name'))->first();
        $bound = DB::select('SELECT * FROM users WHERE name = ?', [$term]);

        return view('profile.list', ['count' => count($rows)])->with('term', $term);
    }

    public function destroy(int $id)
    {
        DB::statement("DELETE FROM users WHERE id = $id");

        return redirect('/profiles');
    }

    public function rename(Request $request)
    {
        DB::update("UPDATE users SET name = '{$request->name}' WHERE id = 1");
    }
}
```

`profile/show.blade.php` prints `{!! $bio !!}` and includes `profile.badge` with `['label' => $name]` and `profile.footer` with no data. `profile/list.blade.php` prints `{!! $term !!}`.

```console
$ cd testdata/cases/laravel_app
$ sink-php scan .
app/Http/Controllers/ProfileController.php:26:17: Untrusted data from `$term` reaches `Illuminate\Support\Facades\DB::select()` [php/sql-injection]
    $rows = DB::select("SELECT * FROM users WHERE name LIKE '%$term%'"); // expect: php/sql-injection
      1. app/Http/Controllers/ProfileController.php:24  request data enters through the parameter `$term`
      2. app/Http/Controllers/ProfileController.php:26  reaches `Illuminate\Support\Facades\DB::select()`
app/Http/Controllers/ProfileController.php:27:19: Untrusted data from `->query()` reaches `->orderByRaw()` [php/sql-injection]
    $sorted = User::where('active', 1)->orderByRaw($request->query('sort'))->get(); // expect: php/sql-injection
      1. app/Http/Controllers/ProfileController.php:27  user input is returned by `->query()`
      2. app/Http/Controllers/ProfileController.php:27  reaches `->orderByRaw()`
app/Http/Controllers/ProfileController.php:45:9: Untrusted data from `$request->name` reaches `Illuminate\Support\Facades\DB::update()` [php/sql-injection]
    DB::update("UPDATE users SET name = '{$request->name}' WHERE id = 1"); // expect: php/sql-injection
      1. app/Http/Controllers/ProfileController.php:45  user input enters through `$request->name`
      2. app/Http/Controllers/ProfileController.php:45  reaches `Illuminate\Support\Facades\DB::update()`
resources/views/profile/badge.blade.php:2:48: Untrusted data from `->input()` reaches `echo` [php/reflected-xss]
    <span class="{{ $style }}">{!! $label !!}</span> {{-- expect: php/reflected-xss --}}
      1. app/Http/Controllers/ProfileController.php:18  user input is returned by `->input()`
      2. resources/views/profile/badge.blade.php:2  reaches `echo`
resources/views/profile/footer.blade.php:2:15: Untrusted data from `->input()` reaches `echo` [php/reflected-xss]
    <footer>{!! $bio !!}</footer> {{-- expect: php/reflected-xss --}}
      1. app/Http/Controllers/ProfileController.php:17  user input is returned by `->input()`
      2. resources/views/profile/footer.blade.php:2  reaches `echo`
resources/views/profile/list.blade.php:2:49: Untrusted data from `$term` reaches `echo` [php/reflected-xss]
    <p>{{ $count }} results for {!! $term !!}</p> {{-- expect: php/reflected-xss --}}
      1. app/Http/Controllers/ProfileController.php:24  request data enters through the parameter `$term`
      2. resources/views/profile/list.blade.php:2  reaches `echo`
resources/views/profile/show.blade.php:6:28: Untrusted data from `->input()` reaches `echo` [php/reflected-xss]
    <div class="bio">{!! $bio !!}</div> {{-- expect: php/reflected-xss --}}
      1. app/Http/Controllers/ProfileController.php:17  user input is returned by `->input()`
      2. resources/views/profile/show.blade.php:6  reaches `echo`

7 findings in 6 files
```

What the output shows:

* `search` has request data in `$term`, a string parameter of a controller. `destroy` has `$id`, an `int`, and gets no finding.
* `where('name', $request->input('name'))` and the bound `DB::select('...', [$term])` are clean: a value bound to a query is not SQL text.
* `$request->name` is a source because `$request` is a `Request`.
* `show` hands `bio`, `name` and `visits` to `profile.show`. In the view `{!! $bio !!}` is reported and `{{ $name }}` is not, because `e()` removes `html`. `{!! $visits !!}` is a constant.
* `profile.badge` is included with `['label' => $name]`. `{!! $label !!}` is reported, and `{!! $style !!}` is not: `$style` is the constant `'gold'`.
* `profile.footer` is included without data, and still prints `$bio`. A template included from another sees its variables.
* `list.blade.php` gets `term` from `->with('term', $term)`, and `$count` from the array. `{!! $term !!}` is reported.
* The layout, `layouts/app.blade.php`, has no finding.
* The view findings have no step for the hand-over: step 1 is where the data entered, in the controller.

### Limits

* **Components are text.** `<x-alert :msg="$x" />`, class-based components and `@livewire` are not followed. `@component` and `@slot` are: the component is rendered as a view and slot content is translated in place, but `$slot` is not a variable.
* **View composers and shared data are not followed.** `View::composer()` and `View::share()` give the template nothing.
* **`with()` needs the chain.** `$v = view('x'); $v->with('k', $t);` does not reach the template. Only a `with` on the value of a view call in the same expression does.
* **Names must be constants.** `view('pages.' . $page, ...)` and `@includeFirst(['a', 'b'])` hand nothing to any template.
* **Route closures are not controllers.** The parameters of `Route::get('/u/{name}', function ($name) {...})` are clean. Only `Request` parameters give request data there.
* **Binding is read from types only.** A parameter with a class type is clean, as route model binding makes it a model. An untyped parameter is request data, also when the route binds it.
* **Facades and the container are matched by name.** See [Request objects](#request-objects).
* **Conditions of directives are unknown.** `@auth`, `@can` and `@env` open an `if` on an unknown value, so both branches are analyzed. Their arguments are not read.
* **Custom directives are text.** A directive registered with `Blade::directive()` is not known to the translation.
* **No quoting context.** `{{ }}` escapes for HTML text. A value in an attribute that holds a URL or a script is still dangerous, and is considered safe.
* **Section content is analyzed where it is written.** `@yield` prints nothing, so the content of a section is not followed from the layout into the child. It is analyzed in the child view as it stands.
* **Columns of a Blade finding** are in the translated text, see above.

## From findings to reports

The taint analysis returns findings with a location, a message and a trace. The scan then reads the source lines of the files that have findings, drops the ones the source silences, gives each a fingerprint, lists together the ones that are the same flaw, drops the ones a baseline already has, and writes the rest as text or SARIF. The code is `finish` and `silenced` in `internal/app/scan.go`, the SARIF writer is `internal/adapters/report/sarif.go`, and the exit codes are in `cmd/sink-php/cli.go`.

### Suppression comments

The marker `sink-php:ignore` silences a finding when it appears on the line where the finding starts, which is the line of the sink, or on the line above it.

```php
<?php
$id = $_GET['id'];
mysqli_query($db, "SELECT $id");
// sink-php:ignore php/sql-injection -- id is checked upstream
mysqli_query($db, "SELECT $id");
echo $id; // sink-php:ignore php/sql-injection
$n = 1;
mysqli_query($db, "SELECT $id"); // sink-php:ignore the id is checked upstream
$n = 2; // sink-php:ignore
mysqli_query($db, "SELECT $id");
```

```console
$ sink-php scan --stats a.php
a.php:3:1: Untrusted data from `$_GET["id"]` reaches `mysqli_query()` [php/sql-injection]
    mysqli_query($db, "SELECT $id");
      1. a.php:2  user input enters through `$_GET["id"]`
      2. a.php:3  reaches `mysqli_query()`
a.php:6:1: Untrusted data from `$_GET["id"]` reaches `echo` [php/reflected-xss]
    echo $id; // sink-php:ignore php/sql-injection
      1. a.php:2  user input enters through `$_GET["id"]`
      2. a.php:6  reaches `echo`
a.php:10:1: Untrusted data from `$_GET["id"]` reaches `mysqli_query()` [php/sql-injection]
    mysqli_query($db, "SELECT $id");
      1. a.php:2  user input enters through `$_GET["id"]`
      2. a.php:10  reaches `mysqli_query()`

3 findings in 1 file
...
findings suppressed:      2
```

Line 5 is silenced by the comment alone on the line above. Line 6 is reported: its marker names another rule. Line 8 is silenced: `the id is checked upstream` has no rule id, so it is a reason and the marker covers every rule. Line 10 is reported: the marker at the end of line 9 belongs to line 9.

The rules of the marker:

* The words after the marker that contain a `/` are rule ids, separated by spaces, commas or tabs. Any other word is part of the reason. With no ids, the marker silences every rule on its line. With ids, it silences those rules only, compared exactly. `// sink-php:ignore the id is checked upstream` has no id, and silences every rule.
* The list ends at `--`, at `*/` or at `?>`. Text after `--` is a reason and is not read either.
* The tool looks for the text, not for a comment. A marker in a string literal also counts.
* Only the first marker on a line is read.
* The marker on the line above counts only when that line holds nothing but the comment. The comment may open with `//`, `#`, `/*`, `*`, `<!--`, `{{--`, or the same after `<?php`, and nothing but its end may follow the marker. A marker at the end of a statement covers that statement only.
* For a statement on several lines, the marker goes on the first line, where the call starts. A marker on a later line, or on the line of the source, does not count.
* A silenced finding is not reported and is counted in `findings suppressed` of `--stats`.
* `--no-suppressions` ignores the markers: the findings they silence are reported. It is for scans of somebody else's change, where a marker may have been added to hide a flaw.

### Fingerprints

Every finding gets a fingerprint, so that a later scan can recognize it after the code around it moved. It is the SHA-256 of these parts, joined with a NUL byte, cut to its first 12 bytes and written in hexadecimal (24 characters):

1. The rule id.
2. The path of the file with the sink.
3. The line of the sink, with all white space removed.
4. The path of the file of the first trace step, which is where the data entered.
5. The line of that step, with all white space removed.

There are no line numbers in it. Adding lines above a finding, or reformatting the code, does not change it. Changing the text of the sink line or of the source line does, and so does renaming a file. The steps between the source and the sink are not in it, so a change in the middle of a flow keeps the fingerprint. White space is removed everywhere, including inside strings, so `"a b"` and `"ab"` are the same text.

Several findings can have the same text: two identical queries in a file give the same hash. They are numbered in report order, which is the order in the file, and the second gets the suffix `-2`, the third `-3`. The numbering is made before suppression and the baseline are applied, so silencing one of several identical findings does not rename the others. Findings that a marker silences and findings that the baseline has are counted as well, before they are dropped.

```php
<?php
$id = $_GET['id'];
mysqli_query($db, "SELECT $id");
mysqli_query($db, "SELECT $id");
echo $id;
```

```console
$ sink-php scan --format sarif -o base.sarif .
$ grep -h -A1 partialFingerprints base.sarif
          "partialFingerprints": {
            "sinkPhpFlow/v1": "fe98303c023eafdf123ed776"
--
          "partialFingerprints": {
            "sinkPhpFlow/v1": "fe98303c023eafdf123ed776-2"
--
          "partialFingerprints": {
            "sinkPhpFlow/v1": "fa6cb8697f08e963de60163a"
```

### One flaw, one finding

A database class that runs a query, and prepares it again after an error, has two sinks for one text. The flaw is where the text was built, once. `group` in `internal/app/group.go` keeps the first of the findings that have the same rule, the same source and the same call that takes the data into the file of the sink, and lists where the others end:

```text
      also used at src/Database/Database.php:385
```

The call that counts is the last one that enters the file of the sink from another file. An application that hands the whole request to `$app->run($_REQUEST)` gets one finding for each file it goes wrong in and each way into it, not a single one. Findings whose data enters in the file of the sink are never joined: in a script, each `echo` is a place to fix. This makes a report shorter, not more precise: the places are the same ones.

Suppression comments are applied before, to each place. The baseline is applied after, to the flaw.

### Baselines

`--baseline report.sarif` reads the fingerprints of an earlier SARIF report, from `partialFingerprints` under the key `sinkPhpFlow/v1`. A finding whose fingerprint is in the set is not reported. It is counted in `findings in baseline` of `--stats`. The exit code depends on the findings that are left. The suffix `v1` in the key is the version of the computation above: a report with another key gives an empty set.

The same file after a reformat and a new comment, with one new finding added at the end:

```php
<?php

// a new comment
$id   =   $_GET['id'];

mysqli_query( $db,"SELECT $id" );
mysqli_query($db, "SELECT $id");
echo $id;
system($_GET["c"]);
```

```console
$ sink-php scan --baseline ../base.sarif --stats .
b.php:9:1: Untrusted data from `$_GET["c"]` reaches `system()` [php/command-injection]
    system($_GET["c"]);
      1. b.php:9  user input enters through `$_GET["c"]`
      2. b.php:9  reaches `system()`

1 finding in 1 file
...
findings in baseline:     3
```

The baseline hides what is known. It does not change the analysis: a flow that the baseline has and that no longer exists simply does not appear, and a flow that changed its source or sink line is new.

### Causes

On a large project the report is long, and a few values that many pages read are behind most of it: a setting, the connection to the database, the function that reads the request. Whether the data that goes through one of them is harmful is one question, not two hundred. `--format causes` shows the findings that way. The code is `internal/app/cause.go`.

```console
$ sink-php scan --format causes cacti
201 findings go through cacti/install/step_json.php:60  assigned to `$initialData`
      from cacti/lib/html_utility.php:545  user input enters through `$_REQUEST["data"]` (201)
      to php/reflected-xss (111), php/command-injection (50), php/path-traversal (38), php/file-inclusion (2)
      first at cacti/aggregate_graphs.php:730
```

* The step that the most traces go through comes first, then the one that the most of the others do, and so on. A finding is counted in one cause only.
* Of the steps that as many traces share, the one nearest to the sink is named.
* The first 20 are listed. The findings behind the others, and the ones that share no step, are counted at the end.
* It is a view of the same scan. The exit status, `--baseline`, `--fail-on` and the comments that silence a finding work as with the other formats.

### Candidates

A project often has functions of its own that are meant to make data harmless: `clean_input()`, `xss_clean()`, `h()`. The analysis does not know what such a function removes, so the data that comes out of it is reported as it went in. Whether the function does its job is a question that reading the report cannot answer and that running the function can. `--format candidates` writes what a tool needs to ask it: every function declared in the scanned code that the data of some finding came out of, where it is declared, and those findings.

```console
$ sink-php scan --format candidates app
{
  "version": 1,
  "findings": 2,
  "candidates": [
    {
      "function": "clean_input",
      "declared": { "path": "app/lib.php", "startLine": 2, "endLine": 6 },
      "findings": [
        { "ruleId": "php/reflected-xss", "path": "app/page.php", "line": 5, "column": 33, "snippet": "<input value='<?php echo $name; ?>'>", "fingerprint": "a1c194ad399cc3f32940f28c", "params": [0] }
      ]
    }
  ]
}
```

`findings` at the top is the number of findings of the whole scan. A method is named with its class, as in `App\Html::escape`. A finding is listed under each function its data went through, once, and the functions that the most findings go through come first. `params` are the parameters the data went in by, counted from 0, and `-1` stands for the object a method was called on: a test of the function has to put its input there. `clean($_GET['id'], $fallback)` and `clean($fallback, $_GET['id'])` are different questions.

A function is listed for what it returns of its arguments. What it returns on its own account, such as a cookie that it reads itself, did not go through it, and no input of a test would tell anything about that. Closures are left out, since there is no name to call them by, and so are the functions of PHP itself and the calls that the analysis could not resolve to a declaration. A call that may reach several declarations lists each of them.

The engine notes the function on the step of the trace where its result comes out (`through` in `internal/taint/fact.go`, set in `apply` of `internal/taint/flow.go` for each move of the summary into the result), and only when this format is asked for: the findings and their traces are the same either way, which a scan of four projects with and without it confirms. The grouping is in `internal/app/candidates.go`.

### SARIF

`--format sarif` writes SARIF 2.1.0. The run lists every rule of the model, with its CWE tag, precision and security severity. Each result has the rule id and level, the message, the location of the sink, and:

* **`codeFlows`.** One code flow with one thread flow. Its locations are the steps of the trace, in order, each with the step text as its message. The first is the source and the last is the sink. PHP requests do not share the data the analysis follows, so there is one thread. A tool that shows code flows, such as GitHub Code Scanning, draws the path of the data.
* **`relatedLocations`.** The other places that use the same data ([One flaw, one finding](#one-flaw-one-finding)).
* **`partialFingerprints`.** The fingerprint under `sinkPhpFlow/v1`. Code Scanning uses it to recognize a result across commits.

The run has one `invocation`, with `executionSuccessful` set and, in `toolExecutionNotifications`, what the scan left out. A report without results is then not read as "nothing found" when part of the input was never analyzed.

| Notification | Level | Meaning |
| --- | --- | --- |
| `path-skipped` | `warning` | A file that was meant to be analyzed and was not, or only in part: too large, unreadable, a symbolic link, over the time budget. The message is the path and the reason. |
| `path-excluded` | `note` | A directory left out on purpose, such as `vendor`. |
| `analysis-cut-short` | `warning` | The number of functions whose analysis reached a bound. Their findings may be incomplete. |
| `notifications-truncated` | `warning` | More than 1000 paths were skipped; the rest are counted, not listed. |

Positions count Unicode code points (`columnKind` is `unicodeCodePoints`). Paths are relative URIs. A result without a source line, for a file that cannot be read again, has no fingerprint.

```console
$ sink-php scan --format sarif x.php | grep -A2 partialFingerprints
    "partialFingerprints": {
      "sinkPhpFlow/v1": "165f63e86d9a1652f384be60"
    }
```

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The scan finished and no finding reaches the `--fail-on` threshold, after suppression and the baseline. |
| 1 | The scan finished and a finding reaches the threshold. |
| 2 | Wrong usage, or the scan could not be completed: an unknown `--format` or `--fail-on`, `--workers` below 1, a rule directory that does not load, a baseline that is missing or is not SARIF, a path that does not exist. With `--strict`, also a scan that is incomplete: a file was skipped or analyzed only in part, or the analysis of a function was cut short. The report is written all the same. |

`--fail-on any|low|medium|high|critical|none` sets the threshold. The default is `any`: every finding fails the scan. The other values compare the `security-severity` of the rule of a finding with a band: `low` from 0.1, `medium` from 4.0, `high` from 7.0, `critical` from 9.0. A rule without a score counts only for `any`. `none` never fails. Every finding is reported whatever the threshold; only the exit code changes. `php/reflected-xss` has severity 6.1 and `php/sql-injection` 8.8:

```console
$ sink-php scan --fail-on high xss.php > /dev/null; echo $?
0
$ sink-php scan --fail-on any xss.php > /dev/null; echo $?
1
```

A file that cannot be read or parsed does not make the scan fail. It is listed under `skipped` in `--stats`, and the others are analyzed.

### What a scan reads

A scan takes the files whose name ends in `.php`, `.phtml`, `.inc`, `.php3`, `.php4`, `.php5` or `.php7`, in any case, and the files that end in `.blade.php`. A path given as a file is read whatever its name.

Some paths are left out, and a scan that left something out must not look like a scan that found nothing:

* A symbolic link is not followed, so a link cannot pull in files from outside the root. It is listed as skipped.
* A file that is not a regular file is listed as skipped.
* The directories `vendor` and `node_modules` are not entered. They are listed as skipped, because third-party code is code that nobody looked at. `.git` is left out without a mention.
* A file that cannot be read or parsed, or whose code is nested deeper than 500 levels, is listed with the reason.

Without `--stats`, standard error gets one line when any of these happened, `sink-php: N paths were skipped or analyzed only in part; run with --stats to list them`. The directories left out on purpose are not counted in it. With `--stats`, the list is part of the statistics.

```console
$ sink-php scan --stats ext
...
skipped:                  2
  ext/l.php: symbolic link, not followed
  ext/vendor: directory left out of the scan
```

The time budget of a file is 10 seconds, and it covers parsing and lowering. A file that takes longer is skipped with its reason. A cancellation (an interrupt) stops lowering and stops the taint analysis between two functions.

With `-o`, the report is written to that path. If the path is a symbolic link, the scan fails with `<path> is a symbolic link: the report is not written through it`. The output path is often inside the tree under scan, where somebody else may have left a link that points to a file the tool should not overwrite.
