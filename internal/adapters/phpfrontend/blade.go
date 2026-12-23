/*
 * @file blade.go
 * @brief Translation of Laravel Blade templates to the plain PHP templates they stand for, line by line, so that the
 * PHP frontend can analyze .blade.php files: echoes, control flow, includes and the other built-in directives.
 * @author Santiago Caicedo
 */

package phpfrontend

import (
	"bytes"
	"math"
	"strings"
)

// argMode says whether a Blade directive takes a parenthesised argument list.
type argMode uint8

const (
	argsNone     argMode = iota // the directive never takes arguments
	argsOptional                // the arguments may be omitted
	argsRequired                // without arguments the directive is literal text
)

// bladeDirectives lists the directives the translator knows. Any other @word is literal text.
var bladeDirectives = map[string]argMode{
	"if": argsRequired, "elseif": argsRequired, "else": argsNone, "endif": argsNone,
	"unless": argsRequired, "endunless": argsNone,
	"isset": argsRequired, "endisset": argsNone,
	"empty": argsOptional, "endempty": argsNone,

	"auth": argsOptional, "elseauth": argsOptional, "endauth": argsNone,
	"guest": argsOptional, "elseguest": argsOptional, "endguest": argsNone,
	"production": argsNone, "endproduction": argsNone,
	"env": argsRequired, "endenv": argsNone,
	"can": argsRequired, "elsecan": argsRequired, "endcan": argsNone,
	"cannot": argsRequired, "elsecannot": argsRequired, "endcannot": argsNone,
	"canany": argsRequired, "elsecanany": argsRequired, "endcanany": argsNone,
	"error": argsRequired, "enderror": argsNone,
	"once": argsOptional, "endonce": argsNone,
	"session": argsRequired, "endsession": argsNone,
	"hasSection": argsRequired, "sectionMissing": argsRequired,

	"foreach": argsRequired, "endforeach": argsNone,
	"forelse": argsRequired, "endforelse": argsNone,
	"for": argsRequired, "endfor": argsNone,
	"while": argsRequired, "endwhile": argsNone,
	"switch": argsRequired, "case": argsRequired, "default": argsNone, "endswitch": argsNone,
	"break": argsOptional, "continue": argsOptional,

	"include": argsRequired, "includeIf": argsRequired, "includeWhen": argsRequired,
	"includeUnless": argsRequired, "includeFirst": argsRequired, "each": argsRequired,
	"extends": argsRequired, "component": argsRequired, "endcomponent": argsNone,

	"section": argsRequired, "endsection": argsNone, "show": argsNone, "stop": argsNone,
	"overwrite": argsNone, "append": argsNone, "yield": argsRequired,
	"push": argsRequired, "endpush": argsNone, "prepend": argsRequired, "endprepend": argsNone,
	"pushOnce": argsRequired, "endPushOnce": argsNone, "prependOnce": argsRequired, "endPrependOnce": argsNone,
	"stack": argsRequired, "slot": argsRequired, "endslot": argsNone, "parent": argsNone,
	"csrf": argsNone, "method": argsRequired, "props": argsRequired, "aware": argsRequired,
	"fragment": argsRequired, "endfragment": argsNone, "inject": argsRequired,

	"json": argsRequired, "js": argsRequired,
	"class": argsRequired, "style": argsRequired, "checked": argsRequired, "selected": argsRequired,
	"disabled": argsRequired, "readonly": argsRequired, "required": argsRequired,
	"lang": argsRequired, "choice": argsRequired, "dd": argsRequired, "dump": argsRequired,
	"unset": argsRequired, "php": argsOptional, "verbatim": argsNone,
}

// Block kinds kept on the translator's stack of open blocks; only forelse needs to be told apart.
const (
	blockOther        = 'o' // any block other than forelse
	blockForelse      = 'f' // a forelse whose @empty has not been seen
	blockForelseEmpty = 'F' // a forelse after its @empty
)

// includeCall is the function the translator writes for a template that is
// rendered from inside another one and sees its variables: @include and its
// variants, and @extends. The Laravel model knows the name. Real Blade
// compiles these to $__env->make(..., get_defined_vars()).
const includeCall = "__blade_include"

// opaqueCond stands for conditions whose value does not matter to the analysis (@auth, @can, @env...).
const opaqueCond = "<?php if ($__cond): ?>"

// bladeTranslator holds the state of one translation. The memo tables make every scan amortized linear: a
// bracket, string or echo scan never walks again over text that an earlier scan resolved.
type bladeTranslator struct {
	src    []byte
	out    []byte
	head   bool   // inside "switch (x):" before its first case: the PHP tag is still open
	blocks []byte // open control-flow blocks, innermost last

	parenMemo []int32        // for '(' at i: 0 unknown, -1 never closes, else index of its ')'
	strMemo   []int32        // for a quote at i: 0 unknown, -1 unterminated, else index after the closing quote
	echoFail  [2][]bool      // positions already walked, outside strings, by a search for an echo closer
	plainFail map[string]int // needle -> position from which bytes.Index is known to fail
	memoOK    bool           // the source is small enough for int32 memo entries
	closers   [2]string      // echo closers, indexed like echoFail
}

// bladeToPHP rewrites a Blade template as the PHP template it stands for. Every line of the input stays on the
// same line of the output; escaped echoes become calls to e(), raw echoes plain echo statements, and directives
// PHP control flow in alternative syntax. Directives it does not know are left as literal text.
func bladeToPHP(src []byte) []byte {
	t := bladeTranslator{
		src:       src,
		out:       make([]byte, 0, len(src)+len(src)/4+16),
		plainFail: make(map[string]int),
		memoOK:    len(src) < math.MaxInt32,
		closers:   [2]string{"}}", "!!}"},
	}
	t.run()
	return t.out
}

// run is the main loop: it copies text and hands each construct to the routine that translates it.
func (t *bladeTranslator) run() {
	src := t.src
	for i := 0; i < len(src); {
		c := src[i]
		if t.head && isBladeSpace(c) {
			// Between "switch (x):" and the first case nothing may be output: drop the
			// whitespace but keep its line breaks, which are whitespace inside PHP code.
			if c == '\n' {
				t.out = append(t.out, '\n')
			}
			i++
			continue
		}
		next, ok := -1, false
		switch c {
		case '{':
			next, ok = t.brace(i)
		case '@':
			next, ok = t.at(i)
		case '<':
			next, ok = t.rawPHP(i)
		}
		if ok {
			i = next
			continue
		}
		t.text(src[i : i+1])
		i++
	}
	t.closeHead()
}

// closeHead closes the PHP tag left open by @switch when something other than a case follows it.
func (t *bladeTranslator) closeHead() {
	if t.head {
		t.out = append(t.out, " ?>"...)
		t.head = false
	}
}

// text copies literal template text to the output.
func (t *bladeTranslator) text(b []byte) {
	t.closeHead()
	t.out = append(t.out, b...)
}

// replace emits parts in place of span, then pads with the line breaks of span that parts do not carry, so the
// text after the construct stays on its line. With no parts only the line breaks are emitted.
func (t *bladeTranslator) replace(span []byte, parts ...string) {
	need := bytes.Count(span, []byte{'\n'})
	if len(parts) > 0 {
		t.closeHead()
		start := len(t.out)
		for _, p := range parts {
			t.out = append(t.out, p...)
		}
		got := bytes.Count(t.out[start:], []byte{'\n'})
		if got > need {
			// Unreachable with the translations below, which use each input byte at most
			// once; kept so that the line count can never grow.
			for k := start; k < len(t.out); k++ {
				if t.out[k] == '\n' {
					t.out[k] = ' '
				}
			}
			got = 0
		}
		need -= got
	}
	for ; need > 0; need-- {
		t.out = append(t.out, '\n')
	}
}

// brace translates the construct starting with '{' at i: a comment, a raw echo or an escaped echo.
func (t *bladeTranslator) brace(i int) (int, bool) {
	src := t.src
	if bytes.HasPrefix(src[i:], []byte("{{--")) {
		if end := t.indexFrom(i+4, "--}}"); end >= 0 {
			t.replace(src[i : end+4])
			return end + 4, true
		}
	}
	if bytes.HasPrefix(src[i:], []byte("{!!")) {
		end := t.findEchoClose(i+3, 1)
		if end < 0 || isBlank(src[i+3:end]) {
			return 0, false
		}
		t.replace(src[i:end+3], "<?php echo ", string(src[i+3:end]), "; ?>")
		return end + 3, true
	}
	if bytes.HasPrefix(src[i:], []byte("{{")) {
		end := t.findEchoClose(i+2, 0)
		if end < 0 || isBlank(src[i+2:end]) {
			return 0, false
		}
		t.replace(src[i:end+2], "<?php echo e(", string(src[i+2:end]), "); ?>")
		return end + 2, true
	}
	return 0, false
}

// at translates the construct starting with '@' at i: an escaped echo, an escaped directive or a directive.
func (t *bladeTranslator) at(i int) (int, bool) {
	src := t.src
	rest := src[i+1:]
	for kind, open := range [2]string{"{{", "{!!"} {
		if bytes.HasPrefix(rest, []byte(open)) {
			end := t.findEchoClose(i+1+len(open), kind)
			if end < 0 {
				return 0, false
			}
			end += len(t.closers[kind])
			t.text(src[i+1 : end])
			return end, true
		}
	}
	if i > 0 && isBladeWord(src[i-1]) {
		return 0, false // part of a word, such as an e-mail address
	}
	if len(rest) > 0 && rest[0] == '@' {
		end := wordEnd(src, i+2)
		if end == i+2 {
			return 0, false
		}
		t.text(src[i+1 : end]) // @@name is the literal text @name
		return end, true
	}
	nameEnd := wordEnd(src, i+1)
	if nameEnd == i+1 {
		return 0, false
	}
	name := string(src[i+1 : nameEnd])
	mode, known := bladeDirectives[name]
	if !known {
		t.text(src[i:nameEnd])
		return nameEnd, true
	}

	end, has := nameEnd, false
	var args []byte
	if mode != argsNone {
		k := nameEnd
		for k < len(src) && (src[k] == ' ' || src[k] == '\t') {
			k++
		}
		if k < len(src) && src[k] == '(' {
			closeAt := t.matchParen(k)
			if closeAt < 0 {
				t.text(src[i:nameEnd])
				return nameEnd, true
			}
			args, has, end = src[k+1:closeAt], true, closeAt+1
		}
	}
	if mode == argsRequired && !has {
		t.text(src[i:nameEnd])
		return nameEnd, true
	}

	switch name {
	case "php":
		if !has {
			stop := t.indexFrom(nameEnd, "@endphp")
			if stop < 0 {
				t.text(src[i:nameEnd])
				return nameEnd, true
			}
			end = stop + len("@endphp")
			t.replace(src[i:end], "<?php ", string(src[nameEnd:stop]), " ?>")
			return end, true
		}
	case "verbatim":
		stop := t.indexFrom(nameEnd, "@endverbatim")
		if stop < 0 {
			t.text(src[i:nameEnd])
			return nameEnd, true
		}
		t.text(src[nameEnd:stop])
		end = stop + len("@endverbatim")
		t.replace(src[stop:end])
		return end, true
	}
	if !t.directive(name, src[i:end], args, has) {
		t.text(src[i:nameEnd])
		return nameEnd, true
	}
	return end, true
}

// directive emits the translation of a known directive whose source is span. It reports false when the
// directive must stay literal text (an @empty without arguments outside a forelse).
func (t *bladeTranslator) directive(name string, span, args []byte, has bool) bool {
	a := string(args)
	switch name {
	case "if":
		t.open(blockOther)
		t.replace(span, "<?php if (", a, "): ?>")
	case "elseif":
		t.replace(span, "<?php elseif (", a, "): ?>")
	case "else":
		t.replace(span, "<?php else: ?>")
	case "unless":
		t.open(blockOther)
		t.replace(span, "<?php if (!(", a, ")): ?>")
	case "isset":
		t.open(blockOther)
		t.replace(span, "<?php if (isset(", a, ")): ?>")
	case "empty":
		if has {
			t.open(blockOther)
			t.replace(span, "<?php if (empty(", a, ")): ?>")
			return true
		}
		if len(t.blocks) == 0 || t.blocks[len(t.blocks)-1] != blockForelse {
			return false
		}
		t.blocks[len(t.blocks)-1] = blockForelseEmpty
		t.replace(span, "<?php endforeach; if (empty($__forelse)): ?>")
	case "auth", "guest", "production", "env", "can", "cannot", "canany", "error", "once", "session",
		"hasSection", "sectionMissing":
		t.open(blockOther)
		t.replace(span, opaqueCond)
	case "elseauth", "elseguest", "elsecan", "elsecannot", "elsecanany":
		t.replace(span, "<?php elseif ($__cond): ?>")
	case "endif", "endunless", "endisset", "endempty", "endauth", "endguest", "endproduction", "endenv",
		"endcan", "endcannot", "endcanany", "enderror", "endonce", "endsession":
		t.close()
		t.replace(span, "<?php endif; ?>")

	case "foreach":
		t.open(blockOther)
		t.replace(span, "<?php foreach (", a, "): ?>")
	case "forelse":
		t.open(blockForelse)
		t.replace(span, "<?php foreach (", a, "): ?>")
	case "endforeach":
		t.close()
		t.replace(span, "<?php endforeach; ?>")
	case "endforelse":
		if t.close() == blockForelse {
			t.replace(span, "<?php endforeach; ?>")
		} else {
			t.replace(span, "<?php endif; ?>")
		}
	case "for":
		t.open(blockOther)
		t.replace(span, "<?php for (", a, "): ?>")
	case "endfor":
		t.close()
		t.replace(span, "<?php endfor; ?>")
	case "while":
		t.open(blockOther)
		t.replace(span, "<?php while (", a, "): ?>")
	case "endwhile":
		t.close()
		t.replace(span, "<?php endwhile; ?>")

	case "switch":
		// PHP forbids output between "switch (x):" and the first case, so the tag stays
		// open and the first @case or @default closes it.
		t.open(blockOther)
		t.replace(span, "<?php switch (", a, "):")
		t.head = true
	case "case":
		t.caseLabel(span, "case "+a+":")
	case "default":
		t.caseLabel(span, "default:")
	case "break", "continue":
		if has {
			t.replace(span, "<?php if (", a, ") ", name, "; ?>")
		} else {
			t.replace(span, "<?php ", name, "; ?>")
		}
	case "endswitch":
		t.close()
		t.replace(span, "<?php endswitch; ?>")

	case "component":
		t.replace(span, "<?php echo view(", a, ")->render(); ?>")
	case "include", "includeIf", "includeFirst", "extends":
		t.replace(span, "<?php echo ", includeCall, "(", a, ")->render(); ?>")
	case "includeWhen", "includeUnless":
		parts := t.splitArgs(args)
		if len(parts) < 2 {
			t.replace(span, "<?php echo ", includeCall, "(", a, ")->render(); ?>")
			return true
		}
		cond, rest := string(parts[0]), string(args[len(parts[0])+1:])
		if name == "includeUnless" {
			cond = "!(" + cond + ")"
		}
		t.replace(span, "<?php if (", cond, ") echo ", includeCall, "(", rest, ")->render(); ?>")
	case "each":
		t.each(span, args)

	case "section", "yield":
		parts := t.splitArgs(args)
		if len(parts) < 2 {
			t.replace(span) // a block section or a yield without default: no output of its own
			return true
		}
		t.replace(span, "<?php echo e(", string(args[len(parts[0])+1:]), "); ?>")
	case "json", "js":
		t.replace(span, "<?php echo json_encode(", a, "); ?>")
	case "lang", "choice":
		t.replace(span, "<?php echo e(__(", a, ")); ?>")
	case "dd", "dump":
		t.replace(span, "<?php dump(", a, "); ?>")
	case "unset":
		t.replace(span, "<?php unset(", a, "); ?>")
	case "php":
		t.replace(span, "<?php ", a, "; ?>")
	case "inject":
		parts := t.splitArgs(args)
		name := ""
		if len(parts) == 2 {
			name = strings.Trim(string(parts[0]), " \t'\"")
		}
		if !isVariableName(name) {
			t.replace(span)
			return true
		}
		t.replace(span, "<?php $", name, " = app(", string(parts[1]), "); ?>")
	default:
		// Section, stack, slot and component markers, and directives whose output is
		// escaped or static: the content between pairs is translated in place.
		t.replace(span)
	}
	return true
}

// isVariableName reports whether a text can be the name of a variable.
func isVariableName(s string) bool {
	for i, r := range s {
		if r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (i == 0 || r < '0' || r > '9') {
			return false
		}
	}
	return s != ""
}

// caseLabel emits a case or default label; the first one after @switch completes the open "switch (x):" tag.
func (t *bladeTranslator) caseLabel(span []byte, label string) {
	if t.head {
		t.head = false
		t.out = append(t.out, ' ')
		t.replace(span, label, " ?>")
		return
	}
	t.replace(span, "<?php ", label, " ?>")
}

// each translates @each(view, items, item[, empty]) into a view call whose data maps the item name to the items.
func (t *bladeTranslator) each(span, args []byte) {
	parts := t.splitArgs(args)
	switch len(parts) {
	case 1:
		t.replace(span, "<?php echo view(", string(args), ")->render(); ?>")
	case 2:
		t.replace(span, "<?php echo view(", string(parts[0]), ", [", string(parts[1]), "])->render(); ?>")
	default:
		code := []string{"<?php echo view(", string(parts[0]), ", [", string(parts[2]), " =>", string(parts[1]),
			"])->render();"}
		for _, extra := range parts[3:] {
			code = append(code, " echo view(", string(extra), ")->render();")
		}
		t.replace(span, append(code, " ?>")...)
	}
}

// open pushes a control-flow block.
func (t *bladeTranslator) open(kind byte) {
	t.blocks = append(t.blocks, kind)
}

// close pops the innermost control-flow block and returns its kind, or 0 when none is open.
func (t *bladeTranslator) close() byte {
	if len(t.blocks) == 0 {
		return 0
	}
	kind := t.blocks[len(t.blocks)-1]
	t.blocks = t.blocks[:len(t.blocks)-1]
	return kind
}

// rawPHP copies a PHP block already in the template, from its open tag at i to its close tag or the end of the
// input, without translating anything inside it.
func (t *bladeTranslator) rawPHP(i int) (int, bool) {
	src := t.src
	var start int
	switch {
	case bytes.HasPrefix(src[i:], []byte("<?=")):
		start = i + 3
	case len(src)-i >= 5 && bytes.EqualFold(src[i:i+5], []byte("<?php")) &&
		(len(src)-i == 5 || isBladeSpace(src[i+5])):
		start = i + 5
	default:
		return 0, false
	}
	end := t.phpEnd(start)
	t.text(src[i:end])
	return end, true
}

// phpEnd returns the index just after the "?>" that ends PHP code starting at from, skipping strings and
// comments, or the length of the input when the code runs to the end.
func (t *bladeTranslator) phpEnd(from int) int {
	src := t.src
	for i := from; i < len(src); {
		switch c := src[i]; {
		case c == '?' && i+1 < len(src) && src[i+1] == '>':
			return i + 2
		case c == '\'' || c == '"':
			end := t.skipString(i)
			if end < 0 {
				return len(src)
			}
			i = end
		case c == '#' && (i+1 >= len(src) || src[i+1] != '['),
			c == '/' && i+1 < len(src) && src[i+1] == '/':
			// A line comment ends at the line break or at "?>", which still closes the tag.
			for i < len(src) && src[i] != '\n' && (src[i] != '?' || i+1 >= len(src) || src[i+1] != '>') {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			k := bytes.Index(src[i+2:], []byte("*/"))
			if k < 0 {
				return len(src)
			}
			i += 2 + k + 2
		default:
			i++
		}
	}
	return len(src)
}

// indexFrom is bytes.Index from position from, remembering failures: when needle is absent after some
// position, it is absent after every later one.
func (t *bladeTranslator) indexFrom(from int, needle string) int {
	if f, ok := t.plainFail[needle]; ok && from >= f {
		return -1
	}
	k := bytes.Index(t.src[from:], []byte(needle))
	if k < 0 {
		if f, ok := t.plainFail[needle]; !ok || from < f {
			t.plainFail[needle] = from
		}
		return -1
	}
	return from + k
}

// findEchoClose returns the index of the closer of an echo whose content starts at from: the first closer
// outside a PHP string literal, or the first closer at all when quotes do not balance, as Blade itself does.
// It returns -1 when there is no closer.
func (t *bladeTranslator) findEchoClose(from, kind int) int {
	closer := t.closers[kind]
	plain := t.indexFrom(from, closer)
	if plain < 0 {
		return -1
	}
	fail := t.echoFail[kind]
	if fail == nil {
		fail = make([]bool, len(t.src))
		t.echoFail[kind] = fail
	}
	// Every position visited is marked: a later search either starts after the text this
	// one consumes, or reaches a marked position only when this search failed from it.
	src := t.src
	for i := from; i < len(src); {
		if fail[i] {
			return plain
		}
		fail[i] = true
		switch c := src[i]; {
		case c == closer[0] && bytes.HasPrefix(src[i:], []byte(closer)):
			return i
		case c == '\'' || c == '"':
			end := t.skipString(i)
			if end < 0 {
				return plain
			}
			i = end
		default:
			i++
		}
	}
	return plain
}

// skipString returns the index just after the PHP string literal whose opening quote is at i, honoring
// backslash escapes, or -1 when the literal is not terminated.
func (t *bladeTranslator) skipString(i int) int {
	if t.memoOK && t.strMemo == nil {
		t.strMemo = make([]int32, len(t.src))
	}
	if t.memoOK && t.strMemo[i] != 0 {
		return int(t.strMemo[i])
	}
	src, quote, end := t.src, t.src[i], -1
	for k := i + 1; k < len(src); k++ {
		if src[k] == '\\' {
			k++
		} else if src[k] == quote {
			end = k + 1
			break
		}
	}
	if t.memoOK {
		t.strMemo[i] = int32(end) // #nosec G115 -- the memo tables are used only when the input is shorter than MaxInt32
	}
	return end
}

// matchParen returns the index of the ')' that closes the '(' at open, skipping string literals and nested
// parentheses, or -1 when it never closes. Every parenthesis it resolves is remembered.
func (t *bladeTranslator) matchParen(open int) int {
	if !t.memoOK {
		return t.matchParenSlow(open)
	}
	if t.parenMemo == nil {
		t.parenMemo = make([]int32, len(t.src))
	}
	memo, src := t.parenMemo, t.src
	if memo[open] != 0 {
		return int(memo[open])
	}
	stack := []int{open}
	fail := func() int {
		for _, o := range stack {
			memo[o] = -1
		}
		return -1
	}
	for i := open + 1; i < len(src); {
		switch src[i] {
		case '\'', '"':
			end := t.skipString(i)
			if end < 0 {
				return fail()
			}
			i = end
		case '(':
			switch m := memo[i]; {
			case m < 0:
				return fail()
			case m > 0:
				i = int(m) + 1
			default:
				stack = append(stack, i)
				i++
			}
		case ')':
			o := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			memo[o] = int32(i) // #nosec G115 -- the memo tables are used only when the input is shorter than MaxInt32
			if len(stack) == 0 {
				return i
			}
			i++
		default:
			i++
		}
	}
	return fail()
}

// matchParenSlow is matchParen without memo tables, for inputs too large to index with int32.
func (t *bladeTranslator) matchParenSlow(open int) int {
	src, depth := t.src, 0
	for i := open; i < len(src); {
		switch src[i] {
		case '\'', '"':
			end := t.skipString(i)
			if end < 0 {
				return -1
			}
			i = end
			continue
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return -1
}

// splitArgs splits an argument list at its top-level commas. The parts are subslices of args, so the text
// after part k starts at the sum of the lengths of parts 0..k plus k+1 commas.
func (t *bladeTranslator) splitArgs(args []byte) [][]byte {
	var parts [][]byte
	depth, start := 0, 0
	for k := 0; k < len(args); {
		switch args[k] {
		case '\'', '"':
			quote := args[k]
			k++
			for k < len(args) && args[k] != quote {
				if args[k] == '\\' {
					k++
				}
				k++
			}
			k++
			continue
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, args[start:k])
				start = k + 1
			}
		}
		k++
	}
	if start <= len(args) {
		parts = append(parts, args[start:])
	}
	return parts
}

// wordEnd returns the end of the run of word characters starting at i.
func wordEnd(src []byte, i int) int {
	for i < len(src) && isBladeWord(src[i]) {
		i++
	}
	return i
}

// isBladeWord reports whether b is an ASCII letter, digit or underscore.
func isBladeWord(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// isBladeSpace reports whether b is ASCII whitespace.
func isBladeSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

// isBlank reports whether b holds only whitespace.
func isBlank(b []byte) bool {
	for _, c := range b {
		if !isBladeSpace(c) {
			return false
		}
	}
	return true
}
