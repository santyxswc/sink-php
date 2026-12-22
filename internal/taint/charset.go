/*
 * @file charset.go
 * @brief Text cleaned with preg_replace('/[^a-z0-9]/', '', $x): the characters that may be left, and what they can do.
 * @author Santiago Caicedo
 */

package taint

import (
	"strconv"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// charset is a set of ASCII characters. Others do no harm in any of the
// languages that the kinds are about.
type charset [128]bool

// addRange adds the characters between two of them.
func (s *charset) addRange(from, to byte) {
	for c := int(from); c <= int(to) && c < len(s); c++ {
		s[c] = true
	}
}

// addText adds the characters of a text.
func (s *charset) addText(text string) {
	for i := 0; i < len(text); i++ {
		if text[i] < 128 {
			s[text[i]] = true
		}
	}
}

// has reports whether any character of a text is in the set.
func (s *charset) has(text string) bool {
	for i := 0; i < len(text); i++ {
		if s[text[i]] {
			return true
		}
	}
	return false
}

// bare reports whether the set has nothing but letters, digits, "_", "-", "."
// and "@", which are harmless wherever they are put.
func (s *charset) bare() bool {
	for c := range s {
		if s[c] && !isHarmless(byte(c)) { // #nosec G115 -- c is below 128
			return false
		}
	}
	return true
}

// isHarmless reports whether a character cannot change the meaning of a
// query, a command, a path or a page.
func isHarmless(c byte) bool { return isBareWord(c) || c == '-' || c == '.' || c == '@' }

// ignoreCase adds the other case of the letters.
func (s *charset) ignoreCase() {
	for c := 'a'; c <= 'z'; c++ {
		both := s[c] || s[c-'a'+'A']
		s[c], s[c-'a'+'A'] = both, both
	}
}

// harmless returns the kinds that a text of these characters cannot have.
func (a *analysis) harmless(s *charset) Kinds {
	switch {
	case s.bare():
		return a.all
	case !s.has("<>\"'`="):
		return a.eng.model.Response
	}
	return 0
}

// addClass adds what an escape such as \w stands for, and reports whether it
// is one of those.
func (s *charset) addClass(c byte) bool {
	switch c {
	case 'w':
		s.addRange('0', '9')
		s.addRange('A', 'Z')
		s.addRange('a', 'z')
		s['_'] = true
	case 'd':
		s.addRange('0', '9')
	case 's':
		s.addText(" \t\n\r\f\v")
	default:
		return false
	}
	return true
}

// leftBy returns the characters that are left in a text after everything
// that matches a regular expression is taken out. It knows the expressions
// that are one negated class, as /[^a-z0-9]+/i; ok is false for any other.
func leftBy(pattern string) (left charset, ok bool) {
	if len(pattern) < 5 || isBareWord(pattern[0]) || pattern[0] == '\\' {
		return left, false
	}
	shut := pattern[0]
	if i := strings.IndexByte("({[<", shut); i >= 0 {
		shut = ")}]>"[i]
	}
	end := strings.LastIndexByte(pattern, shut)
	if end <= 0 {
		return left, false
	}
	body, flags := pattern[1:end], pattern[end+1:]
	if strings.Trim(flags, "iusDSm") != "" {
		return left, false
	}
	body = strings.TrimSuffix(strings.TrimSuffix(body, "+"), "*")
	if !strings.HasPrefix(body, "[^") || !strings.HasSuffix(body, "]") || len(body) < 4 {
		return left, false
	}
	body = body[2 : len(body)-1]
	if escapes := len(body) - len(strings.TrimRight(body, `\`)); escapes%2 == 1 || body[0] == ']' {
		return left, false // the last bracket is one more character of the class
	}
	if left, ok = classChars(body); !ok {
		return left, false
	}
	if strings.Contains(flags, "i") {
		left.ignoreCase()
	}
	return left, true
}

// classChars returns the characters of a class, given what is between its
// brackets.
func classChars(body string) (set charset, ok bool) {
	for i := 0; i < len(body); {
		from, class, next := classItem(body, i)
		switch {
		case next < 0:
			return set, false
		case class:
			if !set.addClass(from) {
				return set, false
			}
			i = next
			continue
		}
		i = next
		if i+1 >= len(body) || body[i] != '-' {
			set.addRange(from, from)
			continue
		}
		to, class, next := classItem(body, i+1)
		switch {
		case next < 0:
			return set, false
		case class: // [a-\w] is "a", "-" and \w
			set.addRange(from, from)
			set['-'] = true
			i++
		default:
			set.addRange(from, to)
			i = next
		}
	}
	return set, true
}

// classItem reads one item of a class of characters at a position: a
// character, or the letter of an escape that stands for several. next is the
// position after it, or -1 when it is not understood.
func classItem(body string, i int) (c byte, class bool, next int) {
	c = body[i]
	switch {
	case c == '[' || c == ']':
		return 0, false, -1 // [:alpha:], or an expression with more than one class
	case c != '\\':
		return c, false, i + 1
	case i+1 >= len(body):
		return 0, false, -1
	}
	c = body[i+1]
	switch {
	case c == 'x' && i+3 < len(body):
		n, err := strconv.ParseUint(body[i+2:i+4], 16, 8)
		if err != nil {
			return 0, false, -1
		}
		return byte(n), false, i + 4
	case c == 'n':
		return '\n', false, i + 2
	case c == 'r':
		return '\r', false, i + 2
	case c == 't':
		return '\t', false, i + 2
	case isBareWord(c) && c != '_':
		return c, true, i + 2
	}
	return c, false, i + 2
}

// replaced returns the kinds that a call to preg_replace() rules out for the
// text it is given, and the ones that are ruled out between quotes only.
func (a *analysis) replaced(in *ir.Instr, k matchKey, arg Position) (gone, quoted Kinds) {
	if k.name != "preg_replace" || k.kind != MatchFunction || arg.Kind != PosArg || arg.Index != 2 || len(in.Args) < 3 {
		return 0, 0
	}
	if len(in.Args) > 3 { // a limit: the rest of the text stays as it is
		if limit, isConst := in.Args[3].(ir.Const); !isConst || limit.Text != "-1" {
			return 0, 0
		}
	}
	pattern, known := constString(in.Args, 0)
	with, fixed := constString(in.Args, 1)
	if !known || !fixed || strings.ContainsAny(with, `$\`) { // $0 puts back what was taken out
		return 0, 0
	}
	left, ok := leftBy(pattern)
	if !ok {
		return 0, 0
	}
	left.addText(with)
	if gone = a.harmless(&left); gone == a.all {
		return gone, 0
	}
	if !left.has("\"'`\\") {
		quoted = a.eng.model.Database
	}
	return gone, quoted
}
