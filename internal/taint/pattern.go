/*
 * @file pattern.go
 * @brief Regular expressions kept in a constant, as define('PATTERN_ID', '/^\d+$/'), put where the constant is used.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// findPatterns collects the constants of the program that hold a regular
// expression. The others are left alone: many are settings, and with
// define('DB', 'mysql') written in, the code for the other databases would
// count as code that never runs.
func (p *program) findPatterns() {
	p.patterns = map[string]string{}
	clash := map[string]bool{}
	add := func(name, text string) {
		if old, has := p.patterns[name]; has && old != text {
			clash[name] = true
		}
		p.patterns[name] = text // what is not an expression counts for the clash
	}
	for file := range p.byFile {
		for name, text := range file.Texts {
			add(name, text)
		}
	}
	for _, u := range p.units {
		for _, blk := range u.source.Blocks {
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				if calledFunction(in) != "define" || len(in.Args) < 2 {
					continue
				}
				name, ok := constString(in.Args, 0)
				if !ok {
					continue
				}
				name = name[strings.LastIndexByte(name, '\\')+1:]
				if text, ok := constString(in.Args, 1); ok {
					add(name, text)
				} else {
					clash[name] = true
				}
			}
		}
	}
	p.pieces = map[string]string{}
	for name, text := range p.patterns {
		if clash[name] {
			delete(p.patterns, name)
			continue
		}
		p.pieces[name] = text
		if !isPattern(text) {
			delete(p.patterns, name)
		}
	}
}

// startsPattern reports whether a concatenation begins as a regular expression
// does, as '/^' . self::NAME . '$/': any constant in it is a part of one.
func startsPattern(in *ir.Instr) bool {
	if in.Op != ir.OpConcat {
		return false
	}
	text, ok := constString(in.Args, 0)
	return ok && len(text) > 1 && strings.IndexByte("/#~%!@", text[0]) >= 0 && text[1] == '^'
}

// isPattern reports whether a text is written as a regular expression: with
// the same delimiter at both ends and only flags after it.
func isPattern(text string) bool {
	if len(text) < 3 || !strings.ContainsRune("/#~%!@", rune(text[0])) {
		return false
	}
	end := strings.LastIndexByte(text, text[0])
	return end > 1 && strings.Trim(text[end+1:], "imsxuADSUXJn") == ""
}

// withPatterns returns a function with the regular expressions written where
// it uses their constants, or the same function when it uses none.
func (p *program) withPatterns(fn *ir.Function) *ir.Function {
	if len(p.pieces) == 0 {
		return fn
	}
	out := fn
	for b, blk := range fn.Blocks {
		own := blk
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			texts := p.patterns
			if startsPattern(in) {
				texts = p.pieces
			} else if in.Op != ir.OpCall && in.Op != ir.OpAssign {
				continue
			}
			var args []ir.Value
			for j, v := range in.Args {
				c, ok := v.(ir.Const)
				if !ok || c.Kind != ir.ConstName {
					continue
				}
				name := c.Text
				if !strings.Contains(name, "::") {
					name = name[strings.LastIndexByte(name, '\\')+1:]
				}
				if text, ok := texts[name]; ok {
					if args == nil {
						args = slices.Clone(in.Args)
					}
					args[j] = ir.Str(text)
				}
			}
			if args == nil {
				continue
			}
			if own == blk {
				clone := *blk
				clone.Instrs = slices.Clone(blk.Instrs)
				own = &clone
			}
			own.Instrs[i].Args = args
		}
		if own != blk {
			if out == fn {
				clone := *fn
				clone.Blocks = slices.Clone(fn.Blocks)
				out = &clone
			}
			out.Blocks[b] = own
		}
	}
	return out
}

// letThrough returns the characters that a text may have when a regular
// expression, written with its delimiters, matches all of it. ok is false
// when it may match a part of the text, or has something that the reader does
// not follow. A "$" also matches before a final line break, which is accepted.
func letThrough(pattern string) (set charset, ok bool) {
	pattern = strings.TrimLeft(pattern, " \t\r\n")
	if len(pattern) < 4 || isBareWord(pattern[0]) || pattern[0] == '\\' {
		return set, false
	}
	shut := pattern[0]
	if i := strings.IndexByte("({[<", shut); i >= 0 {
		shut = ")}]>"[i]
	}
	end := strings.LastIndexByte(pattern, shut)
	if end <= 0 {
		return set, false
	}
	body, flags := pattern[1:end], pattern[end+1:]
	// m makes ^ and $ match at every line, and x changes the syntax.
	if strings.Trim(flags, "iDuASU") != "" {
		return set, false
	}
	if body, ok = anchored(body); !ok {
		return set, false
	}
	depth := 0
	for i := 0; i < len(body); i++ {
		switch c := body[i]; c {
		case '(':
			depth++
			if rest := body[i+1:]; strings.HasPrefix(rest, "?:") {
				i += 2
			} else if strings.HasPrefix(rest, "?") || strings.HasPrefix(rest, "*") {
				return set, false
			}
		case ')':
			if depth--; depth < 0 {
				return set, false
			}
		case '|':
			if depth == 0 { // ^a|b$ is anchored at one end only
				return set, false
			}
		case '+', '*', '?':
		case '{':
			// {n}, {n,}, {n,m}
			j := i + 1
			for j < len(body) && (body[j] == ',' || body[j] >= '0' && body[j] <= '9') {
				j++
			}
			if j == i+1 || j >= len(body) || body[j] != '}' {
				return set, false
			}
			i = j
		case '[':
			next, class, read := classAt(body, i+1)
			if !read {
				return set, false
			}
			for c := range class {
				set[c] = set[c] || class[c]
			}
			i = next - 1
		case '.', '^', '$', ']', '}':
			return set, false
		default:
			from, class, next := classItem(body, i)
			if next < 0 || class && !set.addClass(from) {
				return set, false
			}
			if !class {
				set.addRange(from, from)
			}
			i = next - 1
		}
	}
	if strings.Contains(flags, "i") {
		set.ignoreCase()
	}
	return set, depth == 0
}

// anchored returns what is between the anchors at the two ends of an
// expression, and whether it has both.
func anchored(body string) (string, bool) {
	switch {
	case strings.HasPrefix(body, "^"):
		body = body[1:]
	case strings.HasPrefix(body, `\A`):
		body = body[2:]
	default:
		return "", false
	}
	if body != "" && strings.IndexByte("*+?{", body[0]) >= 0 {
		return "", false // the anchor is optional
	}
	size := 1
	if strings.HasSuffix(body, "z") || strings.HasSuffix(body, "Z") {
		size = 2
	} else if !strings.HasSuffix(body, "$") {
		return "", false
	}
	if len(body) < size || size == 2 && body[len(body)-2] != '\\' {
		return "", false
	}
	body = body[:len(body)-size]
	slashes := len(body) - len(strings.TrimRight(body, `\`))
	return body, slashes%2 == 0 // \$ is the character
}

// classAt reads a class of characters from the position after its bracket,
// and returns the position after it.
func classAt(body string, start int) (next int, set charset, ok bool) {
	negated := start < len(body) && body[start] == '^'
	if negated {
		start++
	}
	if start < len(body) && body[start] == ']' {
		return -1, set, false
	}
	for j := start; j < len(body); j++ {
		switch body[j] {
		case '\\':
			j++
		case ']':
			if set, ok = classChars(body[start:j]); !ok {
				return -1, set, false
			}
			if negated {
				for c := range set {
					set[c] = !set[c]
				}
			}
			return j + 1, set, true
		}
	}
	return -1, set, false
}
