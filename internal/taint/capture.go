/*
 * @file capture.go
 * @brief What preg_match() can put in each group: (\d+) and (gif|png) hold nothing that does harm, (.*) may.
 * @author Santiago Caicedo
 */

package taint

import (
	"strconv"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// harmfulGroups returns, for the whole match and for each group of a regular
// expression, whether the text in it may be more than letters, digits, "_",
// "-" and ".". ok is false when the expression has something that the reader
// does not follow; named groups are among that.
func harmfulGroups(pattern string) (harmful []bool, ok bool) {
	pattern = strings.TrimLeft(pattern, " \t\r\n")
	if len(pattern) < 2 || isBareWord(pattern[0]) || pattern[0] == '\\' {
		return nil, false
	}
	shut := pattern[0]
	if i := strings.IndexByte("({[<", shut); i >= 0 {
		shut = ")}]>"[i]
	}
	end := strings.LastIndexByte(pattern, shut)
	if end <= 0 || strings.Trim(pattern[end+1:], "iusDSmAU") != "" {
		return nil, false
	}
	body := pattern[1:end]

	const plain = -1 // a group that keeps nothing
	harmful = []bool{false}
	open := []int{0}
	harm := func() {
		for _, g := range open {
			if g != plain {
				harmful[g] = true
			}
		}
	}
	for i := 0; i < len(body); i++ {
		switch c := body[i]; c {
		case '(':
			switch rest := body[i+1:]; {
			case strings.HasPrefix(rest, "?:"), strings.HasPrefix(rest, "?="), strings.HasPrefix(rest, "?!"):
				open = append(open, plain)
				i += 2
			case strings.HasPrefix(rest, "?"), strings.HasPrefix(rest, "*"):
				return nil, false
			default:
				open = append(open, len(harmful))
				harmful = append(harmful, false)
			}
		case ')':
			if len(open) == 1 {
				return nil, false
			}
			open = open[:len(open)-1]
		case '[':
			next, bare := readClass(body, i+1)
			if next < 0 {
				return nil, false
			}
			if !bare {
				harm()
			}
			i = next - 1
		case '\\':
			if i++; i >= len(body) {
				return nil, false
			}
			switch e := body[i]; {
			case strings.IndexByte("dwbBAzZ.-_", e) >= 0:
			case isBareWord(e) && strings.IndexByte("DWsSnrtRhHvVN", e) < 0:
				return nil, false // a reference to a group, \x41, \pL, \Q and the like
			default:
				harm()
			}
		case '^', '$', '|', '*', '+', '?', '-':
		case '{':
			// {2,5} says how many; anything else is the character.
			j := i + 1
			for j < len(body) && (body[j] == ',' || body[j] >= '0' && body[j] <= '9') {
				j++
			}
			if j == i+1 || j >= len(body) || body[j] != '}' {
				harm()
				continue
			}
			i = j
		default:
			if !isBareWord(c) {
				harm()
			}
		}
	}
	return harmful, len(open) == 1
}

// readClass reads a class of characters from the position after its bracket.
// It returns the position after it, or -1 when it is not understood, and
// whether it only has characters that do no harm.
func readClass(body string, start int) (next int, bare bool) {
	i, negated := start, false
	if i < len(body) && body[i] == '^' {
		negated = true
		i++
	}
	if i < len(body) && body[i] == ']' {
		return -1, false
	}
	for j := i; j < len(body); j++ {
		switch body[j] {
		case '\\':
			j++
		case ']':
			set, ok := classChars(body[i:j])
			if !ok && !negated {
				return -1, false
			}
			return j + 1, !negated && set.bare()
		}
	}
	return -1, false
}

// captured writes what a call to preg_match() leaves in the variable for the
// groups, with each group apart. It reports false when that is not known.
func (a *analysis) captured(e *env, in *ir.Instr, k matchKey, dst ir.Place, f fact) bool {
	if k.kind != MatchFunction || k.name != "preg_match" && k.name != "preg_match_all" || len(in.Args) != 3 {
		return false
	}
	pattern, known := constString(in.Args, 0)
	if !known {
		return false
	}
	harmful, ok := harmfulGroups(pattern)
	if !ok || len(harmful) > maxFields {
		return false
	}
	a.write(e, dst, nil, in.Span)
	for i, harm := range harmful {
		if harm {
			group := dst.With(ir.Accessor{Kind: ir.AccIndex, Key: ir.Const{Kind: ir.ConstInt, Text: strconv.Itoa(i)}})
			a.write(e, group, f, in.Span)
		}
	}
	return true
}
