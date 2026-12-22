/*
 * @file guard_test.go
 * @brief Tests for the reader of the regular expressions that a value is checked with.
 * @author Santiago Caicedo
 */

package taint

import (
	"regexp"
	"strings"
	"testing"
)

func TestLetThrough(t *testing.T) {
	yes := []string{
		`/^\d+$/`, `/^[0-9]+$/`, `/^[a-zA-Z0-9_]+$/`, `/^\w{1,32}$/`, `/^[a-z0-9_-]+$/i`, `#^[a-f0-9]{32}$#`, `/^$/`,
		`/^\d+\.\d+\.\d+\.\d+$/`, `/\A[a-z]+\z/`, `/^v(\d+)-(\d+)$/`, `~^[\w.-]+$~D`, `/^[a-z]+\d*$/u`, `{^\d+$}`,
		`/^(a|b)$/`, `/^(?:a)$/`, `/^([a-z_][\w.@\-]{1,38}|[0-9])$/`, `/^[\w-z]+$/`,
	}
	no := []string{
		``, `/`, `/^$`, `/\d+/`, `/^\d+/`, `/\d+$/`, `/^.*$/`, `/^.+$/s`, `/^[^<>]+$/`, `/^\d+$/m`, `/^\d+$/x`,
		`/^a|b$/`, `/^[a-z ]+$/`, `/^[a-z\/]+$/`, `/^\S+$/`, `/^[a-z'"]+$/`, `/^\d{1,$/`, `/^(a$/`, `/^a)(b$/`, `/^(a)\1$/`,
		`/^[a-z$/`, `/^[.-z]+$/`, `/^[A-z]+$/`, `/^[0-z]+$/`, `/^\d+\$/`, `/^a b$/`, `/^\d+\\`, `a^\d+$a`, `/^[\s\d]+$/`, `/^<b>$/`,
		`/^(?i)a$/`, `/^(?!a)b$/`, `/^\pL$/`, `/^[[:alpha:]]$/`, `/^a\/$/`, `/^*$/`, `/^?a$/`,
	}
	for _, p := range yes {
		if set, ok := letThrough(p); !ok || !set.bare() {
			t.Errorf("letThrough(%q) = %v, bare %v, want both", p, ok, set.bare())
		}
	}
	for _, p := range no {
		if set, ok := letThrough(p); ok && set.bare() {
			t.Errorf("letThrough(%q) lets through only harmless text", p)
		}
	}
}

// TestLetThroughSets compares the answer with texts that match.
func TestLetThroughSets(t *testing.T) {
	cases := []struct{ pattern, has, not string }{
		{`/^\d{4}-\d\d \d\d:\d\d$/`, "09-: ", "<>\"'`=/a"},
		{`/^[^<>"']+$/`, "a /\\`=", `<>"'`},
		{`/^(a|\/)$/i`, "aA/", "b"},
		{`/^[A-z]$/`, "`\\[", "/<"},
		{`/^\x3c$/`, "<", "x3c"},
		{`/^\\$/`, `\`, "/"},
	}
	for _, tc := range cases {
		set, ok := letThrough(tc.pattern)
		if !ok {
			t.Errorf("letThrough(%q) is not read", tc.pattern)
		}
		for i := range tc.has {
			if !set.has(tc.has[i : i+1]) {
				t.Errorf("letThrough(%q) lacks %q", tc.pattern, tc.has[i])
			}
		}
		if set.has(tc.not) {
			t.Errorf("letThrough(%q) has some of %q", tc.pattern, tc.not)
		}
	}
}

// FuzzLetThrough checks the answer against the regular expressions of Go: a
// text that matches has no character that the answer leaves out.
func FuzzLetThrough(f *testing.F) {
	for _, seed := range []string{`/^\d+$/`, `/^[a-z`, `{^\w{1,}$}i`, `/^\`, `#^[\`, `/^(a|[^b-d])*$/`, `/^[\w-z]\.$/i`} {
		for _, text := range []string{"", "7", "a<", "b/c", "-.", "Z'"} {
			f.Add(seed, text)
		}
	}
	f.Fuzz(func(t *testing.T, pattern, text string) {
		set, ok := letThrough(pattern)
		if !ok || strings.IndexByte("({[< \t\r\n", pattern[0]) >= 0 {
			return
		}
		end := strings.LastIndexByte(pattern, pattern[0])
		flags := ""
		if strings.Contains(pattern[end+1:], "i") {
			flags = "(?i)"
		}
		re, err := regexp.Compile(flags + pattern[1:end])
		if err != nil || !re.MatchString(text) {
			return
		}
		for i := range len(text) {
			if text[i] < 128 && !set[text[i]] {
				t.Errorf("%q matches %q, which has %q", pattern, text, text[i])
			}
		}
	})
}
