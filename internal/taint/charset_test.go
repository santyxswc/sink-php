/*
 * @file charset_test.go
 * @brief Text cleaned by taking out every character that is not in a list.
 * @author Santiago Caicedo
 */

package taint

import (
	"regexp"
	"testing"
)

// TestLeftBy compares the characters that a pattern leaves with the ones
// that a real engine of regular expressions leaves.
func TestLeftBy(t *testing.T) {
	for _, body := range []string{
		`[^a-z]`, `[^a-zA-Z0-9_-]+`, `[^\w\s.-]`, `[^0-9a-fA-F:., ]`, `[^\d]*`, `[^\x20-\x2f]`, `[^a\-z]`, `[^-a]`,
		`[^\/\\]`, `[^"']`, `[^\w,]+`, `[^!-~]`, `[^+*?()|^$]`, `[^\n\t ]`,
	} {
		left, ok := leftBy("/" + body + "/")
		if !ok {
			t.Errorf("leftBy(%q) is not understood", body)
			continue
		}
		re := regexp.MustCompile(body)
		for c := range left {
			if c == '\v' {
				continue // \s has it in PHP and not in Go
			}
			text := string(rune(c))
			if want := re.ReplaceAllString(text, "") != ""; left[c] != want {
				t.Errorf("leftBy(%q)[%q] = %v, want %v", body, text, left[c], want)
			}
		}
	}
	if left, ok := leftBy("#[^a-c]#i"); !ok || !left['B'] || left['d'] {
		t.Error("the i flag is not applied")
	}
	for _, pattern := range []string{
		"", "/a/", "/[a-z]/", "/[^a-z]x/", "/^[^a-z]/", "/[^a-z]|b/", "/[^[:alpha:]]/", "/[^a][^b]/", "/[^a]{2}/", "/[^a]?+/",
		`/[^\pL]/u`, `/[^\W]/`, `/[^a\]/`, "/[^a-z]/e", "/[^ a]/x", "/[^]/", "/[^]a]/", `/[^\x{41}]/`, "/[^a-z]", "a[^b]a",
	} {
		if _, ok := leftBy(pattern); ok {
			t.Errorf("leftBy(%q) is understood, want not", pattern)
		}
	}
}

// FuzzLeftBy checks that no pattern makes it panic.
func FuzzLeftBy(f *testing.F) {
	f.Add(`/[^a-z\d\x41-]+/i`)
	f.Fuzz(func(_ *testing.T, pattern string) { leftBy(pattern) })
}
