/*
 * @file capture_test.go
 * @brief Reader of the groups of a regular expression.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"testing"
)

// TestHarmfulGroups gives, for each expression, the groups that may hold
// harmful text; the first one is the whole match.
func TestHarmfulGroups(t *testing.T) {
	for pattern, want := range map[string][]int{
		`/^(\d+)$/`:                          nil,
		`/^image\/(gif|jpe?g|png)/`:          {0},
		`#^(\w+)-(.*)$#s`:                    {0, 2},
		`/id=([0-9]{1,5});name=([^;]+)/i`:    {0, 2},
		`/^((\d+)px|(.+))$/`:                 {0, 1, 3},
		`/(?:a|<b>)(c)/`:                     {0},
		`/([a-z.-]+)@([a-z\-]+\.[a-z]{2,})/`: {0},
		`/(\S+)(\s)(\w)/`:                    {0, 1, 2},
		`{^([\w]+)/(\d{2})$}`:                {0},
		`/(a{b)/`:                            {0, 1},
		`/([\]a])(b)/`:                       {0, 1},
	} {
		harmful, ok := harmfulGroups(pattern)
		var got []int
		for i, h := range harmful {
			if h {
				got = append(got, i)
			}
		}
		if !ok || !slices.Equal(got, want) {
			t.Errorf("harmfulGroups(%q) = %v, %v; want %v", pattern, got, ok, want)
		}
	}
	for _, pattern := range []string{
		"", "a", "/a", `/(?P<n>\d+)/`, `/(?<n>\d+)/`, `/(?i)(a)/`, `/(a)\1/`, `/(\x3c)/`, `/(\pL)/u`, `/(a/`, `/a)/`,
		`/([[:alpha:]])/`, "/(a) # (b)/x", `/(a|(?R))/`, `/\Q(\E/`, `/(?|(a)|(b))/`,
	} {
		if _, ok := harmfulGroups(pattern); ok {
			t.Errorf("harmfulGroups(%q) is understood, want not", pattern)
		}
	}
}

// FuzzHarmfulGroups checks that no pattern makes it panic.
func FuzzHarmfulGroups(f *testing.F) {
	f.Add(`/^([a-z\d]{1,2})(?:x|(.*))$/i`)
	f.Fuzz(func(_ *testing.T, pattern string) { harmfulGroups(pattern) })
}
