/*
 * @file prepared_test.go
 * @brief Tests of how the placeholders of a query are found and numbered.
 * @author Santiago Caicedo
 */

package taint

import (
	"strings"
	"testing"
)

func TestPlaceholders(t *testing.T) {
	tests := []struct {
		text, want string
		params     string
	}{
		{"VALUES (?, ?)", "VALUES (<0>, <1>)", "0 1"},
		{"VALUES (:a, :b_2)", "VALUES (<0>, <1>)", "a b_2"},
		{"VALUES ($2, $1)", "VALUES (<0>, <1>)", "1 0"},
		{"SET a = 'x?:y', b = ?", "SET a = 'x?:y', b = <0>", "0"},
		{`SET a = 'it\'s?', b = ?`, `SET a = 'it\'s?', b = <0>`, "0"},
		{"SET a = now()::date, b = :b", "SET a = now()::date, b = <0>", "b"},
		{"SET a = 1 : $ $0", "SET a = 1 : $ $0", ""},
		{"'open ?", "'open ?", ""},
	}
	for _, tc := range tests {
		got, values := placeholders(tc.text, nil)
		got = strings.NewReplacer("\x01", "<", "\x02", ">").Replace(got)
		var params []string
		for _, v := range values {
			params = append(params, v.param)
		}
		if got != tc.want || strings.Join(params, " ") != tc.params {
			t.Errorf("placeholders(%q) = %q, %q; want %q, %q", tc.text, got, params, tc.want, tc.params)
		}
	}
}
