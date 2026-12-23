/*
 * @file connection_test.go
 * @brief Tests of functions that return a text without escaping it when there is no connection.
 * @author Santiago Caicedo
 */

package taint_test

import "testing"

func TestEscapeWithoutConnection(t *testing.T) {
	yes := []string{"a.php:4 " + sqli}
	const use = "\n$d = new D;\nmysqli_query($c, \"SELECT '\" . $d->esc($_GET['v']) . \"'\");\n"
	for _, tt := range []struct {
		name, class string
		want        []string
	}{
		{"a method", "function esc($s) { if (!$this->db) { return $s; } return $this->db->real_escape_string($s); }", nil},
		{"the other way round", "function esc($s) { if ($this->db) { return $this->db->real_escape_string($s); } return $s; }", nil},
		{"null", "function esc($s) { if ($this->db === null) return $s; return $this->db->real_escape_string($s); }", nil},
		{"a function", "function esc($s) { if (is_null($this->db)) return $s; return mysqli_real_escape_string($this->db, $s); }", nil},
		{"through a wrapper", "function esc($s, $l = 1) { if ($this->x === null || !isset($this->links[$l])) { return $s; } return $this->x->quoteText($this->links[$l], $s); } } class X { function quoteText($link, $s) { return $link->real_escape_string($s); }", nil},
		{"through a wrapper with the same name", "function esc($s) { if (!$this->x) { return $s; } return $this->x->esc($this->link, $s); } } class X { function esc($link, $s) { return $link->real_escape_string($s); }", nil},
		{"another condition", "function esc($s) { if (!$this->on) { return $s; } return $this->db->real_escape_string($s); }", yes},
		{"another text", "function esc($s, $t = '') { if (!$this->db) { return $s; } return $this->db->real_escape_string($t); }", yes},
		{"the wrong way round", "function esc($s) { if ($this->db) { return $s; } return $this->db->real_escape_string($s); }", yes},
		{"a wrapper that does nothing", "function esc($s) { if (!$this->x) { return $s; } return $this->x->quoteText($s); } } class X { function quoteText($s) { return $s; }", yes},
		{"a text that was changed", "function esc($s) { $s = $_GET['w']; if (!$this->db) { return $s; } return $this->db->real_escape_string($s); }", []string{"a.php:4 " + sqli}},
	} {
		t.Run(tt.name, func(t *testing.T) { program(t, tt.want, "@a.php\n<?php\nclass D { "+tt.class+" }"+use) })
	}
	t.Run("a filter that is optional", func(t *testing.T) {
		program(t, []string{"a.php:4 " + xss}, "@a.php\n<?php\nclass D { function clean($s) { if (!$this->f) { return $s; } return htmlspecialchars($s); } }\n$d = new D;\necho $d->clean($_GET['v']);\n")
	})
}
