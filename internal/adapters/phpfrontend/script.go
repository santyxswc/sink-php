/*
 * @file script.go
 * @brief Tells whether what an echo prints stands in a script of the page and outside quotes, where the output of
 * json_encode() is a value of JavaScript and nothing else.
 * @author Santiago Caicedo
 */

package phpfrontend

import (
	"bytes"
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

const (
	scriptOpen  = "<script"
	scriptClose = "</script"
)

// scriptTag is a place of the file where a script of the page starts or ends.
type scriptTag struct {
	at   uint
	open bool
}

// page is where a piece of the page leaves its reader.
type page struct {
	script bool // in a script
	tag    bool // in the tag that opens it
	quote  byte // the quote of the literal of JavaScript that is open, or 0
}

// read follows a text of the page. A literal between ' or " ends with its
// line, so an apostrophe in a comment is forgotten at the next one.
func (s *page) read(text string) {
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case s.tag:
			if c == '>' {
				*s = page{script: true}
			}
		case !s.script:
			if hasFoldPrefix(text[i:], scriptOpen) {
				s.tag = true
				i += len(scriptOpen) - 1
			}
		case c == '<' && hasFoldPrefix(text[i:], scriptClose):
			*s = page{}
			i += len(scriptClose) - 1
		case c == '\n' && s.quote != '`':
			s.quote = 0
		case s.quote != 0 && c == '\\':
			i++
		case s.quote != 0:
			if c == s.quote {
				s.quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			s.quote = c
		}
	}
}

func hasFoldPrefix(text, prefix string) bool {
	return len(text) >= len(prefix) && strings.EqualFold(text[:len(prefix)], prefix)
}

// inScript reports whether every value that an echo at an offset prints, other
// than its constants, stands in a script and outside quotes. It says no when
// it cannot tell.
func (l *lowerer) inScript(args []ir.Value, at uint) bool {
	at = min(at, uint(len(l.src)))
	s := page{script: l.scriptAt(at)}
	line, known := l.lineBefore(at)
	s.read(line)
	safe, some := true, false
	var read func(v ir.Value)
	read = func(v ir.Value) {
		if c, ok := v.(ir.Const); ok {
			known = true
			if c.Kind == ir.ConstString {
				s.read(c.Text)
			}
			return
		}
		if parts := l.pieces(v); parts != nil {
			for _, part := range parts {
				read(part)
			}
			return
		}
		some = true
		safe = safe && known && s.script && !s.tag && s.quote == 0
		known = true
	}
	for _, v := range args {
		read(v)
	}
	return safe && some
}

// pieces returns what a temporary was put together from, or nil when it is
// not a text built in pieces.
func (l *lowerer) pieces(v ir.Value) []ir.Value {
	p, ok := v.(ir.Place)
	if !ok || !p.IsTemp() || len(p.Path) > 0 {
		return nil
	}
	for _, blk := range slices.Backward(l.b.fn.Blocks) {
		for i := range slices.Backward(blk.Instrs) {
			in := &blk.Instrs[i]
			if in.Dst == nil || !in.Dst.IsTemp() || in.Dst.ID != p.ID || len(in.Dst.Path) > 0 {
				continue
			}
			if in.Op == ir.OpConcat {
				return in.Args
			}
			return nil
		}
	}
	return nil
}

// scriptAt reports whether a script that the function writes is open at an
// offset. It goes by the text of the file: the tags may be in the HTML around
// the code or in its strings.
func (l *lowerer) scriptAt(at uint) bool {
	if !l.scriptsRead {
		l.scripts, l.scriptsRead = findScripts(l.src), true
	}
	i, _ := slices.BinarySearchFunc(l.scripts, at, func(t scriptTag, at uint) int {
		if t.at < at {
			return -1
		}
		return 1
	})
	if i == 0 || !l.scripts[i-1].open || l.scripts[i-1].at < l.b.start {
		return false
	}
	// The tag must have ended. The > of ?>, -> and => is not its end.
	rest := l.src[l.scripts[i-1].at:at]
	for j := 1; j < len(rest); j++ {
		if rest[j] == '>' && !bytes.ContainsRune([]byte("?-="), rune(rest[j-1])) {
			return true
		}
	}
	return false
}

// findScripts returns the tags of the scripts in a file, in order.
func findScripts(src []byte) (tags []scriptTag) {
	for i := 0; i < len(src); i++ {
		next := bytes.IndexByte(src[i:], '<')
		if next < 0 {
			break
		}
		i += next
		end := min(len(src), i+len(scriptClose))
		switch text := string(src[i:end]); {
		case hasFoldPrefix(text, scriptOpen):
			tags = append(tags, scriptTag{at: uint(i), open: true})
		case hasFoldPrefix(text, scriptClose):
			tags = append(tags, scriptTag{at: uint(i)})
		}
	}
	return tags
}

// lineBefore returns the HTML that stands on the line before the code at an
// offset, without the other code on it. ok is false when what is printed
// before it is not known, as other code comes first.
func (l *lowerer) lineBefore(at uint) (line string, ok bool) {
	before := bytes.TrimRight(l.src[:at], " \t\r\n")
	for _, tag := range []string{"<?=", "<?php", "<?"} {
		if ok = hasFoldSuffix(before, tag); ok {
			before = before[:len(before)-len(tag)]
			break
		}
	}
	if !ok {
		return "", false
	}
	for {
		start := bytes.LastIndexByte(before, '\n') + 1
		end := bytes.LastIndex(before, []byte("?>"))
		if end < start {
			return string(before[start:]) + line, true
		}
		line = string(before[end+2:]) + line
		code := bytes.LastIndex(before[:end], []byte("<?"))
		if code < 0 {
			return line, true
		}
		before = before[:code]
	}
}

func hasFoldSuffix(text []byte, suffix string) bool {
	return len(text) >= len(suffix) && strings.EqualFold(string(text[len(text)-len(suffix):]), suffix)
}
