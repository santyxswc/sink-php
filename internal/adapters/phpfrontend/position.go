/*
 * @file position.go
 * @brief Conversion of tree-sitter points (zero-based rows, byte columns) to domain positions (one-based, columns
 * in code points), with a per-line cache so very long lines stay linear.
 * @author Santiago Caicedo
 */

package phpfrontend

import (
	ts "github.com/tree-sitter/go-tree-sitter"

	"github.com/santyxswc/sink-php/internal/domain"
	"github.com/santyxswc/sink-php/internal/ir"
)

// markStep is the distance in bytes between two entries of the table of a
// positioner.
const markStep = 256

// positioner converts byte offsets to positions. A column is a count of
// code points, and counting them from the start of the line at every
// question would cost quadratic time on a minified file, one line of a
// megabyte. The positioner counts the file once instead, keeps the count at
// every markStep bytes, and answers each question from the nearest entry.
type positioner struct {
	src   []byte
	plain bool  // every byte is a character of its own; known once marks is there
	marks []int // marks[i] is the number of code points that start in src[:i*markStep]
}

// starts counts the code points that start in b: every byte that is not a
// continuation byte. Unlike utf8.RuneCount, the count of a text is the sum
// of the counts of its pieces wherever it is cut.
func starts(b []byte) int {
	n := 0
	for _, c := range b {
		if c&0xC0 != 0x80 {
			n++
		}
	}
	return n
}

// before returns the number of code points that start before an offset.
func (p *positioner) before(offset uint) int {
	if p.marks == nil {
		p.marks = make([]int, 0, len(p.src)/markStep+1)
		n := 0
		for at := 0; ; at += markStep {
			p.marks = append(p.marks, n)
			if at+markStep > len(p.src) {
				break
			}
			n += starts(p.src[at : at+markStep])
		}
		p.plain = n+starts(p.src[(len(p.marks)-1)*markStep:]) == len(p.src)
	}
	if p.plain {
		return int(offset) // #nosec G115 -- bounded by the file size limit
	}
	i := offset / markStep
	return p.marks[i] + starts(p.src[i*markStep:offset])
}

func (p *positioner) position(offset uint, point ts.Point) domain.Position {
	offset = min(offset, uint(len(p.src)))
	start := offset - min(point.Column, offset)
	return domain.Position{
		Line:   int(point.Row) + 1, // #nosec G115 -- bounded by the file size limit
		Column: p.before(offset) - p.before(start) + 1,
	}
}

func (p *positioner) span(n *ts.Node) ir.Span {
	start := p.position(n.StartByte(), n.StartPosition())
	end := p.position(n.EndByte(), n.EndPosition())
	return ir.Span{Start: start, End: end}
}
