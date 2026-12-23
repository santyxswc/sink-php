/*
 * @file quote.go
 * @brief Tells whether a value escaped for a quoted literal ends up inside quotes. mysqli_real_escape_string makes a
 * value safe between quotes and nowhere else: "WHERE id = $id" is still an injection.
 * @author Santiago Caicedo
 */

package taint

import (
	"strconv"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// A kind has three bits in an item. The first is the kind itself: the data
// is dangerous wherever it goes. The second says that the data was escaped
// for a quoted literal and that nothing was seen yet of where it is put.
// The third says that the escaped data was put outside quotes, where the
// escaping does not help: at a sink it counts like the kind itself.
//
// Escaping moves a kind from the first bit to the second. Building a
// string moves it on: to the third bit where the value stands outside
// quotes, and away where it stands inside them.
const (
	escapedShift = MaxKinds
	bareShift    = 2 * MaxKinds
	plainKinds   = Kinds(1)<<MaxKinds - 1
)

// planes returns the three bits of each of some kinds.
func planes(k Kinds) Kinds {
	k &= plainKinds
	return k | k<<escapedShift | k<<bareShift
}

// live returns the kinds that count at a sink: the ones never escaped and
// the ones escaped and then put outside quotes.
func (k Kinds) live() Kinds { return (k | k>>bareShift) & plainKinds }

// carry returns what becomes of the kinds k of a value handed to a function
// whose summary says m about the parameter. A parameter starts with the
// first two bits of every kind, so m tells what the function does to data
// that was not escaped and to data that was:
//
//   - the first bit in m: data that was not escaped comes out as it is;
//   - the second: escaped data comes out with nothing new known about it,
//     or the function escapes the data itself;
//   - the third: the function puts the data outside quotes.
//
// A function that wraps its parameter in quotes has the first bit only:
// escaped data that goes through it is safe for good.
func carry(k, m Kinds) Kinds {
	kPlain, kEscaped, kBare := k&plainKinds, k>>escapedShift&plainKinds, k>>bareShift&plainKinds
	mPlain, mEscaped, mBare := m&plainKinds, m>>escapedShift&plainKinds, m>>bareShift&plainKinds

	plain := kPlain & mPlain
	escaped := kEscaped&mEscaped | kPlain&mEscaped&^mPlain
	bare := kPlain&mBare&^mPlain | kEscaped&mBare | kBare&(mEscaped|mBare)
	return plain | escaped<<escapedShift | bare<<bareShift
}

// escape returns the fact after a function that escapes for a quoted
// literal: the kinds it handles are safe inside quotes from here on.
func (f fact) escape(kinds Kinds) fact {
	if kinds == 0 || len(f) == 0 {
		return f
	}
	out := make(fact, len(f))
	for i, it := range f {
		moved := it.kinds.live() & kinds
		it.kinds = it.kinds&^(moved|moved<<bareShift) | moved<<escapedShift
		out[i] = it
	}
	return out
}

// unescape returns the fact after a function that takes the escaping away. In
// what comes from a parameter the kind gets the third bit: the first one says
// nothing about data that was escaped (see carry).
func (f fact) unescape() fact {
	return f.each(func(it item) item {
		moved := it.kinds >> escapedShift & plainKinds
		it.kinds &^= moved << escapedShift
		if it.label == labelSource {
			it.kinds |= moved
		} else {
			it.kinds |= moved << bareShift
		}
		return it
	})
}

// each returns the fact with a function applied to its items.
func (f fact) each(do func(item) item) fact {
	out := make(fact, len(f))
	for i, it := range f {
		out[i] = do(it)
	}
	return out
}

// bare returns the fact of a value that is put outside quotes: escaping
// did not help. The items it changes get a step that says so. The kinds of the
// page are left as they are: what json_encode gives is safe or not depending on
// where it is printed (see outsideScripts).
func (f fact) bare(path string, span ir.Span, page Kinds) fact {
	changed := false
	for _, it := range f {
		if it.kinds>>escapedShift&plainKinds&^page != 0 {
			changed = true
		}
	}
	if !changed {
		return f
	}
	out := make(fact, len(f))
	for i, it := range f {
		if moved := it.kinds >> escapedShift & plainKinds &^ page; moved != 0 {
			it.kinds = it.kinds&^(moved<<escapedShift) | moved<<bareShift
			if it.label == labelSource {
				it.why = it.why.extend(path, span, "placed outside quotes, where the escaping does not protect")
			}
		}
		out[i] = it
	}
	return out
}

// quoted returns the fact of a value that is put between quotes: what was
// escaped is safe there. The kinds of the page are left as they are.
func (f fact) quoted(page Kinds) fact {
	keep := plainKinds | planes(page)
	changed := false
	for _, it := range f {
		if it.kinds&^keep != 0 {
			changed = true
		}
	}
	if !changed {
		return f
	}
	var out fact
	for _, it := range f {
		if it.kinds &= keep; it.kinds != 0 {
			out = append(out, it)
		}
	}
	return out
}

// outsideScripts returns the fact of a value that is printed where it is read
// as HTML: what json_encode did to it does not help.
func (f fact) outsideScripts(page Kinds) fact {
	return f.each(func(it item) item {
		moved := it.kinds >> escapedShift & page
		it.kinds = it.kinds&^(moved<<escapedShift) | moved<<bareShift
		return it
	})
}

// keepsTags reports whether a call of json_encode leaves </script> as it is.
// It writes / as \/ unless it is told not to. Flags that are not known count
// as telling it.
func (a *analysis) keepsTags(in *ir.Instr) bool {
	if len(in.Args) < 2 {
		return false
	}
	keeps, safe := false, false
	var read func(v ir.Value) bool // false when a flag is not known
	read = func(v ir.Value) bool {
		switch v := v.(type) {
		case ir.Const:
			if v.Kind == ir.ConstInt && v.Alias == "" {
				n, err := strconv.ParseInt(v.Text, 0, 64)
				keeps, safe = keeps || n&64 != 0, safe || n&1 != 0
				return err == nil
			}
			name := lastPart(v.Text)
			keeps, safe = keeps || name == "JSON_UNESCAPED_SLASHES", safe || name == "JSON_HEX_TAG"
			return strings.HasPrefix(name, "JSON_")
		case ir.Place:
			if !v.IsTemp() {
				return false
			}
			for _, blk := range a.fn.Blocks {
				if at := definition(blk, v.ID, len(blk.Instrs)); at >= 0 {
					made := &blk.Instrs[at]
					return made.Op == ir.OpBinary && made.Name == "|" && len(made.Args) == 2 && read(made.Args[0]) && read(made.Args[1])
				}
			}
		}
		return false
	}
	known := read(in.Args[1])
	return !safe && (keeps || !known)
}

// quoteState is where a piece of text leaves its reader: outside quotes or
// inside a literal.
type quoteState uint8

const (
	quoteNone    quoteState = iota // outside quotes
	quoteSingle                    // inside '...'
	quoteDouble                    // inside "..."
	quoteUnknown                   // cannot be told
)

// scanQuotes follows the quotes of a constant piece of a string. Backticks
// are not followed: they quote names, and escaping for a literal does not
// protect a value placed between them.
func scanQuotes(s quoteState, text string) quoteState {
	if s == quoteUnknown {
		return s
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case s != quoteNone && c == '\\':
			i++ // an escaped character does not end the literal
		case s == quoteNone && c == '\'':
			s = quoteSingle
		case s == quoteNone && c == '"':
			s = quoteDouble
		case s == quoteSingle && c == '\'', s == quoteDouble && c == '"':
			s = quoteNone
		}
	}
	return s
}

// after returns the state after a value whose own text, read from outside
// quotes, ends in state end.
func after(s, end quoteState) quoteState {
	switch {
	case end == quoteNone:
		return s
	case s == quoteNone:
		return end
	case s == end && s != quoteUnknown:
		return quoteNone // the value closes the literal that was open
	}
	return quoteUnknown
}

// findEnds works out, for the variables and temporaries of the function,
// the state their text ends in: a query built in pieces may leave a quote
// open in one statement and close it in another. A variable that is given
// texts ending in different states is unknown. What the function does not
// assign, a parameter for one, is taken to be whole: every quote it opens
// it closes.
func (a *analysis) findEnds() map[string]quoteState {
	whole := func(p *ir.Place) bool {
		return p != nil && len(p.Path) == 0 && (p.Root == ir.RootVar || p.Root == ir.RootTemp || p.Root == ir.RootMerge)
	}
	assigned := map[string]bool{}
	for _, blk := range a.fn.Blocks {
		for i := range blk.Instrs {
			if dst := blk.Instrs[i].Dst; whole(dst) {
				assigned[a.key(*dst)] = true
			}
		}
	}
	ends := map[string]quoteState{}
	// endOf returns the state a value ends in, and false while that is
	// not known yet.
	endOf := func(v ir.Value) (quoteState, bool) {
		switch v := v.(type) {
		case ir.Const:
			if v.Kind == ir.ConstString {
				return scanQuotes(quoteNone, v.Text), true
			}
		case ir.Place:
			if whole(&v) {
				if key := a.key(v); assigned[key] {
					s, ok := ends[key]
					return s, ok
				}
			}
		}
		return quoteNone, true
	}
	for range 4 {
		changed := false
		for _, blk := range a.fn.Blocks {
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				if !whole(in.Dst) {
					continue
				}
				s, ok := quoteNone, true
				switch in.Op {
				case ir.OpAssign, ir.OpAssignRef:
					if len(in.Args) > 0 {
						s, ok = endOf(in.Args[0])
					}
				case ir.OpConcat:
					for _, v := range in.Args {
						end, known := endOf(v)
						if !known {
							ok = false
							break
						}
						s = after(s, end)
					}
				}
				if !ok {
					continue
				}
				key := a.key(*in.Dst)
				if old, seen := ends[key]; !seen {
					ends[key], changed = s, true
				} else if old != s && old != quoteUnknown {
					ends[key], changed = quoteUnknown, true
				}
			}
		}
		if !changed {
			break
		}
	}
	return ends
}

// concat is the transfer of a string being built from its pieces. Each
// piece that is not constant is read where it stands: outside quotes or
// inside a literal.
func (a *analysis) concat(e *env, in *ir.Instr) fact {
	if !a.eng.quoting {
		return a.readAll(e, in.Args, in.Span).loosen()
	}
	if a.u.ends == nil {
		a.u.ends = a.findEnds()
	}
	var out fact
	s := quoteNone
	for i, v := range in.Args {
		if c, ok := v.(ir.Const); ok {
			if c.Kind == ir.ConstString {
				s = scanQuotes(s, c.Text)
			}
			continue
		}
		f := a.readText(e, v, in.Span)
		if a.eng.queries != 0 && a.quotedName(in, i) {
			f = f.without(a.eng.queries)
		}
		switch {
		case i == 0:
			// Nothing stands before the first piece: it is the text
			// built so far, or a value whose place is decided by
			// whoever uses the result.
		case s == quoteNone:
			f = f.bare(a.path, in.Span, a.eng.model.Response)
		case s == quoteSingle || s == quoteDouble:
			f = f.quoted(a.eng.model.Response)
		}
		out = join(out, f)
		end := quoteNone
		if p, ok := v.(ir.Place); ok {
			switch {
			case len(p.Path) == 0:
				end = a.u.ends[a.key(p)] // a variable of another scope is taken to be whole
			case i == 0:
				// The text so far is kept in a property or an element,
				// which findEnds does not follow: it may leave a quote
				// open.
				end = quoteUnknown
			}
		}
		s = after(s, end)
	}
	return out.loosen() // a text has no columns
}

// quotedName reports whether a piece of a text is put between backticks after
// the ones it has were doubled or taken out, as the name of a table is. There a
// backslash means nothing, so the name cannot end before its last backtick.
func (a *analysis) quotedName(in *ir.Instr, i int) bool {
	if i == 0 || i+1 >= len(in.Args) {
		return false
	}
	before, okBefore := constString(in.Args, i-1)
	next, okNext := constString(in.Args, i+1)
	p, ok := in.Args[i].(ir.Place)
	if !okBefore || !okNext || !ok || len(p.Path) > 0 || !strings.HasSuffix(before, "`") || !strings.HasPrefix(next, "`") {
		return false
	}
	made := a.lastValue(in, p)
	if made == nil || calledFunction(made) != "str_replace" || len(made.Args) != 3 || !a.eng.prog.builtin(made.Call) {
		return false
	}
	from, okFrom := constString(made.Args, 0)
	to, okTo := constString(made.Args, 1)
	return okFrom && okTo && from == "`" && (to == "" || to == "``")
}

// lastValue returns the instruction that computed a value, when it is in the
// same block as the one that uses it, or the value is a temporary.
func (a *analysis) lastValue(use *ir.Instr, p ir.Place) *ir.Instr {
	for _, blk := range a.fn.Blocks {
		end := len(blk.Instrs)
		if !p.IsTemp() {
			for end = 0; end < len(blk.Instrs) && &blk.Instrs[end] != use; end++ {
			}
			if end == len(blk.Instrs) {
				continue
			}
		}
		for i := end - 1; i >= 0; i-- {
			in := &blk.Instrs[i]
			if in.Dst == nil || idOf(*in.Dst) != idOf(p) {
				continue
			}
			if from, ok := onlyArg(in); ok && len(in.Dst.Path) == 0 && from.IsTemp() {
				return a.lastValue(use, from) // $name = str_replace(...)
			}
			if len(in.Dst.Path) > 0 {
				return nil
			}
			return in
		}
	}
	return nil
}

// onlyArg returns the place that an assignment copies.
func onlyArg(in *ir.Instr) (ir.Place, bool) {
	if in.Op != ir.OpAssign || len(in.Args) != 1 {
		return ir.Place{}, false
	}
	p, ok := in.Args[0].(ir.Place)
	return p, ok
}
