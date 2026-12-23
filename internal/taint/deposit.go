/*
 * @file deposit.go
 * @brief What a function keeps from its inputs beyond the request: function remember($v) { $_SESSION['v'] = $v; }
 * keeps there whatever its callers give it.
 * @author Santiago Caicedo
 */

package taint

import (
	"cmp"
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// shelf is an element of the session or a column of a table.
type shelf struct {
	store string // the variable, or the table with its prefix
	name  string // empty for all of it
}

// deposit says that a function keeps an input on a shelf.
type deposit struct {
	from  slot
	to    shelf
	kinds Kinds
	shown string // how the place is named in a trace
}

// maxDeposits bounds how many deposits a summary has.
const maxDeposits = 128

// deposits notes the inputs of the function among what is kept on a shelf.
// It takes an element that is known: a function that keeps any key it is given
// would make every element of the session hold what one caller gave it.
func (a *analysis) deposits(to shelf, f fact, shown string) {
	if to.name == "" {
		return
	}
	for _, it := range f {
		from, isInput := a.slotOf(it.label)
		if !isInput {
			continue
		}
		key := deposit{from: from, to: to}
		d := a.draft.deposits[key]
		if d == nil {
			if len(a.draft.deposits) >= maxDeposits {
				return
			}
			if a.draft.deposits == nil {
				a.draft.deposits = map[deposit]*deposit{}
			}
			d = &deposit{from: from, to: to, shown: shown}
			a.draft.deposits[key] = d
		}
		d.kinds |= it.kinds
	}
}

// sortedDeposits returns the deposits of a draft in a fixed order.
func (d *draft) sortedDeposits() []deposit {
	var out []deposit
	for _, it := range d.deposits {
		out = append(out, *it)
	}
	slices.SortFunc(out, func(a, b deposit) int {
		return cmp.Or(a.from.compare(b.from), strings.Compare(a.to.store, b.to.store), strings.Compare(a.to.name, b.to.name))
	})
	return out
}

// sameDeposit reports whether two deposits tell a caller the same thing.
func sameDeposit(a, b deposit) bool { return a.from == b.from && a.to == b.to && a.kinds == b.kinds }

// deposited keeps what a call gives to a function that keeps it.
func (a *analysis) deposited(span ir.Span, list []deposit, read func(slot) fact, desc string) {
	if !a.report {
		return
	}
	for _, d := range list {
		f := keep(read(d.from), d.kinds)
		if len(f) == 0 {
			continue
		}
		if strings.HasPrefix(d.to.store, tablePrefix) {
			f = f.loosen()
		}
		f = f.step(a.path, span, "stored in "+d.shown+" by `"+desc+"`")
		a.shelve(d.to, f)
		a.deposits(d.to, f, d.shown)
	}
}

// shelve keeps the request data of a fact on a shelf, for the scripts that
// read it later.
func (a *analysis) shelve(to shelf, f fact) {
	if strings.HasPrefix(to.store, tablePrefix) {
		f = a.storedForm(f)
	}
	if f = f.sourced(a.all); len(f) == 0 {
		return
	}
	if a.kept == nil {
		a.kept = map[string]*kept{}
	}
	if a.kept[to.store] == nil {
		a.kept[to.store] = &kept{}
	}
	a.kept[to.store].add(to.name, f)
}
