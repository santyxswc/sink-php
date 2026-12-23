/*
 * @file copy.go
 * @brief Checks made on a copy: after $v = $_GET['id'], what a test says about $v holds for $_GET['id'] too, and a
 * loop that stops at the first bad element says something about the whole array.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"

	"github.com/santyxswc/sink-php/internal/ir"
)

// pair is a variable that somewhere takes the value of another place. The
// state keeps, for each pair, the kinds for which "if the variable passes a
// check, so does the place" holds: all of them right after the copy, and the
// ones the place has passed itself on the ways where there is no copy, as
// when
//
//	$v = null; if (isset($_GET['id'])) { $v = $_GET['id']; }
//
// It is kept as a guard, so that two ways that join keep what both know.
type pair struct {
	of   ir.Place // the variable
	from ir.Place // what it is a copy of, or the array it is an element of
	key  string

	// element is set for the variable of a foreach. The state says then what
	// the elements seen so far have passed.
	element bool
}

// elementsOf marks the guard about the elements of an array, whose keys were
// not checked.
const elementsOf = "*"

// current marks the guard that says that the variable of a foreach still is
// the element, and not something the body put in it.
const current = " now"

// maxPairs bounds the copies that are followed in one function.
const maxPairs = 64

// copyable reports whether a place may be the variable of a pair.
func copyable(p ir.Place) bool {
	return len(p.Path) == 0 && (p.Root == ir.RootVar && p.Name != "this" || p.Root == ir.RootMerge)
}

// findCopies looks for the copies and loops that tell something. tested are
// the variables that some check is about; a copy of a copy counts.
func (a *analysis) findCopies(tested map[cellID]bool, note func(ir.Place)) {
	if len(a.guardKeys) == 0 {
		return
	}
	seen := map[string]bool{}
	for more := true; more; {
		more = false
		for _, blk := range a.fn.Blocks {
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				element := in.Op == ir.OpIter && in.Name == "value"
				if in.Op != ir.OpAssign && !element || in.Dst == nil || !copyable(*in.Dst) {
					continue
				}
				from, ok := in.Args[0].(ir.Place)
				if !ok || !tested[idOf(*in.Dst)] && (element || !a.guardable(from)) || from.Root != ir.RootMerge && !fixedPlace(from) || idOf(from) == idOf(*in.Dst) {
					continue
				}
				sign := "="
				if element {
					sign = "in"
				}
				key := guardPrefix + in.Dst.String() + " " + sign + " " + from.String()
				if seen[key] {
					continue
				}
				if len(a.pairs) >= maxPairs {
					return
				}
				seen[key], more = true, true
				a.pairs = append(a.pairs, pair{of: *in.Dst, from: from, key: key, element: element})
				if from.Root != ir.RootMerge {
					note(from)
				}
				if copyable(from) {
					tested[idOf(from)] = true
				}
			}
		}
	}
	a.findLoops()
}

// guardable reports whether some check is about a place.
func (a *analysis) guardable(p ir.Place) bool {
	return slices.Contains(a.guardKeys[a.key(p)], guardPrefix+p.String())
}

// fixedPlace reports whether guards can be kept for a place.
func fixedPlace(p ir.Place) bool {
	_, ok := checkable(p)
	return ok
}

// findLoops notes, for each loop with a pair, the blocks it is entered from
// and the one that ends it.
func (a *analysis) findLoops() {
	for i, pr := range a.pairs {
		if !pr.element {
			continue
		}
		for _, blk := range a.fn.Blocks {
			if blk.Term.Kind != ir.TermBranch || len(blk.Term.Succs) != 2 || len(blk.Instrs) == 0 {
				continue
			}
			it := &blk.Instrs[len(blk.Instrs)-1]
			if it.Op != ir.OpIter || it.Name != "valid" || !samePlace(it.Args[0], pr.from) || !a.takes(blk.Term.Succs[0], pr) {
				continue
			}
			if a.loops == nil {
				a.loops, a.enters = map[int][]int{}, map[int][]int{}
			}
			a.loops[blk.ID] = append(a.loops[blk.ID], i)
			for _, p := range blk.Preds {
				if !a.reaches(blk.Term.Succs[0], p, blk.ID) {
					a.enters[p] = append(a.enters[p], i)
				}
			}
		}
	}
}

// samePlace reports whether a value is a place.
func samePlace(v ir.Value, p ir.Place) bool {
	q, ok := v.(ir.Place)
	return ok && q.Root == p.Root && q.ID == p.ID && q.Name == p.Name && slices.EqualFunc(q.Path, p.Path, sameAccessor)
}

// sameAccessor reports whether two steps of a path are written the same.
func sameAccessor(a, b ir.Accessor) bool {
	if a.Kind != b.Kind || a.Kind != ir.AccIndex && a.Name != b.Name {
		return false
	}
	switch k := a.Key.(type) {
	case ir.Const:
		other, ok := b.Key.(ir.Const)
		return ok && k.Kind == other.Kind && k.Text == other.Text
	case ir.Place:
		return samePlace(b.Key, k)
	}
	return b.Key == nil
}

// takes reports whether a block starts an iteration with the variable of a
// pair as the element.
func (a *analysis) takes(b int, pr pair) bool {
	return slices.ContainsFunc(a.fn.Blocks[b].Instrs, func(in ir.Instr) bool {
		return in.Op == ir.OpIter && in.Name == "value" && in.Dst != nil && samePlace(*in.Dst, pr.of) && samePlace(in.Args[0], pr.from)
	})
}

// reaches reports whether control may go from a block to another without
// going through a third one.
func (a *analysis) reaches(from, to, without int) bool {
	seen := map[int]bool{without: true}
	todo := []int{from}
	for len(todo) > 0 {
		b := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if seen[b] {
			continue
		}
		if b == to {
			return true
		}
		seen[b] = true
		todo = append(append(todo, a.fn.Blocks[b].Term.Succs...), a.fn.Blocks[b].Handlers...)
	}
	return false
}

// noteCopy records what one instruction says about the pairs, once its result
// is stored.
func (a *analysis) noteCopy(e *env, in *ir.Instr) {
	if len(a.pairs) == 0 || in.Dst == nil || len(in.Args) == 0 || in.Op != ir.OpAssign && in.Op != ir.OpIter {
		return
	}
	for i := range a.pairs {
		pr := &a.pairs[i]
		if !samePlace(*in.Dst, pr.of) || !samePlace(in.Args[0], pr.from) {
			continue
		}
		switch {
		case in.Op == ir.OpAssign && !pr.element:
			e.set(pr.key, guardCell(a.all))
		case in.Op == ir.OpIter && pr.element && in.Name == "value":
			e.set(pr.key, cell{}) // a new element, not checked yet
			e.set(pr.key+current, guardCell(a.all))
		}
	}
}

// forget drops what was known of the pairs of a place that is written.
func (a *analysis) forget(e *env, dst ir.Place) {
	a.lowerFlags(e, dst)
	for i := range a.pairs {
		pr := &a.pairs[i]
		if idOf(pr.of) != idOf(dst) && idOf(pr.from) != idOf(dst) {
			continue
		}
		if pr.element {
			e.set(pr.key+current, cell{})
			if idOf(pr.from) != idOf(dst) {
				continue // what the element has passed before still counts
			}
		}
		left := Kinds(0)
		if idOf(pr.from) != idOf(dst) && len(pr.from.Path) > 0 {
			left = guardKinds(e.m[guardPrefix+pr.from.String()])
		}
		if left != guardKinds(e.m[pr.key]) {
			e.set(pr.key, guardCell(left))
		}
	}
}

// spread applies to the pairs of a place a check that it has passed.
func (a *analysis) spread(e *env, r *refinement) {
	for i := range a.pairs {
		pr := &a.pairs[i]
		known := guardKinds(e.m[pr.key])
		switch {
		case samePlace(r.place, pr.of) && pr.element:
			e.set(pr.key, guardCell(known|r.kinds&guardKinds(e.m[pr.key+current])))
		case samePlace(r.place, pr.of):
			if kinds := known & r.kinds; kinds != 0 && !a.passed(e, pr.from, kinds) {
				a.learn(e, &refinement{place: pr.from, kinds: kinds})
			}
		case samePlace(r.place, pr.from) && !pr.element:
			e.set(pr.key, guardCell(known|r.kinds))
			// The copy has the same value, if it is one.
			if known == a.all && !a.passed(e, pr.of, r.kinds) {
				a.learn(e, &refinement{place: pr.of, kinds: r.kinds})
			}
		}
	}
}

// passed reports whether a place is known to have passed a check already.
func (a *analysis) passed(e *env, p ir.Place, kinds Kinds) bool {
	if len(p.Path) == 0 && a.source(p) == nil {
		for _, it := range e.m[a.key(p)].flat() {
			if it.kinds&planes(kinds) != 0 {
				return false
			}
		}
		return true
	}
	return kinds&^guardKinds(e.m[guardPrefix+p.String()]) == 0
}

// crossed applies what taking a way out of a block says about the loops.
func (a *analysis) crossed(e *env, blk *ir.Block, succ int) {
	for _, i := range a.enters[blk.ID] {
		if pr := &a.pairs[i]; a.loopAt(blk.Term.Succs[succ], i) {
			e.set(pr.key, guardCell(a.all)) // no element was seen yet
		}
	}
	if succ != 1 {
		return
	}
	for _, i := range a.loops[blk.ID] {
		pr := &a.pairs[i]
		kinds := guardKinds(e.m[pr.key])
		if kinds == 0 {
			continue
		}
		key := guardPrefix + pr.from.String() + elementsOf
		e.set(key, guardCell(guardKinds(e.m[key])|kinds))
		for j := range a.pairs {
			// The array may be a copy itself.
			if q := &a.pairs[j]; !q.element && samePlace(pr.from, q.of) && q.from.Root != ir.RootMerge {
				key := guardPrefix + q.from.String() + elementsOf
				e.set(key, guardCell(guardKinds(e.m[key])|kinds&guardKinds(e.m[q.key])))
			}
		}
	}
}

// loopAt reports whether a block is the head of the loop of a pair.
func (a *analysis) loopAt(b, i int) bool { return slices.Contains(a.loops[b], i) }

// elements returns the kinds that the elements of an array are known not to
// have; a place inside the array is one of them.
func (a *analysis) elements(e *env, p ir.Place) Kinds {
	if len(a.loops) == 0 {
		return 0
	}
	kinds := guardKinds(e.m[guardPrefix+p.String()+elementsOf])
	for n := len(p.Path) - 1; n >= 0; n-- {
		outer := p
		outer.Path = p.Path[:n]
		kinds |= guardKinds(e.m[guardPrefix+outer.String()+elementsOf])
	}
	return kinds
}
