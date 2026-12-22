/*
 * @file flag.go
 * @brief Checks whose answer is kept in a variable: $ok = ctype_digit($id); if ($ok) { ... }.
 * @author Santiago Caicedo
 */

package taint

import (
	"maps"
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// flag is a variable that some branch tests, and a place that a check is
// about. The state keeps the kinds for which "if the variable is true, the
// place has passed" holds. It holds for all of them where the variable is
// false, so that what "a && b" is lowered to,
//
//	if (ctype_digit($id)) { $m = $c; } else { $m = false; }
//
// keeps it after the two ways join. It is kept as a guard, as a pair is.
type flag struct {
	of    ir.Place
	about ir.Place
	key   string
}

// flagValue is what an assignment to a flag gives it: the checks it is the answer
// of, and the flags that must be true for it to be.
type flagValue struct {
	checks []refinement
	flags  []ir.Place
	never  bool // it is false
}

// maxFlags bounds the flags and places that are followed in one function.
const maxFlags = 64

// maxApart bounds how far a check may be from where its answer is kept.
const maxApart = 4

// findFlags looks for the variables that are tested and the checks that they
// keep the answer of.
func (a *analysis) findFlags(note func(ir.Place)) {
	flags := map[cellID]ir.Place{}
	for _, checks := range a.refine {
		for _, r := range checks {
			if r.falsy && copyable(r.place) {
				flags[idOf(r.place)] = r.place
			}
		}
	}
	if len(flags) == 0 {
		return
	}
	about := map[string]ir.Place{}
	values := map[*ir.Instr]flagValue{}
	for more := true; more; {
		more = false
		for _, blk := range a.fn.Blocks {
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				if in.Op != ir.OpAssign || in.Dst == nil || len(in.Dst.Path) > 0 {
					continue
				}
				if _, isFlag := flags[idOf(*in.Dst)]; !isFlag {
					continue
				}
				if _, done := values[in]; done {
					continue
				}
				v := a.flagValue(blk, i)
				values[in], more = v, true
				for _, f := range v.flags {
					flags[idOf(f)] = f
				}
				for _, r := range v.checks {
					about[r.place.String()] = r.place
				}
			}
		}
	}
	useful := map[cellID]bool{}
	for more := true; more; {
		more = false
		for in, v := range values {
			id := idOf(*in.Dst)
			if !useful[id] && (v.never || len(v.checks) > 0 ||
				slices.ContainsFunc(v.flags, func(p ir.Place) bool { return useful[idOf(p)] })) {
				useful[id], more = true, true
			}
		}
	}
	maps.DeleteFunc(flags, func(id cellID, _ ir.Place) bool { return !useful[id] })
	if len(flags) == 0 {
		return
	}
	// A check that is a branch of its own may be what makes a flag true.
	for _, id := range slices.Sorted(maps.Keys(a.refine)) {
		for _, r := range a.refine[id] {
			if !r.falsy {
				about[r.place.String()] = r.place
			}
		}
	}
	if len(about) == 0 || len(flags)*len(about) > maxFlags {
		return
	}
	a.flagValues = values
	for _, name := range sortedKeys(about) {
		place := about[name]
		note(place)
		for _, f := range sortedFlags(flags) {
			if idOf(f) != idOf(place) {
				a.flags = append(a.flags, flag{of: f, about: place, key: guardPrefix + f.String() + " ? " + name})
			}
		}
	}
}

// sortedFlags returns the flags in an order that is always the same.
func sortedFlags(flags map[cellID]ir.Place) []ir.Place {
	return slices.SortedFunc(maps.Values(flags), func(a, b ir.Place) int { return strings.Compare(a.String(), b.String()) })
}

// flagValue reads the assignment of a flag at an index of a block.
func (a *analysis) flagValue(blk *ir.Block, i int) (out flagValue) {
	switch v := blk.Instrs[i].Args[0].(type) {
	case ir.Const:
		value, known := truth(v)
		out.never = known && !value
	case ir.Place:
		if copyable(v) {
			out.flags = []ir.Place{v}
			break
		}
		if !v.IsTemp() || len(v.Path) > 0 {
			break
		}
		def, holds := behindAt(blk, v.ID, i)
		if def < 0 || i-def > maxApart {
			break
		}
		in := &blk.Instrs[def]
		if in.Op == ir.OpBinary && in.Name == "&" && holds {
			for _, arg := range in.Args {
				if p, ok := arg.(ir.Place); ok && copyable(p) {
					out.flags = append(out.flags, p)
				}
			}
			break
		}
		for _, r := range a.refinements(blk, def, holds) {
			if r.onTrue && !r.falsy && !a.writesBetween(blk, def, i, r.place) {
				out.checks = append(out.checks, r)
			}
		}
	}
	return out
}

// writesBetween reports whether the instructions between two of a block write
// the variable of a place.
func (a *analysis) writesBetween(blk *ir.Block, from, to int, p ir.Place) bool {
	part := *blk
	part.Instrs = blk.Instrs[:to]
	return a.writesAfter(&part, from, p)
}

// flagged returns what an instruction makes known of the flags it assigns, to
// be stored once it has run.
func (a *analysis) flagged(e *env, in *ir.Instr) map[string]Kinds {
	v, ok := a.flagValues[in]
	if !ok {
		return nil
	}
	out := map[string]Kinds{}
	for i := range a.flags {
		f := &a.flags[i]
		if !samePlace(*in.Dst, f.of) {
			continue
		}
		if v.never {
			out[f.key] = a.all
			continue
		}
		kinds := a.cleanOf(e, f.about)
		for _, r := range v.checks {
			if samePlace(r.place, f.about) && a.trusts(e, &r) {
				kinds |= r.kinds
			}
		}
		for j := range a.flags {
			g := &a.flags[j]
			if !samePlace(g.about, f.about) {
				continue
			}
			for _, from := range v.flags {
				if samePlace(from, g.of) {
					kinds |= guardKinds(e.m[g.key])
				}
			}
		}
		out[f.key] = kinds
	}
	return out
}

// cleanOf returns the kinds that a place is known not to have.
func (a *analysis) cleanOf(e *env, p ir.Place) Kinds {
	if len(p.Path) > 0 || a.source(p) != nil {
		return guardKinds(e.m[guardPrefix+p.String()])
	}
	kinds := a.all
	for _, it := range e.m[a.key(p)].flat() {
		kinds &^= anyForm(it.kinds)
	}
	return kinds
}

// lowerFlags forgets what was known of the flags when a place is written.
func (a *analysis) lowerFlags(e *env, dst ir.Place) {
	for i := range a.flags {
		f := &a.flags[i]
		if idOf(f.of) == idOf(dst) || idOf(f.about) == idOf(dst) {
			if _, has := e.m[f.key]; has {
				e.set(f.key, cell{})
			}
		}
	}
}

// keepsFlags notes that a place has passed a check: whatever its flags are, that
// they are true says no more than what is known, and it is still known where
// this way joins one that makes them false.
func (a *analysis) keepsFlags(e *env, r *refinement) {
	for i := range a.flags {
		if f := &a.flags[i]; samePlace(f.about, r.place) {
			if old := guardKinds(e.m[f.key]); old|r.kinds != old {
				e.set(f.key, guardCell(old|r.kinds))
			}
		}
	}
}

// raised applies what a variable that turns out to be true says.
func (a *analysis) raised(e *env, p ir.Place) {
	for i := range a.flags {
		f := &a.flags[i]
		if !samePlace(p, f.of) {
			continue
		}
		if kinds := guardKinds(e.m[f.key]); kinds != 0 {
			a.learn(e, &refinement{place: f.about, kinds: kinds})
		}
	}
}
