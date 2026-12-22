/*
 * @file schedule.go
 * @brief Call graph of the program and the order its functions are analyzed in: callees before callers, with the
 * functions that do not depend on each other at the same time.
 * @author Santiago Caicedo
 */

package taint

import (
	"slices"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// callee returns what the model knows a call by, and the class of the object
// or the class named in the call when it is certain.
func (a *analysis) callee(c *ir.Call) (k matchKey, class string) {
	switch c.Kind {
	case ir.CallMethod:
		return matchKey{MatchMethod, strings.ToLower(c.Name)}, a.typeOf(c.Receiver)
	case ir.CallStatic:
		return matchKey{MatchMethod, strings.ToLower(c.Name)}, a.known(normName(c.Class))
	case ir.CallNew:
		return matchKey{MatchMethod, "__construct"}, a.known(normName(c.Class))
	}
	return matchKey{MatchFunction, normName(c.Name)}, ""
}

// targets returns the functions of the program that a call may run.
func (a *analysis) targets(c *ir.Call) []*unit {
	if c.Partial {
		return nil
	}
	prog := a.eng.prog
	k, class := a.callee(c)
	switch {
	case c.Kind == ir.CallFunction:
		if c.NSName != "" {
			if found := prog.function(normName(c.NSName), a.u.file); len(found) > 0 {
				return found
			}
		}
		return prog.function(k.name, a.u.file)
	case c.Kind == ir.CallDynamic:
		// $f(...) where $f holds one closure of this function is a call
		// to that closure.
		if t := a.closureOf(c.Callee); t != nil {
			return []*unit{t}
		}
	case k.name == "":
	case class != "":
		return prog.findMethod(class, k.name)
	case c.Kind == ir.CallMethod && !strings.HasPrefix(k.name, "__"):
		// The type of the object is not known. If only a few classes of
		// the program have a method with this name, it is likely one of
		// them.
		if candidates := prog.methods[k.name]; len(candidates) <= maxCandidates {
			return candidates
		}
	}
	return nil
}

// link is a call or an include of a function, resolved to the functions of
// the program it may run and the constants it gives to each.
type link struct {
	in       *ir.Instr
	targets  []*unit
	requests []request
}

// links resolves the calls and includes of a unit that control may reach.
func (eng *Engine) links(u *unit) []link {
	a := &analysis{eng: eng, u: u, fn: u.fn, path: u.file.Path}
	a.inferTypes()
	var out []link
	for i, reached := range reachable(u.fn) {
		if !reached {
			continue
		}
		blk := u.fn.Blocks[i]
		for j := range blk.Instrs {
			switch in := &blk.Instrs[j]; in.Op {
			case ir.OpInclude:
				if found := a.includeTargets(in); len(found) > 0 {
					out = append(out, link{in: in, targets: found})
				}
			case ir.OpCall:
				found := a.targets(in.Call)
				if len(found) == 0 {
					continue
				}
				l := link{in: in, targets: found, requests: make([]request, len(found))}
				for n, t := range found {
					l.requests[n] = a.constants(t, in)
				}
				out = append(out, l)
			}
		}
	}
	return out
}

// reachable returns which blocks of a function some path from its entry
// leads to.
func reachable(fn *ir.Function) []bool {
	reached := make([]bool, len(fn.Blocks))
	if len(reached) == 0 {
		return reached
	}
	reached[0] = true
	todo := []int{0}
	for len(todo) > 0 {
		blk := fn.Blocks[todo[len(todo)-1]]
		todo = todo[:len(todo)-1]
		for _, next := range [][]int{blk.Term.Succs, blk.Handlers} {
			for _, n := range next {
				if !reached[n] {
					reached[n] = true
					todo = append(todo, n)
				}
			}
		}
	}
	return reached
}

// resolve builds the call graph. A call may ask for a variant of a function,
// whose calls are then resolved too.
func (eng *Engine) resolve() {
	for from := 0; from < len(eng.prog.units); {
		units := eng.prog.units[from:]
		from += len(units)
		links := make([][]link, len(units))
		parallel(eng.workers, len(units), func(i int) {
			if eng.ctx.Err() == nil {
				links[i] = eng.links(units[i])
			}
		})
		for i, u := range units {
			if len(links[i]) == 0 {
				continue
			}
			u.callees = make(map[*ir.Instr][]*unit, len(links[i]))
			for _, l := range links[i] {
				targets := l.targets
				for n, r := range l.requests {
					if v := eng.variant(l.targets[n], r); v != l.targets[n] {
						if &targets[0] == &l.targets[0] {
							targets = slices.Clone(targets) // the index of the program shares it
						}
						targets[n] = v
					}
				}
				u.callees[l.in] = targets
				for _, t := range targets {
					if n := len(t.dependents); n == 0 || t.dependents[n-1] != u {
						t.dependents = append(t.dependents, u)
					}
				}
			}
		}
	}
}

// schedule holds the units to analyze, and hands them out in the order that
// repeats the least work: a function after the ones it calls, and a group of
// functions that call each other until it settles, before its callers.
type schedule struct {
	waiting [][]*unit // by rank
	group   []int     // first rank of the group each rank is in
	at      int       // rank handed out last
	count   int
}

// build ranks the units. Two units of one rank do not depend on each other,
// except around a recursion.
func (s *schedule) build(prog *program) {
	// Tarjan's algorithm, without recursion: components are found callees
	// first.
	units := prog.units
	n := len(units)
	needs := make([][]int32, n)
	for _, u := range units {
		for _, d := range u.dependents {
			needs[d.id] = append(needs[d.id], int32(u.id)) // #nosec G115 -- a program has far fewer functions
		}
		if u.base != nil {
			continue
		}
		for _, blk := range u.fn.Blocks {
			for i := range blk.Instrs {
				in := &blk.Instrs[i]
				if in.Op != ir.OpClosure || in.Func < 0 || in.Func >= len(u.file.Functions) {
					continue
				}
				// A closure starts from what the function that creates
				// it holds.
				if c := prog.byFile[u.file][in.Func]; c != nil {
					needs[c.id] = append(needs[c.id], int32(u.id)) // #nosec G115 -- as above
				}
			}
		}
	}
	const unseen = -1
	index, low, finish := make([]int, n), make([]int, n), make([]int, n)
	level, inner := make([]int, n), make([]int, n)
	component := make([]int, n)
	for i := range index {
		index[i], component[i] = unseen, unseen
	}
	type frame struct{ node, edge int }
	var stack []int
	var path []frame
	seen, finished, components := 0, 0, 0
	for root := range n {
		if index[root] != unseen {
			continue
		}
		path = append(path, frame{root, 0})
		for len(path) > 0 {
			f := &path[len(path)-1]
			v := f.node
			if f.edge == 0 {
				index[v], low[v] = seen, seen
				seen++
				stack = append(stack, v)
			}
			if f.edge < len(needs[v]) {
				w := int(needs[v][f.edge])
				f.edge++
				if index[w] == unseen {
					path = append(path, frame{w, 0})
				} else if component[w] == unseen {
					low[v] = min(low[v], index[w])
				}
				continue
			}
			path = path[:len(path)-1]
			finish[v] = finished
			finished++
			if len(path) > 0 {
				parent := path[len(path)-1].node
				low[parent] = min(low[parent], low[v])
			}
			if low[v] != index[v] {
				continue
			}
			start := slices.Index(stack, v)
			members := stack[start:]
			stack = stack[:start]
			for _, m := range members {
				component[m] = components
			}
			slices.SortFunc(members, func(a, b int) int { return finish[a] - finish[b] })
			depth := 0
			for _, m := range members {
				for _, w := range needs[m] {
					if component[w] != components {
						depth = max(depth, level[w]+1)
					} else if finish[w] < finish[m] {
						inner[m] = max(inner[m], inner[w]+1)
					}
				}
			}
			for _, m := range members {
				level[m] = depth
			}
			components++
		}
	}

	// Ranks: by level, then by the place inside the component.
	var widest []int
	for i := range n {
		for len(widest) <= level[i] {
			widest = append(widest, 0)
		}
		widest[level[i]] = max(widest[level[i]], inner[i]+1)
	}
	first := make([]int, len(widest))
	for l, width := range widest {
		first[l] = len(s.group)
		for range width {
			s.group = append(s.group, first[l])
		}
	}
	for i, u := range units {
		u.rank = first[level[i]] + inner[i]
	}
	s.waiting = make([][]*unit, len(s.group))
	s.at = -1
}

// push queues a unit for analysis unless it is waiting already.
func (s *schedule) push(u *unit) {
	if !u.queued {
		u.queued = true
		s.waiting[u.rank] = append(s.waiting[u.rank], u)
		s.count++
	}
}

// next returns the units to analyze now, in the order of the program, or nil
// when none is left. It goes up the ranks. At the end of a group it starts
// over while some unit of the group waits, and at the end of the ranks it
// starts over for the units that code above them queued.
func (s *schedule) next() []*unit {
	if s.count == 0 {
		return nil
	}
	pick := func(from, to int) int {
		for r := from; r < to; r++ {
			if len(s.waiting[r]) > 0 {
				return r
			}
		}
		return -1
	}
	r := -1
	if s.at >= 0 {
		start, end := s.group[s.at], s.at+1
		for end < len(s.group) && s.group[end] == start {
			end++
		}
		if r = pick(s.at+1, end); r < 0 {
			r = pick(start, s.at+1)
		}
		if r < 0 {
			r = pick(end, len(s.group))
		}
	}
	if r < 0 {
		r = pick(0, len(s.group))
	}
	s.at = r
	batch := s.waiting[r]
	s.waiting[r] = nil
	s.count -= len(batch)
	for _, u := range batch {
		u.queued = false
	}
	slices.SortFunc(batch, func(a, b *unit) int { return a.id - b.id })
	return batch
}
