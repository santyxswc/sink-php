/*
 * @file include.go
 * @brief Flows through include and require: resolution of the included files from the constant parts of the path,
 * and the store of global variables that functions read with "global".
 * @author Santiago Caicedo
 */

package taint

import (
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// maxIncludeTargets bounds how many files one include statement may be
// resolved to. A path so vague that it matches more is left unresolved.
const maxIncludeTargets = 16

// maxPathParts bounds how far the definition of an include path is
// followed through concatenations.
const maxPathParts = 64

// pathPart is one piece of an include path: constant text, or something
// only known at run time.
type pathPart struct {
	text  string
	known bool
}

// pathParts flattens the value of an include path into its pieces,
// following temporaries back to the concatenations that built them.
func pathParts(v ir.Value, defs map[int]*ir.Instr, out []pathPart, budget *int) []pathPart {
	if *budget--; *budget < 0 {
		return append(out, pathPart{})
	}
	switch v := v.(type) {
	case ir.Const:
		if v.Kind == ir.ConstString {
			return append(out, pathPart{text: v.Text, known: true})
		}
	case ir.Place:
		if def := defs[v.ID]; v.IsTemp() && def != nil {
			for _, arg := range def.Args {
				out = pathParts(arg, defs, out, budget)
			}
			return out
		}
	}
	return append(out, pathPart{})
}

// includeTargets returns the top-level code of the files an include
// statement may load.
//
// The path is rarely a plain string: it is built from constants, directory
// names and variables. What the source fixes is used as a pattern: constant
// text must match, and a part known only at run time stands for one path
// segment. "__DIR__ . '/lib/db.php'" becomes "any directory, then
// lib/db.php"; "'pages/' . $page . '.php'" becomes "pages/, one name, .php".
// A pattern that fixes no directory at all is not followed: it would match
// every file.
func (a *analysis) includeTargets(in *ir.Instr) []*unit { return a.mayInclude(in, maxIncludeTargets) }

// mayInclude is includeTargets for a number of files: past it, the answer is
// none.
func (a *analysis) mayInclude(in *ir.Instr, limit int) []*unit {
	var targets []*unit
	if len(in.Args) == 0 {
		return nil
	}
	if a.concats == nil {
		a.concats = map[int]*ir.Instr{}
		for _, blk := range a.fn.Blocks {
			for i := range blk.Instrs {
				if def := &blk.Instrs[i]; def.Op == ir.OpConcat && def.Dst != nil && def.Dst.IsTemp() {
					a.concats[def.Dst.ID] = def
				}
			}
		}
	}
	budget := maxPathParts
	parts := pathParts(in.Args[0], a.concats, nil, &budget)
	if budget < 0 {
		return nil
	}

	prog := a.eng.prog
	add := func(file *ir.File) {
		if u := prog.byFile[file][0]; u != nil && u != a.u {
			targets = append(targets, u)
		}
	}

	// A path that is one literal is resolved the way PHP does it first:
	// against the directory of the including file.
	if len(parts) == 1 && parts[0].known {
		if file := prog.paths[path.Join(path.Dir(a.path), parts[0].text)]; file != nil {
			add(file)
			return targets
		}
	}

	// What comes before the first constant text says where the path
	// starts, which is not known here.
	for len(parts) > 0 && !parts[0].known {
		parts = parts[1:]
	}
	var pattern strings.Builder
	pattern.WriteString(`(^|/)`)
	fixed := ""
	ending := "" // the constant text every match ends with, if any
	inside := "" // the longest constant text every match holds
	for i, p := range parts {
		switch {
		case !p.known:
			if i > 0 && !parts[i-1].known {
				continue // two unknown parts in a row are one
			}
			pattern.WriteString(`[^/]*`)
			ending = ""
		case i == 0:
			text := cleanFragment(p.text)
			fixed += text
			ending += text
			pattern.WriteString(regexp.QuoteMeta(text))
		default:
			fixed += p.text
			ending += p.text
			pattern.WriteString(regexp.QuoteMeta(p.text))
		}
		if len(ending) > len(inside) {
			inside = ending
		}
	}
	pattern.WriteString(`$`)
	literal := len(parts) == 1
	if fixed == "" || (!literal && !strings.Contains(fixed, "/")) {
		return nil
	}
	// The same expression is written in many files of a program, and each
	// pattern costs a pass over every path: the answer is kept.
	asked := includePattern{pattern.String(), limit}
	matches, seen := a.eng.patterns.Load(asked)
	if !seen {
		matches = matchPaths(prog, asked, ending, inside)
		a.eng.patterns.Store(asked, matches)
	}
	for _, file := range matches.([]*ir.File) {
		add(file)
	}
	if len(targets) > limit {
		targets = nil
	}
	return targets
}

// includePattern is the pattern of the files that an include may load, and how
// many of them are wanted at most.
type includePattern struct {
	text  string
	limit int
}

// matchPaths returns the files whose path matches a pattern, in path
// order. It stops past the number of targets an include may have, since
// such an answer is thrown away. ending is the constant text the pattern
// ends with and inside the longest constant text in it: a path must end
// with the one and hold the other, which is cheaper to check than the
// pattern.
func matchPaths(prog *program, asked includePattern, ending, inside string) []*ir.File {
	re, err := regexp.Compile(asked.text)
	if err != nil {
		return nil
	}
	var files []*ir.File
	for _, p := range prog.sortedPaths {
		if !strings.HasSuffix(p, ending) || !strings.Contains(p, inside) {
			continue
		}
		if re.MatchString(p) {
			// One more than the limit, and one for the including file
			// itself, which is not a target.
			if files = append(files, prog.paths[p]); len(files) > asked.limit+2 {
				break
			}
		}
	}
	return files
}

// cleanFragment drops what a path fragment says about where it starts:
// leading slashes and "./" or "../" segments.
func cleanFragment(s string) string {
	for {
		switch {
		case strings.HasPrefix(s, "/"):
			s = s[1:]
		case strings.HasPrefix(s, "./"):
			s = s[2:]
		case strings.HasPrefix(s, "../"):
			s = s[3:]
		default:
			return s
		}
	}
}

// visible returns the part of a state that outlives the code it was
// computed for: variables and static properties, with real taint only.
// Temporaries belong to one function, and taint that stands for a
// function's own inputs means nothing outside it.
func (a *analysis) visible(st state) state {
	out := state{}
	for k, c := range st {
		if !strings.HasPrefix(k, wildKey) && !strings.HasPrefix(k, "$") && !strings.HasPrefix(k, "c:") {
			continue
		}
		if c = c.mapFacts(func(f fact) fact { return f.sourced(a.all) }); !c.empty() {
			out[k] = c
		}
	}
	return out
}

// include handles include and require: the included file runs in the scope
// of the statement, so the variables here are its input and the variables
// it leaves are visible after the statement.
func (a *analysis) include(e *env, in *ir.Instr) {
	before := e.m
	for _, t := range a.u.callees[in] {
		if a.report {
			merged, _ := joinStates(a.entries[t], a.handOver(e.m))
			a.entries[t] = merged
		}
		if merged, grew := joinStates(e.m, a.takeBack(t.exit)); grew {
			e.m, e.owned = merged, true
		}
		if a.report {
			for k := range t.exit {
				if !a.written[k] {
					a.written[k], a.filled[k] = true, t.filled[k]
				}
			}
		}
	}
	// What was checked before is still checked, unless the file writes it.
	for key, c := range before {
		if !isGuardKey(key) || key == responseKey || guardKinds(e.m[key]) == guardKinds(c) {
			continue
		}
		if !slices.ContainsFunc(a.u.callees[in], func(t *unit) bool { return a.eng.prog.assigns(t, key) }) {
			e.set(key, c)
		}
	}
}

// assigns reports whether the top-level code of a file, or of one that it
// includes, may write to a variable in the key of a guard.
func (p *program) assigns(u *unit, key string) bool {
	u.assigned.Do(func() {
		u.assignees = map[string]bool{}
		for at := range withIncludes(u) {
			p.noteAssigned(at.fn, u.assignees)
		}
	})
	for _, name := range variableName.FindAllString(key, -1) {
		if u.assignees[name[1:]] {
			return true
		}
		for _, prefix := range p.prefixes {
			if u.assignees[prefix+anyVariable] && strings.HasPrefix(name[1:], prefix) {
				return true
			}
		}
	}
	return u.assignees[anyVariable]
}

// withIncludes returns the top-level code of a file and of the files that it
// includes, and that those do.
func withIncludes(u *unit) map[*unit]struct{} {
	seen, todo := map[*unit]struct{}{u: {}}, []*unit{u}
	for len(todo) > 0 {
		at := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		for in, found := range at.callees {
			for _, t := range found {
				if _, has := seen[t]; in.Op == ir.OpInclude && !has {
					seen[t] = struct{}{}
					todo = append(todo, t)
				}
			}
		}
	}
	return seen
}

// anyVariable stands for a write to a variable whose name is not known, after
// what it is known to start with.
const anyVariable = "*"

// noteAssigned adds the names of the variables that a function writes to, or to
// a part of.
func (p *program) noteAssigned(fn *ir.Function, names map[string]bool) {
	note := func(v ir.Value) {
		if place, ok := v.(ir.Place); ok && place.Root == ir.RootVar {
			names[place.Name] = true
		}
	}
	for _, blk := range fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Dst != nil {
				note(*in.Dst)
			}
			switch {
			case in.Op == ir.OpVarWrite && in.Name == byNames:
				for _, place := range namesOf(in) {
					note(place)
				}
			case in.Op == ir.OpVarWrite:
				names[prefixOf(in)+anyVariable] = true
			case in.Op == ir.OpConstruct && in.Name == "eval":
				names[anyVariable] = true
			case in.Op == ir.OpAssignRef, in.Op == ir.OpClosure, in.Op == ir.OpOpaque, in.Op == ir.OpConstruct && in.Name == "unset":
				for _, v := range in.Args {
					note(v)
				}
			case in.Op == ir.OpCall:
				for j, v := range in.Args {
					if p.refs.takes(in, j) {
						note(v)
					}
				}
			}
		}
	}
}

// variableName finds the variables in the key of a guard.
var variableName = regexp.MustCompile(`\$[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*`)

// handOver returns the state an included file starts from: the variables
// in scope, with their taint marked as brought in by this code.
func (a *analysis) handOver(st state) state {
	out := a.visible(st)
	for k, c := range out {
		out[k] = c.mapFacts(func(f fact) fact {
			marked := make(fact, len(f))
			for i, it := range f {
				if it.from.via == nil {
					it.from.via = a.u
				}
				marked[i] = it
			}
			return marked
		})
	}
	return out
}

// takeBack returns what an included file leaves for this code: the taint
// that started inside the file, and the taint this code brought in itself.
// What other includers brought in is theirs.
func (a *analysis) takeBack(exit state) state {
	out := make(state, len(exit))
	for k, c := range exit {
		c = c.mapFacts(func(f fact) fact {
			var kept fact
			for _, it := range f {
				switch it.from.via {
				case nil:
				case a.u:
					it.from.via = nil
				default:
					continue
				}
				kept = join(kept, fact{it})
			}
			return kept
		})
		if !c.empty() {
			out[k] = c
		}
	}
	return out
}

// own returns the part of a state whose taint did not come in through an
// include, without the variables that only calls fill.
func own(st state, filled map[string]bool) state {
	out := make(state, len(st))
	for k, c := range st {
		if filled[k] {
			continue
		}
		c = c.mapFacts(func(f fact) fact {
			var kept fact
			for _, it := range f {
				if it.from.via == nil {
					kept = append(kept, it)
				}
			}
			return kept
		})
		if !c.empty() {
			out[k] = c
		}
	}
	return out
}

// findWrites collects the variables the function assigns. The top-level
// code of a file hands back to the code that includes it only what it
// wrote, itself or through its own includes: the rest is unchanged, and
// the includer knows it better.
func (a *analysis) findWrites() {
	for _, blk := range a.fn.Blocks {
		for i := range blk.Instrs {
			switch in := &blk.Instrs[i]; {
			case in.Op == ir.OpVarWrite && in.Name == byNames:
				for _, p := range namesOf(in) {
					a.written[a.key(p)] = true
				}
			case in.Op == ir.OpVarWrite:
				a.written[wildKey+prefixOf(in)] = true
			case in.Dst != nil && named(*in.Dst):
				a.written[a.key(*in.Dst)] = true
			}
		}
	}
	for _, blk := range a.fn.Blocks {
		for i := range blk.Instrs {
			if in := &blk.Instrs[i]; in.Op == ir.OpCall {
				a.findFilled(in)
			}
		}
	}
}

// findFilled adds the variables that a call may change without assigning them:
// the object of a method, and what is passed by reference. The script that
// includes this one gets them back. The store of the global variables does
// not: every function that uses a shared object, as the one that keeps the
// templates, would read what any script passed to one of its methods.
func (a *analysis) findFilled(in *ir.Instr) {
	note := func(v ir.Value) {
		if p, ok := v.(ir.Place); ok && named(p) {
			if key := a.key(p); !a.written[key] {
				a.written[key], a.filled[key] = true, true
			}
		}
	}
	if in.Call.Kind == ir.CallMethod {
		note(in.Call.Receiver)
	}
	for _, t := range a.u.callees[in] {
		for j, v := range in.Args {
			for _, p := range bind(t.fn, in.Call, j) {
				if t.fn.Params[p].ByRef {
					note(v)
				}
			}
		}
	}
	k, _ := a.callee(in.Call)
	for _, fl := range a.eng.flows[k] {
		if fl.To.Kind != PosArg {
			continue
		}
		for _, j := range argsAt(in, fl.To.Index, "") {
			if j < len(in.Args) {
				note(in.Args[j])
			}
		}
	}
}

// handBack returns the state the top-level code hands back when it ends.
func (a *analysis) handBack(st state) state {
	out := a.visible(st)
	for k := range out {
		if !a.written[k] {
			delete(out, k)
		}
	}
	return out
}

// sortedUnits returns the units of a set in a stable order.
func sortedUnits(set map[*unit]struct{}) []*unit {
	out := make([]*unit, 0, len(set))
	for u := range set {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}
