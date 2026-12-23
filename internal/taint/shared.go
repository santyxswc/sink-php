/*
 * @file shared.go
 * @brief The class of the global variables that hold one object for the whole program, such as the connection to the
 * database, for the functions that say global $db.
 * @author Santiago Caicedo
 */

package taint

import (
	"github.com/santyxswc/sink-php/internal/ir"
)

// libraryResults are functions of PHP and of libraries that return an object,
// with its class. The program does not declare them.
var libraryResults = map[string]string{
	"adonewconnection": "adoconnection", "newadoconnection": "adoconnection",
	"mysqli_connect": "mysqli", "mysqli_init": "mysqli",
}

// findSharedClasses finds the global variables that every assignment of the
// program sets to an object of the same class. null and false do not count: a
// variable holds them before the object is made, and they have no methods.
func (eng *Engine) findSharedClasses() {
	if len(eng.prog.globals) == 0 {
		return
	}
	found := make([]map[string]string, len(eng.prog.units))
	parallel(eng.workers, len(eng.prog.units), func(i int) {
		if eng.ctx.Err() == nil {
			found[i] = eng.sharedIn(eng.prog.units[i])
		}
	})
	eng.shared = map[string]string{}
	for _, classes := range found {
		for name, class := range classes {
			if old, again := eng.shared[name]; again && old != class {
				class = ""
			}
			eng.shared[name] = class
		}
	}
	for name, class := range eng.shared {
		if class == "" {
			delete(eng.shared, name)
		}
	}
}

// sharedIn returns the classes of the objects that a function, or the
// top-level code of a file, puts in global variables. The class is empty for a
// variable that gets something else, or another class.
func (eng *Engine) sharedIn(u *unit) map[string]string {
	mine := map[string]bool{}
	if u.fn.Kind == ir.FuncMain {
		mine = eng.prog.globals
	} else {
		for _, blk := range u.fn.Blocks {
			for i := range blk.Instrs {
				if in := &blk.Instrs[i]; in.Op == ir.OpGlobal && in.Dst != nil {
					mine[in.Dst.Name] = true
				}
			}
		}
	}
	out := map[string]string{}
	put := func(name, class string) {
		if old, again := out[name]; again && old != class {
			class = ""
		}
		out[name] = class
	}
	var a *analysis // made for the functions that write to one
	for _, blk := range u.fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			lose := func(v ir.Value) {
				if p, ok := v.(ir.Place); ok && p.Root == ir.RootVar && len(p.Path) == 0 && mine[p.Name] {
					put(p.Name, "")
				}
			}
			switch in.Op {
			case ir.OpGlobal:
				continue
			case ir.OpAssignRef, ir.OpOpaque:
				for _, v := range in.Args {
					lose(v)
				}
			case ir.OpCall:
				for j, v := range in.Args {
					if eng.prog.refs.takes(in, j) {
						lose(v)
					}
				}
			}
			name, ok := sharedName(in.Dst, mine)
			if !ok || empties(in) {
				continue
			}
			if a == nil {
				a = &analysis{eng: eng, u: u, fn: u.fn, path: u.file.Path}
				a.inferTypes()
			}
			put(name, a.classGiven(in))
		}
	}
	return out
}

// sharedName returns the global variable that a place is, written by its name
// or as an element of $GLOBALS.
func sharedName(p *ir.Place, mine map[string]bool) (string, bool) {
	switch {
	case p == nil || p.Root != ir.RootVar:
		return "", false
	case len(p.Path) == 0:
		return p.Name, mine[p.Name]
	case p.Name != "GLOBALS" || len(p.Path) > 1:
		return "", false
	}
	key, ok := p.Path[0].Key.(ir.Const)
	return key.Text, ok
}

// empties reports whether an instruction only takes the object out of a
// variable.
func empties(in *ir.Instr) bool {
	if in.Op != ir.OpAssign || len(in.Args) != 1 {
		return false
	}
	c, ok := in.Args[0].(ir.Const)
	return ok && (c.Kind == ir.ConstNull || c.Kind == ir.ConstBool && c.Text != "true")
}

// classGiven returns the class of what an instruction stores, or "".
func (a *analysis) classGiven(in *ir.Instr) string {
	switch {
	case in.Op == ir.OpCall && in.Call.Kind == ir.CallNew:
		return normName(in.Call.Class)
	case in.Op == ir.OpCall:
		return a.resultClass(in.Call)
	case in.Op == ir.OpAssign:
		return a.declaredType(in.Args[0])
	}
	return ""
}
