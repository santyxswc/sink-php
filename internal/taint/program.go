/*
 * @file program.go
 * @brief Index of a whole program for the taint analysis: functions by name, classes with their ancestors and
 * methods, and the per-function analysis units that hold summaries and findings.
 * @author Santiago Caicedo
 */

package taint

import (
	"path"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/santyxswc/sink-php/internal/ir"
)

// unit is one function of the program together with what the analysis
// knows about it.
type unit struct {
	id    int
	file  *ir.File
	index int // position in file.Functions
	fn    *ir.Function

	// source is the function with its constants written in (see
	// constant.go); fn is what is analyzed, with its loops made explicit
	// (see loop.go).
	source *ir.Function

	// A variant is a function analyzed for some constant arguments: base is
	// the function for any argument (see variant.go). The function keeps its
	// variants and the parameters worth knowing.
	base     *unit
	variants map[string]*unit
	covered  bool              // every call of it goes to a variant: it is not analyzed for any argument (see variant.go)
	sorts    [requestSorts]int // how many variants there are for each sort of request
	switches []choice

	// uses are the variables of the top-level code of a file, for the
	// functions that include it (see kind.go).
	uses      map[string]bool
	assignees map[string]bool // the variables that the top-level code of a file and of its includes writes (see include.go)
	assigned  sync.Once
	lift      *liftedUnit // what is known of the request variables (see lift.go)
	usesAny   bool
	scope     sync.Once

	// spelled is what the computed keys of the session may be, as names of
	// elements, by the variable that holds the key (see spelling.go).
	spelled map[cellID][]string

	// textual are the parameters whose keys do not come out (see textual.go).
	textual []bool

	// makers are the constructors that may have run before this method (see
	// maker.go).
	makers []*unit

	// ending are the temporaries and merge locals that end with each block of
	// the function (see temporary.go). They are worked out once.
	ending [][]cellID

	sum      *summary
	findings []finding
	runs     int

	// deadEnds are the blocks that control never leaves the normal way: they
	// call a function that throws or ends the request.
	deadEnds map[int]bool

	// changes are the variables the function writes to, for the ones it
	// gets by reference.
	changes map[string]bool

	calls     int  // calls to functions of the program, in the last run
	notSolved bool // the last run gave up
	coarse    bool // the summary leaves out the fields: there were too many

	// callees are the functions of the program that each call of this one
	// may run, and the files that each include may load. They do not
	// depend on the flow, and are worked out before the analysis.
	callees map[*ir.Instr][]*unit
	guesses map[*ir.Instr]bool // the calls whose callees are only likely

	rank   int // place in the order of the analysis (see schedule.go)
	queued bool

	// ends is the quote state the text of each variable ends in, worked
	// out once, the first time the function builds a string.
	ends map[string]quoteState

	// dependents are the units that used this unit's summary and must be
	// analyzed again when it changes.
	dependents []*unit

	// captured is the state the unit starts from when its code runs inside
	// another scope: the variables a closure takes from the code that
	// creates it, and for the top-level code of a file the variables of the
	// code that includes it.
	captured state

	// exit is the state of the variables when the top-level code of a file
	// ends, which is what the code that includes the file sees next.
	exit state

	// filled has the variables in exit that only calls change.
	filled map[string]bool
}

// classInfo is one declaration of a class.
type classInfo struct {
	decl    *ir.Class
	methods map[string]*unit // by lower-case method name
}

// program indexes the functions and classes of every file. PHP compares
// function and class names without regard to case, so every key is lower
// case and has no leading backslash.
type program struct {
	units   []*unit
	byFile  map[*ir.File][]*unit // parallel to file.Functions; nil for functions without a body
	funcs   map[string][]*unit
	classes map[string][]*classInfo
	short   map[string]string  // the only class with a name once its namespace is left out; empty when there are more
	methods map[string][]*unit // every method with a name, whatever its class

	paths       map[string]*ir.File // files by slash-separated path
	sortedPaths []string
	tests       map[*ir.File]bool // the files with the tests of the program (see tests.go)

	ancestors map[string][]string // what each class of the program inherits from
	heirs     map[string][]string // the classes of the program that inherit from a class, of the program or not
	opaques   map[string]bool     // the opaque classes (see object.go)
	fixed     map[string]bool     // properties that an opaque class declares

	given map[string]map[string]string // the class of what properties are given (see receiver.go)

	numbers  map[string]string   // the numbers that constants stand for, by name; empty when it is not one (see number.go)
	patterns map[string]string   // the constants that hold a regular expression, by name (see pattern.go)
	pieces   map[string]string   // the other texts too, for the expressions put together from them
	labels   map[string]string   // the constants of classes that hold a text, by name (see label.go)
	naming   map[string][]string // the superglobals that the default values of properties name (see superglobal.go)

	refs         references      // the arguments that calls may change
	globals      map[string]bool // the global variables that functions write
	textArrays   bool            // a class can be used both as an array and as text
	anyGlobal    bool            // a function may write any of them
	namePatterns []string        // the patterns of the names variables are written by
}

// normName returns a function or class name the way the index stores it.
func normName(name string) string {
	return strings.ToLower(strings.TrimPrefix(name, `\`))
}

// methodName returns the method part of "Class::method".
func methodName(fn *ir.Function) string {
	if i := strings.LastIndex(fn.Name, "::"); i >= 0 {
		return strings.ToLower(fn.Name[i+2:])
	}
	return strings.ToLower(fn.Name)
}

// newProgram indexes the files.
func newProgram(files []*ir.File, workers int) *program {
	p := &program{
		byFile:    make(map[*ir.File][]*unit, len(files)),
		funcs:     map[string][]*unit{},
		classes:   map[string][]*classInfo{},
		methods:   map[string][]*unit{},
		ancestors: map[string][]string{},
		heirs:     map[string][]string{},
		opaques:   map[string]bool{},
		fixed:     map[string]bool{},
		paths:     make(map[string]*ir.File, len(files)),
		tests:     findTests(files),
	}
	for _, file := range files {
		clean := path.Clean(file.Path)
		p.paths[clean] = file
		p.sortedPaths = append(p.sortedPaths, clean)
		units := make([]*unit, len(file.Functions))
		for i, fn := range file.Functions {
			if len(fn.Blocks) == 0 {
				continue
			}
			u := &unit{id: len(p.units), file: file, index: i, source: fn, sum: &summary{}}
			units[i] = u
			p.units = append(p.units, u)
			if fn.Kind == ir.FuncNamed {
				name := normName(fn.Name)
				p.funcs[name] = append(p.funcs[name], u)
			}
		}
		p.byFile[file] = units
		for _, decl := range file.Classes {
			info := &classInfo{decl: decl, methods: map[string]*unit{}}
			for _, idx := range decl.Methods {
				if idx < 0 || idx >= len(units) || units[idx] == nil {
					continue
				}
				name := methodName(file.Functions[idx])
				info.methods[name] = units[idx]
				p.methods[name] = append(p.methods[name], units[idx])
			}
			name := normName(decl.Name)
			p.classes[name] = append(p.classes[name], info)
		}
	}
	sort.Strings(p.sortedPaths)
	p.short = map[string]string{}
	for class := range p.classes {
		p.ancestors[class] = p.inherited(class)
		name := class[strings.LastIndex(class, `\`)+1:]
		if _, seen := p.short[name]; seen {
			class = ""
		}
		p.short[name] = class
	}
	for _, class := range sortedKeys(p.ancestors) {
		for _, from := range p.ancestors[class] {
			p.heirs[from] = append(p.heirs[from], class)
		}
	}
	p.textArrays = slices.ContainsFunc(sortedKeys(p.ancestors), p.isTextArray)
	p.findOpaque()
	p.findPropertyClasses()
	p.findNamed(files)
	p.prepare(workers)
	return p
}

// isTextArray reports whether the objects of a class can be used both as an
// array and as text.
func (p *program) isTextArray(class string) bool {
	if len(p.findMethod(class, "__tostring")) == 0 {
		return false
	}
	return len(p.findMethod(class, "offsetget")) > 0 || slices.ContainsFunc(p.ancestorsOf(class), func(name string) bool {
		return name == "arrayaccess" || name == "arrayobject" || name == "arrayiterator" || name == "simplexmlelement"
	})
}

// hasClass reports whether the program declares a class.
func (p *program) hasClass(name string) bool { return len(p.classes[name]) > 0 }

// ancestorsOf returns every class, interface and trait a class inherits
// from, directly or not, nearest first. Names that the program does not
// declare are included: a class may extend a built-in one.
func (p *program) ancestorsOf(class string) []string { return p.ancestors[class] }

// inherited works out ancestorsOf.
func (p *program) inherited(class string) []string {
	seen := map[string]bool{class: true}
	var out []string
	queue := []string{class}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, info := range p.classes[current] {
			parents := append([]string{info.decl.Parent}, info.decl.Traits...)
			parents = append(parents, info.decl.Interfaces...)
			for _, parent := range parents {
				name := normName(parent)
				if name == "" || seen[name] {
					continue
				}
				seen[name] = true
				out = append(out, name)
				queue = append(queue, name)
			}
		}
	}
	return out
}

// isSubtype reports whether class is, extends or implements of.
func (p *program) isSubtype(class, of string) bool {
	if class == of {
		return true
	}
	for _, a := range p.ancestorsOf(class) {
		if a == of {
			return true
		}
	}
	return false
}

// findMethod returns the method a call on an object of the class runs: the
// one the class declares or, failing that, the nearest inherited one.
func (p *program) findMethod(class, method string) []*unit {
	for _, name := range append([]string{class}, p.ancestorsOf(class)...) {
		var found []*unit
		for _, info := range p.classes[name] {
			if u := info.methods[method]; u != nil {
				found = append(found, u)
			}
		}
		if len(found) > 0 {
			return found
		}
	}
	return nil
}

// implementations returns the methods with a name that the classes that
// inherit from a class declare: what a call on an interface, on an abstract
// class or on a class of a library may run. There are none when they are too
// many to tell anything.
func (p *program) implementations(class, method string, from *ir.File) []*unit {
	var out []*unit
	for _, heir := range p.heirs[class] {
		for _, info := range p.classes[heir] {
			if u := info.methods[method]; u != nil {
				out = append(out, u)
			}
		}
	}
	if out = p.outsideTests(out, from); len(out) > maxCandidates {
		return nil
	}
	return out
}

// propertyClass returns the class that the declaration of a property gives
// it, or "" when there is no declaration or two that differ.
func (p *program) propertyClass(class, name string) string {
	out := ""
	for _, c := range append([]string{class}, p.ancestorsOf(class)...) {
		for _, info := range p.classes[c] {
			for _, prop := range info.decl.Props {
				if prop.Name != name || prop.Static {
					continue
				}
				declared := normName(prop.Class)
				if declared == "" && prop.Type == "" {
					continue // no type at all
				}
				if declared == "" || out != "" && out != declared {
					return ""
				}
				out = declared
			}
		}
	}
	if out == "" {
		return p.givenClass(class, name)
	}
	return out
}

// outsideTests leaves out the functions of the tests, for a call that is not in
// one, unless there are no others: the tests of a program declare functions and
// classes that stand for its own.
func (p *program) outsideTests(all []*unit, from *ir.File) []*unit {
	inTest := func(u *unit) bool { return p.tests[u.file] }
	if len(all) < 2 || p.tests[from] || !slices.ContainsFunc(all, inTest) {
		return all
	}
	if own := slices.DeleteFunc(slices.Clone(all), inTest); len(own) > 0 {
		return own
	}
	return all
}

// function returns the functions with a name. When the calling file
// declares one, that one wins: two scripts that are never loaded together
// may each declare their own.
func (p *program) function(name string, from *ir.File) []*unit {
	all := p.funcs[name]
	if len(all) < 2 {
		return all
	}
	all = p.outsideTests(all, from)
	var local []*unit
	for _, u := range all {
		if u.file == from {
			local = append(local, u)
		}
	}
	if len(local) > 0 {
		return local
	}
	return all
}
