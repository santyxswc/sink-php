/*
 * @file ir.go
 * @brief Intermediate representation: values, places as access paths, three-address instructions, basic blocks and
 * functions. Language independent; frontends lower into it (ADR 0002).
 * @author Santiago Caicedo
 */

// Package ir defines the intermediate representation the analysis runs on:
// non-SSA three-address code over basic blocks. It knows nothing about PHP
// syntax. See docs/adr/0002-intermediate-representation.md and
// docs/design.md.
package ir

import "github.com/santyxswc/sink-php/internal/domain"

// Span is the region of source text an instruction came from.
type Span struct {
	Start domain.Position
	End   domain.Position // exclusive
}

// Value is an operand: a constant or a place that is read.
type Value interface {
	String() string
	isValue()
}

// ConstKind tells what a constant is.
type ConstKind uint8

// Kinds of constants.
const (
	ConstString ConstKind = iota // Text is the decoded string value
	ConstInt                     // Text is the literal as written
	ConstFloat
	ConstBool // Text is "true" or "false"
	ConstNull
	ConstName // a named constant or a class reference; Text is the resolved name
)

// Const is a literal or a named constant.
type Const struct {
	Kind ConstKind
	Text string

	// Alias is the other way to write a constant that stands for a number:
	// the number of a ConstName, the name a ConstInt was given by. The
	// analysis sets it.
	Alias string
}

func (Const) isValue() {}

// RootKind tells where an access path starts.
type RootKind uint8

// Kinds of roots.
const (
	RootVar   RootKind = iota // a variable the programmer wrote; Name has no "$"
	RootTemp                  // a temporary, assigned exactly once; ID identifies it
	RootMerge                 // a compiler-made local assigned on several branches and read after they join
	RootClass                 // a class, for static properties; Name is the resolved class name
)

// Place is a storage location: a root followed by a path of accessors, such
// as $a['x']['y'], $o->p or C::$p. A variable or a temporary alone is a
// place with an empty path. Places are values when read and destinations
// when written; writes are never routed through temporaries.
type Place struct {
	Root RootKind
	Name string // RootVar, RootClass
	ID   int    // RootTemp, RootMerge
	Path []Accessor
}

func (Place) isValue() {}

// AccessorKind tells how one step of an access path selects its element.
type AccessorKind uint8

// Kinds of accessors.
const (
	AccIndex      AccessorKind = iota // [Key]
	AccAppend                         // [] on the left of an assignment
	AccProp                           // ->Name, or ->{Key} when the name is computed
	AccStaticProp                     // ::$Name, or ::${Key} when the name is computed
)

// Accessor is one step of an access path. Keys and names are kept even
// where the analysis ignores them, so precision can be raised later without
// changing the representation.
type Accessor struct {
	Kind AccessorKind
	Name string // of the property; for AccIndex, the text that a computed key is known to start with
	Key  Value  // AccIndex always; AccProp and AccStaticProp only when computed
}

// Var returns the place of a named variable.
func Var(name string) Place { return Place{Root: RootVar, Name: name} }

// Temp returns the place of a temporary.
func Temp(id int) Place { return Place{Root: RootTemp, ID: id} }

// Merge returns the place of a merge local.
func Merge(id int) Place { return Place{Root: RootMerge, ID: id} }

// Str returns a string constant.
func Str(s string) Const { return Const{Kind: ConstString, Text: s} }

// Null is the null constant.
var Null = Const{Kind: ConstNull, Text: "null"}

// With returns the place extended by one accessor. The receiver is not
// modified.
func (p Place) With(a Accessor) Place {
	path := make([]Accessor, len(p.Path)+1)
	copy(path, p.Path)
	path[len(p.Path)] = a
	p.Path = path
	return p
}

// IsTemp reports whether the place is a bare temporary.
func (p Place) IsTemp() bool { return p.Root == RootTemp && len(p.Path) == 0 }

// Op is the operation of an instruction.
type Op uint8

// Operations. The comment shows the printed form; "dst" is Instr.Dst and
// "a" is Instr.Args.
const (
	OpInvalid   Op = iota
	OpAssign       // dst = a0
	OpAssignRef    // dst =& a0
	OpConcat       // dst = concat(a...)
	OpBinary       // dst = a0 Name a1
	OpUnary        // dst = Name a0
	OpCast         // dst = (Name) a0
	OpArray        // dst = array(k0 => a0, ...); keys in Instr.Keys
	OpCall         // dst = call ...; details in Instr.Call
	OpConstruct    // [dst =] Name(a...): echo, print, exit, eval, isset, empty, unset, clone, shell_exec
	OpInclude      // dst = Name a0: include, include_once, require, require_once
	OpGlobal       // global dst
	OpStatic       // static dst [= a0]
	OpClosure      // dst = closure Func use(a...)
	OpIter         // dst = iter Name(a0): valid, value, key, value-ref
	OpYield        // dst = yield a0 [key a1]
	OpCatch        // dst = catch Name
	OpVarRead      // dst = var-read a0: variable variables and compact() with computed names
	OpVarWrite     // var-write a0 = a1: variable variables and extract()
	OpOpaque       // [dst =] opaque Name(a...): a construct the frontend does not model
)

// SpreadKey marks an element of an array literal that is unpacked with
// "...". It appears in Instr.Keys.
var SpreadKey Value = Const{Kind: ConstName, Text: "..."}

// Instr is one three-address instruction.
type Instr struct {
	Op   Op
	Dst  *Place  // nil when the instruction produces nothing
	Args []Value // operands, in evaluation order
	Keys []Value // OpArray: parallel to Args; nil entries are positional elements
	Name string  // operator, construct or cast name, depending on Op
	Call *Call   // OpCall only
	Func int     // OpClosure: index of the closure in File.Functions
	Span Span

	// Script is set on an echo or print whose values, other than constants,
	// stand in a script of the page and outside quotes.
	Script bool
}

// CallKind tells how the callee of a call is named.
type CallKind uint8

// Kinds of calls.
const (
	CallFunction CallKind = iota // Name(args)
	CallMethod                   // Receiver->Name(args)
	CallStatic                   // Class::Name(args)
	CallNew                      // new Class(args)
	CallDynamic                  // Callee(args), the callee is a value
)

// Call holds what OpCall needs besides its arguments, which are in
// Instr.Args.
type Call struct {
	Kind CallKind

	// Name is the function or method name as resolved by the frontend. For
	// an unqualified function call inside a namespace it is the global
	// name, and NSName is the candidate in the current namespace that the
	// language tries first.
	Name   string
	NSName string

	Class    string // CallStatic, CallNew: resolved class name; empty when computed
	Relative string // "self", "parent" or "static" when the class was written that way
	Receiver Value  // CallMethod: the object; CallStatic, CallNew: the class when computed
	Callee   Value  // CallDynamic: the callee; CallMethod, CallStatic: the method name when computed

	NullSafe bool      // ?->
	Partial  bool      // first-class callable syntax, f(...): creates a closure, calls nothing
	ArgInfo  []ArgInfo // parallel to Instr.Args
}

// ArgInfo describes how one argument is passed.
type ArgInfo struct {
	Name   string // named argument, without the colon
	Spread bool   // ...$args
}

// TermKind is the kind of a block terminator.
type TermKind uint8

// Kinds of terminators.
const (
	TermInvalid TermKind = iota
	TermJump             // jump Succs[0]
	TermBranch           // branch Cond -> Succs[0] (true), Succs[1] (false)
	TermReturn           // return [Value]
	TermThrow            // throw [Value]; without a value it re-raises the exception in flight
	TermExit             // the script ends here: exit and die
)

// Terminator ends a basic block.
type Terminator struct {
	Kind  TermKind
	Cond  Value // TermBranch
	Value Value // TermReturn, TermThrow; may be nil
	Succs []int
	Span  Span
}

// Block is a basic block: instructions that run in sequence, then one
// terminator.
type Block struct {
	ID     int
	Instrs []Instr
	Term   Terminator

	// Handlers are the blocks control may reach if an instruction of this
	// block throws. Exceptional control flow is approximated: every block
	// inside a try body lists every catch of the enclosing try statements.
	Handlers []int

	// Preds lists the blocks that reach this one, through a terminator or
	// as a handler. It is computed by Function.Finish.
	Preds []int
}

// FuncKind tells what a function was in the source.
type FuncKind uint8

// Kinds of functions.
const (
	FuncMain    FuncKind = iota // the top-level code of a file
	FuncNamed                   // function f() {}
	FuncMethod                  // a method of a class, interface, trait or enum
	FuncClosure                 // function () use (...) {}
	FuncArrow                   // fn () => expr
)

// Param is a formal parameter.
type Param struct {
	Name     string
	ByRef    bool
	Variadic bool
	Type     string // as written; empty when absent
	Class    string // resolved class name when the type is one class, as in "Foo $x" or "?Foo $x"
	Promoted bool   // constructor promotion: also assigned to $this->Name on entry
	Optional bool   // it has a default value
	Default  *Const // the default value when it is a literal or a named constant; nil when absent or computed
	Hollow   bool   // the default value is an array without elements
}

// Capture is a variable a closure takes from the scope that creates it.
type Capture struct {
	Name  string
	ByRef bool
}

// Function is one unit of analysis: a function, a method, a closure or the
// top-level code of a file.
type Function struct {
	Name     string // "f", "App\\Models\\User::save", "{main}", "{closure:12}"
	Kind     FuncKind
	Class    string // enclosing class, resolved; empty outside classes
	Static   bool
	Abstract bool // declared without a body; Blocks is empty
	Hidden   bool // a method declared private or protected
	Params   []Param
	Captures []Capture
	Blocks   []*Block // Blocks[0] is the entry
	NumTemps int
	NumMerge int
	Span     Span

	Returns   string // declared type of the result, as written; empty when absent
	Result    string // resolved class name when that type is one class
	Generator bool   // contains yield
	Opaque    int    // number of OpOpaque instructions
}

// ClassKind tells what a class-like declaration is.
type ClassKind uint8

// Kinds of class-like declarations.
const (
	ClassClass ClassKind = iota
	ClassInterface
	ClassTrait
	ClassEnum
)

// Class describes a class-like declaration. Names are resolved.
type Class struct {
	Name       string
	Kind       ClassKind
	Parent     string
	Interfaces []string
	Traits     []string
	Methods    []int // indexes into File.Functions
	Props      []Prop
	Span       Span
}

// Prop is a declared property.
type Prop struct {
	Name   string
	Static bool
	Type   string // as written; empty when absent
	Class  string // resolved class name when the type is one class

	// Texts are the texts in the default value: the only one, or those that
	// are elements of an array.
	Texts []string
}

// File is the result of lowering one source file.
type File struct {
	Path      string
	Functions []*Function // Functions[0] is the top-level code
	Classes   []*Class

	// Texts are the constants that const gives a text to, by name: "B", as
	// it is without its namespace, or "A\C::B" for the one of a class.
	Texts map[string]string

	// Numbers has every constant that const declares, by the same names: the
	// whole number it is given, in decimal, or "" when it is something else.
	Numbers map[string]string

	Lines        int
	ErrorNodes   int // subtrees the parser could not understand
	MissingNodes int // tokens the parser had to invent to recover
}
