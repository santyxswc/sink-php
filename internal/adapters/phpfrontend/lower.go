/*
 * @file lower.go
 * @brief Core of the lowering from the tree-sitter syntax tree to the IR: tree access helpers, the block builder,
 * name resolution, and the lowering of files, functions, closures and classes (ADR 0002).
 * @author Santiago Caicedo
 */

package phpfrontend

import (
	"sort"
	"strconv"
	"strings"

	ts "github.com/tree-sitter/go-tree-sitter"

	"github.com/santyxswc/sink-php/internal/ir"
)

const (
	// maxLowerDepth bounds the recursion over nested statements and
	// expressions. Deeper code becomes an opaque instruction instead of
	// exhausting the stack.
	maxLowerDepth = 500

	// maxFinallyCopies bounds how many times finally bodies are duplicated
	// in one file. Each try/finally lowers its finally body once per way
	// out, and nesting multiplies the copies.
	maxFinallyCopies = 256
)

// loopCtx is what break and continue need to know about an enclosing loop
// or switch.
type loopCtx struct {
	breakTo    int
	continueTo int
	tries      int // len(builder.tries) when the loop started
}

// tryCtx is one enclosing protected region.
type tryCtx struct {
	handlers []int    // blocks an exception thrown in the region may reach
	finally  *ts.Node // body to run on the way out; nil when there is none
}

// builder accumulates the blocks of one function.
type builder struct {
	fn     *ir.Function
	cur    *ir.Block
	loops  []loopCtx
	tries  []tryCtx
	labels map[string]int
	start  uint // offset of the function in the file
}

// newBlock adds an empty block. It inherits the handlers of the protected
// regions that are open at this point.
func (b *builder) newBlock() *ir.Block {
	blk := &ir.Block{ID: len(b.fn.Blocks)}
	for i := len(b.tries) - 1; i >= 0; i-- {
		for _, h := range b.tries[i].handlers {
			known := false
			for _, x := range blk.Handlers {
				known = known || x == h
			}
			if !known {
				blk.Handlers = append(blk.Handlers, h)
			}
		}
	}
	b.fn.Blocks = append(b.fn.Blocks, blk)
	return blk
}

func (b *builder) terminated() bool { return b.cur.Term.Kind != ir.TermInvalid }

// emit appends an instruction. Code that follows a terminator, such as a
// statement after return, goes to a fresh block that nothing reaches and
// that Finish removes.
func (b *builder) emit(in ir.Instr) {
	if b.terminated() {
		b.cur = b.newBlock()
	}
	b.cur.Instrs = append(b.cur.Instrs, in)
}

// terminate ends the current block unless it has already ended.
func (b *builder) terminate(t ir.Terminator) {
	if !b.terminated() {
		b.cur.Term = t
	}
}

func (b *builder) jump(to int, span ir.Span) {
	b.terminate(ir.Terminator{Kind: ir.TermJump, Succs: []int{to}, Span: span})
}

func (b *builder) branch(cond ir.Value, t, f int, span ir.Span) {
	b.terminate(ir.Terminator{Kind: ir.TermBranch, Cond: cond, Succs: []int{t, f}, Span: span})
}

func (b *builder) temp() ir.Place {
	b.fn.NumTemps++
	return ir.Temp(b.fn.NumTemps - 1)
}

func (b *builder) merge() ir.Place {
	b.fn.NumMerge++
	return ir.Merge(b.fn.NumMerge - 1)
}

// classCtx is the class whose body is being lowered.
type classCtx struct {
	name   string
	parent string
}

// lowerer turns one syntax tree into an ir.File. It lives for one file.
type lowerer struct {
	fe     *Frontend
	src    []byte
	pos    positioner
	cursor *ts.TreeCursor
	file   *ir.File
	b      *builder
	class  *classCtx
	depth  int

	// stop is asked now and then whether to give up: the scan was
	// cancelled or the file used up its time. Once it says so, stopped is
	// set and the rest of the tree is skipped; the result is thrown away.
	stop    func() bool
	ticks   int
	stopped bool
	tooDeep bool // some code is nested past maxLowerDepth and was not lowered

	namespace string
	useClass  map[string]string // lower-case alias -> resolved name
	useFunc   map[string]string
	useConst  map[string]string

	// declared maps the start offset of a function-like or class-like node
	// to its index, so a node lowered twice (a closure inside a duplicated
	// finally body) is declared once.
	declared      map[uint]int
	finallyCopies int

	// hasErrors is set when the tree has ERROR nodes. The parser may hang
	// such a node off any construct, outside the fields the lowering
	// reads, so every construct is then checked for stray ones.
	// errorsDone records the ERROR nodes already lowered, by start offset.
	hasErrors  bool
	errorsDone map[uint]bool

	scripts     []scriptTag // see findScripts
	scriptsRead bool
}

func (l *lowerer) lowerFile(root *ts.Node) {
	l.cursor = root.Walk()
	defer l.cursor.Close()
	l.resetImports()
	l.declared = make(map[uint]int)
	l.hasErrors = root.HasError()
	l.errorsDone = make(map[uint]bool)

	main := &ir.Function{Name: "{main}", Kind: ir.FuncMain, Span: l.pos.span(root)}
	l.file.Functions = append(l.file.Functions, main)
	l.b = &builder{fn: main}
	l.b.cur = l.b.newBlock()
	l.stmts(l.kids(root))
	l.finish(root)
}

// finish closes the function being built: every block gets a terminator,
// unreachable blocks go away and predecessors are computed.
func (l *lowerer) finish(n *ts.Node) {
	end := l.pos.position(n.EndByte(), n.EndPosition())
	span := ir.Span{Start: end, End: end}
	for _, blk := range l.b.fn.Blocks {
		if blk.Term.Kind == ir.TermInvalid {
			blk.Term = ir.Terminator{Kind: ir.TermReturn, Span: span}
		}
	}
	l.b.fn.Finish()
}

// ---- tree access -----------------------------------------------------

// kind returns the grammar name of a node. It reads a table built at
// start-up, so it does not allocate.
func (l *lowerer) kind(n *ts.Node) string {
	return l.kindOfID(n.KindId())
}

// errorSymbol is the symbol id tree-sitter gives to ERROR nodes.
const errorSymbol = 0xFFFF

func (l *lowerer) kindOfID(id uint16) string {
	if id == errorSymbol {
		return "ERROR"
	}
	if int(id) < len(l.fe.kindNames) {
		return l.fe.kindNames[id]
	}
	return ""
}

// isNamed reports whether a symbol id is a named node, as opposed to
// punctuation or a keyword. ERROR nodes count as named.
func (l *lowerer) isNamed(id uint16) bool {
	return id == errorSymbol || (int(id) < len(l.fe.kindNamed) && l.fe.kindNamed[id])
}

func (l *lowerer) text(n *ts.Node) string {
	start, end := n.StartByte(), n.EndByte()
	if start > end || end > uint(len(l.src)) {
		return ""
	}
	return string(l.src[start:end])
}

func (l *lowerer) span(n *ts.Node) ir.Span { return l.pos.span(n) }

// child returns the first child with the given field name, or nil.
func (l *lowerer) child(n *ts.Node, field string) *ts.Node {
	return n.ChildByFieldId(l.fe.fields[field])
}

// collect returns the children of n that pass keep. Comments are never
// returned. The shared cursor is done with by the time collect returns, so
// callers may recurse.
//
// Every call into tree-sitter crosses from Go to C, which dominates the cost
// of lowering, so the loop asks for the symbol id once per child and answers
// the rest from tables.
func (l *lowerer) collect(n *ts.Node, keep func(c *ts.TreeCursor, named bool) bool) []ts.Node {
	c := l.cursor
	c.Reset(*n)
	if !c.GotoFirstChild() {
		return nil
	}
	var out []ts.Node
	for {
		child := c.Node()
		id := child.KindId()
		named := l.isNamed(id)
		if (!named || l.kindOfID(id) != "comment") && keep(c, named) {
			out = append(out, *child)
		}
		if !c.GotoNextSibling() {
			return out
		}
	}
}

// kids returns the named children of n.
func (l *lowerer) kids(n *ts.Node) []ts.Node {
	return l.collect(n, func(_ *ts.TreeCursor, named bool) bool { return named })
}

// allKids returns every child of n, punctuation and keywords included.
func (l *lowerer) allKids(n *ts.Node) []ts.Node {
	return l.collect(n, func(*ts.TreeCursor, bool) bool { return true })
}

// fieldKids returns all the children of n under one field name; a few
// fields, such as the alternatives of an if, repeat.
func (l *lowerer) fieldKids(n *ts.Node, field string) []ts.Node {
	id := l.fe.fields[field]
	return l.collect(n, func(c *ts.TreeCursor, _ bool) bool { return c.FieldId() == id })
}

// kidOfKind returns the first named child of the given kind, or nil.
func (l *lowerer) kidOfKind(n *ts.Node, kind string) *ts.Node {
	for _, k := range l.kids(n) {
		if l.kind(&k) == kind {
			return &k
		}
	}
	return nil
}

func (l *lowerer) hasKid(n *ts.Node, kind string) bool { return l.kidOfKind(n, kind) != nil }

// ---- emission helpers ------------------------------------------------

// emitTemp emits an instruction whose result goes to a new temporary and
// returns the temporary.
func (l *lowerer) emitTemp(in ir.Instr) ir.Place {
	dst := l.b.temp()
	in.Dst = &dst
	l.b.emit(in)
	return dst
}

func (l *lowerer) assign(dst ir.Place, v ir.Value, span ir.Span) {
	l.b.emit(ir.Instr{Op: ir.OpAssign, Dst: &dst, Args: []ir.Value{v}, Span: span})
}

// opaque records a construct the lowering does not model. Its operands are
// still lowered, so the analysis can apply a conservative rule, and the
// instruction is counted by --stats.
func (l *lowerer) opaque(n *ts.Node) ir.Value {
	if l.hasErrors && n.KindId() == errorSymbol {
		l.errorsDone[n.StartByte()] = true
		if l.isShortEcho(n) {
			// "<?= $a, $b ?>" is valid PHP that the grammar reports as
			// an error; what follows the tag is still what is echoed.
			args := l.operandsOf(n, nil)
			l.b.emit(ir.Instr{Op: ir.OpConstruct, Name: "echo", Args: args, Script: l.inScript(args, n.StartByte()), Span: l.span(n)})
			return ir.Null
		}
	}
	var args []ir.Value
	if l.depth <= maxLowerDepth {
		args = l.operandsOf(n, args)
	}
	return l.emitTemp(ir.Instr{Op: ir.OpOpaque, Name: l.kind(n), Args: args, Span: l.span(n)})
}

// halted reports whether lowering was told to give up. It asks every few
// hundred nodes, since the answer needs the clock.
func (l *lowerer) halted() bool {
	if l.stopped || l.stop == nil {
		return l.stopped
	}
	if l.ticks++; l.ticks&0xFF == 0 && l.stop() {
		l.stopped = true
	}
	return l.stopped
}

// operandsOf lowers the expressions found under n, looking through nodes
// that are not expressions themselves.
func (l *lowerer) operandsOf(n *ts.Node, args []ir.Value) []ir.Value {
	l.depth++
	defer func() { l.depth-- }()
	if l.depth > maxLowerDepth {
		l.tooDeep = true
		return args
	}
	for _, k := range l.kids(n) {
		if expressionKinds[l.kind(&k)] {
			args = append(args, l.expr(&k))
			continue
		}
		if l.hasErrors && k.KindId() == errorSymbol {
			l.errorsDone[k.StartByte()] = true
		}
		args = l.operandsOf(&k, args)
	}
	return args
}

// strayErrors lowers the ERROR nodes that are direct children of n and that
// nothing has lowered yet. It runs after n itself was lowered, so the code
// inside them is recorded, as opaque instructions, instead of dropped.
func (l *lowerer) strayErrors(n *ts.Node) {
	if !l.hasErrors || n.KindId() == errorSymbol || !n.HasError() {
		return
	}
	for _, k := range l.kids(n) {
		if k.KindId() == errorSymbol && !l.errorsDone[k.StartByte()] {
			l.opaque(&k)
		}
	}
}

// ---- names -----------------------------------------------------------

func (l *lowerer) resetImports() {
	l.useClass = make(map[string]string)
	l.useFunc = make(map[string]string)
	l.useConst = make(map[string]string)
}

func joinNamespace(namespace, name string) string {
	if namespace == "" {
		return name
	}
	return namespace + `\` + name
}

// qualify resolves a class-like name against the current namespace and the
// imports of the file, following PHP's rules. The result has no leading
// backslash.
func (l *lowerer) qualify(raw string) string {
	if rest, ok := strings.CutPrefix(raw, `\`); ok {
		return rest
	}
	if len(raw) > len(`namespace\`) && strings.EqualFold(raw[:len(`namespace\`)], `namespace\`) {
		return joinNamespace(l.namespace, raw[len(`namespace\`):])
	}
	first, rest, qualified := strings.Cut(raw, `\`)
	if full, ok := l.useClass[strings.ToLower(first)]; ok {
		if qualified {
			return full + `\` + rest
		}
		return full
	}
	return joinNamespace(l.namespace, raw)
}

// scalarTypes are the type names that do not name a class.
var scalarTypes = map[string]bool{
	"array": true, "bool": true, "callable": true, "false": true, "float": true, "int": true, "iterable": true,
	"mixed": true, "never": true, "null": true, "object": true, "string": true, "true": true, "void": true,
}

// typeClass returns the class a declared type names, resolved, or "" when
// the type is a scalar, a union or an intersection. "Foo|false" and
// "Foo|null" name one class: the others are no object.
func (l *lowerer) typeClass(written string) string {
	if strings.Contains(written, "|") {
		only := ""
		for _, part := range strings.Split(written, "|") {
			part = strings.TrimSpace(part)
			if strings.EqualFold(part, "false") || strings.EqualFold(part, "null") {
				continue
			}
			if only != "" {
				return ""
			}
			only = part
		}
		written = only
	}
	name := strings.TrimPrefix(strings.TrimSpace(written), "?")
	if name == "" || strings.ContainsAny(name, "|&() \t") || scalarTypes[strings.ToLower(name)] {
		return ""
	}
	resolved, _ := l.className(name)
	return resolved
}

// className resolves the name of a class written in the source. relative is
// "self", "parent" or "static" when the source used one of those words.
func (l *lowerer) className(raw string) (resolved, relative string) {
	switch strings.ToLower(raw) {
	case "self", "static":
		if l.class != nil {
			return l.class.name, strings.ToLower(raw)
		}
		return strings.ToLower(raw), strings.ToLower(raw)
	case "parent":
		if l.class != nil && l.class.parent != "" {
			return l.class.parent, "parent"
		}
		return "parent", "parent"
	}
	return l.qualify(raw), ""
}

// functionName resolves the name in a function call. For an unqualified
// name inside a namespace PHP tries the namespace first and the global
// function second; both candidates are returned.
func (l *lowerer) functionName(raw string) (name, nsName string) {
	if strings.Contains(raw, `\`) {
		return l.qualify(raw), ""
	}
	if full, ok := l.useFunc[strings.ToLower(raw)]; ok {
		return full, ""
	}
	if l.namespace == "" {
		return raw, ""
	}
	return raw, joinNamespace(l.namespace, raw)
}

// useDeclaration records the imports of a "use" statement.
func (l *lowerer) useDeclaration(n *ts.Node) {
	importKind := func(node *ts.Node) string {
		for _, k := range l.allKids(node) {
			if !k.IsNamed() {
				if kind := l.kind(&k); kind == "function" || kind == "const" {
					return kind
				}
			}
		}
		return ""
	}
	declKind := importKind(n)
	prefix := ""
	clauses := l.kids(n)
	if group := l.child(n, "body"); group != nil {
		if ns := l.kidOfKind(n, "namespace_name"); ns != nil {
			prefix = strings.TrimPrefix(l.text(ns), `\`) + `\`
		}
		clauses = l.kids(group)
	}
	for _, clause := range clauses {
		if l.kind(&clause) != "namespace_use_clause" {
			continue
		}
		parts := l.kids(&clause)
		if len(parts) == 0 {
			continue
		}
		full := prefix + strings.TrimPrefix(l.text(&parts[0]), `\`)
		alias := full[strings.LastIndex(full, `\`)+1:]
		if a := l.child(&clause, "alias"); a != nil {
			alias = l.text(a)
		}
		kind := declKind
		if kind == "" {
			kind = importKind(&clause)
		}
		switch kind {
		case "function":
			l.useFunc[strings.ToLower(alias)] = full
		case "const":
			l.useConst[alias] = full
		default:
			l.useClass[strings.ToLower(alias)] = full
		}
	}
}

// ---- functions and classes -------------------------------------------

// params lowers a formal parameter list.
func (l *lowerer) params(list *ts.Node) []ir.Param {
	if list == nil {
		return nil
	}
	var out []ir.Param
	for _, p := range l.kids(list) {
		kind := l.kind(&p)
		if kind != "simple_parameter" && kind != "variadic_parameter" && kind != "property_promotion_parameter" {
			continue
		}
		param := ir.Param{
			Variadic: kind == "variadic_parameter",
			Promoted: kind == "property_promotion_parameter",
			ByRef:    l.child(&p, "reference_modifier") != nil,
		}
		if t := l.child(&p, "type"); t != nil {
			param.Type = l.text(t)
			param.Class = l.typeClass(param.Type)
		}
		if d := p.ChildByFieldName("default_value"); d != nil {
			param.Optional = true
			switch l.kind(d) {
			case "string", "encapsed_string", "integer", "boolean", "null", "name", "qualified_name":
				if c, ok := l.expr(d).(ir.Const); ok {
					param.Default = &c
				}
			case "array_creation_expression":
				param.Hollow = len(l.kids(d)) == 0
			}
		}
		name := l.child(&p, "name")
		if name != nil && l.kind(name) == "by_ref" {
			param.ByRef = true
			name = l.kidOfKind(name, "variable_name")
		}
		if name == nil {
			continue
		}
		param.Name = strings.TrimPrefix(l.text(name), "$")
		out = append(out, param)
	}
	return out
}

// function lowers a function-like node and returns its index in the file.
// body is nil for abstract and interface methods; when bodyIsExpr is set
// the body is the expression of an arrow function.
func (l *lowerer) function(n *ts.Node, name string, kind ir.FuncKind, static bool, body *ts.Node, bodyIsExpr bool) int {
	if idx, ok := l.declared[n.StartByte()]; ok {
		return idx
	}
	fn := &ir.Function{Name: name, Kind: kind, Static: static, Span: l.span(n)}
	if l.class != nil {
		fn.Class = l.class.name
	}
	idx := len(l.file.Functions)
	l.file.Functions = append(l.file.Functions, fn)
	l.declared[n.StartByte()] = idx

	paramList := l.child(n, "parameters")
	fn.Params = l.params(paramList)
	if t := l.child(n, "return_type"); t != nil {
		fn.Returns = l.text(t)
		fn.Result = l.typeClass(fn.Returns)
	}
	if body == nil {
		fn.Abstract = true
		return idx
	}

	saved := l.b
	l.b = &builder{fn: fn, start: n.StartByte()}
	l.b.cur = l.b.newBlock()
	for _, p := range fn.Params {
		if p.Promoted {
			// Constructor promotion: the parameter is also a property.
			dst := ir.Var("this").With(ir.Accessor{Kind: ir.AccProp, Name: p.Name})
			l.assign(dst, ir.Var(p.Name), l.span(paramList))
		}
	}
	if bodyIsExpr {
		v := l.expr(body)
		l.b.terminate(ir.Terminator{Kind: ir.TermReturn, Value: v, Span: l.span(body)})
	} else {
		l.stmts(l.kids(body))
	}
	l.finish(n)
	l.b = saved
	return idx
}

// closure lowers an anonymous or arrow function and emits the instruction
// that creates the closure value in the enclosing function.
func (l *lowerer) closure(n *ts.Node, arrow bool) ir.Value {
	span := l.span(n)
	name := "{closure:" + strconv.Itoa(span.Start.Line) + ":" + strconv.Itoa(span.Start.Column) + "}"
	static := l.child(n, "static_modifier") != nil
	_, seen := l.declared[n.StartByte()]

	kind := ir.FuncClosure
	if arrow {
		kind = ir.FuncArrow
	}
	idx := l.function(n, name, kind, static, l.child(n, "body"), arrow)
	fn := l.file.Functions[idx]

	if !seen {
		if arrow {
			// An arrow function captures by value every variable of the
			// enclosing scope that it mentions.
			fn.Captures = freeVariables(fn)
		} else if use := l.kidOfKind(n, "anonymous_function_use_clause"); use != nil {
			for _, v := range l.kids(use) {
				byRef := l.kind(&v) == "by_ref"
				name := &v
				if byRef {
					name = l.kidOfKind(&v, "variable_name")
				}
				if name != nil {
					fn.Captures = append(fn.Captures, ir.Capture{Name: strings.TrimPrefix(l.text(name), "$"), ByRef: byRef})
				}
			}
		}
	}

	args := make([]ir.Value, len(fn.Captures))
	for i, c := range fn.Captures {
		args[i] = ir.Var(c.Name)
	}
	return l.emitTemp(ir.Instr{Op: ir.OpClosure, Func: idx, Args: args, Span: span})
}

// superglobals are visible in every scope, so a closure never captures
// them.
var superglobals = map[string]bool{
	"GLOBALS": true, "_GET": true, "_POST": true, "_REQUEST": true, "_COOKIE": true,
	"_SERVER": true, "_FILES": true, "_SESSION": true, "_ENV": true,
}

// freeVariables returns the variables a function mentions that are neither
// parameters, $this nor superglobals, in name order.
func freeVariables(fn *ir.Function) []ir.Capture {
	skip := map[string]bool{"this": true}
	for _, p := range fn.Params {
		skip[p.Name] = true
	}
	found := map[string]bool{}
	var visit func(v ir.Value)
	visit = func(v ir.Value) {
		p, ok := v.(ir.Place)
		if !ok {
			return
		}
		if p.Root == ir.RootVar && !skip[p.Name] && !superglobals[p.Name] {
			found[p.Name] = true
		}
		for _, a := range p.Path {
			if a.Key != nil {
				visit(a.Key)
			}
		}
	}
	for _, blk := range fn.Blocks {
		for _, in := range blk.Instrs {
			in.Uses(visit)
			if in.Dst != nil {
				visit(*in.Dst)
			}
		}
		if blk.Term.Cond != nil {
			visit(blk.Term.Cond)
		}
		if blk.Term.Value != nil {
			visit(blk.Term.Value)
		}
	}
	names := make([]string, 0, len(found))
	for name := range found {
		names = append(names, name)
	}
	sort.Strings(names)
	captures := make([]ir.Capture, len(names))
	for i, name := range names {
		captures[i] = ir.Capture{Name: name}
	}
	return captures
}

// classDecl lowers a class, interface, trait or enum and its methods. name
// is the resolved name; anonymous classes get a synthetic one.
func (l *lowerer) classDecl(n *ts.Node, kind ir.ClassKind, name string) {
	if _, ok := l.declared[n.StartByte()]; ok {
		return
	}
	l.declared[n.StartByte()] = len(l.file.Classes)

	class := &ir.Class{Name: name, Kind: kind, Span: l.span(n)}
	names := func(clause *ts.Node) []string {
		var out []string
		for _, k := range l.kids(clause) {
			switch l.kind(&k) {
			case "name", "qualified_name", "relative_name":
				out = append(out, l.qualify(l.text(&k)))
			}
		}
		return out
	}
	if base := l.kidOfKind(n, "base_clause"); base != nil {
		if list := names(base); kind == ir.ClassInterface {
			class.Interfaces = list
		} else if len(list) > 0 {
			class.Parent = list[0]
		}
	}
	if impl := l.kidOfKind(n, "class_interface_clause"); impl != nil {
		class.Interfaces = append(class.Interfaces, names(impl)...)
	}

	saved := l.class
	l.class = &classCtx{name: class.Name, parent: class.Parent}
	if body := l.child(n, "body"); body != nil {
		for _, member := range l.kids(body) {
			switch l.kind(&member) {
			case "method_declaration":
				nameNode := l.child(&member, "name")
				if nameNode == nil {
					continue
				}
				static := l.hasKid(&member, "static_modifier")
				idx := l.function(&member, class.Name+"::"+l.text(nameNode), ir.FuncMethod, static, l.child(&member, "body"), false)
				if v := l.kidOfKind(&member, "visibility_modifier"); v != nil && l.text(v) != "public" {
					l.file.Functions[idx].Hidden = true
				}
				class.Methods = append(class.Methods, idx)
				for _, p := range l.file.Functions[idx].Params {
					if p.Promoted {
						class.Props = append(class.Props, ir.Prop{Name: p.Name, Type: p.Type, Class: p.Class})
					}
				}
			case "const_declaration":
				l.constants(&member, class.Name+"::")
			case "property_declaration":
				static := l.hasKid(&member, "static_modifier")
				declared := ""
				if t := l.child(&member, "type"); t != nil {
					declared = l.text(t)
				}
				for _, el := range l.kids(&member) {
					if l.kind(&el) != "property_element" {
						continue
					}
					if nameNode := l.child(&el, "name"); nameNode != nil {
						class.Props = append(class.Props, ir.Prop{Name: strings.TrimPrefix(l.text(nameNode), "$"), Static: static, Type: declared, Class: l.typeClass(declared), Texts: l.defaultTexts(&el)})
					}
				}
			case "use_declaration":
				class.Traits = append(class.Traits, names(&member)...)
			}
		}
	}
	l.class = saved
	l.file.Classes = append(l.file.Classes, class)
}
