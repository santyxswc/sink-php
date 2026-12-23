/*
 * @file lower_stmt.go
 * @brief Lowering of PHP statements to basic blocks: conditionals, loops, switch, try/catch/finally, jumps and
 * declarations. Control flow ends up in the graph, not in the instructions (ADR 0002).
 * @author Santiago Caicedo
 */

package phpfrontend

import (
	"bytes"
	"strconv"
	"strings"

	ts "github.com/tree-sitter/go-tree-sitter"

	"github.com/santyxswc/sink-php/internal/ir"
)

// stmts lowers a list of statements in order.
func (l *lowerer) stmts(nodes []ts.Node) {
	for i := range nodes {
		// Inside a protected region every statement gets its own block, so
		// the state a handler sees is the state after some statement and
		// not only the state at the end of the region.
		if len(l.b.tries) > 0 && !l.b.terminated() && len(l.b.cur.Instrs) > 0 {
			next := l.b.newBlock()
			l.b.jump(next.ID, l.span(&nodes[i]))
			l.b.cur = next
		}
		l.stmt(&nodes[i])
	}
}

// isShortEcho reports whether an expression statement is the operand of a
// "<?=" tag. The grammar has no node for that tag's echo, so the bytes
// before the statement decide.
func (l *lowerer) isShortEcho(n *ts.Node) bool {
	before := bytes.TrimRight(l.src[:min(n.StartByte(), uint(len(l.src)))], " \t\r\n")
	return bytes.HasSuffix(before, []byte("<?="))
}

func (l *lowerer) stmt(n *ts.Node) {
	l.depth++
	defer func() {
		l.depth--
		l.strayErrors(n)
	}()
	if l.depth > maxLowerDepth {
		l.tooDeep = true
		l.opaque(n)
		return
	}
	if l.halted() {
		return
	}

	switch l.kind(n) {
	case "compound_statement", "colon_block":
		l.stmts(l.kids(n))

	case "expression_statement":
		ks := l.kids(n)
		if len(ks) == 0 {
			return
		}
		if l.isShortEcho(n) {
			l.echo(&ks[0], n)
			return
		}
		l.expr(&ks[0])

	case "echo_statement":
		if ks := l.kids(n); len(ks) > 0 {
			l.echo(&ks[0], n)
		}

	case "if_statement":
		l.ifStmt(n)
	case "while_statement":
		l.whileStmt(n)
	case "do_statement":
		l.doStmt(n)
	case "for_statement":
		l.forStmt(n)
	case "foreach_statement":
		l.foreachStmt(n)
	case "switch_statement":
		l.switchStmt(n)
	case "try_statement":
		l.tryStmt(n)

	case "break_statement", "continue_statement":
		l.breakOrContinue(n)

	case "return_statement":
		var v ir.Value
		if ks := l.kids(n); len(ks) > 0 {
			v = l.expr(&ks[0])
			if l.pendingFinally(0) {
				// The value is fixed before the finally bodies run.
				if p, ok := v.(ir.Place); ok && !p.IsTemp() {
					t := l.b.temp()
					l.assign(t, v, l.span(n))
					v = t
				}
			}
		}
		l.runFinallies(0)
		l.b.terminate(ir.Terminator{Kind: ir.TermReturn, Value: v, Span: l.span(n)})

	case "exit_statement":
		var args []ir.Value
		for _, k := range l.kids(n) {
			args = append(args, l.expr(&k))
		}
		l.exit(args, l.span(n))

	case "unset_statement":
		var args []ir.Value
		for _, k := range l.kids(n) {
			if p, ok := l.place(&k); ok {
				args = append(args, p)
			} else {
				l.expr(&k)
			}
		}
		if len(args) > 0 {
			l.b.emit(ir.Instr{Op: ir.OpConstruct, Name: "unset", Args: args, Span: l.span(n)})
		}

	case "global_declaration":
		for _, k := range l.kids(n) {
			if l.kind(&k) == "variable_name" {
				dst := ir.Var(strings.TrimPrefix(l.text(&k), "$"))
				l.b.emit(ir.Instr{Op: ir.OpGlobal, Dst: &dst, Span: l.span(&k)})
			} else {
				l.opaque(&k)
			}
		}

	case "function_static_declaration":
		for _, k := range l.kids(n) {
			name := l.child(&k, "name")
			if name == nil {
				continue
			}
			dst := ir.Var(strings.TrimPrefix(l.text(name), "$"))
			in := ir.Instr{Op: ir.OpStatic, Dst: &dst, Span: l.span(&k)}
			if value := l.child(&k, "value"); value != nil {
				in.Args = []ir.Value{l.expr(value)}
			}
			l.b.emit(in)
		}

	case "goto_statement":
		if ks := l.kids(n); len(ks) > 0 {
			l.b.jump(l.label(l.text(&ks[0])), l.span(n))
		}
	case "named_label_statement":
		if ks := l.kids(n); len(ks) > 0 {
			target := l.label(l.text(&ks[0]))
			l.b.jump(target, l.span(n))
			l.b.cur = l.b.fn.Blocks[target]
		}

	case "namespace_definition":
		l.namespace = ""
		if name := l.child(n, "name"); name != nil {
			l.namespace = strings.Trim(l.text(name), `\`)
		}
		l.resetImports()
		if body := l.child(n, "body"); body != nil {
			l.stmts(l.kids(body))
		}
	case "namespace_use_declaration":
		l.useDeclaration(n)

	case "function_definition":
		name := l.child(n, "name")
		if name == nil {
			l.opaque(n)
			return
		}
		saved := l.class
		l.class = nil // a function declared inside a method does not belong to the class
		l.function(n, joinNamespace(l.namespace, l.text(name)), ir.FuncNamed, false, l.child(n, "body"), false)
		l.class = saved

	case "class_declaration":
		l.namedClass(n, ir.ClassClass)
	case "interface_declaration":
		l.namedClass(n, ir.ClassInterface)
	case "trait_declaration":
		l.namedClass(n, ir.ClassTrait)
	case "enum_declaration":
		l.namedClass(n, ir.ClassEnum)

	case "declare_statement":
		for _, k := range l.kids(n) {
			if l.kind(&k) != "declare_directive" {
				l.stmt(&k)
			}
		}

	case "const_declaration":
		l.constants(n, "")

	case "empty_statement", "text", "text_interpolation", "php_tag", "php_end_tag":
		// Nothing to lower: no data flows through these.

	default:
		l.opaque(n)
	}
}

// constants records what a const declaration gives a text or a whole number
// to. A constant is one only when its value is written as one.
func (l *lowerer) constants(n *ts.Node, prefix string) {
	for _, el := range l.kids(n) {
		if l.kind(&el) != "const_element" {
			continue
		}
		parts := l.kids(&el)
		if len(parts) != 2 {
			continue
		}
		number := ""
		if l.kind(&parts[1]) == "integer" {
			// Base 0 reads 0x1F, 017, 0b11 and 1_000 as PHP does.
			if n, err := strconv.ParseInt(l.text(&parts[1]), 0, 64); err == nil {
				number = strconv.FormatInt(n, 10)
			}
		}
		if l.file.Numbers == nil {
			l.file.Numbers = map[string]string{}
		}
		l.file.Numbers[prefix+l.text(&parts[0])] = number
		text, ok := l.literalText(&parts[1])
		if !ok {
			continue
		}
		if l.file.Texts == nil {
			l.file.Texts = map[string]string{}
		}
		l.file.Texts[prefix+l.text(&parts[0])] = text
	}
}

// literalText returns the text of an expression that is written as one.
func (l *lowerer) literalText(n *ts.Node) (string, bool) {
	if kind := l.kind(n); kind != "string" && kind != "encapsed_string" {
		return "", false
	}
	c, ok := l.expr(n).(ir.Const)
	return c.Text, ok && c.Kind == ir.ConstString
}

// defaultTexts returns the texts in the default value of a property: the
// value itself, or the elements of an array.
func (l *lowerer) defaultTexts(prop *ts.Node) (texts []string) {
	parts := l.kids(prop)
	if len(parts) < 2 {
		return nil
	}
	value := &parts[len(parts)-1]
	if text, ok := l.literalText(value); ok {
		return []string{text}
	}
	if l.kind(value) != "array_creation_expression" {
		return nil
	}
	for _, el := range l.kids(value) {
		if element := l.kids(&el); l.kind(&el) == "array_element_initializer" && len(element) > 0 {
			if text, ok := l.literalText(&element[len(element)-1]); ok {
				texts = append(texts, text)
			}
		}
	}
	return texts
}

func (l *lowerer) namedClass(n *ts.Node, kind ir.ClassKind) {
	name := l.child(n, "name")
	if name == nil {
		l.opaque(n)
		return
	}
	l.classDecl(n, kind, joinNamespace(l.namespace, l.text(name)))
}

// echo lowers the operands of echo, which the grammar nests as a
// right-leaning sequence.
func (l *lowerer) echo(operand, n *ts.Node) {
	var args []ir.Value
	for operand != nil && l.kind(operand) == "sequence_expression" {
		ks := l.kids(operand)
		if len(ks) == 0 {
			operand = nil
			break
		}
		for i := 0; i < len(ks)-1; i++ {
			args = append(args, l.expr(&ks[i]))
		}
		operand = &ks[len(ks)-1]
	}
	if operand != nil {
		args = append(args, l.expr(operand))
	}
	l.b.emit(ir.Instr{Op: ir.OpConstruct, Name: "echo", Args: args, Script: l.inScript(args, n.StartByte()), Span: l.span(n)})
}

// exit lowers exit and die: the construct, then the end of the script.
func (l *lowerer) exit(args []ir.Value, span ir.Span) {
	l.b.emit(ir.Instr{Op: ir.OpConstruct, Name: "exit", Args: args, Span: span})
	l.b.terminate(ir.Terminator{Kind: ir.TermExit, Span: span})
}

// label returns the block of a goto label, creating it on first mention.
func (l *lowerer) label(name string) int {
	if l.b.labels == nil {
		l.b.labels = make(map[string]int)
	}
	if id, ok := l.b.labels[name]; ok {
		return id
	}
	id := l.b.newBlock().ID
	l.b.labels[name] = id
	return id
}

// cond lowers a condition as control flow: it ends the current block with
// branches to t and f. Short-circuit operators and negation become edges, so
// the analysis sees which operands ran on each path.
func (l *lowerer) cond(n *ts.Node, t, f int) {
	if n == nil {
		return
	}
	l.depth++
	defer func() { l.depth-- }()
	if l.depth <= maxLowerDepth {
		switch l.kind(n) {
		case "parenthesized_expression":
			if ks := l.kids(n); len(ks) == 1 {
				l.cond(&ks[0], t, f)
				return
			}
		case "unary_op_expression":
			if op := l.child(n, "operator"); op != nil && l.text(op) == "!" {
				if arg := l.child(n, "argument"); arg != nil {
					l.cond(arg, f, t)
					return
				}
			}
		case "binary_expression":
			left, right := l.child(n, "left"), l.child(n, "right")
			if op := l.child(n, "operator"); op != nil && left != nil && right != nil {
				switch strings.ToLower(l.text(op)) {
				case "&&", "and":
					mid := l.b.newBlock()
					l.cond(left, mid.ID, f)
					l.b.cur = mid
					l.cond(right, t, f)
					return
				case "||", "or":
					mid := l.b.newBlock()
					l.cond(left, t, mid.ID)
					l.b.cur = mid
					l.cond(right, t, f)
					return
				}
			}
		}
	}
	v := l.expr(n)
	l.b.branch(v, t, f, l.span(n))
}

func (l *lowerer) ifStmt(n *ts.Node) {
	span := l.span(n)
	after := l.b.newBlock()
	then := l.b.newBlock()
	pending := l.b.newBlock() // where control goes when the condition is false
	l.cond(l.child(n, "condition"), then.ID, pending.ID)

	l.b.cur = then
	if body := l.child(n, "body"); body != nil {
		l.stmt(body)
	}
	l.b.jump(after.ID, span)

	for _, alt := range l.fieldKids(n, "alternative") {
		l.b.cur = pending
		switch l.kind(&alt) {
		case "else_if_clause":
			then = l.b.newBlock()
			pending = l.b.newBlock()
			l.cond(l.child(&alt, "condition"), then.ID, pending.ID)
			l.b.cur = then
			if body := l.child(&alt, "body"); body != nil {
				l.stmt(body)
			}
			l.b.jump(after.ID, span)
		case "else_clause":
			if body := l.child(&alt, "body"); body != nil {
				l.stmt(body)
			}
			l.b.jump(after.ID, span)
			pending = nil
		}
		if pending == nil {
			break
		}
	}
	if pending != nil {
		l.b.cur = pending
		l.b.jump(after.ID, span)
	}
	l.b.cur = after
}

func (l *lowerer) pushLoop(breakTo, continueTo int) {
	l.b.loops = append(l.b.loops, loopCtx{breakTo: breakTo, continueTo: continueTo, tries: len(l.b.tries)})
}

func (l *lowerer) popLoop() { l.b.loops = l.b.loops[:len(l.b.loops)-1] }

func (l *lowerer) whileStmt(n *ts.Node) {
	span := l.span(n)
	head, body, exit := l.b.newBlock(), l.b.newBlock(), l.b.newBlock()
	l.b.jump(head.ID, span)
	l.b.cur = head
	l.cond(l.child(n, "condition"), body.ID, exit.ID)

	l.pushLoop(exit.ID, head.ID)
	l.b.cur = body
	if b := l.child(n, "body"); b != nil {
		l.stmt(b)
	}
	l.b.jump(head.ID, span)
	l.popLoop()
	l.b.cur = exit
}

func (l *lowerer) doStmt(n *ts.Node) {
	span := l.span(n)
	body, test, exit := l.b.newBlock(), l.b.newBlock(), l.b.newBlock()
	l.b.jump(body.ID, span)

	l.pushLoop(exit.ID, test.ID)
	l.b.cur = body
	if b := l.child(n, "body"); b != nil {
		l.stmt(b)
	}
	l.b.jump(test.ID, span)
	l.popLoop()

	l.b.cur = test
	l.cond(l.child(n, "condition"), body.ID, exit.ID)
	l.b.cur = exit
}

func (l *lowerer) forStmt(n *ts.Node) {
	span := l.span(n)
	if init := l.child(n, "initialize"); init != nil {
		l.expr(init)
	}
	head, body, update, exit := l.b.newBlock(), l.b.newBlock(), l.b.newBlock(), l.b.newBlock()
	l.b.jump(head.ID, span)

	l.b.cur = head
	if c := l.child(n, "condition"); c != nil {
		// In "a, b, c" only the last expression decides.
		for l.kind(c) == "sequence_expression" {
			ks := l.kids(c)
			if len(ks) == 0 {
				break
			}
			for i := 0; i < len(ks)-1; i++ {
				l.expr(&ks[i])
			}
			c = &ks[len(ks)-1]
		}
		l.cond(c, body.ID, exit.ID)
	} else {
		l.b.jump(body.ID, span)
	}

	l.pushLoop(exit.ID, update.ID)
	l.b.cur = body
	l.stmts(l.fieldKids(n, "body"))
	l.b.jump(update.ID, span)
	l.popLoop()

	l.b.cur = update
	if u := l.child(n, "update"); u != nil {
		l.expr(u)
	}
	l.b.jump(head.ID, span)
	l.b.cur = exit
}

func (l *lowerer) foreachStmt(n *ts.Node) {
	span := l.span(n)
	body := l.child(n, "body")
	var parts []ts.Node // the iterated expression, then the target
	for _, k := range l.kids(n) {
		if body == nil || k.StartByte() != body.StartByte() {
			parts = append(parts, k)
		}
	}
	if len(parts) < 2 {
		l.opaque(n)
		return
	}
	source := l.expr(&parts[0])

	head, loop, exit := l.b.newBlock(), l.b.newBlock(), l.b.newBlock()
	l.b.jump(head.ID, span)
	l.b.cur = head
	valid := l.emitTemp(ir.Instr{Op: ir.OpIter, Name: "valid", Args: []ir.Value{source}, Span: l.span(&parts[0])})
	l.b.branch(valid, loop.ID, exit.ID, span)

	l.pushLoop(exit.ID, head.ID)
	l.b.cur = loop
	target := &parts[1]
	if l.kind(target) == "pair" {
		if ks := l.kids(target); len(ks) == 2 {
			l.iterTarget(&ks[0], "key", source)
			target = &ks[1]
		}
	}
	l.iterTarget(target, "value", source)
	if body != nil {
		l.stmt(body)
	}
	l.b.jump(head.ID, span)
	l.popLoop()
	l.b.cur = exit
}

// iterTarget assigns the current key or value of an iteration to the
// target written after "as".
func (l *lowerer) iterTarget(target *ts.Node, what string, source ir.Value) {
	span := l.span(target)
	switch l.kind(target) {
	case "list_literal", "array_creation_expression":
		t := l.emitTemp(ir.Instr{Op: ir.OpIter, Name: what, Args: []ir.Value{source}, Span: span})
		l.destructure(target, t)
		return
	case "by_ref":
		if ks := l.kids(target); len(ks) == 1 {
			target, what = &ks[0], what+"-ref"
		}
	}
	if dst, ok := l.place(target); ok {
		l.b.emit(ir.Instr{Op: ir.OpIter, Name: what, Dst: &dst, Args: []ir.Value{source}, Span: span})
		return
	}
	t := l.emitTemp(ir.Instr{Op: ir.OpIter, Name: what, Args: []ir.Value{source}, Span: span})
	l.writeTo(target, t, span)
}

func (l *lowerer) switchStmt(n *ts.Node) {
	span := l.span(n)
	subject := l.expr(l.child(n, "condition"))
	block := l.child(n, "body")
	if block == nil {
		return
	}
	cases := l.kids(block)
	exit := l.b.newBlock()
	bodies := make([]*ir.Block, len(cases))
	for i := range cases {
		bodies[i] = l.b.newBlock()
	}

	fallback := exit.ID // where control goes when no case matches
	for i := range cases {
		if l.kind(&cases[i]) == "default_statement" {
			fallback = bodies[i].ID
			continue
		}
		value := l.child(&cases[i], "value")
		if value == nil {
			continue
		}
		v := l.expr(value)
		test := l.emitTemp(ir.Instr{Op: ir.OpBinary, Name: "==", Args: []ir.Value{subject, v}, Span: l.span(value)})
		next := l.b.newBlock()
		l.b.branch(test, bodies[i].ID, next.ID, l.span(value))
		l.b.cur = next
	}
	l.b.jump(fallback, span)

	// In PHP "continue" inside a switch behaves like "break".
	l.pushLoop(exit.ID, exit.ID)
	for i := range cases {
		l.b.cur = bodies[i]
		body := l.kids(&cases[i])
		if value := l.child(&cases[i], "value"); value != nil && len(body) > 0 {
			body = body[1:] // the first child is the case value
		}
		l.stmts(body)
		if i+1 < len(cases) {
			l.b.jump(bodies[i+1].ID, span) // fall through
		} else {
			l.b.jump(exit.ID, span)
		}
	}
	l.popLoop()
	l.b.cur = exit
}

func (l *lowerer) breakOrContinue(n *ts.Node) {
	levels := 1
	if ks := l.kids(n); len(ks) > 0 {
		if v, err := strconv.Atoi(l.text(&ks[0])); err == nil && v > 0 {
			levels = v
		}
	}
	if levels > len(l.b.loops) {
		return // not inside that many loops: PHP rejects the file
	}
	loop := l.b.loops[len(l.b.loops)-levels]
	l.runFinallies(loop.tries)
	target := loop.breakTo
	if l.kind(n) == "continue_statement" {
		target = loop.continueTo
	}
	l.b.jump(target, l.span(n))
}

// pendingFinally reports whether leaving the protected regions above index
// downTo runs any finally body.
func (l *lowerer) pendingFinally(downTo int) bool {
	for i := len(l.b.tries) - 1; i >= downTo; i-- {
		if l.b.tries[i].finally != nil {
			return true
		}
	}
	return false
}

// runFinallies lowers, innermost first, a copy of the finally body of every
// protected region above index downTo. It is called where control leaves
// those regions through return, break or continue.
func (l *lowerer) runFinallies(downTo int) {
	saved := l.b.tries
	for i := len(saved) - 1; i >= downTo; i-- {
		if saved[i].finally == nil {
			continue
		}
		l.b.tries = saved[:i] // the finally body runs outside its own region
		l.finallyBody(saved[i].finally)
	}
	l.b.tries = saved
}

// finallyBody lowers one copy of a finally body, within the budget.
func (l *lowerer) finallyBody(body *ts.Node) {
	l.finallyCopies++
	if l.finallyCopies > maxFinallyCopies {
		l.b.emit(ir.Instr{Op: ir.OpOpaque, Name: "finally", Span: l.span(body)})
		return
	}
	// A label in the body is the label of this copy. Shared, it would
	// join the ways out of the statement: the code after a return would
	// be reached from the copy made for an exception. PHP lets no goto
	// jump into a finally body from outside, so nothing else needs it.
	outer := l.b.labels
	l.b.labels = nil
	l.stmts(l.kids(body))
	l.b.labels = outer
}

// tryStmt lowers try/catch/finally. Exceptional control flow is
// approximated: every block of the try body may jump to every catch, and
// the finally body is lowered once per way out of the statement.
func (l *lowerer) tryStmt(n *ts.Node) {
	span := l.span(n)
	body := l.child(n, "body")
	var catches []ts.Node
	var finally *ts.Node
	for _, k := range l.kids(n) {
		switch l.kind(&k) {
		case "catch_clause":
			catches = append(catches, k)
		case "finally_clause":
			finally = l.child(&k, "body")
		}
	}

	after := l.b.newBlock()
	join := after // where the try body and the catches go when they complete
	var rethrow *ir.Block
	outer := tryCtx{finally: finally}
	if finally != nil {
		join = l.b.newBlock()
		rethrow = l.b.newBlock() // an exception nothing caught: finally, then onwards
		outer.handlers = []int{rethrow.ID}
	}

	l.b.tries = append(l.b.tries, outer)
	entries := make([]*ir.Block, len(catches))
	inner := tryCtx{}
	for i := range catches {
		entries[i] = l.b.newBlock()
		inner.handlers = append(inner.handlers, entries[i].ID)
	}

	l.b.tries = append(l.b.tries, inner)
	// An empty block carries the state before the first statement to the
	// handlers: an exception can be thrown before anything was assigned.
	entry := l.b.newBlock()
	l.b.jump(entry.ID, span)
	first := l.b.newBlock()
	entry.Term = ir.Terminator{Kind: ir.TermJump, Succs: []int{first.ID}, Span: span}
	l.b.cur = first
	if body != nil {
		l.stmts(l.kids(body))
	}
	l.b.jump(join.ID, span)
	l.b.tries = l.b.tries[:len(l.b.tries)-1]

	for i := range catches {
		l.b.cur = entries[i]
		in := ir.Instr{Op: ir.OpCatch, Span: l.span(&catches[i])}
		if types := l.child(&catches[i], "type"); types != nil {
			var names []string
			for _, t := range l.kids(types) {
				names = append(names, l.qualify(l.text(&t)))
			}
			in.Name = strings.Join(names, "|")
		}
		if name := l.child(&catches[i], "name"); name != nil {
			dst := ir.Var(strings.TrimPrefix(l.text(name), "$"))
			in.Dst = &dst
		}
		l.b.emit(in)
		if b := l.child(&catches[i], "body"); b != nil {
			l.stmts(l.kids(b))
		}
		l.b.jump(join.ID, span)
	}
	l.b.tries = l.b.tries[:len(l.b.tries)-1]

	if finally != nil {
		l.b.cur = join
		l.finallyBody(finally)
		l.b.jump(after.ID, span)

		l.b.cur = rethrow
		l.finallyBody(finally)
		l.b.terminate(ir.Terminator{Kind: ir.TermThrow, Span: span})
	}
	l.b.cur = after
}
