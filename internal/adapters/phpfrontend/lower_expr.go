/*
 * @file lower_expr.go
 * @brief Lowering of PHP expressions to three-address instructions: places as access paths, assignments, strings,
 * operators with control flow, calls, closures and array literals (ADR 0002).
 * @author Santiago Caicedo
 */

package phpfrontend

import (
	"strconv"
	"strings"

	ts "github.com/tree-sitter/go-tree-sitter"

	"github.com/santyxswc/sink-php/internal/ir"
)

// expressionKinds are the node kinds expr understands. An opaque construct
// lowers the children that are in this set and looks through the rest.
var expressionKinds = map[string]bool{
	"variable_name": true, "dynamic_variable_name": true, "name": true, "qualified_name": true, "relative_name": true,
	"integer": true, "float": true, "boolean": true, "null": true,
	"string": true, "encapsed_string": true, "heredoc": true, "nowdoc": true, "shell_command_expression": true,
	"parenthesized_expression": true, "sequence_expression": true, "error_suppression_expression": true,
	"subscript_expression": true, "member_access_expression": true, "nullsafe_member_access_expression": true,
	"scoped_property_access_expression": true, "class_constant_access_expression": true,
	"assignment_expression": true, "reference_assignment_expression": true, "augmented_assignment_expression": true,
	"update_expression": true, "binary_expression": true, "unary_op_expression": true, "cast_expression": true,
	"conditional_expression": true, "match_expression": true, "clone_expression": true, "print_intrinsic": true,
	"function_call_expression": true, "member_call_expression": true, "nullsafe_member_call_expression": true,
	"scoped_call_expression": true, "object_creation_expression": true,
	"array_creation_expression": true, "anonymous_function": true, "arrow_function": true,
	"include_expression": true, "include_once_expression": true, "require_expression": true, "require_once_expression": true,
	"throw_expression": true, "yield_expression": true, "by_ref": true, "variadic_unpacking": true,
}

// expr lowers an expression and returns its value. Reading a variable or an
// access path emits nothing: the place itself is the value.
func (l *lowerer) expr(n *ts.Node) ir.Value {
	if n == nil {
		return ir.Null
	}
	l.depth++
	defer func() {
		l.depth--
		l.strayErrors(n)
	}()
	if l.depth > maxLowerDepth {
		l.tooDeep = true
		return l.opaque(n)
	}
	if l.halted() {
		return ir.Null
	}
	span := l.span(n)

	switch l.kind(n) {
	case "variable_name", "subscript_expression", "member_access_expression",
		"nullsafe_member_access_expression", "scoped_property_access_expression":
		if p, ok := l.place(n); ok {
			return p
		}
		return ir.Null

	case "dynamic_variable_name":
		return l.dynamicVariable(n)

	case "name", "qualified_name", "relative_name":
		return ir.Const{Kind: ir.ConstName, Text: strings.TrimPrefix(l.text(n), `\`)}
	case "integer":
		return ir.Const{Kind: ir.ConstInt, Text: l.text(n)}
	case "float":
		return ir.Const{Kind: ir.ConstFloat, Text: l.text(n)}
	case "boolean":
		return ir.Const{Kind: ir.ConstBool, Text: strings.ToLower(l.text(n))}
	case "null":
		return ir.Null

	case "string":
		return l.singleQuoted(n)
	case "encapsed_string":
		return l.concat(l.interpolated(n), span)
	case "heredoc":
		if body := l.child(n, "value"); body != nil {
			return l.concat(l.interpolated(body), span)
		}
		return ir.Str("")
	case "nowdoc":
		if body := l.child(n, "value"); body != nil {
			return ir.Str(strings.TrimLeft(l.text(body), "\r\n"))
		}
		return ir.Str("")
	case "shell_command_expression":
		command := l.concat(l.interpolated(n), span)
		return l.emitTemp(ir.Instr{Op: ir.OpConstruct, Name: "shell_exec", Args: []ir.Value{command}, Span: span})

	case "parenthesized_expression", "error_suppression_expression", "by_ref", "variadic_unpacking":
		if ks := l.kids(n); len(ks) > 0 {
			return l.expr(&ks[0])
		}
		return ir.Null
	case "sequence_expression":
		var last ir.Value = ir.Null
		for _, k := range l.kids(n) {
			last = l.expr(&k)
		}
		return last

	case "class_constant_access_expression":
		return l.classConstant(n)

	case "assignment_expression":
		return l.assignment(n)
	case "reference_assignment_expression":
		return l.referenceAssignment(n)
	case "augmented_assignment_expression":
		return l.augmentedAssignment(n)
	case "update_expression":
		return l.update(n)

	case "binary_expression":
		return l.binary(n)
	case "unary_op_expression":
		op, arg := l.child(n, "operator"), l.child(n, "argument")
		if op == nil || arg == nil {
			if ks := l.kids(n); len(ks) == 1 { // "-1" inside a string subscript
				return ir.Const{Kind: ir.ConstInt, Text: l.text(n)}
			}
			return l.opaque(n)
		}
		return l.emitTemp(ir.Instr{Op: ir.OpUnary, Name: l.text(op), Args: []ir.Value{l.expr(arg)}, Span: span})
	case "cast_expression":
		typ, value := l.child(n, "type"), l.child(n, "value")
		if typ == nil || value == nil {
			return l.opaque(n)
		}
		name := strings.ToLower(strings.Trim(l.text(typ), "() \t"))
		return l.emitTemp(ir.Instr{Op: ir.OpCast, Name: name, Args: []ir.Value{l.expr(value)}, Span: span})
	case "conditional_expression":
		return l.conditional(n)
	case "match_expression":
		return l.match(n)

	case "clone_expression", "print_intrinsic":
		name := "clone"
		if l.kind(n) == "print_intrinsic" {
			name = "print"
		}
		var args []ir.Value
		if ks := l.kids(n); len(ks) > 0 {
			args = append(args, l.expr(&ks[0]))
		}
		script := name == "print" && l.inScript(args, n.StartByte())
		return l.emitTemp(ir.Instr{Op: ir.OpConstruct, Name: name, Args: args, Script: script, Span: span})

	case "include_expression", "include_once_expression", "require_expression", "require_once_expression":
		ks := l.kids(n)
		if len(ks) == 0 {
			return l.opaque(n)
		}
		name := strings.TrimSuffix(l.kind(n), "_expression")
		return l.emitTemp(ir.Instr{Op: ir.OpInclude, Name: name, Args: []ir.Value{l.expr(&ks[0])}, Span: span})

	case "function_call_expression":
		return l.functionCall(n)
	case "member_call_expression", "nullsafe_member_call_expression":
		return l.methodCall(n)
	case "scoped_call_expression":
		return l.staticCall(n)
	case "object_creation_expression":
		return l.objectCreation(n)

	case "array_creation_expression":
		return l.arrayLiteral(n)
	case "anonymous_function":
		return l.closure(n, false)
	case "arrow_function":
		return l.closure(n, true)

	case "throw_expression":
		var v ir.Value
		if ks := l.kids(n); len(ks) > 0 {
			v = l.expr(&ks[0])
		}
		l.b.terminate(ir.Terminator{Kind: ir.TermThrow, Value: v, Span: span})
		return ir.Null

	case "yield_expression":
		l.b.fn.Generator = true
		in := ir.Instr{Op: ir.OpYield, Span: span}
		if ks := l.kids(n); len(ks) > 0 {
			if l.kind(&ks[0]) == "array_element_initializer" {
				parts := l.kids(&ks[0])
				switch len(parts) {
				case 1:
					in.Args = []ir.Value{l.expr(&parts[0])}
				case 2: // key => value
					key := l.expr(&parts[0])
					in.Args = []ir.Value{l.expr(&parts[1]), key}
				}
			} else {
				in.Name = "from"
				in.Args = []ir.Value{l.expr(&ks[0])}
			}
		}
		return l.emitTemp(in)
	}
	return l.opaque(n)
}

// ---- places ----------------------------------------------------------

// place lowers an expression that names a storage location. ok is false
// when the node is not one.
func (l *lowerer) place(n *ts.Node) (ir.Place, bool) {
	switch l.kind(n) {
	case "variable_name":
		name := strings.TrimPrefix(l.text(n), "$")
		if name == "" {
			return ir.Place{}, false
		}
		return ir.Var(name), true

	case "subscript_expression":
		ks := l.kids(n)
		if len(ks) == 0 {
			return ir.Place{}, false
		}
		base := l.base(&ks[0])
		if len(ks) == 1 {
			return base.With(ir.Accessor{Kind: ir.AccAppend}), true
		}
		return base.With(ir.Accessor{Kind: ir.AccIndex, Key: l.expr(&ks[1])}), true

	case "member_access_expression", "nullsafe_member_access_expression":
		object, name := l.child(n, "object"), l.child(n, "name")
		if object == nil || name == nil {
			return ir.Place{}, false
		}
		base := l.base(object)
		if l.kind(name) == "name" {
			return base.With(ir.Accessor{Kind: ir.AccProp, Name: l.text(name)}), true
		}
		return base.With(ir.Accessor{Kind: ir.AccProp, Key: l.expr(name)}), true

	case "scoped_property_access_expression":
		scope, name := l.child(n, "scope"), l.child(n, "name")
		if scope == nil || name == nil {
			return ir.Place{}, false
		}
		var base ir.Place
		switch l.kind(scope) {
		case "name", "qualified_name", "relative_name", "relative_scope":
			class, _ := l.className(l.text(scope))
			base = ir.Place{Root: ir.RootClass, Name: class}
		default:
			base = l.base(scope)
		}
		if l.kind(name) == "variable_name" {
			return base.With(ir.Accessor{Kind: ir.AccStaticProp, Name: strings.TrimPrefix(l.text(name), "$")}), true
		}
		return base.With(ir.Accessor{Kind: ir.AccStaticProp, Key: l.expr(name)}), true
	}
	return ir.Place{}, false
}

// base lowers the expression an access path starts from. A value that is
// not a place, such as the result of a call, is first held in a temporary.
func (l *lowerer) base(n *ts.Node) ir.Place {
	v := l.expr(n)
	if p, ok := v.(ir.Place); ok {
		return p
	}
	t := l.b.temp()
	l.assign(t, v, l.span(n))
	return t
}

// dynamicVariable lowers $$name and ${expr}. Inside strings "${name}" is an
// ordinary variable, which the grammar reports as a bare name.
func (l *lowerer) dynamicVariable(n *ts.Node) ir.Value {
	ks := l.kids(n)
	if len(ks) == 0 {
		return ir.Null
	}
	inner := &ks[0]
	switch l.kind(inner) {
	case "name":
		return ir.Var(l.text(inner))
	case "subscript_expression": // "${name['key']}" inside a string
		if parts := l.kids(inner); len(parts) == 2 && l.kind(&parts[0]) == "name" {
			return ir.Var(l.text(&parts[0])).With(ir.Accessor{Kind: ir.AccIndex, Key: l.expr(&parts[1])})
		}
	}
	return l.emitTemp(ir.Instr{Op: ir.OpVarRead, Args: []ir.Value{l.expr(inner)}, Span: l.span(n)})
}

// writeTo stores a value in the location an assignment target names:
// a place, a variable variable or a destructuring pattern.
func (l *lowerer) writeTo(target *ts.Node, v ir.Value, span ir.Span) {
	switch l.kind(target) {
	case "list_literal", "array_creation_expression":
		l.destructure(target, v)
		return
	case "dynamic_variable_name":
		if ks := l.kids(target); len(ks) > 0 {
			l.b.emit(ir.Instr{Op: ir.OpVarWrite, Name: "variable", Args: []ir.Value{l.expr(&ks[0]), v}, Span: span})
		}
		return
	case "by_ref":
		if ks := l.kids(target); len(ks) == 1 {
			l.writeTo(&ks[0], v, span)
		}
		return
	}
	if dst, ok := l.place(target); ok {
		l.assign(dst, v, span)
		return
	}
	// Not a location we model, such as the result of a call: keep the
	// operands and record the write as opaque.
	args := append(l.operandsOf(target, nil), v)
	l.b.emit(ir.Instr{Op: ir.OpOpaque, Name: "assign:" + l.kind(target), Args: args, Span: span})
}

// destructure lowers list($a, $b) = v and ['k' => $a] = v into one
// assignment per element.
func (l *lowerer) destructure(pattern *ts.Node, v ir.Value) {
	span := l.span(pattern)
	source, ok := v.(ir.Place)
	if !ok {
		source = l.b.temp()
		l.assign(source, v, span)
	}

	// The grammar flattens keys and targets, so commas and arrows decide
	// what each child is.
	var element []ts.Node
	index := 0
	flush := func() {
		switch len(element) {
		case 1:
			key := ir.Const{Kind: ir.ConstInt, Text: strconv.Itoa(index)}
			l.writeTo(&element[0], source.With(ir.Accessor{Kind: ir.AccIndex, Key: key}), span)
		case 2:
			key := l.expr(&element[0])
			l.writeTo(&element[1], source.With(ir.Accessor{Kind: ir.AccIndex, Key: key}), span)
		}
		element = element[:0]
		index++
	}
	for _, k := range l.allKids(pattern) {
		switch {
		case k.IsNamed():
			if l.kind(&k) == "array_element_initializer" {
				element = append(element, l.kids(&k)...)
			} else {
				element = append(element, k)
			}
		case l.kind(&k) == ",":
			flush()
		}
	}
	flush()
}

// ---- assignments -----------------------------------------------------

func (l *lowerer) assignment(n *ts.Node) ir.Value {
	left, right := l.child(n, "left"), l.child(n, "right")
	if left == nil || right == nil {
		return l.opaque(n)
	}
	span := l.span(n)
	if dst, ok := l.place(left); ok {
		v := l.expr(right)
		l.assign(dst, v, span)
		return v
	}
	v := l.expr(right)
	l.writeTo(left, v, span)
	return v
}

func (l *lowerer) referenceAssignment(n *ts.Node) ir.Value {
	left, right := l.child(n, "left"), l.child(n, "right")
	if left == nil || right == nil {
		return l.opaque(n)
	}
	span := l.span(n)
	dst, ok := l.place(left)
	if !ok {
		v := l.expr(right)
		l.writeTo(left, v, span)
		return v
	}
	if src, ok := l.place(right); ok {
		l.b.emit(ir.Instr{Op: ir.OpAssignRef, Dst: &dst, Args: []ir.Value{src}, Span: span})
		return src
	}
	v := l.expr(right) // "=& new C" and "=& f()": nothing to alias
	l.assign(dst, v, span)
	return v
}

func (l *lowerer) augmentedAssignment(n *ts.Node) ir.Value {
	left, right, opNode := l.child(n, "left"), l.child(n, "right"), l.child(n, "operator")
	if left == nil || right == nil || opNode == nil {
		return l.opaque(n)
	}
	span := l.span(n)
	dst, ok := l.place(left)
	if !ok {
		return l.opaque(n)
	}
	op := strings.TrimSuffix(l.text(opNode), "=")

	if op == "??" { // assign only when the target is unset or null
		assign, after := l.b.newBlock(), l.b.newBlock()
		set := l.emitTemp(ir.Instr{Op: ir.OpConstruct, Name: "isset", Args: []ir.Value{dst}, Span: span})
		l.b.branch(set, after.ID, assign.ID, span)
		l.b.cur = assign
		l.assign(dst, l.expr(right), span)
		l.b.jump(after.ID, span)
		l.b.cur = after
		return dst
	}

	v := l.expr(right)
	var result ir.Place
	if op == "." {
		result = l.emitTemp(ir.Instr{Op: ir.OpConcat, Args: []ir.Value{dst, v}, Span: span})
	} else {
		result = l.emitTemp(ir.Instr{Op: ir.OpBinary, Name: op, Args: []ir.Value{dst, v}, Span: span})
	}
	l.assign(dst, result, span)
	return result
}

func (l *lowerer) update(n *ts.Node) ir.Value {
	arg, opNode := l.child(n, "argument"), l.child(n, "operator")
	if arg == nil || opNode == nil {
		return l.opaque(n)
	}
	dst, ok := l.place(arg)
	if !ok {
		return l.opaque(n)
	}
	span := l.span(n)
	op := "+"
	if l.text(opNode) == "--" {
		op = "-"
	}
	one := ir.Const{Kind: ir.ConstInt, Text: "1"}
	if opNode.StartByte() < arg.StartByte() { // prefix: the new value
		t := l.emitTemp(ir.Instr{Op: ir.OpBinary, Name: op, Args: []ir.Value{dst, one}, Span: span})
		l.assign(dst, t, span)
		return t
	}
	old := l.b.temp() // postfix: the value before the update
	l.assign(old, dst, span)
	t := l.emitTemp(ir.Instr{Op: ir.OpBinary, Name: op, Args: []ir.Value{dst, one}, Span: span})
	l.assign(dst, t, span)
	return old
}

// ---- strings ---------------------------------------------------------

func (l *lowerer) singleQuoted(n *ts.Node) ir.Value {
	text := l.text(n)
	first, last := strings.IndexByte(text, '\''), strings.LastIndexByte(text, '\'')
	if first < 0 || last <= first {
		return ir.Str("")
	}
	return ir.Str(decodeSingleQuoted(text[first+1 : last]))
}

// interpolated lowers the parts of a double-quoted string, a heredoc body
// or a shell command.
func (l *lowerer) interpolated(n *ts.Node) []ir.Value {
	var parts []ir.Value
	heredoc := l.kind(n) == "heredoc_body"
	end := n.StartByte()
	for _, k := range l.kids(n) {
		if heredoc && k.StartByte() > end && end > n.StartByte() {
			// The grammar leaves the line breaks of a heredoc out of its
			// content nodes; they are part of the string.
			if gap := string(l.src[end:k.StartByte()]); strings.Trim(gap, "\r\n") == "" {
				parts = append(parts, ir.Str(gap))
			}
		}
		end = k.EndByte()
		switch l.kind(&k) {
		case "string_content":
			parts = append(parts, ir.Str(l.text(&k)))
		case "escape_sequence":
			parts = append(parts, ir.Str(decodeEscape(l.text(&k))))
		case "subscript_expression":
			// In "$a[key]" the key is a string, not a constant.
			if ks := l.kids(&k); len(ks) == 2 && l.kind(&ks[1]) == "name" {
				if base, ok := l.place(&ks[0]); ok {
					parts = append(parts, base.With(ir.Accessor{Kind: ir.AccIndex, Key: ir.Str(l.text(&ks[1]))}))
					continue
				}
			}
			parts = append(parts, l.expr(&k))
		default:
			parts = append(parts, l.expr(&k))
		}
	}
	return parts
}

// concat builds one string from parts. Adjacent constants are merged, and
// a string that is entirely constant, or that only wraps one value, needs
// no instruction.
func (l *lowerer) concat(parts []ir.Value, span ir.Span) ir.Value {
	merged := parts[:0:0]
	for _, p := range parts {
		c, isStr := p.(ir.Const)
		isStr = isStr && c.Kind == ir.ConstString
		if isStr && len(merged) > 0 {
			if prev, ok := merged[len(merged)-1].(ir.Const); ok && prev.Kind == ir.ConstString {
				merged[len(merged)-1] = ir.Str(prev.Text + c.Text)
				continue
			}
		}
		if isStr && c.Text == "" {
			continue
		}
		merged = append(merged, p)
	}
	switch len(merged) {
	case 0:
		return ir.Str("")
	case 1:
		return merged[0]
	}
	return l.emitTemp(ir.Instr{Op: ir.OpConcat, Args: merged, Span: span})
}

// ---- operators -------------------------------------------------------

func (l *lowerer) binary(n *ts.Node) ir.Value {
	left, right, opNode := l.child(n, "left"), l.child(n, "right"), l.child(n, "operator")
	if left == nil || right == nil || opNode == nil {
		return l.opaque(n)
	}
	span := l.span(n)
	op := strings.ToLower(l.text(opNode))

	switch op {
	case ".":
		// A chain a . b . c leans left; walk the spine instead of
		// recursing, and emit one n-ary concat.
		operands := []*ts.Node{right}
		for l.kind(left) == "binary_expression" {
			lo := l.child(left, "operator")
			ll, lr := l.child(left, "left"), l.child(left, "right")
			if lo == nil || ll == nil || lr == nil || l.text(lo) != "." {
				break
			}
			operands = append(operands, lr)
			left = ll
		}
		parts := []ir.Value{l.expr(left)}
		for i := len(operands) - 1; i >= 0; i-- {
			parts = append(parts, l.expr(operands[i]))
		}
		return l.concat(parts, span)

	case "&&", "and", "||", "or":
		// As a value: lower as control flow and merge true and false.
		yes, no, after := l.b.newBlock(), l.b.newBlock(), l.b.newBlock()
		m := l.b.merge()
		l.cond(n, yes.ID, no.ID)
		l.b.cur = yes
		l.assign(m, ir.Const{Kind: ir.ConstBool, Text: "true"}, span)
		l.b.jump(after.ID, span)
		l.b.cur = no
		l.assign(m, ir.Const{Kind: ir.ConstBool, Text: "false"}, span)
		l.b.jump(after.ID, span)
		l.b.cur = after
		return m

	case "??":
		value := l.expr(left)
		yes, no, after := l.b.newBlock(), l.b.newBlock(), l.b.newBlock()
		m := l.b.merge()
		set := l.emitTemp(ir.Instr{Op: ir.OpConstruct, Name: "isset", Args: []ir.Value{value}, Span: l.span(left)})
		l.b.branch(set, yes.ID, no.ID, span)
		l.b.cur = yes
		l.assign(m, value, span)
		l.b.jump(after.ID, span)
		l.b.cur = no
		l.assign(m, l.expr(right), span)
		l.b.jump(after.ID, span)
		l.b.cur = after
		return m

	case "instanceof":
		var class ir.Value
		switch l.kind(right) {
		case "name", "qualified_name", "relative_name":
			resolved, _ := l.className(l.text(right))
			class = ir.Const{Kind: ir.ConstName, Text: resolved}
		default:
			class = l.expr(right)
		}
		return l.emitTemp(ir.Instr{Op: ir.OpBinary, Name: op, Args: []ir.Value{l.expr(left), class}, Span: span})

	case "|>":
		// The pipe operator calls its right side with the left as the
		// only argument.
		arg := l.expr(left)
		if l.kind(right) == "function_call_expression" {
			if args := l.child(right, "arguments"); args != nil && l.hasKid(args, "variadic_placeholder") {
				if fn := l.child(right, "function"); fn != nil {
					switch l.kind(fn) {
					case "name", "qualified_name", "relative_name":
						name, nsName := l.functionName(l.text(fn))
						call := &ir.Call{Kind: ir.CallFunction, Name: name, NSName: nsName, ArgInfo: make([]ir.ArgInfo, 1)}
						return l.emitTemp(ir.Instr{Op: ir.OpCall, Call: call, Args: []ir.Value{arg}, Span: span})
					}
				}
			}
		}
		call := &ir.Call{Kind: ir.CallDynamic, Callee: l.expr(right), ArgInfo: make([]ir.ArgInfo, 1)}
		return l.emitTemp(ir.Instr{Op: ir.OpCall, Call: call, Args: []ir.Value{arg}, Span: span})
	}

	lv := l.expr(left)
	rv := l.expr(right)
	return l.emitTemp(ir.Instr{Op: ir.OpBinary, Name: op, Args: []ir.Value{lv, rv}, Span: span})
}

func (l *lowerer) conditional(n *ts.Node) ir.Value {
	condition, body, alternative := l.child(n, "condition"), l.child(n, "body"), l.child(n, "alternative")
	if condition == nil || alternative == nil {
		return l.opaque(n)
	}
	span := l.span(n)
	yes, no, after := l.b.newBlock(), l.b.newBlock(), l.b.newBlock()
	m := l.b.merge()

	if body == nil { // "a ?: b": the condition is also the value
		value := l.expr(condition)
		l.b.branch(value, yes.ID, no.ID, span)
		l.b.cur = yes
		l.assign(m, value, span)
	} else {
		l.cond(condition, yes.ID, no.ID)
		l.b.cur = yes
		l.assign(m, l.expr(body), span)
	}
	l.b.jump(after.ID, span)
	l.b.cur = no
	l.assign(m, l.expr(alternative), span)
	l.b.jump(after.ID, span)
	l.b.cur = after
	return m
}

func (l *lowerer) match(n *ts.Node) ir.Value {
	block := l.child(n, "body")
	if block == nil {
		return l.opaque(n)
	}
	span := l.span(n)
	subject := l.expr(l.child(n, "condition"))
	after := l.b.newBlock()
	m := l.b.merge()

	var fallback *ts.Node
	for _, arm := range l.kids(block) {
		result := l.child(&arm, "return_expression")
		if result == nil {
			continue
		}
		if l.kind(&arm) == "match_default_expression" {
			fallback = result
			continue
		}
		conditions := l.child(&arm, "conditional_expressions")
		if conditions == nil {
			continue
		}
		body := l.b.newBlock()
		for _, c := range l.kids(conditions) {
			v := l.expr(&c)
			test := l.emitTemp(ir.Instr{Op: ir.OpBinary, Name: "===", Args: []ir.Value{subject, v}, Span: l.span(&c)})
			next := l.b.newBlock()
			l.b.branch(test, body.ID, next.ID, l.span(&c))
			l.b.cur = next
		}
		tests := l.b.cur
		l.b.cur = body
		l.assign(m, l.expr(result), l.span(&arm))
		l.b.jump(after.ID, span)
		l.b.cur = tests
	}
	if fallback != nil {
		l.assign(m, l.expr(fallback), span)
		l.b.jump(after.ID, span)
	} else {
		// No arm matched: PHP throws UnhandledMatchError.
		call := &ir.Call{Kind: ir.CallNew, Class: "UnhandledMatchError"}
		err := l.emitTemp(ir.Instr{Op: ir.OpCall, Call: call, Span: span})
		l.b.terminate(ir.Terminator{Kind: ir.TermThrow, Value: err, Span: span})
	}
	l.b.cur = after
	return m
}

func (l *lowerer) classConstant(n *ts.Node) ir.Value {
	ks := l.kids(n)
	if len(ks) != 2 {
		return l.opaque(n)
	}
	name := l.text(&ks[1])
	switch l.kind(&ks[0]) {
	case "name", "qualified_name", "relative_name", "relative_scope":
		class, relative := l.className(l.text(&ks[0]))
		if strings.EqualFold(name, "class") && relative != "static" {
			return ir.Str(class) // Foo::class is the class name as a string
		}
		return ir.Const{Kind: ir.ConstName, Text: class + "::" + name}
	}
	l.expr(&ks[0]) // a computed class: lowered for its effects
	return ir.Const{Kind: ir.ConstName, Text: "?::" + name}
}

// ---- calls -----------------------------------------------------------

// arguments lowers an argument list. partial is set for the first-class
// callable syntax f(...).
func (l *lowerer) arguments(list *ts.Node) (values []ir.Value, info []ir.ArgInfo, partial bool) {
	if list == nil {
		return nil, nil, false
	}
	for _, a := range l.kids(list) {
		switch l.kind(&a) {
		case "variadic_placeholder":
			partial = true
		case "argument":
			parts := l.kids(&a)
			if len(parts) == 0 {
				continue
			}
			var meta ir.ArgInfo
			if name := l.child(&a, "name"); name != nil {
				if len(parts) < 2 {
					continue
				}
				meta.Name = l.text(name)
			}
			value := &parts[len(parts)-1]
			if l.kind(value) == "variadic_unpacking" {
				meta.Spread = true
			}
			values = append(values, l.expr(value))
			info = append(info, meta)
		}
	}
	return values, info, partial
}

func (l *lowerer) emitCall(call *ir.Call, list *ts.Node, span ir.Span) ir.Value {
	args, info, partial := l.arguments(list)
	call.ArgInfo, call.Partial = info, partial
	return l.emitTemp(ir.Instr{Op: ir.OpCall, Call: call, Args: args, Span: span})
}

func (l *lowerer) functionCall(n *ts.Node) ir.Value {
	fn, list := l.child(n, "function"), l.child(n, "arguments")
	if fn == nil {
		return l.opaque(n)
	}
	span := l.span(n)

	switch l.kind(fn) {
	case "name", "qualified_name", "relative_name":
		raw := l.text(fn)
		if l.kind(fn) == "name" {
			if v, ok := l.languageConstruct(strings.ToLower(raw), list, span); ok {
				return v
			}
		}
		name, nsName := l.functionName(raw)
		return l.emitCall(&ir.Call{Kind: ir.CallFunction, Name: name, NSName: nsName}, list, span)
	}

	callee := l.expr(fn)
	if c, ok := callee.(ir.Const); ok && c.Kind == ir.ConstString && c.Text != "" && !strings.Contains(c.Text, "::") {
		// 'name'(...) calls the function with that exact name.
		return l.emitCall(&ir.Call{Kind: ir.CallFunction, Name: strings.TrimPrefix(c.Text, `\`)}, list, span)
	}
	return l.emitCall(&ir.Call{Kind: ir.CallDynamic, Callee: callee}, list, span)
}

// languageConstruct lowers the constructs PHP writes like function calls
// but that are not functions: they cannot be redefined, and some of them
// read or write variables by name.
func (l *lowerer) languageConstruct(name string, list *ts.Node, span ir.Span) (ir.Value, bool) {
	switch name {
	case "isset", "empty", "eval":
		args, _, _ := l.arguments(list)
		return l.emitTemp(ir.Instr{Op: ir.OpConstruct, Name: name, Args: args, Span: span}), true

	case "exit", "die":
		args, _, _ := l.arguments(list)
		l.exit(args, span)
		return ir.Null, true

	case "compact":
		args, _, _ := l.arguments(list)
		literal := len(args) > 0
		for _, a := range args {
			c, ok := a.(ir.Const)
			literal = literal && ok && c.Kind == ir.ConstString && c.Text != ""
		}
		if !literal {
			return l.emitTemp(ir.Instr{Op: ir.OpVarRead, Args: append([]ir.Value{ir.Null}, args...), Span: span}), true
		}
		// compact('a', 'b') is ['a' => $a, 'b' => $b].
		in := ir.Instr{Op: ir.OpArray, Span: span}
		for _, a := range args {
			in.Keys = append(in.Keys, a)
			in.Args = append(in.Args, ir.Var(a.(ir.Const).Text))
		}
		return l.emitTemp(in), true

	case "extract":
		args, _, _ := l.arguments(list)
		if len(args) == 0 {
			return ir.Null, false
		}
		// Every key of the array becomes a variable: a write to names
		// that are not known here.
		l.b.emit(ir.Instr{Op: ir.OpVarWrite, Name: "extract", Args: []ir.Value{ir.Null, args[0]}, Span: span})
		return ir.Const{Kind: ir.ConstInt, Text: "0"}, true

	case "func_get_args", "func_get_arg":
		if l.b.fn.Kind == ir.FuncMain {
			return nil, false
		}
		all := ir.Instr{Op: ir.OpArray, Span: span}
		rest := l.restOfArguments()
		for _, p := range l.b.fn.Params {
			var key ir.Value
			if p.Variadic {
				key = ir.SpreadKey
			}
			all.Keys, all.Args = append(all.Keys, key), append(all.Args, ir.Var(p.Name))
		}
		if name == "func_get_args" {
			return l.emitTemp(all), true
		}
		args, _, _ := l.arguments(list)
		if len(args) == 0 {
			return ir.Null, true
		}
		if c, ok := args[0].(ir.Const); ok && c.Kind == ir.ConstInt {
			i, err := strconv.Atoi(c.Text)
			switch {
			case err == nil && i < len(l.b.fn.Params)-1:
				return ir.Var(l.b.fn.Params[i].Name), true
			case err == nil:
				key := ir.Const{Kind: ir.ConstInt, Text: strconv.Itoa(i - len(l.b.fn.Params) + 1)}
				return ir.Var(rest).With(ir.Accessor{Kind: ir.AccIndex, Key: key}), true
			}
		}
		return l.emitTemp(all).With(ir.Accessor{Kind: ir.AccIndex, Key: args[0]}), true
	}
	return nil, false
}

// restOfArguments returns the variadic parameter of the function. One that
// has none and calls func_get_args() gets one, with a name that no variable
// of PHP can have: it takes the arguments past the last parameter.
func (l *lowerer) restOfArguments() string {
	fn := l.b.fn
	if n := len(fn.Params); n > 0 && fn.Params[n-1].Variadic {
		return fn.Params[n-1].Name
	}
	fn.Params = append(fn.Params, ir.Param{Name: "func_get_args()", Variadic: true})
	return "func_get_args()"
}

func (l *lowerer) methodCall(n *ts.Node) ir.Value {
	object, name := l.child(n, "object"), l.child(n, "name")
	if object == nil || name == nil {
		return l.opaque(n)
	}
	call := &ir.Call{
		Kind:     ir.CallMethod,
		Receiver: l.expr(object),
		NullSafe: l.kind(n) == "nullsafe_member_call_expression",
	}
	if l.kind(name) == "name" {
		call.Name = l.text(name)
	} else {
		call.Callee = l.expr(name)
	}
	return l.emitCall(call, l.child(n, "arguments"), l.span(n))
}

func (l *lowerer) staticCall(n *ts.Node) ir.Value {
	scope, name := l.child(n, "scope"), l.child(n, "name")
	if scope == nil || name == nil {
		return l.opaque(n)
	}
	call := &ir.Call{Kind: ir.CallStatic}
	switch l.kind(scope) {
	case "name", "qualified_name", "relative_name", "relative_scope":
		call.Class, call.Relative = l.className(l.text(scope))
	default:
		call.Receiver = l.expr(scope)
	}
	if l.kind(name) == "name" {
		call.Name = l.text(name)
	} else {
		call.Callee = l.expr(name)
	}
	return l.emitCall(call, l.child(n, "arguments"), l.span(n))
}

func (l *lowerer) objectCreation(n *ts.Node) ir.Value {
	ks := l.kids(n)
	if len(ks) == 0 {
		return l.opaque(n)
	}
	span := l.span(n)
	class := &ks[0]
	list := l.kidOfKind(n, "arguments")
	call := &ir.Call{Kind: ir.CallNew}

	switch l.kind(class) {
	case "name", "qualified_name", "relative_name":
		call.Class, call.Relative = l.className(l.text(class))
	case "anonymous_class":
		call.Class = "class@anonymous:" + strconv.Itoa(span.Start.Line) + ":" + strconv.Itoa(span.Start.Column)
		l.classDecl(class, ir.ClassClass, call.Class)
		list = l.kidOfKind(class, "arguments")
	case "arguments":
		return l.opaque(n)
	default:
		call.Receiver = l.expr(class)
	}
	return l.emitCall(call, list, span)
}

func (l *lowerer) arrayLiteral(n *ts.Node) ir.Value {
	in := ir.Instr{Op: ir.OpArray, Span: l.span(n)}
	for _, el := range l.kids(n) {
		if l.kind(&el) != "array_element_initializer" {
			continue
		}
		parts := l.kids(&el)
		switch len(parts) {
		case 1:
			var key ir.Value
			if l.kind(&parts[0]) == "variadic_unpacking" {
				key = ir.SpreadKey
			}
			in.Args = append(in.Args, l.expr(&parts[0]))
			in.Keys = append(in.Keys, key)
		case 2:
			key := l.expr(&parts[0])
			in.Args = append(in.Args, l.expr(&parts[1]))
			in.Keys = append(in.Keys, key)
		}
	}
	return l.emitTemp(in)
}
