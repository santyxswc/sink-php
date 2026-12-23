/*
 * @file print.go
 * @brief Text and Graphviz output of the IR, used by the dump commands and the golden tests. The printed form is
 * meant to be read next to the source.
 * @author Santiago Caicedo
 */

package ir

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

// String prints the constant as it appears in dumps.
func (c Const) String() string {
	if c.Kind == ConstString {
		return quote(c.Text)
	}
	return c.Text
}

// quote prints a string constant in double quotes, shortened when long so
// dumps stay readable.
func quote(s string) string {
	const limit = 60
	if len(s) > limit {
		cut := limit
		for cut > 0 && s[cut]&0xC0 == 0x80 { // do not split a UTF-8 sequence
			cut--
		}
		return strconv.Quote(s[:cut]) + "..."
	}
	return strconv.Quote(s)
}

// String prints the place as PHP would write it, with t and m prefixes for
// temporaries and merge locals.
func (p Place) String() string {
	var b strings.Builder
	switch p.Root {
	case RootVar:
		b.WriteString("$" + p.Name)
	case RootTemp:
		b.WriteString("t" + strconv.Itoa(p.ID))
	case RootMerge:
		b.WriteString("m" + strconv.Itoa(p.ID))
	case RootClass:
		b.WriteString(p.Name)
	}
	for _, a := range p.Path {
		switch a.Kind {
		case AccIndex:
			b.WriteString("[" + valueString(a.Key) + "]")
		case AccAppend:
			b.WriteString("[]")
		case AccProp:
			if a.Key != nil {
				b.WriteString("->{" + a.Key.String() + "}")
			} else {
				b.WriteString("->" + a.Name)
			}
		case AccStaticProp:
			if a.Key != nil {
				b.WriteString("::${" + a.Key.String() + "}")
			} else {
				b.WriteString("::$" + a.Name)
			}
		}
	}
	return b.String()
}

func valueString(v Value) string {
	if v == nil {
		return "?"
	}
	return v.String()
}

func valueList(vs []Value) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = valueString(v)
	}
	return strings.Join(parts, ", ")
}

// String prints the instruction without its span.
func (in Instr) String() string {
	var b strings.Builder
	if in.Dst != nil && in.Op != OpGlobal && in.Op != OpStatic {
		b.WriteString(in.Dst.String())
		if in.Op == OpAssignRef {
			b.WriteString(" =& ")
		} else {
			b.WriteString(" = ")
		}
	}
	switch in.Op {
	case OpAssign, OpAssignRef:
		b.WriteString(valueList(in.Args))
	case OpConcat:
		b.WriteString("concat(" + valueList(in.Args) + ")")
	case OpBinary:
		if len(in.Args) == 2 {
			b.WriteString(valueString(in.Args[0]) + " " + in.Name + " " + valueString(in.Args[1]))
		} else {
			b.WriteString(in.Name + "(" + valueList(in.Args) + ")")
		}
	case OpUnary:
		b.WriteString(in.Name + " " + valueList(in.Args))
	case OpCast:
		b.WriteString("(" + in.Name + ") " + valueList(in.Args))
	case OpArray:
		parts := make([]string, len(in.Args))
		for i, v := range in.Args {
			switch {
			case i < len(in.Keys) && in.Keys[i] == SpreadKey:
				parts[i] = "..." + valueString(v)
			case i < len(in.Keys) && in.Keys[i] != nil:
				parts[i] = in.Keys[i].String() + " => " + valueString(v)
			default:
				parts[i] = valueString(v)
			}
		}
		b.WriteString("array(" + strings.Join(parts, ", ") + ")")
	case OpCall:
		b.WriteString(in.callString())
	case OpConstruct, OpInclude:
		b.WriteString(in.Name + "(" + valueList(in.Args) + ")")
		if in.Script {
			b.WriteString(" in a script")
		}
	case OpGlobal:
		b.WriteString("global " + in.Dst.String())
	case OpStatic:
		b.WriteString("static " + in.Dst.String())
		if len(in.Args) > 0 {
			b.WriteString(" = " + valueList(in.Args))
		}
	case OpClosure:
		b.WriteString("closure #" + strconv.Itoa(in.Func) + " use(" + valueList(in.Args) + ")")
	case OpIter:
		b.WriteString("iter " + in.Name + "(" + valueList(in.Args) + ")")
	case OpYield:
		b.WriteString("yield(" + valueList(in.Args) + ")")
	case OpCatch:
		b.WriteString("catch " + in.Name)
	case OpVarRead:
		b.WriteString("var-read(" + valueList(in.Args) + ")")
	case OpVarWrite:
		b.WriteString("var-write " + in.Name + "(" + valueList(in.Args) + ")")
	case OpOpaque:
		b.WriteString("opaque " + in.Name + "(" + valueList(in.Args) + ")")
	default:
		b.WriteString("invalid")
	}
	return b.String()
}

func (in Instr) callString() string {
	c := in.Call
	if c == nil {
		return "call ?"
	}
	var b strings.Builder
	arrow := "->"
	if c.NullSafe {
		arrow = "?->"
	}
	name := c.Name
	if c.Callee != nil && c.Kind != CallDynamic {
		name = "{" + c.Callee.String() + "}"
	}
	switch c.Kind {
	case CallFunction:
		b.WriteString("call " + name)
	case CallMethod:
		b.WriteString("call " + valueString(c.Receiver) + arrow + name)
	case CallStatic:
		class := c.Class
		if class == "" {
			class = "{" + valueString(c.Receiver) + "}"
		}
		b.WriteString("call " + class + "::" + name)
	case CallNew:
		class := c.Class
		if class == "" {
			class = "{" + valueString(c.Receiver) + "}"
		}
		b.WriteString("new " + class)
	case CallDynamic:
		b.WriteString("call {" + valueString(c.Callee) + "}")
	}
	if c.Partial {
		b.WriteString("(...)")
		return b.String()
	}
	parts := make([]string, len(in.Args))
	for i, v := range in.Args {
		s := valueString(v)
		if i < len(c.ArgInfo) {
			if c.ArgInfo[i].Spread {
				s = "..." + s
			}
			if c.ArgInfo[i].Name != "" {
				s = c.ArgInfo[i].Name + ": " + s
			}
		}
		parts[i] = s
	}
	b.WriteString("(" + strings.Join(parts, ", ") + ")")
	return b.String()
}

// String prints the terminator.
func (t Terminator) String() string {
	switch t.Kind {
	case TermJump:
		return fmt.Sprintf("jump b%d", t.Succs[0])
	case TermBranch:
		return fmt.Sprintf("branch %s -> b%d, b%d", valueString(t.Cond), t.Succs[0], t.Succs[1])
	case TermReturn:
		if t.Value != nil {
			return "return " + t.Value.String()
		}
		return "return"
	case TermThrow:
		if t.Value != nil {
			return "throw " + t.Value.String()
		}
		return "rethrow"
	case TermExit:
		return "exit"
	default:
		return "invalid"
	}
}

// Signature prints the function header: name, parameters and captures.
func (f *Function) Signature() string {
	var b strings.Builder
	b.WriteString(f.Name + "(")
	for i, p := range f.Params {
		if i > 0 {
			b.WriteString(", ")
		}
		if p.ByRef {
			b.WriteString("&")
		}
		if p.Variadic {
			b.WriteString("...")
		}
		b.WriteString("$" + p.Name)
	}
	b.WriteString(")")
	if len(f.Captures) > 0 {
		b.WriteString(" use(")
		for i, c := range f.Captures {
			if i > 0 {
				b.WriteString(", ")
			}
			if c.ByRef {
				b.WriteString("&")
			}
			b.WriteString("$" + c.Name)
		}
		b.WriteString(")")
	}
	return b.String()
}

// WriteText prints the function as blocks of instructions.
func (f *Function) WriteText(w io.Writer) error {
	var b strings.Builder
	b.WriteString("func " + f.Signature())
	if f.Abstract {
		b.WriteString(" abstract\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	b.WriteString(":\n")
	for _, blk := range f.Blocks {
		fmt.Fprintf(&b, "b%d:", blk.ID)
		if len(blk.Handlers) > 0 {
			b.WriteString(" (on throw:")
			for _, h := range blk.Handlers {
				fmt.Fprintf(&b, " b%d", h)
			}
			b.WriteString(")")
		}
		b.WriteString("\n")
		for _, in := range blk.Instrs {
			b.WriteString("  " + in.String() + "\n")
		}
		b.WriteString("  " + blk.Term.String() + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// String prints the function as WriteText does.
func (f *Function) String() string {
	var b strings.Builder
	_ = f.WriteText(&b) // a strings.Builder does not fail
	return b.String()
}

// WriteText prints every function of the file, in order.
func (file *File) WriteText(w io.Writer) error {
	for i, f := range file.Functions {
		if i > 0 {
			if _, err := io.WriteString(w, "\n"); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "# %d ", i); err != nil {
			return err
		}
		if err := f.WriteText(w); err != nil {
			return err
		}
	}
	return nil
}

// WriteDOT prints the control-flow graphs of the file in Graphviz format,
// one cluster per function. Dashed edges are exceptional.
func (file *File) WriteDOT(w io.Writer) error {
	var b strings.Builder
	b.WriteString("digraph cfg {\n  node [shape=box, fontname=\"monospace\", fontsize=10];\n  edge [fontname=\"monospace\", fontsize=9];\n")
	for fi, f := range file.Functions {
		if f.Abstract {
			continue
		}
		fmt.Fprintf(&b, "  subgraph cluster_%d {\n    label=%s;\n", fi, dotString(f.Signature()))
		for _, blk := range f.Blocks {
			var label strings.Builder
			fmt.Fprintf(&label, "b%d\n", blk.ID)
			for _, in := range blk.Instrs {
				label.WriteString(in.String() + "\n")
			}
			label.WriteString(blk.Term.String() + "\n")
			fmt.Fprintf(&b, "    f%d_b%d [label=%s];\n", fi, blk.ID, dotLabel(label.String()))
		}
		for _, blk := range f.Blocks {
			for i, s := range blk.Term.Succs {
				attr := ""
				if blk.Term.Kind == TermBranch {
					attr = " [label=\"true\"]"
					if i == 1 {
						attr = " [label=\"false\"]"
					}
				}
				fmt.Fprintf(&b, "    f%d_b%d -> f%d_b%d%s;\n", fi, blk.ID, fi, s, attr)
			}
			for _, h := range blk.Handlers {
				fmt.Fprintf(&b, "    f%d_b%d -> f%d_b%d [style=dashed];\n", fi, blk.ID, fi, h)
			}
		}
		b.WriteString("  }\n")
	}
	b.WriteString("}\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// dotString quotes a string for Graphviz.
func dotString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// dotLabel quotes a multi-line label, left-aligning every line.
func dotLabel(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\l`).Replace(s) + `"`
}
