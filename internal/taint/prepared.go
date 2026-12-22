/*
 * @file prepared.go
 * @brief Prepared statements in the store of database tables: which value fills each placeholder of a query, so
 * that what a statement writes to a column is kept like what a query with the value in its text writes.
 * @author Santiago Caicedo
 */

package taint

import (
	"strconv"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// queryValue is a value that stands somewhere in the text of a query: one
// the program concatenated, or one that fills a placeholder.
type queryValue struct {
	value ir.Value // concatenated; nil for a placeholder
	param string   // of the placeholder: its position from 0, or its name
}

// placeholders replaces the placeholders of a query by value marks, and
// returns the values the marks stand for after the ones given. It knows "?",
// ":name" and "$1", outside quotes. A named placeholder keeps no colon.
func placeholders(text string, values []queryValue) (string, []queryValue) {
	var out strings.Builder
	mark := func(param string) {
		out.WriteByte(1)
		out.WriteString(strconv.Itoa(len(values)))
		out.WriteByte(2)
		values = append(values, queryValue{param: param})
	}
	word := func(i int, digits bool) int {
		for i < len(text) {
			c := text[i]
			digit := c >= '0' && c <= '9'
			letter := c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
			if !digit && (digits || !letter) {
				break
			}
			i++
		}
		return i
	}
	var quote byte
	position := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case quote != 0:
			if c == '\\' && i+1 < len(text) {
				out.WriteByte(c)
				i++
				c = text[i]
			} else if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '?':
			mark(strconv.Itoa(position))
			position++
			continue
		case c == ':' && i+1 < len(text) && text[i+1] == ':': // a PostgreSQL cast
			out.WriteString("::")
			i++
			continue
		case c == ':':
			if end := word(i+1, false); end > i+1 {
				mark(text[i+1 : end])
				i = end - 1
				continue
			}
		case c == '$':
			end := word(i+1, true)
			if n, err := strconv.Atoi(text[i+1 : end]); err == nil && n > 0 {
				mark(strconv.Itoa(n - 1))
				i = end - 1
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.String(), values
}

// binding is what a call on a prepared statement does with its values.
type binding struct {
	stmt  ir.Value
	array ir.Value            // an array with one element for each placeholder
	each  map[string]ir.Value // values by placeholder
	byRef bool                // the values are read when the statement runs
	runs  bool                // the call runs the statement
}

// bindingOf reads a call as one on a prepared statement of PDO, mysqli or
// SQLite3. It returns nil for any other call.
func bindingOf(in *ir.Instr) *binding {
	c, args := in.Call, in.Args
	if c == nil || c.Partial {
		return nil
	}
	var b *binding
	name := ""
	switch c.Kind {
	case ir.CallMethod:
		b, name = &binding{stmt: c.Receiver}, strings.ToLower(c.Name)
	case ir.CallFunction:
		n, ok := strings.CutPrefix(normName(c.Name), "mysqli_stmt_")
		if !ok || len(args) == 0 {
			return nil
		}
		b, name, args = &binding{stmt: args[0]}, n, args[1:]
	default:
		return nil
	}
	switch name {
	case "execute":
		b.runs = true
		if len(args) > 0 {
			b.array = args[0]
		}
	case "bind_param": // the types, then the values in order
		b.byRef = true
		b.each = map[string]ir.Value{}
		for i := 1; i < len(args); i++ {
			b.each[strconv.Itoa(i-1)] = args[i]
		}
	case "bindparam", "bindvalue": // the placeholder, then its value
		if len(args) < 2 {
			return nil
		}
		key, ok := args[0].(ir.Const)
		if !ok {
			return nil
		}
		param := strings.TrimPrefix(key.Text, ":")
		if n, err := strconv.Atoi(param); err == nil {
			param = strconv.Itoa(n - 1) // counted from 1
		}
		b.byRef = name == "bindparam"
		b.each = map[string]ir.Value{param: args[1]}
	default:
		return nil
	}
	return b
}

// elementOf returns the taint of what an array holds for a placeholder. The
// keys of the names may be written with their colon or without it.
func (a *analysis) elementOf(e *env, array ir.Value, param string, span ir.Span) fact {
	p, ok := array.(ir.Place)
	if !ok {
		return nil
	}
	at := func(kind ir.ConstKind, text string) fact {
		el := p
		el.Path = append(append([]ir.Accessor(nil), p.Path...), ir.Accessor{Kind: ir.AccIndex, Key: ir.Const{Kind: kind, Text: text}})
		return a.read(e, el, span)
	}
	if _, err := strconv.Atoi(param); err == nil {
		return at(ir.ConstInt, param)
	}
	return join(at(ir.ConstString, param), at(ir.ConstString, ":"+param))
}

// findStatements gathers the calls that prepare a query, by the variable or
// temporary that receives the statement, and the calls that bind values to a
// statement by reference.
func (a *analysis) findStatements() {
	a.prepared = map[string][]*ir.Instr{}
	a.bound = map[string][]*binding{}
	for _, blk := range a.fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if b := bindingOf(in); b != nil && b.byRef {
				if p, ok := b.stmt.(ir.Place); ok && len(p.Path) == 0 {
					a.bound[a.key(p)] = append(a.bound[a.key(p)], b)
				}
			}
			if in.Op == ir.OpCall && in.Dst != nil && len(in.Dst.Path) == 0 && len(a.queryArgs(in)) > 0 {
				a.prepared[a.key(*in.Dst)] = append(a.prepared[a.key(*in.Dst)], in)
			}
		}
	}
	// "$stmt = $db->prepare(...)" may go through a temporary.
	for _, blk := range a.fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			if in.Op != ir.OpAssign || in.Dst == nil || len(in.Dst.Path) != 0 || len(in.Args) != 1 {
				continue
			}
			if p, ok := in.Args[0].(ir.Place); ok && p.IsTemp() && len(p.Path) == 0 {
				if calls := a.prepared[a.key(p)]; len(calls) > 0 {
					a.prepared[a.key(*in.Dst)] = append(a.prepared[a.key(*in.Dst)], calls...)
				}
			}
		}
	}
}

// bind keeps the request data that a call on a prepared statement writes to
// a table: the values it gives to the placeholders of the query, and when it
// runs the statement, the variables bound to them by reference before.
func (a *analysis) bind(e *env, in *ir.Instr) {
	if !a.report || a.eng.model.Database == 0 {
		return
	}
	b := bindingOf(in)
	if b == nil {
		return
	}
	stmt, ok := b.stmt.(ir.Place)
	if !ok || len(stmt.Path) != 0 {
		return
	}
	if a.texts == nil {
		a.texts = a.findTexts()
	}
	if a.prepared == nil {
		a.findStatements()
	}
	key := a.key(stmt)
	all := []*binding{b}
	if b.runs {
		all = append(all, a.bound[key]...)
	}
	for _, call := range a.preparing(key, a.textAt[in]) {
		for _, arg := range a.queryArgs(call) {
			for _, q := range a.queries(call, arg) {
				if !q.writes {
					continue
				}
				a.keepRows(in, q, func(v queryValue) fact {
					var out fact
					if v.value != nil {
						return nil // kept where the query is prepared
					}
					for _, b := range all {
						if b.array != nil {
							out = join(out, a.elementOf(e, b.array, v.param, in.Span))
						}
						if bound := b.each[v.param]; bound != nil {
							out = join(out, a.read(e, bound, in.Span))
						}
					}
					return out
				}, nil)
			}
		}
	}
}

// preparing returns the calls whose statement a variable may hold at one
// place of the code: the last one before it in the same block, or all of
// them when the block has none.
func (a *analysis) preparing(key string, at textPos) []*ir.Instr {
	calls := a.prepared[key]
	var last *ir.Instr
	for _, call := range calls {
		if pos := a.textAt[call]; pos.block == at.block && pos.index < at.index && (last == nil || pos.index > a.textAt[last].index) {
			last = call
		}
	}
	if last != nil {
		return []*ir.Instr{last}
	}
	return calls
}
