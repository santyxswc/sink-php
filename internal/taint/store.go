/*
 * @file store.go
 * @brief Database tables as a store between requests: request data that one query writes to a column is what
 * another query reads back from it. The queries are read from the text the program builds them with.
 * @author Santiago Caicedo
 */

package taint

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// tablePrefix starts the names of database tables in the store of the
// engine, next to the variables that outlive a request. A variable name
// has no space in it.
const tablePrefix = "table "

// maxQueryTexts bounds the texts tried for one query: a variable given
// several texts in a function may hold any of them where it is used.
const maxQueryTexts = 8

// maxQueryParts bounds how far the text of a query is followed through the
// concatenations and variables that built it.
const maxQueryParts = 256

// queryPart is one piece of the text of a query: constant text, or a value
// only known at run time.
type queryPart struct {
	text  string
	value ir.Value // nil for constant text
}

// column is one column a query writes, with the values placed in it.
// An empty name means the column is not known.
type column struct {
	name   string
	as     string // the name it has in the row
	values []int  // indexes into the values of the query
}

// query is what the text of a query says it does to the database.
type query struct {
	writes  bool
	tables  []string
	columns []column // written, or read when the query reads
	all     bool     // a reading query takes every column
	renamed bool     // and not all of them under their names
	values  []queryValue
}

const identifier = "[`\"\\[]?([A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*)?)[`\"\\]]?"

var (
	insertQuery = regexp.MustCompile(`(?is)^\s*(?:insert|replace)\s+(?:ignore\s+)?into\s+` + identifier + `\s*(?:\(([^()]*)\))?\s*values\s*\((.*)\)`)
	insertMade  = regexp.MustCompile(`(?is)^\s*(?:insert|replace)\s+(?:ignore\s+)?into\s+` + identifier + `\s*(?:set\s+)?(\x01\d+\x02)\s*;?\s*$`)
	updateQuery = regexp.MustCompile(`(?is)^\s*update\s+` + identifier + `\s+set\s+(.*)$`)
	selectQuery = regexp.MustCompile(`(?is)^\s*select\s+(.*?)\sfrom\s(.*)$`)
	innerQuery  = regexp.MustCompile(`(?i)\bselect\b`)
	readTable   = regexp.MustCompile(`(?is)(?:^|\sjoin\s)\s*` + identifier)
	whereClause = regexp.MustCompile(`(?is)\swhere\s`)
	assignment  = regexp.MustCompile(`(?is)^\s*` + identifier + `\s*=`)
	lastName    = regexp.MustCompile(`(?is)` + identifier + `\s*$`)
	valueMark   = regexp.MustCompile("\x01(\\d+)\x02")
)

// tableName returns the name of a table or a column as the store knows it:
// lower case, without the schema or the alias before the dot.
func tableName(s string) string {
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		s = s[i+1:]
	}
	return strings.ToLower(s)
}

// splitList splits the text of a list at the commas that are not inside
// quotes or parentheses.
func splitList(s string) []string {
	var out []string
	depth, quote, start := 0, byte(0), 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// marks returns the indexes of the values that stand in a piece of text.
func marks(s string) []int {
	var out []int
	for _, m := range valueMark.FindAllStringSubmatch(s, -1) {
		if i, err := strconv.Atoi(m[1]); err == nil {
			out = append(out, i)
		}
	}
	return out
}

// parseQuery reads the text of a query, with a mark where each run-time
// value stands. It returns nil for a query it does not understand, or
// whose table is not written in the text.
func parseQuery(text string) *query {
	if m := insertQuery.FindStringSubmatch(text); m != nil {
		q := &query{writes: true, tables: []string{tableName(m[1])}}
		names, values := splitList(m[2]), splitList(m[3])
		if m[2] == "" || len(names) != len(values) {
			// No column list, or several rows: the values go somewhere
			// in the table.
			q.columns = []column{{values: marks(m[3])}}
			return q
		}
		for i, name := range names {
			if found := marks(values[i]); len(found) > 0 {
				n := lastName.FindStringSubmatch(name)
				if n == nil {
					q.columns = append(q.columns, column{values: found})
					continue
				}
				q.columns = append(q.columns, column{name: tableName(n[1]), values: found})
			}
		}
		return q
	}
	if m := insertMade.FindStringSubmatch(text); m != nil {
		// The program has a function for the columns and the values.
		return &query{writes: true, tables: []string{tableName(m[1])}, columns: []column{{values: marks(m[2])}}}
	}
	if m := updateQuery.FindStringSubmatch(text); m != nil {
		q := &query{writes: true, tables: []string{tableName(m[1])}}
		set := m[2]
		if loc := whereClause.FindStringIndex(set); loc != nil {
			set = set[:loc[0]] // what selects the rows is not stored
		}
		for _, part := range splitList(set) {
			found := marks(part)
			if len(found) == 0 {
				continue
			}
			name := ""
			if n := assignment.FindStringSubmatch(part); n != nil {
				name = tableName(n[1])
			}
			q.columns = append(q.columns, column{name: name, values: found})
		}
		return q
	}
	if m := selectQuery.FindStringSubmatch(text); m != nil {
		q := &query{}
		from := m[2]
		// The rows of a union or of a query inside this one may have
		// other names.
		q.renamed = len(innerQuery.FindAllStringIndex(text, 2)) > 1
		q.all = q.renamed
		for _, end := range []string{" where ", " group ", " order ", " limit ", " having "} {
			if i := strings.Index(strings.ToLower(from), end); i >= 0 {
				from = from[:i]
			}
		}
		for _, part := range splitList(from) {
			for _, t := range readTable.FindAllStringSubmatch(part, -1) {
				q.tables = append(q.tables, tableName(t[1]))
			}
		}
		if len(q.tables) == 0 {
			return nil
		}
		for _, part := range splitList(m[1]) {
			part = strings.TrimSpace(part)
			as := ""
			if i := strings.LastIndex(strings.ToLower(part), " as "); i >= 0 {
				part, as = strings.TrimSpace(part[:i]), strings.Trim(strings.TrimSpace(part[i+4:]), "`\"'[]")
			}
			n := lastName.FindStringSubmatch(part)
			if n == nil || strings.ContainsAny(part, "(*\x01") || n[0] != strings.TrimSpace(part) && !strings.HasSuffix(strings.TrimSpace(part), n[0]) {
				q.all = true
				if part != "*" && !strings.HasSuffix(part, ".*") {
					q.renamed = true // an expression has a name of its own
				}
				continue
			}
			// "name alias" names the column first: take the first word.
			words := strings.Fields(part)
			name := tableName(strings.Trim(words[0], "`\"[]"))
			switch {
			case as != "":
			case len(words) > 1:
				as = strings.Trim(words[len(words)-1], "`\"'[]")
			default:
				as = name
			}
			q.columns = append(q.columns, column{name: name, as: as})
		}
		return q
	}
	return nil
}

// findTexts gathers, for the variables and temporaries of the function,
// the instructions that give them a text: concatenations, and assignments
// of a constant or of a temporary. A variable that anything else writes,
// the result of a call for one, has no entry: its value is whatever that
// code made of it, and reading through it would skip a sanitizer.
func (a *analysis) findTexts() map[string][]*ir.Instr {
	texts := map[string][]*ir.Instr{}
	other := map[string]bool{}
	a.textAt = map[*ir.Instr]textPos{}
	a.made = map[string][]*ir.Instr{}
	for _, blk := range a.fn.Blocks {
		for i := range blk.Instrs {
			in := &blk.Instrs[i]
			a.textAt[in] = textPos{blk.ID, i}
			if in.Dst == nil || in.Dst.Root == ir.RootClass {
				continue
			}
			key := a.key(*in.Dst)
			if in.Op == ir.OpCall && len(in.Dst.Path) == 0 {
				a.made[key] = append(a.made[key], in)
			}
			text := in.Op == ir.OpConcat
			if in.Op == ir.OpAssign && len(in.Args) == 1 {
				switch v := in.Args[0].(type) {
				case ir.Const:
					text = true
				case ir.Place:
					text = v.IsTemp()
				}
			}
			if text && len(in.Dst.Path) == 0 {
				texts[key] = append(texts[key], in)
			} else {
				other[key] = true
			}
		}
	}
	for key := range other {
		delete(texts, key)
	}
	return texts
}

// textPos is where an instruction stands: its block and its index there.
type textPos struct{ block, index int }

// pieces returns the operands that make the text an instruction gives to
// the variable key, and whether they are appended to the text the variable
// already holds, as ".=" does. The lowering writes "$q .= x" as a
// concatenation of $q and x into a temporary that is then assigned to $q.
func (a *analysis) pieces(def *ir.Instr, key string) (args []ir.Value, extends bool) {
	concat := def
	if p, ok := def.Args[0].(ir.Place); ok && def.Op == ir.OpAssign && p.IsTemp() {
		if inner := a.texts[a.key(p)]; len(inner) == 1 && inner[0].Op == ir.OpConcat {
			concat = inner[0]
		}
	}
	if p, ok := concat.Args[0].(ir.Place); ok && concat.Op == ir.OpConcat && len(p.Path) == 0 && a.key(p) == key {
		return concat.Args[1:], true
	}
	return def.Args, false
}

// reaching narrows the texts given to a variable to the ones that hold at
// one place of the code, when the block of that place settles it: the
// last text given before it in the block, and what was appended since. A
// variable such as $query is given one text after another, and each call
// runs the one just above it. When the block gives the variable no text
// before that place, any of them may hold.
func (a *analysis) reaching(defs []*ir.Instr, key string, at textPos) []*ir.Instr {
	start := -1
	var local []*ir.Instr
	for _, def := range defs {
		if pos := a.textAt[def]; pos.block == at.block && pos.index < at.index {
			if _, extends := a.pieces(def, key); !extends {
				start = len(local)
			}
			local = append(local, def)
		}
	}
	if start < 0 {
		return defs
	}
	return local[start:]
}

// queryTexts returns the texts a value may hold at one place of the code,
// each as a list of pieces. A variable that the function gives several
// texts may hold any of them; one that it extends with ".=" holds the text
// so far and then the rest.
func (a *analysis) queryTexts(v ir.Value, at textPos, budget *int, visiting map[string]bool) [][]queryPart {
	if *budget--; *budget < 0 {
		return [][]queryPart{{{value: v}}}
	}
	switch v := v.(type) {
	case ir.Const:
		return [][]queryPart{{{text: v.Text}}}
	case ir.Place:
		if len(v.Path) != 0 || v.Root == ir.RootClass {
			break
		}
		key := a.key(v)
		defs := a.texts[key]
		if len(defs) == 0 || visiting[key] {
			break
		}
		defs = a.reaching(defs, key, at)
		visiting[key] = true
		defer delete(visiting, key)

		var out, appended [][]queryPart
		for _, def := range defs {
			args, extends := a.pieces(def, key)
			texts := [][]queryPart{nil}
			for _, arg := range args {
				var next [][]queryPart
				for _, tail := range a.queryTexts(arg, a.textAt[def], budget, visiting) {
					for _, head := range texts {
						if len(next) < maxQueryTexts {
							next = append(next, append(append([]queryPart(nil), head...), tail...))
						}
					}
				}
				texts = next
			}
			if extends {
				appended = append(appended, texts...)
			} else {
				out = append(out, texts...)
			}
		}
		// Every text the variable starts with, extended by each of the
		// pieces appended to it, in the order of the code.
		for _, tail := range appended {
			for i := range out {
				out[i] = append(append([]queryPart(nil), out[i]...), tail...)
			}
		}
		if len(out) > maxQueryTexts {
			out = out[:maxQueryTexts]
		}
		if len(out) > 0 {
			return out
		}
	}
	return [][]queryPart{{{value: v}}}
}

// stored returns the fact as the database keeps it: the data itself, so
// escaping for a quoted literal is undone, from the sources of the model
// only.
func (a *analysis) storedForm(f fact) fact {
	var out fact
	for _, it := range f.sourced(a.all) {
		it.kinds = (it.kinds | it.kinds>>escapedShift | it.kinds>>bareShift) & plainKinds
		out = join(out, fact{it})
	}
	return out
}

// database looks at a call that runs a query. Request data the query
// writes to a table is kept for the queries that read the table, in this
// request or a later one; for a query that reads, it returns what the
// columns it takes may hold.
func (a *analysis) database(e *env, in *ir.Instr) fact {
	var out fact
	for _, i := range a.queryIndexes(in) {
		// Functions that run a query with placeholders in one call take
		// the values in the argument after it.
		var params ir.Value
		if i+1 < len(in.Args) {
			params = in.Args[i+1]
		}
		out = join(out, a.runQuery(e, in, in.Args[i], params))
	}
	return out
}

// runQuery applies one query argument to the store.
func (a *analysis) runQuery(e *env, in *ir.Instr, arg, params ir.Value) fact {
	var out fact
	for _, q := range a.queries(in, arg) {
		if q.writes {
			a.keepRows(in, q, func(v queryValue) fact {
				if v.value != nil {
					return a.read(e, v.value, in.Span)
				}
				return a.elementOf(e, params, v.param, in.Span)
			}, func(v queryValue, f fact) fact { return a.columnsOf(e, v.value, f, in.Span) })
			continue
		}
		a.readsStore = true
		for _, table := range q.tables {
			rows := a.eng.stored[tablePrefix+table]
			if rows == nil {
				continue
			}
			f := rows.whole
			if q.all {
				for _, name := range rows.names {
					as := name
					if q.renamed {
						as = ""
					}
					f = join(f, rows.fields[name].stored(as))
				}
			}
			for _, col := range q.columns {
				as := col.as
				if q.renamed {
					as = ""
				}
				f = join(f, rows.fields[col.name].stored(as))
			}
			out = join(out, f.step(a.path, in.Span, "read back from the table `"+table+"`, where an earlier request stored it"))
		}
	}
	return out
}

// queries reads the texts that the query argument of a call may hold, and
// leaves out the ones it does not understand.
func (a *analysis) queries(in *ir.Instr, arg ir.Value) []*query {
	if a.texts == nil {
		a.texts = a.findTexts()
	}
	budget := maxQueryParts
	var out []*query
	for _, parts := range a.queryTexts(arg, a.textAt[in], &budget, map[string]bool{}) {
		var text strings.Builder
		var values []queryValue
		for _, p := range parts {
			if p.value == nil {
				text.WriteString(p.text)
				continue
			}
			text.WriteByte(1)
			text.WriteString(strconv.Itoa(len(values)))
			text.WriteByte(2)
			values = append(values, queryValue{value: p.value})
		}
		marked, values := placeholders(text.String(), values)
		if q := parseQuery(marked); q != nil {
			q.values = values
			out = append(out, q)
		}
	}
	return out
}

// keepRows records the request data a query writes to its table. read gives
// the taint of each value of the query.
func (a *analysis) keepRows(in *ir.Instr, q *query, read func(queryValue) fact, columns func(queryValue, fact) fact) {
	if !a.report {
		return
	}
	name := tablePrefix + q.tables[0]
	for _, col := range q.columns {
		var f fact
		for _, i := range col.values {
			v := q.values[i]
			got := read(v).loosen()
			if col.name == "" && columns != nil {
				got = columns(v, got)
			}
			f = join(f, got)
		}
		if f = f.step(a.path, in.Span, "stored in the table `"+q.tables[0]+"`"); col.name != "" {
			a.shelve(shelf{name, col.name}, f)
			a.deposits(shelf{name, col.name}, f, "the table `"+q.tables[0]+"`")
			continue
		}
		f = a.storedForm(f)
		if len(f) == 0 {
			continue
		}
		if a.kept == nil {
			a.kept = map[string]*kept{}
		}
		if a.kept[name] == nil {
			a.kept[name] = &kept{}
		}
		for _, it := range f {
			column := it.from.column
			it.from.column = ""
			a.kept[name].add(column, fact{it})
		}
	}
}

// columnsOf tells the columns of data that a function turned into a part of
// a query: in "UPDATE t SET " . set($data) the keys of $data are the names.
// An item gets the column of the element it is in. It gets none when it is
// in several, or in the array as a whole.
func (a *analysis) columnsOf(e *env, v ir.Value, f fact, span ir.Span) fact {
	made, ok := v.(ir.Place)
	if !ok || len(made.Path) > 0 || len(f) == 0 {
		return f
	}
	at := map[origin]string{}
	calls := a.made[a.key(made)]
	if len(calls) == 0 {
		return f
	}
	put := func(g fact, column string) {
		for _, it := range g.loosen() {
			if old, seen := at[it.from]; seen && old != column {
				at[it.from] = ""
				continue
			}
			at[it.from] = column
		}
	}
	for _, call := range calls {
		for _, arg := range call.Args {
			p, ok := arg.(ir.Place)
			if !ok || len(p.Path) > 0 || a.source(p) != nil {
				put(a.read(e, arg, span), "")
				continue
			}
			c := a.cellOf(e, p)
			put(c.whole, "")
			for _, ff := range c.fields {
				name, isKey := strings.CutPrefix(ff.name, "[")
				if !isKey || ff.name == anyElement || ff.name == anyKey || strings.Contains(name, nested) || strings.Trim(name, "0123456789") == "" {
					name = ""
				}
				put(ff.f, strings.ToLower(name))
			}
		}
	}
	out := make(fact, len(f))
	for i, it := range f {
		it.from.column = at[it.from]
		out[i] = it
	}
	return out
}

// queryArgs returns the arguments of a call that are the text of a query:
// the call is a sink of the kind of the database.
func (a *analysis) queryArgs(in *ir.Instr) []ir.Value {
	var out []ir.Value
	for _, i := range a.queryIndexes(in) {
		out = append(out, in.Args[i])
	}
	return out
}

// queryIndexes returns where those arguments stand in the call.
func (a *analysis) queryIndexes(in *ir.Instr) []int {
	c := in.Call
	if c == nil || c.Partial || a.eng.model.Database == 0 {
		return nil
	}
	k := matchKey{MatchFunction, normName(c.Name)}
	if c.Kind != ir.CallFunction {
		k = matchKey{MatchMethod, strings.ToLower(c.Name)}
	}
	for _, s := range a.eng.sinks[k] {
		if s.Kind != a.eng.model.Database || s.Arg.Kind != PosArg {
			continue
		}
		var out []int
		for _, j := range argsAt(in, s.Arg.Index, s.Param) {
			if j < len(in.Args) {
				out = append(out, j)
			}
		}
		return out
	}
	return nil
}

// thrown returns what a call to getMessage() on a caught exception may
// return. A query that fails throws an exception whose message quotes the
// part of the query the database did not understand, so the message holds
// whatever the request put in the text: printed, it is the request printed
// back.
//
// Only the message is given this taint, and only where the exception is
// caught: the exception object itself stays clean, so its code, its class
// and whatever else is done with it are not suspected.
func (a *analysis) thrown(e *env, in *ir.Instr) fact {
	c := in.Call
	if a.eng.model.Database == 0 || c.Kind != ir.CallMethod || !strings.EqualFold(c.Name, "getMessage") {
		return nil
	}
	recv, ok := c.Receiver.(ir.Place)
	if !ok || recv.Root != ir.RootVar || len(recv.Path) != 0 {
		return nil
	}
	if a.texts == nil {
		a.texts = a.findTexts()
	}
	if a.throwers == nil {
		// The queries in the blocks a catch handles, by the variable the
		// catch assigns.
		caught := map[int][]string{}
		for _, blk := range a.fn.Blocks {
			for i := range blk.Instrs {
				if in := &blk.Instrs[i]; in.Op == ir.OpCatch && in.Dst != nil {
					caught[blk.ID] = append(caught[blk.ID], a.key(*in.Dst))
				}
			}
		}
		a.throwers = map[string][]*ir.Instr{}
		for _, blk := range a.fn.Blocks {
			for i := range blk.Instrs {
				call := &blk.Instrs[i]
				if call.Op != ir.OpCall || len(blk.Handlers) == 0 || len(a.queryArgs(call)) == 0 {
					continue
				}
				for _, h := range blk.Handlers {
					for _, key := range caught[h] {
						a.throwers[key] = append(a.throwers[key], call)
					}
				}
			}
		}
	}
	var out fact
	budget := maxQueryParts
	for _, call := range a.throwers[a.key(recv)] {
		desc := call.Call.Name + "()"
		if call.Call.Kind != ir.CallFunction {
			desc = "->" + desc
		}
		for _, arg := range a.queryArgs(call) {
			for _, parts := range a.queryTexts(arg, a.textAt[call], &budget, map[string]bool{}) {
				for _, p := range parts {
					if p.value == nil {
						continue
					}
					for _, it := range a.read(e, p.value, call.Span) {
						// The message has the text as the request sent
						// it: escaping for a quoted literal does not
						// make it safe to print.
						it.kinds = (it.kinds | it.kinds>>escapedShift | it.kinds>>bareShift) & plainKinds
						out = join(out, fact{it}.step(a.path, in.Span, "quoted in the error message of `"+desc+"` when the query fails"))
					}
				}
			}
		}
	}
	return out
}
