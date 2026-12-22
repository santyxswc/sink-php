/*
 * @file column.go
 * @brief Columns of a table: a row is one value for the analysis, and each piece of taint in it remembers the column
 * it was stored in, so that reading another column leaves it out.
 * @author Santiago Caicedo
 */

package taint

import (
	"strings"

	"github.com/santyxswc/sink-php/internal/ir"
)

// loose is the column of an item that is an input of the function and that
// the function may have changed the shape of: what the caller passes no
// longer has its columns under their names.
const loose = "?"

// anyColumn is the column of an item that is read under any name.
func anyColumn(label int) string {
	if label == labelSource {
		return ""
	}
	return loose
}

// loosen returns the fact without the columns its items come from. It is
// for a value made from the row, whose elements may have other names.
func (f fact) loosen() fact {
	known := false
	for _, it := range f {
		known = known || it.from.column != loose && (it.from.column != "" || it.label != labelSource)
	}
	if !known {
		return f
	}
	var out fact
	for _, it := range f {
		it.from.column = ""
		if it.label != labelSource {
			it.from.column = loose
		}
		out = join(out, fact{it})
	}
	return out
}

// stored returns the fact as the content of one column.
func (f fact) stored(column string) fact {
	var out fact
	for _, it := range f {
		it.from.column = column
		out = join(out, fact{it})
	}
	return out
}

// under returns what a read of a field finds of a fact that taints the value
// as a whole. The name is relative to that value. The value is a row, or
// holds rows on the way: the first key of the path that is a name is that of
// a column. The keys themselves are the names of the columns, which the
// request does not choose.
func (f fact) under(name string) fact {
	rows := false
	for _, it := range f {
		rows = rows || it.label == labelSource && it.from.column != ""
	}
	if !rows || name == "" {
		return f
	}
	var out fact
	for _, it := range f {
		if it.label == labelSource && it.from.column != "" {
			related, found := selects(name, it.from.column)
			if !related {
				continue
			}
			if found {
				it.from.column = "" // the value of the column
			}
		}
		out = join(out, fact{it})
	}
	return out
}

// selects reports whether a path may lead to a column of a row, and whether
// it names it. A number may be the place of the row in a list or that of the
// column in the row. A property with another name may be where an object
// keeps its rows, as $result->fields['name'].
func selects(path, column string) (related, found bool) {
	for path != "" {
		var part string
		part, path, _ = strings.Cut(path, nested)
		switch {
		case part == anyKey:
			return false, false
		case part == anyElement:
		case strings.HasPrefix(part, "["):
			if key := part[1:]; strings.Trim(key, "0123456789") != "" {
				return strings.EqualFold(key, column), true
			}
		case strings.EqualFold(strings.TrimPrefix(part, "->"), column):
			return true, true
		}
	}
	return true, false
}

// rowFunctions give back an array with the elements under the names they
// had. The ones that read a row of a result are known by their names.
var rowFunctions = map[string]bool{
	"array_merge": true, "array_replace": true, "array_filter": true, "array_slice": true, "array_reverse": true,
	"array_unique": true, "array_diff_key": true, "array_intersect_key": true, "array_values": true,
	"array_pop": true, "array_shift": true, "current": true, "reset": true, "end": true, "next": true, "prev": true,
	"result_array": true, "row_array": true, "get_result": true, "mysqli_stmt_get_result": true,
	"store_result": true, "mysqli_store_result": true, "use_result": true, "mysqli_use_result": true,
}

// keepsColumns reports whether the result of a call that the program does
// not declare has the columns of its input under their names.
func keepsColumns(k matchKey, in *ir.Instr) bool {
	name := strings.ToLower(k.name)
	if rowFunctions[name] {
		return true
	}
	_, how, fetches := strings.Cut(name, "fetch")
	if !fetches || strings.Contains(how, "column") || strings.Contains(how, "pair") || strings.Contains(how, "one") {
		return false
	}
	for i, v := range in.Args {
		switch v := v.(type) {
		case ir.Const:
			// PDO::FETCH_KEY_PAIR, FETCH_COLUMN and FETCH_GROUP make
			// keys out of values.
			mode := strings.ToUpper(v.Text)
			if v.Kind == ir.ConstName && !strings.HasSuffix(mode, "ASSOC") && !strings.HasSuffix(mode, "BOTH") &&
				!strings.HasSuffix(mode, "NUM") && !strings.HasSuffix(mode, "OBJ") && !strings.HasSuffix(mode, "OBJECT") {
				return false
			}
		default:
			if i > 0 || k.kind != MatchFunction { // the first argument of a function is the result
				return false
			}
		}
	}
	return true
}

// renames reports whether a value stored under a key may leave the name of
// its column: the key was made from something else. The key of a loop, or a
// column of the row itself, says nothing of the sort.
func renames(key ir.Value) bool {
	p, ok := key.(ir.Place)
	if !ok {
		return false
	}
	if p.IsTemp() {
		return true
	}
	if len(p.Path) == 0 {
		return false
	}
	_, fixed := fieldName(p.Path[len(p.Path)-1])
	return !fixed
}
