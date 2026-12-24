//go:build !js

package mysqlsql

import (
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/inspect"

	"github.com/pingcap/tidb/pkg/parser/ast"
)

// form is how a name must be written for MySQL to take the built-in function. If it
// is written differently, MySQL calls a stored function of that name.
type form int

const (
	anyForm form = iota + 1
	unquoted
	unquotedTight // and with the parenthesis right behind it
	neverWritten  // the parser made the name up
)

// scalars is the built-in list of harmless functions: no locks, delays, files or
// session state, nothing about the server or the user, no random numbers. Every one
// of them is part of MySQL 8.4, since a name that MySQL does not know is a stored
// function. TestFunctionsOnTheServer compares the forms with the server.
var scalars = forms(map[form]string{
	anyForm: `bin bit_length char_length character_length concat concat_ws elt export_set field find_in_set from_base64
		to_base64 hex instr lcase length locate lower lpad ltrim make_set oct octet_length ord quote regexp_instr regexp_like
		regexp_replace regexp_substr reverse rpad rtrim soundex space strcmp substring_index ucase unhex upper
		crc32 md5 sha sha1 sha2
		abs acos asin atan atan2 ceil ceiling conv cos cot degrees exp floor greatest least ln log log10 log2 pi pow power
		radians round sign sin sqrt tan bit_count
		addtime convert_tz date_format datediff dayname dayofmonth dayofweek dayofyear from_days from_unixtime last_day
		makedate maketime monthname period_add period_diff sec_to_time str_to_date subtime time_format time_to_sec timediff
		to_days to_seconds unix_timestamp weekday weekofyear yearweek
		ifnull nullif isnull
		json_array json_array_append json_array_insert json_contains json_contains_path json_depth json_extract json_insert
		json_keys json_length json_merge_patch json_merge_preserve json_object json_overlaps json_pretty json_quote json_remove
		json_replace json_search json_set json_type json_unquote json_valid`,
	unquoted: `ascii char format insert left repeat replace right truncate
		current_date current_time current_timestamp date day get_format hour localtime localtimestamp microsecond minute month
		quarter second time timestamp timestampadd timestampdiff utc_date utc_time utc_timestamp week year
		coalesce convert grouping if interval`,
	unquotedTight: `mid position substr substring trim adddate curdate curtime date_add date_sub extract now subdate sysdate`,
	neverWritten:  strings.Join([]string{ast.CharFunc, ast.InsertFunc, ast.JSONMemberOf}, " "),
})

// The parser has nodes of their own for these; in a FuncCallExpr they are stored
// functions.
var (
	aggregates = forms(map[form]string{
		unquoted: `avg`,
		unquotedTight: `bit_and bit_or bit_xor count group_concat json_arrayagg json_objectagg max min stddev_pop stddev_samp
			sum var_pop var_samp`,
	})
	windowFunctions = names(`cume_dist dense_rank first_value lag last_value lead nth_value ntile percent_rank rank row_number`)
)

var castNames = map[ast.CastFunctionType]string{
	ast.CastFunction: "cast", ast.CastConvertFunction: "convert", ast.CastBinaryOperator: "binary"}

// call looks at everything that is written like a function call.
func (w *walker) call(n *ast.FuncCallExpr) {
	name := strings.ToLower(n.FnName.O)
	if name == "load_file" {
		w.refuse(inspect.FileAccess)
	}
	if n.Schema.O != "" {
		w.function(strings.ToLower(n.Schema.O)+"."+name, false)
		return
	}
	if name == ast.DateLiteral || name == ast.TimeLiteral || name == ast.TimestampLiteral {
		// DATE '2026-01-31' is no call, unless somebody wrote this odd name.
		if w.written(name, neverWritten) {
			w.refuse(inspect.FunctionNotAllowed)
		}
		return
	}
	want := scalars[name]
	if want != 0 && w.written(name, want) {
		w.refuse(inspect.FunctionNotAllowed)
	}
	switch name {
	case ast.CharFunc:
		name = "char"
	case ast.InsertFunc:
		name = "insert"
	case ast.JSONMemberOf:
		name = "member of"
	}
	w.function(name, want != 0)
}

func (w *walker) aggregate(name string) {
	name = strings.ToLower(name)
	// The parser is less strict than MySQL here: it takes JSON_ARRAYAGG (x).
	if want := aggregates[name]; want != 0 && w.written(name, want) {
		w.refuse(inspect.FunctionNotAllowed)
	}
	w.function(name, aggregates[name] != 0 || windowFunctions[name])
}

// written reports whether the text has name in front of a parenthesis in a way that
// want forbids.
func (w *walker) written(name string, want form) bool {
	for _, c := range w.text.Calls {
		if c.Name == name && (want == neverWritten || c.Quoted && want != anyForm || c.Spaced && want == unquotedTight) {
			return true
		}
	}
	return false
}

func (w *walker) function(name string, harmless bool) {
	w.functions[name] = true
	if !harmless && !w.allowed[name] {
		w.refuse(inspect.FunctionNotAllowed)
	}
}

func names(list string) map[string]bool {
	set := map[string]bool{}
	for _, name := range strings.Fields(list) {
		set[name] = true
	}
	return set
}

func forms(lists map[form]string) map[string]form {
	all := map[string]form{}
	for f, list := range lists {
		for name := range names(list) {
			all[name] = f
		}
	}
	return all
}
