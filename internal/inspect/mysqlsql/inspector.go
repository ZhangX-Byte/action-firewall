//go:build !js

// Package mysqlsql inspects MySQL statements with the TiDB parser (ADR 0001 section
// 10). Only native builds have it: the parser would add 21 MB to the WASM file.
package mysqlsql

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"

	"github.com/pingcap/tidb/pkg/parser"
	"github.com/pingcap/tidb/pkg/parser/ast"
	"github.com/pingcap/tidb/pkg/parser/mysql"
	_ "github.com/pingcap/tidb/pkg/parser/test_driver" // the values of literals
)

const (
	maxParentheses = 100
	// maxDepth limits the tree, where a chain of 1000 ORs is 1000 levels deep.
	maxDepth = 1000

	// otherMode is every setting that changes where a string ends or what an
	// operator is. A server may have it, and the inspector cannot know.
	otherMode = mysql.ModeANSIQuotes | mysql.ModeNoBackslashEscapes | mysql.ModePipesAsConcat
)

// Inspector implements inspect.Inspector for inspect.KindMySQL.
type Inspector struct {
	config  inspect.Config
	allowed map[string]bool // AllowFunctions
}

var _ inspect.Inspector = (*Inspector)(nil)

// New trusts the configuration: policy.CompileWith checks it for the tool.
func New(config inspect.Config) *Inspector {
	i := &Inspector{config: config.Canonical(), allowed: map[string]bool{}}
	for _, f := range config.AllowFunctions {
		i.allowed[f] = true
	}
	return i
}

func (i *Inspector) Config() inspect.Config { return i.config.Canonical() }

func (i *Inspector) Inspect(sql string) (report inspect.Report, err error) {
	defer func() {
		if recover() != nil {
			report, err = inspect.Report{}, inspect.Unparseable
		}
	}()
	text := policy.ReadSQL(sql)
	switch {
	case text.Multiple:
		return inspect.Report{}, inspect.MultipleStatements
	case !text.Readable || text.Depth > maxParentheses || endsElsewhere(sql):
		return inspect.Report{}, inspect.Unparseable
	}
	stmt, err := parse(sql, 0)
	if err != nil {
		return inspect.Report{}, err
	}
	kind := statementOf(stmt)
	if kind == "" {
		return inspect.Report{}, inspect.StatementNotAllowed
	}
	if kind != text.Statement {
		return inspect.Report{}, inspect.Unparseable
	}
	w := walker{Inspector: i, text: text, tables: map[string]bool{}, functions: map[string]bool{}}
	w.walk(reflect.ValueOf(stmt), 0)
	if w.tooDeep {
		return inspect.Report{}, inspect.Unparseable
	}
	// Only now, because comparing recurses as deeply as walking.
	if other, err := parse(sql, otherMode); err != nil || !reflect.DeepEqual(stmt, other) {
		return inspect.Report{}, inspect.Unparseable
	}
	// Both overwrite the rows that have the same key, so one permission covers both.
	if insert, ok := stmt.(*ast.InsertStmt); ok && len(insert.OnDuplicate) > 0 {
		kind = "REPLACE"
	}
	if !slices.Contains(i.config.AllowStatements, kind) {
		return inspect.Report{}, inspect.StatementNotAllowed
	}
	if w.refusal != "" {
		return inspect.Report{}, w.refusal
	}
	report = describe(stmt)
	report.Statement = kind
	report.LocksRows = w.locks
	report.HasSubquery = w.queries > 1 || w.queries == 1 && kind != "SELECT"
	report.Tables = slices.Sorted(maps.Keys(w.tables))
	report.Functions = slices.Sorted(maps.Keys(w.functions))
	return report, nil
}

// endsElsewhere finds a character beyond ASCII right before a backtick. On a connection
// that uses gbk, gb18030 or big5, the server may take the backtick for the second half of
// a character, so that the name goes on and everything after it means something else. No
// other character that ends a quotation can be such a half.
func endsElsewhere(sql string) bool {
	for i := 1; i < len(sql); i++ {
		if sql[i] == '`' && sql[i-1] >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

// parse uses a new parser each time: that costs a few microseconds, and nothing
// can be left over from another text.
func parse(sql string, mode mysql.SQLMode) (ast.StmtNode, error) {
	p := parser.New()
	p.SetSQLMode(mode)
	stmts, warnings, err := p.ParseSQL(sql)
	switch {
	case err != nil:
		return nil, inspect.Unparseable
	case len(stmts) > 1:
		return nil, inspect.MultipleStatements
	// A warning says that a clause was read but is missing in the tree.
	case len(stmts) == 0 || len(warnings) > 0:
		return nil, inspect.Unparseable
	}
	return stmts[0], nil
}

func statementOf(stmt ast.StmtNode) string {
	switch s := stmt.(type) {
	case *ast.SelectStmt, *ast.SetOprStmt:
		return "SELECT"
	case *ast.InsertStmt:
		if s.IsReplace {
			return "REPLACE"
		}
		return "INSERT"
	case *ast.UpdateStmt:
		return "UPDATE"
	case *ast.DeleteStmt:
		return "DELETE"
	case *ast.CreateTableStmt:
		return "CREATE_TABLE"
	case *ast.AlterTableStmt:
		return "ALTER_TABLE"
	case *ast.DropTableStmt:
		if s.IsView {
			return ""
		}
		return "DROP_TABLE"
	case *ast.TruncateTableStmt:
		return "TRUNCATE_TABLE"
	case *ast.CreateIndexStmt:
		return "CREATE_INDEX"
	case *ast.DropIndexStmt:
		return "DROP_INDEX"
	}
	return ""
}

// describe fills in what concerns the statement itself and not its subqueries.
func describe(stmt ast.StmtNode) inspect.Report {
	var r inspect.Report
	where := func(w ast.ExprNode, limit *ast.Limit) {
		r.HasWhere = w != nil
		r.WhereIsConstant = w != nil && constant(w) != varies
		r.HasLimit = limit != nil
	}
	switch s := stmt.(type) {
	case *ast.SelectStmt:
		where(s.Where, s.Limit)
		r.BoundColumns = boundIn(s.Where, s.From, s.With)
	case *ast.UpdateStmt:
		where(s.Where, s.Limit)
		r.BoundColumns = boundIn(s.Where, s.TableRefs, s.With)
	case *ast.DeleteStmt:
		where(s.Where, s.Limit)
		r.BoundColumns = boundIn(s.Where, s.TableRefs, s.With)
	case *ast.SetOprStmt:
		r.HasLimit = s.Limit != nil
		r.HasWhere = true
		for _, arm := range arms(s.SelectList) {
			r.HasWhere = r.HasWhere && arm.Where != nil
			r.WhereIsConstant = r.WhereIsConstant || arm.Where != nil && constant(arm.Where) != varies
		}
	}
	return r
}

func arms(list *ast.SetOprSelectList) (all []*ast.SelectStmt) {
	for _, n := range list.Selects {
		switch n := n.(type) {
		case *ast.SelectStmt:
			all = append(all, n)
		case *ast.SetOprSelectList:
			all = append(all, arms(n)...)
		}
	}
	return all
}

// walker looks at every value of a tree by reflection. The Accept methods of the
// parser are not used: they leave out INTO OUTFILE, for example.
type walker struct {
	*Inspector
	text      policy.SQLText
	refusal   inspect.Refusal
	tooDeep   bool
	locks     bool
	queries   int // SELECT, TABLE and VALUES
	tables    map[string]bool
	functions map[string]bool
}

// severity orders refusals, so that the reason does not depend on the order of
// clauses.
var severity = []inspect.Refusal{inspect.Unparseable, inspect.StatementNotAllowed, inspect.FileAccess,
	inspect.VariableNotAllowed, inspect.FunctionNotAllowed, inspect.TableNotAllowed}

func (w *walker) refuse(r inspect.Refusal) {
	if w.refusal == "" || slices.Index(severity, r) < slices.Index(severity, w.refusal) {
		w.refusal = r
	}
}

func (w *walker) walk(v reflect.Value, depth int) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			w.walk(v.Elem(), depth)
		}
	case reflect.Slice:
		if !holdsNodes(v.Type().Elem()) {
			return
		}
		for i := range v.Len() {
			w.walk(v.Index(i), depth)
		}
	case reflect.Struct:
		if v.CanAddr() {
			if n, ok := v.Addr().Interface().(ast.Node); ok {
				if depth++; depth > maxDepth {
					w.tooDeep = true
				}
				if w.tooDeep || !w.visit(n) {
					return
				}
			}
		}
		for _, i := range fieldsOf(v.Type()) {
			w.walk(v.Field(i), depth)
		}
	}
}

// visit reports whether the children have to be visited too. A node it does not
// know is refused, whatever it is.
func (w *walker) visit(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.SelectStmt:
		w.queries++
		if n.LockInfo != nil && n.LockInfo.LockType != ast.SelectLockNone {
			w.locks = true
		}
	case *ast.SelectIntoOption:
		w.refuse(inspect.FileAccess)
	case *ast.TableName:
		w.table(n)
	case *ast.DeleteTableList:
		// Tables or aliases of the FROM clause; the server accepts no others.
		return false
	case *ast.VariableExpr:
		w.refuse(inspect.VariableNotAllowed)
	case *ast.FuncCallExpr:
		w.call(n)
	case *ast.AggregateFuncExpr:
		w.aggregate(n.F)
	case *ast.WindowFuncExpr:
		w.aggregate(n.Name)
	case *ast.FuncCastExpr:
		w.function(castNames[n.FunctionType], true)
	case *ast.TableOption:
		w.tableOption(n)
	case *ast.AlterTableSpec:
		if !alterations[n.Tp] {
			w.refuse(inspect.StatementNotAllowed)
		}
	case ast.ValueExpr: // also a parameter marker
		return false
	case *ast.SetOprStmt, *ast.SetOprSelectList, *ast.InsertStmt, *ast.UpdateStmt, *ast.DeleteStmt,
		*ast.CreateTableStmt, *ast.AlterTableStmt, *ast.DropTableStmt, *ast.TruncateTableStmt, *ast.CreateIndexStmt, *ast.DropIndexStmt,
		// clauses
		*ast.FieldList, *ast.SelectField, *ast.WildCardField, *ast.TableRefsClause, *ast.Join, *ast.TableSource, *ast.OnCondition,
		*ast.GroupByClause, *ast.HavingClause, *ast.OrderByClause, *ast.ByItem, *ast.Limit, *ast.Assignment,
		*ast.WindowSpec, *ast.PartitionByClause, *ast.FrameClause, *ast.FrameBound, *ast.WithClause, *ast.CommonTableExpression,
		// expressions
		*ast.BetweenExpr, *ast.BinaryOperationExpr, *ast.CaseExpr, *ast.WhenClause, *ast.ColumnNameExpr, *ast.ColumnName,
		*ast.CompareSubqueryExpr, *ast.DefaultExpr, *ast.ExistsSubqueryExpr, *ast.IsNullExpr, *ast.IsTruthExpr, *ast.ParenthesesExpr,
		*ast.PatternInExpr, *ast.PatternLikeOrIlikeExpr, *ast.PatternRegexpExpr, *ast.PositionExpr, *ast.RowExpr, *ast.SubqueryExpr,
		*ast.UnaryOperationExpr, *ast.ValuesExpr, *ast.MatchAgainst, *ast.SetCollationExpr, *ast.MaxValueExpr,
		*ast.TimeUnitExpr, *ast.TrimDirectionExpr, *ast.GetFormatSelectorExpr,
		// definitions
		*ast.ColumnDef, *ast.ColumnOption, *ast.ColumnPosition, *ast.Constraint, *ast.IndexPartSpecification, *ast.IndexOption,
		*ast.IndexLockAndAlgorithm, *ast.ReferenceDef, *ast.OnDeleteOpt, *ast.OnUpdateOpt,
		*ast.PartitionOptions:
	default:
		w.refuse(inspect.Unparseable)
		return false
	}
	return true
}

func (w *walker) table(n *ast.TableName) {
	name := n.Name.O
	if n.Schema.O != "" {
		name = n.Schema.O + "." + n.Name.O
	}
	w.tables[name] = true
	switch {
	case strings.Contains(n.Schema.O+n.Name.O, "."): // `a.b` would look like a.b
		w.refuse(inspect.TableNotAllowed)
	case w.config.AllowTables != nil:
		if !slices.Contains(w.config.AllowTables, name) {
			w.refuse(inspect.TableNotAllowed)
		}
	default:
		// Both ways, because MySQL folds some letters beyond ASCII to i, k and s.
		switch strings.ToLower(strings.ToUpper(n.Schema.O)) {
		case "mysql", "sys", "information_schema", "performance_schema":
			w.refuse(inspect.TableNotAllowed)
		}
	}
}

func (w *walker) tableOption(o *ast.TableOption) {
	switch o.Tp {
	case ast.TableOptionDataDirectory, ast.TableOptionIndexDirectory:
		w.refuse(inspect.FileAccess)
	default:
		if !tableOptions[o.Tp] {
			w.refuse(inspect.StatementNotAllowed)
		}
	}
}
