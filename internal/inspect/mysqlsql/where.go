//go:build !js

package mysqlsql

import (
	"bytes"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/pingcap/tidb/pkg/parser/ast"
	"github.com/pingcap/tidb/pkg/parser/mysql"
	"github.com/pingcap/tidb/pkg/parser/opcode"
	driver "github.com/pingcap/tidb/pkg/parser/test_driver"
)

// boundIn returns the columns of the one table that every row must match by a
// literal. A derived table or a common table expression can give any value the name
// of a column, so neither counts.
func boundIn(where ast.ExprNode, from *ast.TableRefsClause, with *ast.WithClause) []string {
	if where == nil || with != nil || from == nil || from.TableRefs == nil || from.TableRefs.Right != nil {
		return nil
	}
	source, ok := from.TableRefs.Left.(*ast.TableSource)
	if !ok {
		return nil
	}
	if _, ok := source.Source.(*ast.TableName); !ok {
		return nil
	}
	return bound(where)
}

// bound is sorted and free of duplicates.
func bound(e ast.ExprNode) []string {
	switch e := unwrap(e).(type) {
	case *ast.BinaryOperationExpr:
		switch e.Op {
		case opcode.LogicAnd:
			both := append(bound(e.L), bound(e.R)...)
			slices.Sort(both)
			return slices.Compact(both)
		case opcode.LogicOr:
			right := bound(e.R)
			return slices.DeleteFunc(bound(e.L), func(c string) bool { return !slices.Contains(right, c) })
		case opcode.EQ:
			column, literal := e.L, e.R
			if name(column) == "" {
				column, literal = e.R, e.L
			}
			if c := name(column); c != "" && kindOf(literal) != noLiteral {
				return []string{c}
			}
		}
	case *ast.PatternInExpr:
		c := name(e.Expr)
		if c == "" || e.Not || e.Sel != nil || len(e.List) == 0 {
			return nil
		}
		// IN is not the same as several =. MySQL picks one type for the whole list:
		// -1 IN (18446744073709551615, 5.0) is true.
		kind := kindOf(e.List[0])
		if kind != text && kind != integer || slices.ContainsFunc(e.List, func(l ast.ExprNode) bool { return kindOf(l) != kind }) {
			return nil
		}
		return []string{c}
	}
	return nil
}

func unwrap(e ast.ExprNode) ast.ExprNode {
	for {
		p, ok := e.(*ast.ParenthesesExpr)
		if !ok {
			return e
		}
		e = p.Expr
	}
}

// name is that of a column, or empty. MySQL ignores the case of column names; other
// letters than A to Z stay, since their folding depends on the server.
func name(e ast.ExprNode) string {
	c, ok := unwrap(e).(*ast.ColumnNameExpr)
	if !ok {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, c.Name.Name.O)
}

func sameColumn(a, b ast.ExprNode) bool {
	if name(a) == "" || name(a) != name(b) {
		return false
	}
	tableA, tableB := unwrap(a).(*ast.ColumnNameExpr).Name.Table.L, unwrap(b).(*ast.ColumnNameExpr).Name.Table.L
	return tableA == tableB || tableA == "" || tableB == ""
}

type literalKind int

const (
	noLiteral literalKind = iota // also everything equal to zero
	text
	integer // that fits into int64
	other
)

// A decimal with more digits than MySQL holds becomes 0. The limit keeps far away from
// that, since nobody looks up a row by such a number.
const smallest = 1e-30

func kindOf(e ast.ExprNode) literalKind {
	e = unwrap(e)
	number := false
	if u, ok := e.(*ast.UnaryOperationExpr); ok && (u.Op == opcode.Minus || u.Op == opcode.Plus) {
		e, number = u.V, true // -'x' is 0
	}
	v, ok := e.(*driver.ValueExpr)
	if !ok || v.Type.GetFlag()&(mysql.IsBooleanFlag|mysql.UnderScoreCharsetFlag) != 0 {
		return noLiteral
	}
	kind, size := noLiteral, 0.0
	switch v.Kind() {
	case driver.KindInt64:
		kind, size = integer, math.Abs(float64(v.GetInt64()))
	case driver.KindUint64:
		kind, size = other, float64(v.GetUint64())
	case driver.KindMysqlDecimal:
		kind = other
		size, _ = strconv.ParseFloat(v.GetMysqlDecimal().String(), 64)
	case driver.KindFloat64:
		kind, size = other, v.GetFloat64()
	case driver.KindString:
		if !number {
			return text
		}
	case driver.KindBinaryLiteral:
		if !number && len(bytes.Trim(v.GetBytes(), "\x00")) > 0 {
			return other
		}
	}
	if size < smallest {
		return noLiteral
	}
	return kind
}

type constancy int

const (
	varies constancy = iota
	fixed            // the same for every row
	never            // fixed and obviously false, so that OR ignores it
)

// constant recognizes obvious cases only. Rules that need certainty use
// Report.BoundColumns.
func constant(e ast.ExprNode) constancy {
	switch e := unwrap(e).(type) {
	case *driver.ValueExpr:
		if e.Kind() == driver.KindNull || e.Kind() == driver.KindInt64 && e.GetInt64() == 0 {
			return never
		}
		return fixed
	case *ast.UnaryOperationExpr:
		if constant(e.V) != varies {
			return fixed
		}
	case *ast.IsNullExpr:
		if constant(e.Expr) != varies {
			return fixed
		}
	case *ast.IsTruthExpr:
		if constant(e.Expr) != varies {
			return fixed
		}
	case *ast.PatternLikeOrIlikeExpr:
		if p, ok := unwrap(e.Pattern).(*driver.ValueExpr); ok && !e.Not && p.Kind() == driver.KindString &&
			p.GetString() != "" && strings.Trim(p.GetString(), "%") == "" {
			return fixed
		}
		if constant(e.Expr) != varies && constant(e.Pattern) != varies {
			return fixed
		}
	case *ast.BetweenExpr:
		if constant(e.Expr) != varies && constant(e.Left) != varies && constant(e.Right) != varies {
			return fixed
		}
	case *ast.PatternInExpr:
		if e.Sel == nil && constant(e.Expr) != varies &&
			!slices.ContainsFunc(e.List, func(l ast.ExprNode) bool { return constant(l) == varies }) {
			return fixed
		}
	case *ast.BinaryOperationExpr:
		l, r := constant(e.L), constant(e.R)
		switch e.Op {
		case opcode.LogicAnd:
			switch {
			case l == never || r == never:
				return never
			case l == fixed && r == fixed:
				return fixed
			}
			return varies
		case opcode.LogicOr:
			switch {
			case l == fixed || r == fixed:
				return fixed
			case l == never && r == never:
				return never
			}
			return varies
		case opcode.EQ, opcode.NullEQ, opcode.GE, opcode.LE:
			if sameColumn(e.L, e.R) {
				return fixed
			}
		}
		if l == varies || r == varies {
			return varies
		}
		a, okA := unwrap(e.L).(*driver.ValueExpr)
		b, okB := unwrap(e.R).(*driver.ValueExpr)
		if okA && okB && e.Op == opcode.EQ && a.Kind() == driver.KindInt64 && b.Kind() == driver.KindInt64 &&
			a.GetInt64() != b.GetInt64() {
			return never
		}
		return fixed
	}
	return varies
}
