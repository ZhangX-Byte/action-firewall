package policy

import (
	"slices"
	"strings"
	"testing"
)

func TestSQLLexerAdversarialCases(t *testing.T) {
	tests := []struct {
		name      string
		sql       string
		wantOp    string
		wantWhere bool
		wantMulti bool
	}{
		{
			name:      "simple readonly select",
			sql:       "SELECT id, email FROM users WHERE id = 42;",
			wantOp:    "SELECT",
			wantWhere: true,
			wantMulti: false,
		},
		{
			name:      "update with top-level where",
			sql:       "UPDATE orders SET status = 'paid' WHERE id = 101",
			wantOp:    "UPDATE",
			wantWhere: true,
			wantMulti: false,
		},
		{
			name:      "delete without where",
			sql:       "DELETE FROM sessions",
			wantOp:    "DELETE",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "comment obfuscated drop",
			sql:       "/* harmless select */ -- another comment\n# mysql comment\nDROP TABLE users",
			wantOp:    "DROP",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "where inside string literal does not count as top-level where",
			sql:       "UPDATE notes SET body = 'WHERE id = 1; DROP TABLE x'",
			wantOp:    "UPDATE",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "where inside comment does not count as top-level where",
			sql:       "DELETE FROM logs -- WHERE id = 1\n/* WHERE id = 2 */",
			wantOp:    "DELETE",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "where inside subquery does not count as top-level where",
			sql:       "UPDATE orders SET status = (SELECT s FROM states WHERE id = 1)",
			wantOp:    "UPDATE",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "subquery where plus real top-level where",
			sql:       "UPDATE orders SET status = (SELECT s FROM states WHERE id = 1) WHERE order_id = 99",
			wantOp:    "UPDATE",
			wantWhere: true,
			wantMulti: false,
		},
		{
			name:      "trailing empty where without predicate is false",
			sql:       "DELETE FROM orders WHERE",
			wantOp:    "DELETE",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "semicolon inside single-quoted string is single stmt",
			sql:       "INSERT INTO logs(msg) VALUES ('a;b;c')",
			wantOp:    "INSERT",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "escaped quotes with semicolon inside string",
			sql:       "UPDATE notes SET body = 'it''s; fine' WHERE id = 7;",
			wantOp:    "UPDATE",
			wantWhere: true,
			wantMulti: false,
		},
		{
			name:      "real multi-statement injection",
			sql:       "SELECT 1; DROP TABLE users",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: true,
		},
		{
			name:      "multi-statement with comment between statements",
			sql:       "UPDATE t SET a = 1 WHERE id = 1; /* split */ DELETE FROM t",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: true,
		},
		{
			name:      "select for update classified UNKNOWN",
			sql:       "SELECT * FROM accounts WHERE id = 1 FOR UPDATE",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "select for share classified UNKNOWN",
			sql:       "SELECT * FROM accounts WHERE id = 1 FOR SHARE",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "select lock in share mode classified UNKNOWN",
			sql:       "SELECT * FROM accounts WHERE id = 1 LOCK IN SHARE MODE",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "select into outfile classified UNKNOWN",
			sql:       "SELECT * FROM users INTO OUTFILE '/tmp/dump.csv'",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "select into dumpfile classified UNKNOWN",
			sql:       "SELECT 0x41 INTO DUMPFILE '/tmp/x.bin'",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "writable CTE WITH statement classified UNKNOWN",
			sql:       "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "unclosed single-quoted string classified UNKNOWN",
			sql:       "SELECT * FROM users WHERE name = 'alice",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "unclosed double-quoted identifier classified UNKNOWN",
			sql:       `SELECT "id FROM users`,
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "unclosed backtick identifier classified UNKNOWN",
			sql:       "SELECT `id FROM users",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "unclosed block comment classified UNKNOWN",
			sql:       "SELECT 1 /* never closed",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "mysql executable conditional comment classified UNKNOWN",
			sql:       "SELECT 1 /*!50000 ; DROP TABLE users */",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "postgres dollar-quoted block classified UNKNOWN",
			sql:       "SELECT $$ ; DROP TABLE users $$",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "unbalanced parentheses classified UNKNOWN",
			sql:       "SELECT (1 + 2 FROM dual",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "oversized SQL >16KiB classified UNKNOWN",
			sql:       "SELECT '" + strings.Repeat("a", maxSQLBytes) + "'",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "backslash quote smuggling classified UNKNOWN",
			sql:       `SELECT '\'; DROP TABLE users; --'`,
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "comment split select for update classified UNKNOWN",
			sql:       "SELECT * FROM accounts FOR /* bypass */ UPDATE",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
		{
			name:      "empty or whitespace SQL classified UNKNOWN",
			sql:       "   -- only comment\n",
			wantOp:    "UNKNOWN",
			wantWhere: false,
			wantMulti: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SQLOp(tc.sql); got != tc.wantOp {
				t.Errorf("SQLOp() = %q, want %q", got, tc.wantOp)
			}
			if got := SQLHasWhere(tc.sql); got != tc.wantWhere {
				t.Errorf("SQLHasWhere() = %v, want %v", got, tc.wantWhere)
			}
			if got := SQLMultiStmt(tc.sql); got != tc.wantMulti {
				t.Errorf("SQLMultiStmt() = %v, want %v", got, tc.wantMulti)
			}
		})
	}
}

// Every statement below runs on MySQL (or MariaDB) with a side effect that a
// naive lexer hides behind a comment, a string or a glued token.
func TestSQLOpDeniesMySQLSideEffectBypasses(t *testing.T) {
	tests := []struct{ name, sql string }{
		{"double minus without whitespace is arithmetic", "SELECT 1--1 INTO OUTFILE '/tmp/x'"},
		{"double minus before a non-ASCII space", "SELECT 1 --\u00a0INTO OUTFILE '/tmp/x'"},
		{"plain double minus arithmetic", "SELECT 5--1"},
		{"into user variable", "SELECT 1 INTO @x"},
		{"into quoted user variable", "SELECT 1 INTO @`x`"},
		{"into table", "SELECT * INTO backup FROM users"},
		{"into quoted table", "SELECT * INTO `backup` FROM users"},
		{"into in a subquery", "SELECT (SELECT 1 INTO @x)"},
		{"into before from", "SELECT id INTO OUTFILE '/tmp/x' FROM users"},
		{"into split by comments", "SELECT 1 INTO/**/OUTFILE '/tmp/x'"},
		{"into on a union table arm", "SELECT 1 UNION TABLE t INTO OUTFILE '/tmp/x'"},
		{"into on a union parenthesized arm", "SELECT 1 UNION (SELECT 2) INTO OUTFILE '/tmp/x'"},
		{"exponent glued to into", "SELECT 1e1INTO OUTFILE '/tmp/x'"},
		{"signed exponent glued to into", "SELECT 1e-1INTO OUTFILE '/tmp/x'"},
		{"decimal exponent glued to into", "SELECT 1.5E1INTO OUTFILE '/tmp/x'"},
		{"leading dot exponent glued to into", "SELECT .1e1INTO OUTFILE '/tmp/x'"},
		{"decimal glued to into", "SELECT 1.5INTO OUTFILE '/tmp/x'"},
		{"integer glued to into", "SELECT 1INTO OUTFILE '/tmp/x'"},
		{"hex literal glued to into", "SELECT 0x4gINTO OUTFILE '/tmp/x'"},
		{"exponent glued to for update", "SELECT * FROM t WHERE a = 1e1FOR UPDATE"},
		{"null escape glued to into", `SELECT \NINTO OUTFILE '/tmp/x'`},
		{"user variable assignment", "SELECT @x := 1"},
		{"mariadb executable comment", "SELECT 1 /*M! INTO OUTFILE '/tmp/x' */"},
		{"mariadb executable comment lower case", "SELECT 1 /*m!100100 INTO OUTFILE '/tmp/x' */"},
		{"tidb executable comment", "SELECT 1 /*T! INTO OUTFILE '/tmp/x' */"},
		{"optimizer hint", "SELECT /*+ SET_VAR(sql_mode='ANSI_QUOTES') */ 1"},
		{"backslash before closing double quote", `SELECT "a\"; DROP TABLE users; -- "`},
		{"backslash before inner double quote", `SELECT "a\"b"`},
		{"NUL ends a line comment", "SELECT 1 -- c\x00 INTO OUTFILE '/tmp/x'"},
		{"NUL ends a hash comment", "SELECT 1 # c\x00 INTO OUTFILE '/tmp/x'"},
		{"control character between tokens", "SELECT 1 \x01 FROM t"},
		{"delete character between tokens", "SELECT 1 \x7f FROM t"},
		{"invalid UTF-8", "SELECT 1 \xff FROM t"},
		{"semicolon inside parentheses", "SELECT (1; DROP TABLE users)"},
		{"explain analyze", "EXPLAIN ANALYZE SELECT * FROM t"},
		{"explain analyze with format", "EXPLAIN ANALYZE FORMAT=TREE DELETE FROM t"},
		{"explain format analyze", "EXPLAIN FORMAT=TREE ANALYZE SELECT 1"},
		{"describe analyze", "DESCRIBE ANALYZE SELECT 1"},
		{"desc analyze", "desc /* x */ analyze SELECT 1"},
		{"explain evaluates user variable assignment", "EXPLAIN SELECT 1 WHERE @x := 1"},
		{"explain into user variable", "EXPLAIN FORMAT=JSON INTO @plan SELECT 1"},
		{"handler", "HANDLER t OPEN"},
		{"table statement", "TABLE t INTO OUTFILE '/tmp/x'"},
		{"values statement", "VALUES ROW(1) INTO OUTFILE '/tmp/x'"},
		{"leading parenthesis", "(SELECT 1) INTO OUTFILE '/tmp/x'"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SQLOp(tc.sql); got != "UNKNOWN" {
				t.Errorf("SQLOp(%q) = %q, want UNKNOWN", tc.sql, got)
			}
		})
	}
}

func TestSQLOpKeepsOrdinaryStatements(t *testing.T) {
	tests := []struct{ sql, want string }{
		{"SELECT 1 -- INTO OUTFILE '/tmp/x'", "SELECT"},
		{"SELECT 1 --", "SELECT"},
		{"SELECT 1 --\n", "SELECT"},
		{"SELECT 1 --\tnote\n + 2", "SELECT"},
		{"SELECT 1 # INTO OUTFILE '/tmp/x'", "SELECT"},
		{"SELECT 1 /* INTO OUTFILE '/tmp/x' */", "SELECT"},
		{"SELECT 'INTO OUTFILE' AS note, \"INTO @x\", `into` FROM t", "SELECT"},
		{`SELECT "a\\", "say ""hi""", 'C:\\'`, "SELECT"},
		{"SELECT 5 - -1, 1.5, .5, 1., 1e3, 1.5E-3, 0x41, 0b01 FROM t", "SELECT"},
		{"SELECT * FROM 2024_orders WHERE into_date > 1 AND shop.2024_total >= 1e3", "SELECT"},
		{"SELECT @x, @@version, `id` FROM t WHERE name = :name AND id = ?", "SELECT"},
		{"SELECT \u59d3\u540d AS \u540d\u5b57 FROM \u7528\u6237 WHERE \u59d3\u540d = '\u5f20\u4e09'", "SELECT"},
		{"INSERT INTO audit_log (id) VALUES (1)", "INSERT"},
		{"EXPLAIN SELECT * FROM t", "EXPLAIN"},
		{"EXPLAIN INSERT INTO t VALUES (1)", "EXPLAIN"},
		{"EXPLAIN FORMAT=JSON FOR CONNECTION 5", "EXPLAIN"},
		{"DESCRIBE `analyze`", "DESCRIBE"},
	}
	for _, tc := range tests {
		if got := SQLOp(tc.sql); got != tc.want {
			t.Errorf("SQLOp(%q) = %q, want %q", tc.sql, got, tc.want)
		}
	}
}

// MySQL reads WHERE as a plain name when it is glued to '.', '@', '$' or a
// non-ASCII letter, so these statements touch every row.
func TestSQLHasWhereIgnoresNamesSpelledWhere(t *testing.T) {
	for _, sql := range []string{
		"DELETE FROM users ORDER BY @where DESC",
		"UPDATE users AS \u00e9where SET admin = 1",
		"UPDATE users AS where$1 SET admin = 1",
		"UPDATE users SET admin = a$1where + 1",
		"UPDATE users SET admin = users.where + 1",
		"UPDATE users SET admin = where.admin + 1",
	} {
		if SQLHasWhere(sql) {
			t.Errorf("SQLHasWhere(%q) = true, want false", sql)
		}
	}
	for _, sql := range []string{
		"DELETE FROM users WHERE(id = 1)",
		"DELETE FROM `users`WHERE id = 1",
		"UPDATE users SET name = '\u5f20\u4e09'WHERE id = 1",
	} {
		if !SQLHasWhere(sql) {
			t.Errorf("SQLHasWhere(%q) = false, want true", sql)
		}
	}
}

func TestReadSQL(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		want string // statement, or what is wrong
	}{
		{"SELECT 1", "SELECT"},
		{"((select 1))", "SELECT"},
		{"TABLE t", "TABLE"},
		{"SELECT * FROM t FOR UPDATE", "SELECT"},
		{"WITH a (n) AS (DELETE FROM t), b AS (SELECT 1) UPDATE t SET n = 1", "UPDATE"},
		{"WITH a AS (SELECT 1)", ""},
		{"CREATE TEMPORARY TABLE t (id INT)", "CREATE_TABLE"},
		{"create unique index i on t (id)", "CREATE_INDEX"},
		{"DROP /* x */ VIEW v", "DROP_VIEW"},
		{"DROP `table`", "DROP_"},
		{"DROP", "DROP"},
		{"TRUNCATE t", "TRUNCATE_TABLE"},
		{"GRANT ALL ON t TO x", "GRANT"},
		{"`select` 1", ""},
		{"@select", ""},
		{"SELECT 1; SELECT 2", "multiple"},
		{"SELECT 1 /*! x */", "unreadable"},
		{"SELECT 1\x00", "unreadable"},
		{"", "unreadable"},
		{"-- x", "unreadable"},
		{"SELECT '" + strings.Repeat("a", maxSQLBytes) + "'", "unreadable"},
	} {
		text := ReadSQL(tc.sql)
		got := text.Statement
		switch {
		case text.Multiple:
			got = "multiple"
		case !text.Readable:
			got = "unreadable"
		}
		if got != tc.want {
			t.Errorf("ReadSQL(%q) = %+v, want %s", tc.sql, text, tc.want)
		}
	}
	text := ReadSQL("SELECT Now(), count /* x */ (1), `a``B`(1), shop.abs(1), ((2)), 'x'(3) FROM t WHERE id IN (4)")
	want := []SQLCall{{Name: "now"}, {Name: "count", Spaced: true}, {Name: "a`b", Quoted: true}, {Name: "abs"}, {Name: "in", Spaced: true}}
	if !slices.Equal(text.Calls, want) || text.Depth != 2 {
		t.Errorf("Calls = %+v, Depth = %d, want %+v", text.Calls, text.Depth, want)
	}
}
