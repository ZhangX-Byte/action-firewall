package policy

import (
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
