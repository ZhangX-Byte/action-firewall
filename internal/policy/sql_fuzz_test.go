package policy

import (
	"regexp"
	"testing"
)

// The oracle below shares no code with the lexer. It blanks out everything
// MySQL does not execute and then looks for INTO OUTFILE in the remaining text.
const (
	oracleComments = "/\\*[A-Za-z]?!\\d*" + // executable comment: only the opener is dropped
		"|/\\*.*?\\*/" +
		"|#[^\\n\\x00]*" +
		"|--(?:$|[\\n\\x00]|[\\x01-\\x20\\x7f][^\\n\\x00]*)"
	oracleBacktick = "|`(?:``|[^`])*`"
)

var oracleHidden = map[string]*regexp.Regexp{
	"default sql_mode": regexp.MustCompile("(?s)" + oracleComments + oracleBacktick +
		`|'(?:\\.|''|[^'\\])*'|"(?:\\.|""|[^"\\])*"`),
	"NO_BACKSLASH_ESCAPES": regexp.MustCompile("(?s)" + oracleComments + oracleBacktick +
		`|'(?:''|[^'])*'|"(?:""|[^"])*"`),
}

// INTO starts a new token after any character that cannot be part of a name, or
// right after a numeric literal (1e1INTO).
var oracleIntoOutfile = regexp.MustCompile(`(?i)(?:^|[^0-9a-z_$\x{80}-\x{10ffff}]` +
	`|(?:^|[^0-9a-z_$.\x{80}-\x{10ffff}])(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?)into\s+outfile`)

func exposedIntoOutfile(sql string) (mode string, exposed bool) {
	for mode, hidden := range oracleHidden {
		if oracleIntoOutfile.MatchString(hidden.ReplaceAllString(sql, " ")) {
			return mode, true
		}
	}
	return "", false
}

func TestIntoOutfileOracle(t *testing.T) {
	tests := []struct {
		sql  string
		want bool
	}{
		{"SELECT 1 INTO OUTFILE '/tmp/x'", true},
		{"SELECT 1--1 INTO OUTFILE '/tmp/x'", true},
		{"SELECT 1 --\nINTO/**/OUTFILE '/tmp/x'", true},
		{"SELECT 1e1INTO OUTFILE '/tmp/x'", true},
		{"SELECT 1 /*!80000 INTO OUTFILE '/tmp/x' */", true},
		{"SELECT 'INTO OUTFILE', \"INTO OUTFILE\", `INTO OUTFILE`", false},
		{"SELECT 1 -- INTO OUTFILE '/tmp/x'", false},
		{"SELECT 1 # INTO OUTFILE '/tmp/x'", false},
		{"SELECT 1 /* INTO OUTFILE '/tmp/x' */", false},
	}
	for _, tc := range tests {
		if _, got := exposedIntoOutfile(tc.sql); got != tc.want {
			t.Errorf("exposedIntoOutfile(%q) = %v, want %v", tc.sql, got, tc.want)
		}
	}
}

func FuzzSQLOp(f *testing.F) {
	for _, seed := range []string{
		"",
		"SELECT id, email FROM users WHERE id = 42;",
		"SELECT 1 INTO OUTFILE '/tmp/x'",
		"SELECT 1--1 INTO OUTFILE '/tmp/x'",
		"SELECT 1 -- note\n INTO OUTFILE '/tmp/x'",
		"SELECT 1 # note\n INTO OUTFILE '/tmp/x'",
		"SELECT 1 -- c\x00 INTO OUTFILE '/tmp/x'",
		"SELECT 1 /* a */ INTO /* b */ OUTFILE '/tmp/x'",
		"SELECT 1 /*!80000 INTO OUTFILE '/tmp/x' */",
		"SELECT 1 /*M! INTO OUTFILE '/tmp/x' */",
		"SELECT /*+ QB_NAME(`*/ '`) */ 1 INTO OUTFILE '/tmp/x' -- '",
		"SELECT 1.5e+1INTO OUTFILE '/tmp/x'",
		`SELECT 'a\\' INTO OUTFILE '/tmp/x'`,
		`SELECT "a\"" INTO OUTFILE '/tmp/x'`,
		"SELECT `a``b` INTO OUTFILE '/tmp/x'",
		"SELECT 'INTO OUTFILE' FROM (SELECT 1) t; -- done",
		"SELECT \u59d3\u540d FROM \u7528\u6237 WHERE a$1 = 0x41",
		"UPDATE t SET a = 1 WHERE id IN (1, 2)",
		"EXPLAIN ANALYZE SELECT 1",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, sql string) {
		op := SQLOp(sql)
		if op != "UNKNOWN" && !recognizedSQLOps[op] {
			t.Fatalf("SQLOp(%q) = %q, not a known verb", sql, op)
		}
		if op != "UNKNOWN" && SQLMultiStmt(sql) {
			t.Fatalf("SQLOp(%q) = %q for several statements", sql, op)
		}
		if op == "UNKNOWN" && SQLHasWhere(sql) {
			t.Fatalf("SQLHasWhere(%q) = true for an unclassified statement", sql)
		}
		if op == "SELECT" {
			if mode, exposed := exposedIntoOutfile(sql); exposed {
				t.Fatalf("SQLOp(%q) = SELECT, but %s runs INTO OUTFILE", sql, mode)
			}
		}
	})
}
