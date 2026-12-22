package policy

import (
	"strings"
	"unicode"
)

const maxSQLBytes = 16 << 10 // 16 KiB hard cap for fail-closed SQL lexing.

type sqlTokenKind int

const (
	sqlTokIdent sqlTokenKind = iota + 1
	sqlTokString
	sqlTokQuotedIdent
	sqlTokLParen
	sqlTokRParen
	sqlTokSemicolon
	sqlTokOther
)

type sqlToken struct {
	kind  sqlTokenKind
	upper string
	depth int
}

type sqlAnalysis struct {
	op        string
	hasWhere  bool
	multiStmt bool
}

var recognizedSQLOps = map[string]bool{
	"SELECT":   true,
	"INSERT":   true,
	"UPDATE":   true,
	"DELETE":   true,
	"REPLACE":  true,
	"MERGE":    true,
	"CREATE":   true,
	"ALTER":    true,
	"DROP":     true,
	"TRUNCATE": true,
	"GRANT":    true,
	"REVOKE":   true,
	"EXPLAIN":  true,
	"SHOW":     true,
	"DESCRIBE": true,
	"DESC":     true,
	"SET":      true,
	"CALL":     true,
	"EXECUTE":  true,
	"DO":       true,
	"LOCK":     true,
	"UNLOCK":   true,
	"BEGIN":    true,
	"COMMIT":   true,
	"ROLLBACK": true,
}

// SQLOp returns the conservatively classified top-level SQL verb (uppercase) or
// "UNKNOWN" on any malformed, oversized, multi-statement, CTE, or side-effect
// SELECT variant (FOR UPDATE, LOCK IN SHARE MODE, INTO OUTFILE/DUMPFILE).
func SQLOp(sql string) string {
	return analyzeSQL(sql).op
}

// SQLHasWhere reports whether a single well-formed SQL statement contains a
// top-level (paren depth == 0) WHERE clause followed by a predicate token.
func SQLHasWhere(sql string) bool {
	return analyzeSQL(sql).hasWhere
}

// SQLMultiStmt reports whether the input contains multiple top-level SQL
// statements separated by semicolons outside strings and comments.
func SQLMultiStmt(sql string) bool {
	return analyzeSQL(sql).multiStmt
}

func analyzeSQL(src string) sqlAnalysis {
	if len(src) == 0 || len(src) > maxSQLBytes {
		return sqlAnalysis{op: "UNKNOWN"}
	}
	tokens, lexErr, multiStmt := lexSQL(src)
	if lexErr || len(tokens) == 0 {
		return sqlAnalysis{op: "UNKNOWN", multiStmt: multiStmt}
	}
	if multiStmt {
		return sqlAnalysis{op: "UNKNOWN", hasWhere: false, multiStmt: true}
	}

	// Trim optional single trailing semicolon.
	if tokens[len(tokens)-1].kind == sqlTokSemicolon {
		tokens = tokens[:len(tokens)-1]
	}
	if len(tokens) == 0 {
		return sqlAnalysis{op: "UNKNOWN"}
	}

	first := tokens[0]
	if first.kind != sqlTokIdent || first.depth != 0 {
		return sqlAnalysis{op: "UNKNOWN"}
	}
	// Conservatively reject CTEs (WITH ...) to prevent writable CTE bypasses
	// such as PostgreSQL `WITH d AS (DELETE ...) SELECT ...`.
	if first.upper == "WITH" {
		return sqlAnalysis{op: "UNKNOWN"}
	}
	if !recognizedSQLOps[first.upper] {
		return sqlAnalysis{op: "UNKNOWN"}
	}

	op := first.upper
	if op == "SELECT" && hasSideEffectSelectClause(tokens) {
		return sqlAnalysis{op: "UNKNOWN"}
	}

	hasWhere := false
	for i, tok := range tokens {
		if tok.kind == sqlTokIdent && tok.depth == 0 && tok.upper == "WHERE" {
			if i+1 < len(tokens) && tokens[i+1].kind != sqlTokSemicolon {
				hasWhere = true
				break
			}
		}
	}

	return sqlAnalysis{
		op:        op,
		hasWhere:  hasWhere,
		multiStmt: false,
	}
}

// hasSideEffectSelectClause catches SELECT variants that mutate state, acquire
// write/share locks, or write files on disk.
func hasSideEffectSelectClause(tokens []sqlToken) bool {
	for i := 0; i < len(tokens); i++ {
		if tokens[i].kind != sqlTokIdent {
			continue
		}
		switch tokens[i].upper {
		case "FOR":
			if i+1 < len(tokens) && tokens[i+1].kind == sqlTokIdent {
				next := tokens[i+1].upper
				if next == "UPDATE" || next == "SHARE" {
					return true
				}
				// PostgreSQL FOR NO KEY UPDATE / FOR KEY SHARE.
				if next == "NO" && i+3 < len(tokens) &&
					tokens[i+2].kind == sqlTokIdent && tokens[i+2].upper == "KEY" &&
					tokens[i+3].kind == sqlTokIdent && tokens[i+3].upper == "UPDATE" {
					return true
				}
				if next == "KEY" && i+2 < len(tokens) &&
					tokens[i+2].kind == sqlTokIdent && tokens[i+2].upper == "SHARE" {
					return true
				}
			}
		case "LOCK":
			if i+3 < len(tokens) &&
				tokens[i+1].kind == sqlTokIdent && tokens[i+1].upper == "IN" &&
				tokens[i+2].kind == sqlTokIdent && tokens[i+2].upper == "SHARE" &&
				tokens[i+3].kind == sqlTokIdent && tokens[i+3].upper == "MODE" {
				return true
			}
		case "INTO":
			if i+1 < len(tokens) && tokens[i+1].kind == sqlTokIdent {
				next := tokens[i+1].upper
				if next == "OUTFILE" || next == "DUMPFILE" {
					return true
				}
			}
		}
	}
	return false
}

func lexSQL(src string) ([]sqlToken, bool, bool) {
	var tokens []sqlToken
	n := len(src)
	i := 0
	depth := 0
	sawStmtToken := false
	sawTopSemicolon := false
	multiStmt := false

	for i < n {
		c := src[i]

		// Whitespace
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v' {
			i++
			continue
		}

		// Line comment: -- ...
		if c == '-' && i+1 < n && src[i+1] == '-' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}

		// MySQL line comment: # ...
		if c == '#' {
			i++
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}

		// Block comment: /* ... */
		if c == '/' && i+1 < n && src[i+1] == '*' {
			// Reject MySQL executable conditional comments /*! ... */ fail-closed.
			if i+2 < n && src[i+2] == '!' {
				return tokens, true, multiStmt
			}
			i += 2
			closed := false
			for i+1 < n {
				if src[i] == '*' && src[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				i++
			}
			if !closed {
				return tokens, true, multiStmt
			}
			continue
		}

		// PostgreSQL dollar-quoted strings ($tag$...$tag$ or $$...$$): fail closed.
		if c == '$' && i+1 < n && (src[i+1] == '$' || isIdentStart(src[i+1])) {
			return tokens, true, multiStmt
		}

		// Single-quoted string literal
		if c == '\'' {
			if sawTopSemicolon {
				multiStmt = true
			}
			i++
			closed := false
			for i < n {
				if src[i] == '\\' {
					// Backslash escapes differ between MySQL and PostgreSQL
					// (e.g. `\'` escapes in MySQL but terminates in PG), so fail
					// closed on `\'` to prevent cross-dialect smuggling.
					if i+1 >= n || src[i+1] == '\'' {
						return tokens, true, multiStmt
					}
					i += 2
					continue
				}
				if src[i] == '\'' {
					if i+1 < n && src[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return tokens, true, multiStmt
			}
			sawStmtToken = true
			tokens = append(tokens, sqlToken{kind: sqlTokString, depth: depth})
			continue
		}

		// Double-quoted identifier / string literal
		if c == '"' {
			if sawTopSemicolon {
				multiStmt = true
			}
			i++
			closed := false
			for i < n {
				if src[i] == '\\' {
					if i+1 >= n {
						return tokens, true, multiStmt
					}
					i += 2
					continue
				}
				if src[i] == '"' {
					if i+1 < n && src[i+1] == '"' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return tokens, true, multiStmt
			}
			sawStmtToken = true
			tokens = append(tokens, sqlToken{kind: sqlTokQuotedIdent, depth: depth})
			continue
		}

		// Backtick-quoted MySQL identifier
		if c == '`' {
			if sawTopSemicolon {
				multiStmt = true
			}
			i++
			closed := false
			for i < n {
				if src[i] == '`' {
					if i+1 < n && src[i+1] == '`' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return tokens, true, multiStmt
			}
			sawStmtToken = true
			tokens = append(tokens, sqlToken{kind: sqlTokQuotedIdent, depth: depth})
			continue
		}

		// Parentheses
		if c == '(' {
			if sawTopSemicolon {
				multiStmt = true
			}
			sawStmtToken = true
			tokens = append(tokens, sqlToken{kind: sqlTokLParen, depth: depth})
			depth++
			i++
			continue
		}
		if c == ')' {
			if sawTopSemicolon {
				multiStmt = true
			}
			depth--
			if depth < 0 {
				return tokens, true, multiStmt
			}
			sawStmtToken = true
			tokens = append(tokens, sqlToken{kind: sqlTokRParen, depth: depth})
			i++
			continue
		}

		// Semicolon
		if c == ';' {
			if depth == 0 {
				if sawTopSemicolon || !sawStmtToken {
					// Leading semicolon or repeated semicolons after a statement.
					if sawTopSemicolon {
						multiStmt = true
					}
				}
				if sawStmtToken {
					sawTopSemicolon = true
				}
			}
			tokens = append(tokens, sqlToken{kind: sqlTokSemicolon, depth: depth})
			i++
			continue
		}

		// Unquoted identifier / keyword
		if isIdentStart(c) {
			if sawTopSemicolon {
				multiStmt = true
			}
			start := i
			i++
			for i < n && isIdentPart(src[i]) {
				i++
			}
			sawStmtToken = true
			tokens = append(tokens, sqlToken{
				kind:  sqlTokIdent,
				upper: strings.ToUpper(src[start:i]),
				depth: depth,
			})
			continue
		}

		// Any other byte (numbers, operators, punctuation)
		if sawTopSemicolon {
			multiStmt = true
		}
		sawStmtToken = true
		tokens = append(tokens, sqlToken{kind: sqlTokOther, depth: depth})
		i++
	}

	if depth != 0 {
		return tokens, true, multiStmt
	}
	return tokens, false, multiStmt
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || (b >= 0x80 && unicode.IsLetter(rune(b)))
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}
