package policy

import (
	"strings"
	"unicode"
	"unicode/utf8"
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
	upper string // identifier in upper case, or the single byte of sqlTokOther
	depth int
	name  bool // MySQL reads this identifier as a name even if it spells a keyword
	start int  // of a word, a quoted name and an opening parenthesis
	end   int
}

func (t sqlToken) isWord(word string) bool { return t.kind == sqlTokIdent && t.upper == word }

func (t sqlToken) isByte(b string) bool { return t.kind == sqlTokOther && t.upper == b }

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
// SELECT variant (FOR UPDATE, LOCK IN SHARE MODE, INTO, @var := ...) and on
// EXPLAIN ANALYZE, which runs the statement it explains.
//
// The governed database is MySQL, reached over an ASCII-compatible client
// character set such as utf8mb4. Function calls are not inspected: a SELECT may
// still call a function that has side effects.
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

// SQLText is what the lexer alone knows about a text. A parser that builds a tree
// must come to the same result (ADR 0001 section 10).
type SQLText struct {
	Readable bool // false for everything the lexer refuses to interpret
	Multiple bool // more than one statement
	// Statement is the verb, for CREATE, ALTER, DROP and TRUNCATE with its object:
	// SELECT, CREATE_TABLE. It is that of the statement behind WITH or an opening
	// parenthesis. Unlike SQLOp it makes no judgement about the statement.
	Statement string
	Depth     int // deepest nesting of parentheses
	Calls     []SQLCall
}

// SQLCall is a name in front of a parenthesis, which may also be a table with its
// columns.
type SQLCall struct {
	Name   string // in lower case
	Quoted bool   // in backticks
	Spaced bool   // a space or a comment follows the name
}

// ReadSQL reads a text of at most 16 KiB.
func ReadSQL(src string) SQLText {
	if !isSQLText(src) {
		return SQLText{}
	}
	tokens, lexErr, multiple := lexSQL(src)
	text := SQLText{Readable: !lexErr && len(tokens) > 0, Multiple: multiple}
	if !text.Readable || multiple {
		return text
	}
	text.Statement = sqlStatement(tokens)
	for i, tok := range tokens {
		text.Depth = max(text.Depth, tok.depth)
		if tok.kind != sqlTokLParen || i == 0 || tokens[i-1].end == 0 {
			continue
		}
		name := tokens[i-1]
		call := SQLCall{Name: strings.ToLower(src[name.start:name.end]), Spaced: name.end != tok.start}
		switch name.kind {
		case sqlTokQuotedIdent:
			call.Quoted = true
			call.Name = strings.ReplaceAll(call.Name[1:len(call.Name)-1], "``", "`")
		case sqlTokIdent:
		default:
			continue
		}
		text.Calls = append(text.Calls, call)
	}
	return text
}

func sqlStatement(tokens []sqlToken) string {
	for len(tokens) > 0 && tokens[0].kind == sqlTokLParen {
		tokens = tokens[1:]
	}
	if len(tokens) == 0 || tokens[0].kind != sqlTokIdent || tokens[0].name {
		return ""
	}
	first := tokens[0]
	switch first.upper {
	case "WITH":
		for _, tok := range tokens {
			if tok.kind == sqlTokIdent && !tok.name && tok.depth == first.depth {
				switch tok.upper {
				case "SELECT", "INSERT", "REPLACE", "UPDATE", "DELETE", "TABLE", "VALUES":
					return tok.upper
				}
			}
		}
		return ""
	case "TRUNCATE":
		return "TRUNCATE_TABLE"
	case "CREATE", "ALTER", "DROP":
		for _, tok := range tokens[1:] {
			switch tok.upper {
			case "TEMPORARY", "UNIQUE", "FULLTEXT", "SPATIAL":
				continue
			}
			return first.upper + "_" + tok.upper
		}
	}
	return first.upper
}

func isSQLText(src string) bool {
	// MySQL ends a line comment at a NUL byte, so what follows is not a comment.
	return len(src) > 0 && len(src) <= maxSQLBytes && strings.IndexByte(src, 0) < 0 && utf8.ValidString(src)
}

func analyzeSQL(src string) sqlAnalysis {
	if !isSQLText(src) {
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
	switch op {
	case "SELECT":
		if hasSideEffectSelectClause(tokens) {
			return sqlAnalysis{op: "UNKNOWN"}
		}
	case "EXPLAIN", "DESCRIBE", "DESC":
		if hasSideEffectExplainClause(tokens) {
			return sqlAnalysis{op: "UNKNOWN"}
		}
	}

	hasWhere := false
	for i, tok := range tokens {
		if tok.isWord("WHERE") && !tok.name && tok.depth == 0 {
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

// isUserVarAssignment reports whether tokens[i] starts the := operator.
func isUserVarAssignment(tokens []sqlToken, i int) bool {
	return tokens[i].isByte(":") && i+1 < len(tokens) && tokens[i+1].isByte("=")
}

// hasSideEffectExplainClause catches EXPLAIN ANALYZE, which executes its
// statement, EXPLAIN ... INTO @var, and @var := ..., which the optimizer
// evaluates while planning. EXPLAIN INSERT INTO t only plans.
func hasSideEffectExplainClause(tokens []sqlToken) bool {
	for i, tok := range tokens {
		if tok.isWord("ANALYZE") || isUserVarAssignment(tokens, i) {
			return true
		}
		if tok.isWord("INTO") && i+1 < len(tokens) && tokens[i+1].isByte("@") {
			return true
		}
	}
	return false
}

// hasSideEffectSelectClause catches SELECT variants that mutate state, acquire
// write/share locks, or write files on disk.
func hasSideEffectSelectClause(tokens []sqlToken) bool {
	for i := 0; i < len(tokens); i++ {
		if isUserVarAssignment(tokens, i) {
			return true
		}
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
			// OUTFILE, DUMPFILE, @var, a local variable or a table: every target
			// is written.
			return true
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
		if isSQLSpace(c) {
			i++
			continue
		}

		// The server has no use for a control character here, and a backslash is
		// only valid in \N, where `\NINTO` may hide a keyword.
		if isSQLControl(c) || c == '\\' {
			return tokens, true, multiStmt
		}

		// Line comment: -- ...
		if c == '-' && i+1 < n && src[i+1] == '-' {
			// MySQL starts a comment only when whitespace, a control character or
			// the end of input follows; `1--1` is arithmetic and the rest is live.
			if i+2 < n && !isSQLSpace(src[i+2]) && !isSQLControl(src[i+2]) {
				return tokens, true, multiStmt
			}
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
			// Reject comments a server acts on: /*! ... */, MariaDB /*M! ... */,
			// TiDB /*T! ... */ and optimizer hints, where SET_VAR changes settings.
			if isActiveSQLComment(src[i+2:]) {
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
					// ANSI_QUOTES and NO_BACKSLASH_ESCAPES let `\"` end the token.
					if i+1 >= n || src[i+1] == '"' {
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
			start := i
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
			tokens = append(tokens, sqlToken{kind: sqlTokQuotedIdent, depth: depth, start: start, end: i})
			continue
		}

		// Parentheses
		if c == '(' {
			if sawTopSemicolon {
				multiStmt = true
			}
			sawStmtToken = true
			tokens = append(tokens, sqlToken{kind: sqlTokLParen, depth: depth, start: i, end: i + 1})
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
			// The server splits statements at any semicolon, parenthesized or not.
			if depth > 0 {
				return tokens, true, multiStmt
			}
			if sawTopSemicolon {
				// Repeated semicolons after a statement.
				multiStmt = true
			}
			if sawStmtToken {
				sawTopSemicolon = true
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
				name:  gluedToName(src, start, i),
				start: start,
				end:   i,
			})
			continue
		}

		// Numeric literal
		if isSQLDigit(c) {
			if sawTopSemicolon {
				multiStmt = true
			}
			end, ok := scanSQLNumber(src, i)
			if !ok {
				return tokens, true, multiStmt
			}
			sawStmtToken = true
			tokens = append(tokens, sqlToken{kind: sqlTokOther, upper: src[i : i+1], depth: depth})
			i = end
			continue
		}

		// Any other byte (operators, punctuation)
		if sawTopSemicolon {
			multiStmt = true
		}
		sawStmtToken = true
		tokens = append(tokens, sqlToken{kind: sqlTokOther, upper: src[i : i+1], depth: depth})
		i++
	}

	if depth != 0 {
		return tokens, true, multiStmt
	}
	return tokens, false, multiStmt
}

// scanSQLNumber returns the end of the numeric literal that starts at src[i].
// MySQL reads `1e1INTO` as the number 1e1 followed by INTO, so a hex, binary,
// decimal or exponent literal glued to a word is rejected. A plain integer is
// not: the word after it is lexed on its own, which keeps names such as
// 2024_orders usable.
func scanSQLNumber(src string, i int) (end int, ok bool) {
	n := len(src)
	digits := func(j int) int {
		for j < n && isSQLDigit(src[j]) {
			j++
		}
		return j
	}
	glued := func(j int) bool { return j < n && (isIdentPart(src[j]) || src[j] == '$') }

	if src[i] == '0' && i+1 < n && strings.IndexByte("xXbB", src[i+1]) >= 0 {
		j := i + 2
		for j < n && isSQLHexDigit(src[j]) {
			j++
		}
		return j, !glued(j)
	}
	j := digits(i)
	plain := true
	if j < n && src[j] == '.' {
		j, plain = digits(j+1), false
	}
	if j < n && (src[j] == 'e' || src[j] == 'E') {
		k := j + 1
		if k < n && (src[k] == '+' || src[k] == '-') {
			k++
		}
		if k < n && isSQLDigit(src[k]) {
			j, plain = digits(k), false
		}
	}
	return j, plain || !glued(j)
}

// isActiveSQLComment reports whether the comment whose text after "/*" is body
// is executed or interpreted by some MySQL-compatible server.
func isActiveSQLComment(body string) bool {
	if body == "" {
		return false
	}
	if body[0] == '!' || body[0] == '+' {
		return true
	}
	return len(body) > 1 && body[1] == '!' &&
		(body[0] >= 'a' && body[0] <= 'z' || body[0] >= 'A' && body[0] <= 'Z')
}

// gluedToName reports whether the word src[start:end] touches a character that
// makes MySQL read it as (part of) a name: t.where, where.t, @where, 1where,
// where$1, or a non-ASCII letter.
func gluedToName(src string, start, end int) bool {
	if start > 0 {
		if p := src[start-1]; p == '.' || p == '@' || p == '$' || isSQLDigit(p) || p >= 0x80 {
			return true
		}
	}
	return end < len(src) && (src[end] == '.' || src[end] == '$' || src[end] >= 0x80)
}

func isSQLSpace(b byte) bool { return b == ' ' || (b >= '\t' && b <= '\r') }

func isSQLControl(b byte) bool { return (b < 0x20 && !isSQLSpace(b)) || b == 0x7f }

func isSQLDigit(b byte) bool { return b >= '0' && b <= '9' }

func isSQLHexDigit(b byte) bool {
	return isSQLDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || (b >= 0x80 && unicode.IsLetter(rune(b)))
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}
