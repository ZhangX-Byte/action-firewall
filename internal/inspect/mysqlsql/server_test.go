//go:build !js

package mysqlsql

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/inspect"

	"github.com/go-sql-driver/mysql"
	"github.com/pingcap/tidb/pkg/parser/ast"
	"github.com/pingcap/tidb/pkg/parser/format"
	"github.com/pingcap/tidb/pkg/parser/opcode"
	driver "github.com/pingcap/tidb/pkg/parser/test_driver"
)

// serverModes are the settings under which an accepted text must mean the same.
var serverModes = []string{"", "ANSI_QUOTES,NO_BACKSLASH_ESCAPES,PIPES_AS_CONCAT", "IGNORE_SPACE,HIGH_NOT_PRECEDENCE"}

func dsn(t testing.TB) *mysql.Config {
	t.Helper()
	dsn := os.Getenv("ACTION_FIREWALL_MYSQL_DSN")
	if dsn == "" {
		if os.Getenv("REQUIRE_MYSQL_TESTS") == "1" {
			t.Fatal("REQUIRE_MYSQL_TESTS=1 but ACTION_FIREWALL_MYSQL_DSN is not set")
		}
		t.Skip("ACTION_FIREWALL_MYSQL_DSN is not set")
	}
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func open(t testing.TB, cfg *mysql.Config) *sql.DB {
	t.Helper()
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(connector)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// server opens a private database.
func server(t testing.TB) *sql.DB {
	t.Helper()
	cfg := dsn(t)
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	name := "af_test_" + hex.EncodeToString(suffix)
	cfg.DBName = ""
	admin := open(t, cfg.Clone())
	mustExec(t, admin, "CREATE DATABASE "+name+" CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci")
	t.Cleanup(func() { mustExec(t, admin, "DROP DATABASE "+name) })
	cfg.DBName = name
	return open(t, cfg)
}

// readers have one handle for each of serverModes. They only parse, so the database
// of the DSN will do, and a fuzzer that is killed leaves nothing behind.
func readers(t testing.TB) []*sql.DB {
	t.Helper()
	cfg := dsn(t)
	var all []*sql.DB
	for _, mode := range serverModes {
		c := cfg.Clone()
		if c.Params == nil {
			c.Params = map[string]string{}
		}
		c.Params["sql_mode"] = "'" + mode + "'"
		all = append(all, open(t, c))
	}
	return all
}

func mustExec(t testing.TB, db *sql.DB, query string) {
	t.Helper()
	if _, err := db.Exec(query); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// storedFunction reports whether MySQL looked for a stored function.
func storedFunction(err error) bool {
	var e *mysql.MySQLError
	return errors.As(err, &e) && (e.Number == 1305 || e.Number == 1630)
}

// A name that MySQL does not take for its own function calls whatever somebody has
// stored under it, so the lists have to say exactly when that happens.
func TestFunctionsOnTheServer(t *testing.T) {
	db := server(t)
	i := New(everything)
	stored := func(call string) bool {
		_, err := db.Exec("SELECT " + call)
		return storedFunction(err)
	}
	spelled := func(name string) []string { return []string{name + "()", name + " ()", "`" + name + "`()"} }
	for name, f := range scalars {
		for n, call := range spelled(name) {
			want := f == neverWritten || f == unquotedTight && n == 1 || f != anyForm && n == 2
			if got := stored(call); got != want {
				t.Errorf("SELECT %s calls a stored function: %v, the list says %v", call, got, want)
			}
		}
	}
	all := slices.Collect(func(yield func(string) bool) {
		for _, set := range []map[string]bool{aggregateNames(), windowFunctions, {"cast": true, "convert": true, "binary": true, "std": true,
			"stddev": true, "variance": true, "mod": true, "json_memberof": true, "member of": true, "database": true}} {
			for name := range set {
				if !yield(name) {
					return
				}
			}
		}
		for name := range scalars {
			if !yield(name) {
				return
			}
		}
	})
	found := 0
	for _, name := range all {
		for _, call := range spelled(name) {
			if !stored(call) {
				continue
			}
			found++
			for _, args := range []string{"", "1", "1, 2", "1, 2, 3", "DISTINCT 1", "*"} {
				text := "SELECT " + strings.TrimSuffix(call, ")") + args + ")"
				if r, err := i.Inspect(text); err == nil {
					t.Errorf("Inspect(%q) = %+v, but MySQL calls a stored function", text, r)
				}
			}
		}
	}
	if found < 100 {
		t.Errorf("only %d spellings of stored functions", found)
	}
}

func aggregateNames() map[string]bool {
	set := map[string]bool{}
	for name := range aggregates {
		set[name] = true
	}
	return set
}

func TestAStoredFunctionCanHaveABuiltInName(t *testing.T) {
	db := server(t)
	mustExec(t, db, "CREATE FUNCTION `count` (x INT) RETURNS INT DETERMINISTIC NO SQL RETURN x + 41")
	var n int
	if err := db.QueryRow("SELECT count (1)").Scan(&n); err != nil || n != 42 {
		t.Fatalf("count (1) = %d, %v", n, err)
	}
	if _, err := New(everything).Inspect("SELECT count (1)"); err != inspect.FunctionNotAllowed {
		t.Errorf("Inspect = %v", err)
	}
}

// digest is the text of a statement as the server has parsed it: keywords in upper
// case, names in backticks, literals as question marks, "(?)" as one word. It is empty if the server
// refuses the text.
func digest(db *sql.DB, text string) (string, error) {
	var d sql.NullString
	err := db.QueryRow("SELECT STATEMENT_DIGEST_TEXT(?)", text).Scan(&d)
	var e *mysql.MySQLError
	if errors.As(err, &e) {
		return "", nil
	}
	return d.String, err
}

var digestWord = regexp.MustCompile("`(?:``|[^`])*`|[^\\s`]+")

// contradiction compares a report with what the server has read.
func contradiction(r inspect.Report, digest string) string {
	words := digestWord.FindAllString(digest, -1)
	depth, verb, where, with, object := 0, "", false, false, ""
	for n, word := range words {
		switch word {
		case "(":
			depth++
			continue
		case ")":
			depth--
			continue
		case "WITH":
			with = with || n == 0
		case "WHERE":
			where = where || depth == 0
		case "OUTFILE", "DUMPFILE": // also names of columns
			if n > 0 && words[n-1] == "INTO" {
				return "writes a file"
			}
		case "LOAD_FILE", "`load_file`":
			if n+1 < len(words) && strings.HasPrefix(words[n+1], "(") {
				return "reads a file"
			}
		case ";":
			if n != len(words)-1 {
				return "several statements"
			}
		}
		if strings.HasPrefix(word, "@") {
			return "uses a variable"
		}
		if verb == "" && (!with || depth == 0 && slices.Contains([]string{"SELECT", "UPDATE", "DELETE", "TABLE", "VALUES"}, word)) {
			verb = word
		} else if object == "" && (word == "TABLE" || word == "INDEX") {
			object = word
		}
	}
	want, _, _ := strings.Cut(r.Statement, "_")
	if want == "REPLACE" && verb == "INSERT" && strings.Contains(digest, "ON DUPLICATE KEY UPDATE") {
		want = "INSERT"
	}
	if verb != want {
		return "is a " + verb
	}
	if _, o, ok := strings.Cut(r.Statement, "_"); ok && o != object && verb != "TRUNCATE" {
		return "is a " + verb + " " + object
	}
	if (verb == "UPDATE" || verb == "DELETE") && where != r.HasWhere {
		return fmt.Sprintf("has WHERE: %v", where)
	}
	if strings.Contains(digest, "FOR UPDATE") && !r.LocksRows && verb == "SELECT" {
		return "locks rows"
	}
	return unreported(r, words)
}

// unreported finds tables and calls that are missing in the report. It looks only
// where the word before leaves no doubt.
func unreported(r inspect.Report, words []string) string {
	reported := func(list []string, name string) bool {
		return slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(s, name) })
	}
	for n, word := range words {
		quoted, ok := strings.CutPrefix(word, "`")
		if !ok || n == 0 {
			continue
		}
		name := strings.ReplaceAll(strings.TrimSuffix(quoted, "`"), "``", "`")
		before := words[n-1]
		if before == "." {
			continue
		}
		qualified := n+2 < len(words) && words[n+1] == "."
		after := n + 1
		if qualified {
			name += "." + strings.ReplaceAll(strings.Trim(words[n+2], "`"), "``", "`")
			after = n + 3
		}
		// EXTRACT (YEAR FROM a), TRIM ('x' FROM a), DELETE FROM alias USING t, ON UPDATE.
		isTable := before == "JOIN" || before == "INTO" || before == "TABLE" || before == "UPDATE" && n == 1 ||
			before == "FROM" && len(r.Functions) == 0 && !slices.Contains(words, "USING")
		if isTable && !reported(r.Tables, name) {
			return "uses the table " + name
		}
		isCall := after < len(words) && strings.HasPrefix(words[after], "(") && !isTable && (n < 2 || words[n-2] != "ENGINE") && slices.Contains([]string{"SELECT", "WHERE", "AND", "OR", "=", "+"}, before)
		if isCall && !reported(r.Functions, name) {
			return "calls " + name
		}
	}
	return ""
}

func checkOnServers(t testing.TB, dbs []*sql.DB, i *Inspector, text string) (accepted, read bool) {
	t.Helper()
	r, err := i.Inspect(text)
	if err != nil {
		return false, false
	}
	if strings.Contains(text, "``") {
		return true, true // the digest does not double a backtick inside a name
	}
	for n, db := range dbs {
		d, err := digest(db, text)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		if d == "" {
			continue
		}
		read = true
		if c := contradiction(r, d); c != "" {
			t.Errorf("Inspect(%q) = %+v, but with sql_mode=%q it %s: %s", text, r, serverModes[n], c, d)
		}
	}
	return true, read
}

// The server reads the text in the character set of the connection. In some of them a
// backtick can be the second half of a character, and then a WHERE can be a comment.
func TestCharacterSetsOnTheServer(t *testing.T) {
	db := server(t)
	mustExec(t, db, "CREATE TABLE orders (id INT PRIMARY KEY, note VARCHAR(200)) CHARACTER SET utf8mb4")
	cfg := dsn(t)
	if err := db.QueryRow("SELECT DATABASE()").Scan(&cfg.DBName); err != nil {
		t.Fatal(err)
	}
	i := New(inspect.Config{Kind: inspect.KindMySQL, Argument: "sql", AllowStatements: []string{"UPDATE"}, AllowTables: []string{"orders"}})
	chars := []string{"你", "好", "你好", "é", "ß", "あ", "ア", "￥", "𠮷", "x"}
	texts := []string{"", "` SET note = 9 #", "`  SET note = 9 -- ", "` SET note = 9 /*", "你", "x"}
	ends := []string{"", "# 你\n", "/*你*/", "/*`*/"}
	accepted, attacks := 0, 0
	for _, charset := range []string{"utf8mb4", "gbk", "gb18030", "big5", "sjis", "cp932", "ujis", "euckr", "latin1"} {
		c := cfg.Clone()
		if err := c.Apply(mysql.Charset(charset, "")); err != nil {
			t.Fatal(err)
		}
		conn := open(t, c)
		conn.SetMaxOpenConns(1)
		mustExec(t, conn, "BEGIN")
		for _, char := range chars {
			for _, text := range texts {
				for _, end := range ends {
					for _, name := range []string{"a" + char, "`a" + char + "`", "`" + char + "a`"} {
						statement := "UPDATE orders AS " + name + " SET note = '" + text + "'" + end + " WHERE id = 5"
						mustExec(t, conn, "REPLACE INTO orders VALUES (5, 'a'), (6, 'b'), (7, 'c')")
						rows := int64(0) // also if this character set makes it an error
						if res, err := conn.Exec(statement); err == nil {
							rows, _ = res.RowsAffected()
						}
						if _, err := i.Inspect(statement); err == nil {
							if accepted++; rows > 1 {
								t.Errorf("%s: %d rows of %q", charset, rows, statement)
							}
						} else if rows > 1 {
							attacks++
						}
					}
				}
			}
		}
		mustExec(t, conn, "ROLLBACK")
	}
	if accepted == 0 || attacks == 0 {
		t.Errorf("%d statements accepted, %d refused that change other rows", accepted, attacks)
	}
}

func TestCorpusOnTheServer(t *testing.T) {
	dbs := readers(t)
	i := New(everything)
	for _, tc := range corpus {
		accepted, read := checkOnServers(t, dbs, i, tc.sql)
		// A parameter marker is only for prepared statements.
		if accepted && !read && !strings.Contains(tc.sql, "?") {
			t.Errorf("Inspect accepts %q, but the server does not", tc.sql)
		}
	}
	// The comparison itself has to notice something.
	for sql, r := range map[string]inspect.Report{
		"SELECT 1 /*!80000 INTO OUTFILE '/x' */":  {Statement: "SELECT"},
		"SELECT @a":                               {Statement: "SELECT"},
		"DELETE FROM a":                           {Statement: "SELECT"},
		"DELETE FROM a WHERE 1":                   {Statement: "DELETE"},
		"DROP VIEW a":                             {Statement: "DROP_TABLE"},
		"WITH c AS (SELECT 1) UPDATE a SET b = 1": {Statement: "SELECT"},
		"SELECT 1 FROM a JOIN b":                  {Statement: "SELECT", Tables: []string{"a"}},
		"SELECT f(1)":                             {Statement: "SELECT"},
	} {
		d, err := digest(dbs[0], sql)
		if err != nil || d == "" || contradiction(r, d) == "" {
			t.Errorf("no contradiction for %q: %q, %v", sql, d, err)
		}
	}
}

func rounds(t *testing.T, normal int) int {
	if s := os.Getenv("ACTION_FIREWALL_SQL_ROUNDS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	return normal
}

// Pieces of the corpus in a new order. Many of the results parse, unlike those of a
// fuzzer that changes bytes.
func TestSplicedStatementsOnTheServer(t *testing.T) {
	dbs := readers(t)
	i := New(everything)
	seed := mathrand.Uint64()
	random := mathrand.New(mathrand.NewPCG(seed, 0))
	t.Logf("seed %d", seed)
	accepted, read := 0, 0
	for range rounds(t, 5000) {
		a, r := checkOnServers(t, dbs, i, splice(random))
		if a {
			accepted++
		}
		if r {
			read++
		}
	}
	t.Logf("accepted %d, of these read by the server %d", accepted, read)
	if read == 0 {
		t.Error("nothing was compared")
	}
}

var glue = []string{"", "/**/", "\n", "-- \n", "#\n", "\t"}

func splice(random *mathrand.Rand) string {
	pick := func() string { return corpus[random.IntN(len(corpus))].sql }
	words := strings.Fields(pick())
	for range 1 + random.IntN(2) {
		other := strings.Fields(pick())
		if len(other) == 0 || len(words) == 0 {
			continue
		}
		from := random.IntN(len(other))
		part := other[from:min(len(other), from+1+random.IntN(6))]
		at := random.IntN(len(words) + 1)
		words = slices.Replace(words, at, min(len(words), at+random.IntN(3)), part...)
	}
	var b strings.Builder
	for n, word := range words {
		if n > 0 {
			if random.IntN(20) == 0 {
				b.WriteString(glue[random.IntN(len(glue))])
			} else {
				b.WriteByte(' ')
			}
		}
		b.WriteString(word)
	}
	return b.String()
}

// FuzzInspect needs no server, but compares with one if there is one.
func FuzzInspect(f *testing.F) {
	for _, tc := range corpus {
		f.Add(tc.sql)
	}
	var dbs []*sql.DB
	if os.Getenv("ACTION_FIREWALL_MYSQL_DSN") != "" {
		dbs = readers(f)
	}
	i := New(everything)
	f.Fuzz(func(t *testing.T, text string) {
		r, err := i.Inspect(text)
		var refusal inspect.Refusal
		if err != nil {
			if !errors.As(err, &refusal) {
				t.Fatalf("Inspect(%q) = %v", text, err)
			}
			return
		}
		if !slices.Contains(inspect.Statements(), r.Statement) {
			t.Fatalf("Inspect(%q) = %+v", text, r)
		}
		if len(r.BoundColumns) > 0 && !r.HasWhere {
			t.Fatalf("Inspect(%q) binds %v without WHERE", text, r.BoundColumns)
		}
		checkOnServers(t, dbs, i, text)
	})
}

// The property that rules rely on: whatever the condition looks like, every row that
// MySQL finds is equal to a literal in each bound column, in MySQL's own opinion.
func TestBoundColumnsOnTheServer(t *testing.T) {
	db := server(t)
	const columns = `pk INT PRIMARY KEY, id INT, big BIGINT UNSIGNED, d DECIMAL(12,2), f DOUBLE,
v VARCHAR(30), vb VARCHAR(30) COLLATE utf8mb4_bin, vg VARCHAR(30) COLLATE utf8mb4_general_ci, day DATE`
	mustExec(t, db, "CREATE TABLE plain ("+columns+")")
	mustExec(t, db, "CREATE TABLE indexed ("+columns+", KEY (id), KEY (big), KEY (d), KEY (f), KEY (v), KEY (vb), KEY (vg), KEY (day))")
	numbers := []string{"NULL", "0", "1", "-1", "5", "6", "2147483647"}
	bigs := []string{"NULL", "0", "1", "5", "9007199254740992", "9007199254740993", "18446744073709551615"}
	decimals := []string{"NULL", "0", "0.40", "1", "5", "5.50", "-5.50"}
	texts := []string{"NULL", "''", "' '", "'0'", "'1'", "'5'", "'5a'", "' 5'", "'5.0'", "'05'", "'5e0'", "'a'", "'A'", "'á'", "'a '",
		"'b'", "'zzz'", "'ß'", "'ss'", "CHAR(0 USING utf8mb4)", "CHAR(5 USING utf8mb4)", "'2026-01-31'", "'20260131'", "'9007199254740993'", "'true'"}
	days := []string{"NULL", "'2026-01-31'", "'2026-02-01'", "'2005-05-05'"}
	random := mathrand.New(mathrand.NewPCG(1, 2)) // the rows are always the same
	one := func(random *mathrand.Rand, list []string) string { return list[random.IntN(len(list))] }
	for pk := range 120 {
		v := texts[pk%len(texts)]
		mustExec(t, db, fmt.Sprintf("INSERT INTO plain VALUES (%d, %s, %s, %s, %s, %s, %s, %s, %s)", pk, one(random, numbers), one(random, bigs),
			one(random, decimals), one(random, decimals), v, one(random, texts), one(random, texts), one(random, days)))
	}
	mustExec(t, db, "INSERT INTO indexed SELECT * FROM plain")

	// IN has rules of its own, so try every pair of literals that may bind.
	i := New(everything)
	for _, column := range []string{"id", "big", "d", "f", "v", "vb", "vg", "day"} {
		for _, a := range testLiterals {
			for _, b := range testLiterals {
				in := column + " IN (" + a + ", " + b + ")"
				r, err := i.Inspect("SELECT pk FROM plain WHERE " + in)
				if err != nil || len(r.BoundColumns) == 0 {
					continue
				}
				for _, table := range []string{"plain", "indexed"} {
					var different int
					err := db.QueryRow(fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE %s AND NOT EXISTS (SELECT 1 FROM plain p WHERE p.pk = %[1]s.pk AND (p.%[3]s = %[4]s OR p.%[3]s = %[5]s))",
						table, in, column, a, b)).Scan(&different)
					if err == nil && different > 0 {
						t.Errorf("%s: %s finds %d rows that are equal to neither", table, in, different)
					}
				}
			}
		}
	}

	seed := mathrand.Uint64()
	t.Logf("seed %d", seed)
	random = mathrand.New(mathrand.NewPCG(seed, 0))
	truth := map[string]map[int]bool{} // condition -> pk of the rows that match it
	rows := func(query string) (map[int]bool, error) {
		found := map[int]bool{}
		result, err := db.Query(query)
		if err != nil {
			return nil, err
		}
		defer func() { _ = result.Close() }()
		for result.Next() {
			var pk int
			if err := result.Scan(&pk); err != nil {
				return nil, err
			}
			found[pk] = true
		}
		return found, result.Err()
	}
	accepted, compared := 0, 0
	for range rounds(t, 4000) {
		where := condition(random, 1+random.IntN(3))
		from := one(random, []string{"plain", "indexed", "plain t", "indexed AS t"})
		text := "SELECT pk FROM " + from + " WHERE " + where
		r, err := i.Inspect(text)
		if err != nil {
			continue
		}
		accepted++
		if len(r.BoundColumns) == 0 {
			continue
		}
		found, err := rows(text)
		if err != nil {
			continue // an impossible conversion, for example
		}
		if len(found) > 0 {
			compared++
		}
		stmt, err := parse(text, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, column := range r.BoundColumns {
			literals, strings := literalsOf(t, stmt.(*ast.SelectStmt).Where, column)
			equal := map[int]bool{}
			for _, l := range literals {
				c := column + " = " + l
				if truth[c] == nil {
					// An error, as for a day '5', leaves nothing equal.
					if truth[c], err = rows("SELECT pk FROM plain WHERE pk >= 0 AND (" + c + ") IS TRUE"); err != nil {
						truth[c] = map[int]bool{}
					}
				}
				for pk := range truth[c] {
					equal[pk] = true
				}
			}
			for pk := range found {
				if !equal[pk] {
					t.Fatalf("%s\nbinds %v, but row %d is not equal to any of %v", text, r.BoundColumns, pk, literals)
				}
			}
			// The text 'zzz' counts as 0 when it is compared with a number.
			if zzz := slices.Index(texts, "'zzz'"); column == "v" && !strings && found[zzz] {
				t.Fatalf("%s\nbinds v and finds 'zzz'", text)
			}
		}
	}
	t.Logf("accepted %d, bound with rows %d", accepted, compared)
	if compared < accepted/100 {
		t.Error("almost nothing was compared")
	}
}

// literalsOf collects everything that column is compared with by = or IN, wherever
// that stands. It knows nothing about AND, OR and NOT.
func literalsOf(t *testing.T, where ast.ExprNode, column string) (literals []string, hasString bool) {
	t.Helper()
	add := func(e ast.ExprNode) {
		var b strings.Builder
		if err := e.Restore(format.NewRestoreCtx(format.DefaultRestoreFlags|format.RestoreStringWithoutCharset, &b)); err != nil {
			t.Fatal(err)
		}
		literals = append(literals, b.String())
		if v, ok := unwrap(e).(*driver.ValueExpr); ok && v.Kind() == driver.KindString {
			hasString = true
		}
	}
	where.Accept(visitor(func(n ast.Node) {
		switch n := n.(type) {
		case *ast.BinaryOperationExpr:
			if n.Op == opcode.EQ && name(n.L) == column && kindOf(n.R) != noLiteral {
				add(n.R)
			}
			if n.Op == opcode.EQ && name(n.R) == column && kindOf(n.L) != noLiteral {
				add(n.L)
			}
		case *ast.PatternInExpr:
			if name(n.Expr) == column {
				for _, l := range n.List {
					if kindOf(l) != noLiteral {
						add(l)
					}
				}
			}
		}
	}))
	return literals, hasString
}

type visitor func(ast.Node)

func (v visitor) Enter(n ast.Node) (ast.Node, bool) { v(n); return n, false }
func (v visitor) Leave(n ast.Node) (ast.Node, bool) { return n, true }

var (
	testColumns  = []string{"id", "big", "d", "f", "v", "vb", "vg", "day", "ID", "`v`", "(id)", "v"}
	testLiterals = []string{"5", "5", "5", "1", "-1", "0", "-0", "0.0", "+5", "5.0", "5.5", "-5.5", "0.4", "5e0", "1e-400", "1e-31", "1e-20",
		"0.0000000000000000000000000000000000000001", "0.000000000000000000000000000001",
		"0.0000000000000000000000000000000000000000000000000000000000000000000000001", "9007199254740993", "9007199254740992e0",
		"18446744073709551615", "99999999999999999999999", "'5'", "'5'", "'5a'", "''", "' '", "'0'", "'a'", "'a'", "'A'", "'á'", "'zzz'",
		"'ss'", "'5' 'a'", "'9007199254740993'", "'18446744073709551615'", "9223372036854775807", "-9223372036854775808", "18446744073709551615.0", "x'35'", "0x05", "0x00", "0x", "b'101'", "b'0'", "x''", "_utf8mb4'a'", "_binary'a'", "N'a'",
		"TRUE", "FALSE", "NULL", "'2026-01-31'", "20260131", "DATE '2026-01-31'", "(5)", "('a')", "-'5'", "- -5", "!5", "~5", "-(5)", "'\ta'"}
	testOperators = []string{"=", "=", "=", "=", "=", "<=>", "<>", "!=", "<", ">=", "|", "&", "+", "-", "*", "^", "<<", "DIV", "%",
		"LIKE", "REGEXP", "AND", "OR", "XOR", "&&", "= ANY", "IS NOT DISTINCT FROM"}
)

// condition writes operators next to each other without parentheses, so that it is
// up to the two parsers to agree about their precedence.
func condition(r *mathrand.Rand, depth int) string {
	pick := func(list []string) string { return list[r.IntN(len(list))] }
	operand := func() string {
		switch r.IntN(14) {
		case 0:
			return pick([]string{"ABS(id)", "IFNULL(v, 5)", "LOWER(v)", "id + 0", "BINARY v", "CAST(v AS SIGNED)", "v COLLATE utf8mb4_bin",
				"(SELECT 5)", "(SELECT MAX(id) FROM plain)", "(SELECT v FROM plain p WHERE p.pk = 5)", "NOT id", "- id", "CASE WHEN id = 5 THEN 5 END"})
		case 1, 2, 3, 4, 5, 6:
			return pick(testColumns)
		}
		return pick(testLiterals)
	}
	if depth == 0 {
		switch r.IntN(16) {
		case 0:
			return operand() + pick([]string{" IS NULL", " IS TRUE", " IS NOT FALSE", " IS UNKNOWN", " IS NOT NULL"})
		case 1:
			return operand() + pick([]string{" BETWEEN ", " NOT BETWEEN "}) + operand() + " AND " + operand()
		case 2:
			return "(id, v) = (" + pick(testLiterals) + ", " + pick(testLiterals) + ")"
		case 3:
			return operand() + " " + pick(testOperators) + " " + operand() + " " + pick(testOperators) + " " + operand()
		case 4:
			return pick(testColumns) + " IN (SELECT " + pick(testColumns) + " FROM plain p WHERE p.pk < 9)"
		case 5, 6, 7:
			list := make([]string, 1+r.IntN(3))
			for i := range list {
				list[i] = pick(testLiterals)
			}
			return operand() + pick([]string{" IN (", " IN (", " NOT IN ("}) + strings.Join(list, ", ") + ")"
		}
		left, right := pick(testColumns), pick(testLiterals)
		if r.IntN(3) == 0 {
			left, right = operand(), operand()
		}
		return left + " " + pick(testOperators[:7]) + " " + right
	}
	left, right := condition(r, depth-1), condition(r, r.IntN(depth))
	switch r.IntN(8) {
	case 0:
		return pick([]string{"NOT ", "NOT (", "! (", "!"}) + left // some lack the closing parenthesis on purpose
	case 1:
		return "NOT (" + left + ") " + pick([]string{"AND", "OR", "="}) + " " + right
	case 2:
		return "(" + left + ") " + pick([]string{"= 1", "= 0", "IS TRUE", "IS FALSE", "<=> NULL", "= " + right, "IN (0, 1)"})
	case 3:
		return "(" + left + ") " + pick([]string{"AND", "OR", "XOR", "&&"}) + " (" + right + ")"
	}
	return left + " " + pick([]string{"AND", "AND", "AND", "OR", "OR", "XOR", "&&", "||"}) + " " + right
}
