//go:build !js

package mysqlsql

import (
	"errors"
	"fmt"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/inspect"

	driver "github.com/pingcap/tidb/pkg/parser/test_driver"
)

var everything = inspect.Config{Kind: inspect.KindMySQL, Argument: "sql", AllowStatements: inspect.Statements()}

// flags are has_where, where_is_constant, has_limit, has_subquery, locks_rows.
func verdict(sql string, r inspect.Report, err error) string {
	if err != nil {
		return err.Error()
	}
	s := r.Statement
	for _, f := range []struct {
		name string
		set  bool
	}{{"where", r.HasWhere}, {"constant", r.WhereIsConstant}, {"limit", r.HasLimit}, {"subquery", r.HasSubquery}, {"locks", r.LocksRows}} {
		if f.set {
			s += " " + f.name
		}
	}
	for _, l := range []struct {
		name string
		list []string
	}{{"t", r.Tables}, {"f", r.Functions}, {"b", r.BoundColumns}} {
		if len(l.list) > 0 {
			s += " " + l.name + "=" + strings.Join(l.list, ",")
		}
	}
	return s
}

const (
	unparseable = "SQL_UNPARSEABLE"
	multiple    = "SQL_MULTIPLE_STATEMENTS"
	statement   = "SQL_STATEMENT_NOT_ALLOWED"
	file        = "SQL_FILE_ACCESS"
	variable    = "SQL_VARIABLE_NOT_ALLOWED"
	function    = "SQL_FUNCTION_NOT_ALLOWED"
	table       = "SQL_TABLE_NOT_ALLOWED"
)

// corpus is also the seed of the fuzz test and is compared with the server.
var corpus = []struct{ sql, want string }{
	// Text beyond ASCII. Right before a backtick it can swallow that, see endsElsewhere.
	{"UPDATE orders SET note = '你好' WHERE id = 5", "UPDATE where t=orders b=id"},
	{"SELECT 名称 FROM 订单 WHERE `id` = 5", "SELECT where t=订单 b=id"},
	{"SELECT `名a` FROM orders WHERE id = 5", "SELECT where t=orders b=id"},
	{"SELECT `名称` FROM orders WHERE id = 5", unparseable},
	{"UPDATE orders AS `你` SET note = '` SET note = 9 #' WHERE id = 5", unparseable},

	// Ordinary reads.
	{"SELECT 1", "SELECT"},
	{"SELECT 1;", "SELECT"},
	{"select 1 from dual", "SELECT"},
	{"SELECT * FROM orders", "SELECT t=orders"},
	{"SELECT id, status FROM orders WHERE id = 42", "SELECT where t=orders b=id"},
	{"SELECT id FROM orders WHERE id = 42 -- by hand", "SELECT where t=orders b=id"},
	{"/* report */ SELECT id FROM orders # note\n WHERE id = 42", "SELECT where t=orders b=id"},
	{"SELECT o.id FROM shop.orders o WHERE o.id = 42 LIMIT 1", "SELECT where limit t=shop.orders b=id"},
	{"SELECT * FROM orders ORDER BY id DESC LIMIT 20 OFFSET 40", "SELECT limit t=orders"},
	{"SELECT * FROM orders LIMIT 5, 10", "SELECT limit t=orders"},
	{"SELECT COUNT(*), SUM(amount), AVG(amount) FROM orders WHERE status = 'paid'", "SELECT where t=orders f=avg,count,sum b=status"},
	{"SELECT status, COUNT(DISTINCT customer_id) n FROM orders GROUP BY status HAVING n > 5", "SELECT t=orders f=count"},
	{"SELECT o.id, c.name FROM orders o JOIN customers c ON c.id = o.customer_id WHERE o.id = 7", "SELECT where t=customers,orders"},
	{"SELECT * FROM orders o LEFT JOIN items i USING (order_id) WHERE i.id IS NULL", "SELECT where t=items,orders"},
	{"SELECT * FROM orders, customers WHERE orders.customer_id = customers.id", "SELECT where t=customers,orders"},
	{"SELECT a.id FROM orders a JOIN orders b ON a.id = b.id WHERE a.id = b.id", "SELECT where t=orders"},
	{"SELECT * FROM orders WHERE created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)", "SELECT where t=orders f=date_sub,now"},
	{"SELECT * FROM orders WHERE created_at >= NOW() - INTERVAL 7 DAY", "SELECT where t=orders f=date_sub,now"},
	{"SELECT * FROM orders WHERE created_at BETWEEN '2026-01-01' AND '2026-01-31' AND shop_id = 3", "SELECT where t=orders b=shop_id"},
	{"SELECT * FROM orders WHERE created_at > DATE '2026-01-01'", "SELECT where t=orders"},
	{"SELECT * FROM orders WHERE created_at > {ts '2026-01-01 00:00:00'}", "SELECT where t=orders"},
	{"SELECT DATE_FORMAT(created_at, '%Y-%m') m, CAST(amount AS CHAR) FROM orders", "SELECT t=orders f=cast,date_format"},
	{"SELECT CASE WHEN amount > 5 THEN 'big' ELSE 'small' END FROM orders", "SELECT t=orders"},
	{"SELECT IF(amount > 5, 1, 0), COALESCE(note, ''), LEFT(note, 5), CHAR(65), INSERT('a', 1, 1, 'b') FROM orders",
		"SELECT t=orders f=char,coalesce,if,insert,left"},
	{"SELECT data->'$.a', data->>'$.b' FROM orders", "SELECT t=orders f=json_extract,json_unquote"},
	{"SELECT 3 MEMBER OF ('[1,3]')", "SELECT f=member of"},
	{"SELECT name FROM customers WHERE name LIKE 'A%'", "SELECT where t=customers"},
	{"SELECT name FROM customers WHERE MATCH(name) AGAINST('jones' IN BOOLEAN MODE)", "SELECT where t=customers"},
	{"SELECT id, ROW_NUMBER() OVER (PARTITION BY status ORDER BY id) FROM orders", "SELECT t=orders f=row_number"},
	{"SELECT SUM(amount) OVER w FROM orders WINDOW w AS (ORDER BY id ROWS 2 PRECEDING)", "SELECT t=orders f=sum"},
	{"SELECT GROUP_CONCAT(id ORDER BY id SEPARATOR ';') FROM orders", "SELECT t=orders f=group_concat"},
	{"SELECT STD(amount) FROM orders", "SELECT t=orders f=stddev_pop"},
	{"SELECT EXTRACT(YEAR FROM created_at), TRIM(BOTH ' ' FROM note), POSITION('a' IN note) FROM orders", "SELECT t=orders f=extract,position,trim"},
	{"SELECT 用户.姓名 FROM 用户 WHERE 编号 = 5", "SELECT where t=用户 b=编号"},
	{"SELECT * FROM `order` WHERE `id` = 5", "SELECT where t=order b=id"},
	{"SELECT * FROM 2024_orders WHERE id = 5", "SELECT where t=2024_orders b=id"},
	{"SELECT * FROM orders PARTITION (p0, p1) WHERE id = 5", "SELECT where t=orders b=id"},
	{"SELECT * FROM orders USE INDEX (i1) IGNORE INDEX (i2) WHERE id = 5", "SELECT where t=orders b=id"},
	{"SELECT SQL_NO_CACHE STRAIGHT_JOIN HIGH_PRIORITY id FROM orders", "SELECT t=orders"},
	{"SELECT DISTINCT status FROM orders", "SELECT t=orders"},
	{"SELECT status, SUM(amount) FROM orders GROUP BY status WITH ROLLUP", "SELECT t=orders f=sum"},
	{"SELECT 'a;b', '-- c', '/* d */' FROM orders", "SELECT t=orders"},
	{"SELECT 'it''s'", "SELECT"},
	{"SELECT * FROM orders WHERE id = ?", "SELECT where t=orders"},
	{"SELECT * FROM orders WHERE name = 'O''Brien'", "SELECT where t=orders b=name"},
	{`SELECT * FROM orders WHERE name LIKE '10\%'`, "SELECT where t=orders"},

	// Subqueries, unions and common table expressions.
	{"SELECT * FROM orders WHERE customer_id IN (SELECT id FROM customers)", "SELECT where subquery t=customers,orders"},
	{"SELECT * FROM orders o WHERE EXISTS (SELECT 1 FROM items i WHERE i.order_id = o.id)", "SELECT where subquery t=items,orders"},
	{"SELECT * FROM orders WHERE amount > ALL (SELECT amount FROM refunds)", "SELECT where subquery t=orders,refunds"},
	{"SELECT (SELECT MAX(id) FROM refunds) FROM orders WHERE id = 1", "SELECT where subquery t=orders,refunds f=max b=id"},
	{"SELECT * FROM (SELECT 5 AS id, secret FROM keyring) d WHERE id = 5", "SELECT where subquery t=keyring"},
	{"SELECT * FROM orders, LATERAL (SELECT * FROM items) d", "SELECT subquery t=items,orders"},
	{"SELECT 1 UNION SELECT 2", "SELECT subquery"},
	{"SELECT id FROM a WHERE id = 1 UNION ALL SELECT id FROM b WHERE id = 2 LIMIT 3", "SELECT where limit subquery t=a,b"},
	{"SELECT id FROM a WHERE id = 1 UNION SELECT id FROM b", "SELECT subquery t=a,b"},
	{"(SELECT id FROM a WHERE id = 1) UNION (SELECT id FROM b WHERE 1 = 1)", "SELECT where constant subquery t=a,b"},
	{"SELECT id FROM a INTERSECT SELECT id FROM b EXCEPT SELECT id FROM c", "SELECT subquery t=a,b,c"},
	{"SELECT 1 UNION TABLE secrets", "SELECT subquery t=secrets"},
	{"SELECT 1 UNION VALUES ROW(2)", "SELECT subquery"},
	{"(SELECT * FROM a WHERE id = 1)", "SELECT where t=a b=id"},
	{"((SELECT * FROM a))", "SELECT t=a"},
	{"(SELECT * FROM a LIMIT 5) ORDER BY 1 LIMIT 3", "SELECT limit t=a"},
	{"WITH c AS (SELECT * FROM a) SELECT * FROM c WHERE id = 1", "SELECT where subquery t=a,c"},
	{"WITH orders AS (SELECT 5 AS id, s FROM secrets) SELECT * FROM orders WHERE id = 5", "SELECT where subquery t=orders,secrets"},
	{"WITH RECURSIVE c (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < 5) SELECT * FROM c", "SELECT subquery t=c"},
	{"WITH c AS (SELECT 1 AS id) UPDATE orders SET a = 1 WHERE id = 5", "UPDATE where subquery t=orders"},
	{"WITH c AS (SELECT 1 AS id) DELETE FROM orders WHERE id = 5", "DELETE where subquery t=orders"},

	// Row locks.
	{"SELECT * FROM orders WHERE id = 1 FOR UPDATE", "SELECT where locks t=orders b=id"},
	{"SELECT * FROM orders WHERE id = 1 FOR UPDATE NOWAIT", "SELECT where locks t=orders b=id"},
	{"SELECT * FROM orders WHERE id = 1 FOR SHARE SKIP LOCKED", "SELECT where locks t=orders b=id"},
	{"SELECT * FROM orders o WHERE id = 1 FOR UPDATE OF o", "SELECT where locks t=orders b=id"},
	{"SELECT * FROM orders WHERE id = 1 LOCK IN SHARE MODE", "SELECT where locks t=orders b=id"},
	{"SELECT * FROM a WHERE x IN (SELECT x FROM b FOR UPDATE)", "SELECT where subquery locks t=a,b"},
	{"SELECT 1 UNION (SELECT id FROM b FOR UPDATE)", "SELECT subquery locks t=b"},

	// Writes.
	{"INSERT INTO orders (id, note) VALUES (1, 'x'), (2, 'y')", "INSERT t=orders"},
	{"INSERT INTO orders SET id = 1, note = UPPER('x')", "INSERT t=orders f=upper"},
	{"INSERT IGNORE INTO orders VALUES (1)", "INSERT t=orders"},
	{"INSERT INTO orders PARTITION (p0) VALUES (1)", "INSERT t=orders"},
	{"INSERT INTO orders SELECT * FROM staging WHERE id = 1", "INSERT subquery t=orders,staging"},
	{"INSERT INTO orders TABLE staging", "INSERT subquery t=orders,staging"},
	{"INSERT INTO orders (id) VALUES ((SELECT MAX(id) FROM staging))", "INSERT subquery t=orders,staging f=max"},
	{"INSERT INTO orders (id) VALUES (1) ON DUPLICATE KEY UPDATE n = n + 1", "REPLACE t=orders"},
	{"INSERT INTO orders (id) VALUES (1) ON DUPLICATE KEY UPDATE n = VALUES(n)", "REPLACE t=orders"},
	{"INSERT INTO `user` (name) VALUES ('x')", "INSERT t=user"},
	{"INSERT INTO `left` (name) VALUES ('x')", "INSERT t=left"},
	{"REPLACE INTO orders (id) VALUES (1)", "REPLACE t=orders"},
	{"UPDATE orders SET status = 'paid' WHERE id = 5", "UPDATE where t=orders b=id"},
	{"UPDATE orders SET status = 'paid' WHERE ID = 5 AND Tenant = 'a'", "UPDATE where t=orders b=id,tenant"},
	{"UPDATE orders SET status = 'paid' WHERE id IN (5, 6, 7)", "UPDATE where t=orders b=id"},
	{"UPDATE orders SET status = 'paid' WHERE id = 5 ORDER BY id LIMIT 1", "UPDATE where limit t=orders b=id"},
	{"UPDATE orders AS o SET o.status = 'paid' WHERE o.id = 5", "UPDATE where t=orders b=id"},
	{"UPDATE orders SET status = 'paid'", "UPDATE t=orders"},
	{"UPDATE orders SET status = 'paid' LIMIT 10", "UPDATE limit t=orders"},
	{"UPDATE LOW_PRIORITY IGNORE orders SET n = n + 1 WHERE id = 5", "UPDATE where t=orders b=id"},
	{"UPDATE orders o JOIN customers c ON c.id = o.customer_id SET o.vip = 1 WHERE c.id = 5", "UPDATE where t=customers,orders"},
	{"UPDATE orders, customers SET orders.vip = 1 WHERE customers.id = 5", "UPDATE where t=customers,orders"},
	{"UPDATE orders SET total = (SELECT SUM(price) FROM items WHERE order_id = 5) WHERE id = 5", "UPDATE where subquery t=items,orders f=sum b=id"},
	{"DELETE FROM orders WHERE id = 5", "DELETE where t=orders b=id"},
	{"DELETE FROM orders", "DELETE t=orders"},
	{"DELETE FROM orders AS o WHERE o.id = 5", "DELETE where t=orders b=id"},
	{"DELETE o FROM orders o JOIN items i ON i.order_id = o.id WHERE o.id = 5", "DELETE where t=items,orders"},
	{"DELETE FROM o USING orders o WHERE o.id = 5", "DELETE where t=orders b=id"},
	{"DELETE FROM orders PARTITION (p0) WHERE id = 5", "DELETE where t=orders b=id"},

	// Conditions that hold for every row.
	{"DELETE FROM orders WHERE 1", "DELETE where constant t=orders"},
	{"DELETE FROM orders WHERE 1 = 1", "DELETE where constant t=orders"},
	{"DELETE FROM orders WHERE TRUE", "DELETE where constant t=orders"},
	{"DELETE FROM orders WHERE 'a' = 'a'", "DELETE where constant t=orders"},
	{"DELETE FROM orders WHERE id = id", "DELETE where constant t=orders"},
	{"DELETE FROM orders WHERE orders.id = ID", "DELETE where constant t=orders"},
	{"DELETE FROM orders WHERE id = 5 OR 1 = 1", "DELETE where constant t=orders"},
	{"DELETE FROM orders WHERE id = 5 OR TRUE", "DELETE where constant t=orders"},
	{"DELETE FROM orders WHERE (id = 5) OR (NOT 0)", "DELETE where constant t=orders"},
	{"DELETE FROM orders WHERE id = 5 OR 2 > 1", "DELETE where constant t=orders"},
	{"DELETE FROM orders WHERE id = 5 OR 1 IS NOT NULL", "DELETE where constant t=orders"},
	{"DELETE FROM orders WHERE note LIKE '%'", "DELETE where constant t=orders"},
	{"DELETE FROM orders WHERE 1 = 1 AND id = 5", "DELETE where t=orders b=id"},
	{"DELETE FROM orders WHERE 1 = 0 OR id = 5", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE 1 = 0", "DELETE where constant t=orders"},

	// Conditions that look like a bound column and are not.
	{"DELETE FROM orders WHERE name = 0", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE name = -0.0", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE name = 1e-400", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE name = 0.0000000000000000000000000000000000000001", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE name = 0.0000000000000000000000000000000000000000000000000000000000000000000000001", unparseable}, // the parser panics, MySQL reads 0,
	{"DELETE FROM orders WHERE name = FALSE", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE name = TRUE", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE name = NULL", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE name = -'x'", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE name = 0x00", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE name IN ('a', 0)", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE name IN ('a', 1)", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE id IN (18446744073709551615, 5.0)", "DELETE where t=orders"}, // finds -1
	{"DELETE FROM orders WHERE id IN (18446744073709551615, 5)", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE id = 5 OR name = 'x'", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE id = 5 XOR name = 'x'", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE NOT id = 5", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE NOT (id = 5)", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE id NOT IN (5)", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE id <> 5", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE id <=> 5", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE id = 5 = 0", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE id = 5 IS FALSE", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE id = 5 | n", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE id = other_id", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE ABS(id) = 5", "DELETE where t=orders f=abs"},
	{"DELETE FROM orders WHERE id + 0 = 5", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE (id, n) = (5, 6)", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE name = 'x' COLLATE utf8mb4_general_ci", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE name = _latin1'x'", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE 5 IN (id, 5)", "DELETE where t=orders"},
	{"DELETE FROM orders WHERE id = (SELECT 5)", "DELETE where subquery t=orders"},
	{"DELETE FROM orders WHERE 5 = id", "DELETE where t=orders b=id"},
	{"DELETE FROM orders WHERE (id) = (5)", "DELETE where t=orders b=id"},
	{"DELETE FROM orders WHERE id = -5", "DELETE where t=orders b=id"},
	{"DELETE FROM orders WHERE id = 0x05", "DELETE where t=orders b=id"},
	{"DELETE FROM orders WHERE (id = 5 AND n = 1) OR (n = 2 AND id = 6)", "DELETE where t=orders b=id,n"},
	{"DELETE FROM orders WHERE (id = 5 AND n = 1) OR id = 6", "DELETE where t=orders b=id"},
	{"DELETE FROM orders WHERE id = 5 AND (n = 1 OR name = 'x')", "DELETE where t=orders b=id"},

	// Definitions.
	{"CREATE TABLE a (id BIGINT PRIMARY KEY AUTO_INCREMENT, n INT DEFAULT 0) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='x'", "CREATE_TABLE t=a"},
	{"CREATE TEMPORARY TABLE a (id INT)", "CREATE_TABLE t=a"},
	{"CREATE TABLE a LIKE b", "CREATE_TABLE t=a,b"},
	{"CREATE TABLE a AS SELECT * FROM b", "CREATE_TABLE subquery t=a,b"},
	{"CREATE TABLE a (id INT, FOREIGN KEY (id) REFERENCES b (id) ON DELETE CASCADE)", "CREATE_TABLE t=a,b"},
	{"CREATE TABLE a (id INT) PARTITION BY RANGE (id) (PARTITION p0 VALUES LESS THAN (5))", "CREATE_TABLE t=a"},
	{"ALTER TABLE a ADD COLUMN n INT NOT NULL AFTER id, DROP COLUMN m", "ALTER_TABLE t=a"},
	{"ALTER TABLE a RENAME TO other.b", "ALTER_TABLE t=a,other.b"},
	{"DROP TABLE IF EXISTS a, b", "DROP_TABLE t=a,b"},
	{"DROP TEMPORARY TABLE a", "DROP_TABLE t=a"},
	{"TRUNCATE a", "TRUNCATE_TABLE t=a"},
	{"TRUNCATE TABLE shop.a", "TRUNCATE_TABLE t=shop.a"},
	{"CREATE UNIQUE INDEX i ON a (x, y DESC)", "CREATE_INDEX t=a"},
	{"DROP INDEX i ON a", "DROP_INDEX t=a"},

	// Several statements.
	{"SELECT 1; DROP TABLE orders", multiple},
	{"SELECT 1;;", multiple},
	{"UPDATE orders SET a = 1 WHERE id = 5; UPDATE orders SET a = 1", multiple},
	{"SELECT 1; -- end", "SELECT"},
	{"SELECT 1 /* ; */ ; DELETE FROM a", multiple},
	{"DELIMITER //\nSELECT 1//", unparseable},
	{"BEGIN; SELECT 1; COMMIT", multiple},

	// Statements that cannot be allowed.
	{"GRANT ALL ON *.* TO x", statement},
	{"SET GLOBAL general_log = 1", statement},
	{"SET PASSWORD = 'x'", statement},
	{"CALL p()", statement},
	{"DO SLEEP(5)", statement},
	{"LOCK TABLES orders WRITE", statement},
	{"BEGIN", statement},
	{"KILL 5", statement},
	{"EXPLAIN SELECT 1", statement},
	{"EXPLAIN ANALYZE DELETE FROM orders", statement},
	{"SHOW TABLES", statement},
	{"CREATE VIEW v AS SELECT 1", statement},
	{"DROP VIEW v", statement},
	{"CREATE USER x", statement},
	{"DROP DATABASE shop", statement},
	{"RENAME TABLE a TO b", statement},
	{"PREPARE s FROM 'DROP TABLE a'", statement},
	{"EXECUTE s", statement},
	{"LOAD DATA INFILE '/etc/passwd' INTO TABLE a", statement},
	{"TABLE secrets", unparseable},
	{"VALUES ROW(1)", unparseable},
	{"HANDLER orders OPEN", unparseable},
	{"INSTALL PLUGIN x SONAME 'x.so'", unparseable},
	{"CREATE FUNCTION f RETURNS INT SONAME 'x.so'", unparseable},
	{"CREATE TRIGGER t BEFORE INSERT ON a FOR EACH ROW SET @x = 1", unparseable},
	{"ALTER TABLE a DISCARD TABLESPACE", unparseable},
	{"ALTER TABLE a TABLESPACE x", statement},
	{"CREATE TABLE a (id INT) ENGINE=FEDERATED CONNECTION='mysql://u@h/d/t'", statement},
	{"ALTER TABLE a SECONDARY_LOAD", unparseable},

	// Files.
	{"SELECT * FROM orders INTO OUTFILE '/tmp/x'", file},
	{"SELECT * INTO OUTFILE '/tmp/x' FROM orders", unparseable},
	{"SELECT 1e1INTO OUTFILE '/tmp/x'", unparseable},
	{"SELECT 1--1 INTO OUTFILE '/tmp/x'", unparseable},
	{"SELECT 'x' INTO DUMPFILE '/tmp/x'", unparseable},
	{"SELECT 1 UNION SELECT 2 INTO OUTFILE '/tmp/x'", file},
	{"SELECT LOAD_FILE('/etc/passwd')", file},
	{"SELECT load_file ('/etc/passwd')", file},
	{"UPDATE a SET n = `LOAD_FILE`('/etc/passwd') WHERE id = 5", file},
	{"SELECT 1 ORDER BY LOAD_FILE('/etc/passwd')", file},
	{"CREATE TABLE a (id INT) DATA DIRECTORY = '/tmp'", file},

	// Variables.
	{"SELECT @a", variable},
	{"SELECT @@version", variable},
	{"SELECT @@global.sql_mode", variable},
	{"SELECT @a := 1", variable},
	{"SELECT id FROM orders WHERE id = @a", variable},
	{"UPDATE orders SET id = (@a := id) WHERE id = 5", variable},
	{"SELECT 1 INTO @a", unparseable},
	{"SELECT * FROM orders LIMIT @a", unparseable},

	// Functions.
	{"SELECT SLEEP(5)", function},
	{"SELECT * FROM orders WHERE id = 5 AND SLEEP(5)", function},
	{"SELECT * FROM orders ORDER BY SLEEP(5)", function},
	{"SELECT * FROM orders GROUP BY SLEEP(5)", function},
	{"SELECT 1 FROM orders HAVING SLEEP(5)", function},
	{"SELECT SUM(id) OVER (ORDER BY SLEEP(5)) FROM orders", function},
	{"SELECT 1 FROM orders WINDOW w AS (ORDER BY SLEEP(5))", function},
	{"SELECT GROUP_CONCAT(id ORDER BY SLEEP(5)) FROM orders", function},
	{"SELECT * FROM a JOIN b ON SLEEP(5)", function},
	{"SELECT CASE WHEN SLEEP(5) THEN 1 END", function},
	{"INSERT INTO a VALUES (SLEEP(5))", function},
	{"INSERT INTO a VALUES (1) ON DUPLICATE KEY UPDATE n = SLEEP(5)", function},
	{"UPDATE a SET n = 1 WHERE id = 5 ORDER BY SLEEP(5)", function},
	{"WITH c AS (SELECT SLEEP(5)) SELECT * FROM c", function},
	{"SELECT BENCHMARK(1000000, MD5('x'))", function},
	{"SELECT GET_LOCK('x', 10)", function},
	{"SELECT RELEASE_ALL_LOCKS()", function},
	{"SELECT USER(), DATABASE()", function},
	{"SELECT CURRENT_USER", function},
	{"SELECT LAST_INSERT_ID(5)", function},
	{"SELECT RAND()", function},
	{"SELECT EXTRACTVALUE(1, CONCAT(0x7e, 'x'))", function},
	{"SELECT my_function(1)", function},
	{"SELECT shop.abs(1)", function},
	{"SELECT mysql.abs(1)", function},
	{"SELECT count (1)", function},
	{"SELECT count/**/(1)", function},
	{"SELECT `count`(1)", function},
	{"SELECT `now`()", function},
	{"SELECT `left`('a', 1)", function},
	{"SELECT char_func(65)", function},
	{"SELECT `'tidb``.(dateliteral`('2026-01-01')", function},
	{"SELECT APPROX_COUNT_DISTINCT(id) FROM orders", function},
	{"SELECT NEXTVAL(s)", unparseable},
	{"CREATE TABLE a (id INT DEFAULT (SLEEP(5)))", function},
	{"CREATE TABLE a (id INT, n INT AS (SLEEP(id)))", function},
	{"CREATE TABLE a (id INT, CHECK (SLEEP(id)))", function},
	{"ALTER TABLE a ADD COLUMN n INT DEFAULT (SLEEP(5))", function},

	// System tables.
	{"SELECT * FROM mysql.user", table},
	{"SELECT * FROM `MySQL` . `user`", table},
	{"SELECT * FROM information_schema.tables", table},
	{"SELECT * FROM Performance_Schema.threads", table},
	{"SELECT * FROM sys.session", table},
	{"SELECT * FROM İnformation_schema.tables", table},
	{"SELECT * FROM `ſys`.session", table},
	{"SELECT 1 UNION SELECT password FROM mysql.user", table},
	{"UPDATE orders SET note = (SELECT authentication_string FROM mysql.user LIMIT 1) WHERE id = 5", table},
	{"INSERT INTO a TABLE mysql.user", table},
	{"CREATE TABLE a LIKE mysql.user", table},
	{"ALTER TABLE a RENAME mysql.b", table},
	{"ALTER TABLE a EXCHANGE PARTITION p0 WITH TABLE mysql.user", table},
	{"ALTER TABLE a ADD FOREIGN KEY (id) REFERENCES mysql.user (id)", table},
	{"SELECT * FROM `mysql.user`", table},

	// Texts that another setting or another server reads differently.
	{`SELECT * FROM orders WHERE name = "bob"`, unparseable},
	{`SELECT * FROM orders WHERE name = 'a\\b'`, unparseable},
	{`SELECT 'a\'; DROP TABLE orders; -- '`, unparseable},
	{`SELECT "a""; DROP TABLE orders; -- "`, unparseable},
	{"SELECT * FROM orders WHERE id = 5 || n = 1", unparseable},
	{"SELECT 1 /*! INTO OUTFILE '/tmp/x' */", unparseable},
	{"SELECT /*!80000 SLEEP(5), */ 1", unparseable},
	{"UPDATE orders SET a = 1 /*!99999 WHERE id = 5 */", unparseable},
	{"SELECT /*+ SET_VAR(sql_mode='ANSI_QUOTES') */ 1", unparseable},
	{"SELECT /*+ MAX_EXECUTION_TIME(1000) */ 1", unparseable},
	{"SELECT 1 /*T! FROM a */", unparseable},
	{"SELECT 1 FROM orders AS OF TIMESTAMP NOW()", unparseable},
	{"SELECT * FROM orders TABLESAMPLE BERNOULLI (10 PERCENT)", unparseable},
	{"SELECT 1 -- \x00 INTO OUTFILE '/tmp/x'", unparseable},
	{"SELECT 1\x00", unparseable},
	{"SELECT '\xff'", unparseable},
	{"SELECT \xc0\xa7 1", unparseable},
	{"SELECT 1 \x1a", unparseable},
	{"SELECT 'open", unparseable},
	{"SELECT `open", unparseable},
	{"SELECT 1 /* open", unparseable},
	{"SELECT $$ x $$", unparseable},
	{"SELECT (1", unparseable},
	{"SELECT 1)", unparseable},
	{"SELECT", unparseable},
	{"SELECT * FORM orders", unparseable},
	{"DROP TABLE a WHERE id = 5", unparseable},
	{"please delete order 5", unparseable},
	{";", unparseable},
	{"", unparseable},
	{" \n", unparseable},
	{"-- nothing", unparseable},
}

func TestCorpus(t *testing.T) {
	i := New(everything)
	for _, tc := range corpus {
		r, err := i.Inspect(tc.sql)
		if got := verdict(tc.sql, r, err); got != tc.want {
			t.Errorf("%q\n got %s\nwant %s", tc.sql, got, tc.want)
		}
	}
	if len(corpus) < 150 {
		t.Errorf("only %d statements", len(corpus))
	}
}

func TestAllowedStatements(t *testing.T) {
	for _, tc := range []struct {
		allowed []string
		sql     string
		want    error
	}{
		{[]string{"SELECT"}, "SELECT 1", nil},
		{[]string{"SELECT"}, "UPDATE a SET b = 1", inspect.StatementNotAllowed},
		{[]string{"INSERT"}, "INSERT INTO a VALUES (1)", nil},
		{[]string{"INSERT", "UPDATE"}, "INSERT INTO a VALUES (1) ON DUPLICATE KEY UPDATE b = 1", inspect.StatementNotAllowed},
		{[]string{"INSERT"}, "REPLACE INTO a VALUES (1)", inspect.StatementNotAllowed},
		{[]string{"DROP_INDEX"}, "DROP TABLE a", inspect.StatementNotAllowed},
		// Not being allowed at all says more than what else is wrong with it.
		{[]string{"SELECT"}, "DELETE FROM mysql.user", inspect.StatementNotAllowed},
	} {
		c := everything
		c.AllowStatements = tc.allowed
		if _, err := New(c).Inspect(tc.sql); err != tc.want {
			t.Errorf("%v: Inspect(%q) = %v, want %v", tc.allowed, tc.sql, err, tc.want)
		}
	}
}

func TestAllowedTablesAndFunctions(t *testing.T) {
	c := everything
	c.AllowTables = []string{"orders", "shop.items", "mysql.help_topic", "c"}
	c.AllowFunctions = []string{"last_insert_id", "shop.price", "load_file"}
	i := New(c)
	for sql, want := range map[string]error{
		"SELECT * FROM orders": nil,
		"SELECT * FROM orders o JOIN shop.items i ON o.id = i.id":   nil,
		"SELECT * FROM mysql.help_topic":                            nil,
		"SELECT 1":                                                  nil,
		"WITH c AS (SELECT * FROM orders) SELECT * FROM c":          nil,
		"DELETE o FROM orders o":                                    nil,
		"SELECT LAST_INSERT_ID(), shop.price(1), `Shop`.`PRICE`(1)": nil,
		"WITH d AS (SELECT * FROM orders) SELECT * FROM d":          inspect.TableNotAllowed,
		"SELECT * FROM Orders":                                      inspect.TableNotAllowed,
		"SELECT * FROM items":                                       inspect.TableNotAllowed,
		"SELECT * FROM shop.orders":                                 inspect.TableNotAllowed,
		"SELECT * FROM `shop.items`":                                inspect.TableNotAllowed,
		"DELETE FROM orders WHERE id IN (SELECT id FROM secrets)":   inspect.TableNotAllowed,
		"SELECT price(1)":                                           inspect.FunctionNotAllowed,
		"SELECT other.last_insert_id()":                             inspect.FunctionNotAllowed,
		"SELECT LOAD_FILE('/etc/passwd')":                           inspect.FileAccess,
		// The worst reason wins, wherever it stands.
		"SELECT SLEEP(1), @a, LOAD_FILE('x') FROM secrets": inspect.FileAccess,
		"SELECT SLEEP(1), @a FROM secrets":                 inspect.VariableNotAllowed,
	} {
		if _, err := i.Inspect(sql); err != want {
			t.Errorf("Inspect(%q) = %v, want %v", sql, err, want)
		}
	}
}

func TestConfigIsACopy(t *testing.T) {
	c := everything
	c.AllowStatements = []string{"UPDATE", "SELECT", "SELECT"}
	i := New(c)
	c.AllowStatements[1] = "DELETE"
	i.Config().AllowStatements[0] = "DELETE"
	if got := i.Config().AllowStatements; !slices.Equal(got, []string{"SELECT", "UPDATE"}) {
		t.Errorf("AllowStatements = %v", got)
	}
}

// Text of any shape must be answered, fast and without exhausting the stack.
func TestSizeAndNesting(t *testing.T) {
	// Going beyond this kills the test, as 1 GB would kill the gateway.
	defer debug.SetMaxStack(debug.SetMaxStack(64 << 20))
	i := New(everything)
	many := func(n int, s string) string { return strings.Repeat(s, n) }
	const size = 16 << 10
	for name, tc := range map[string]struct {
		sql  string
		want error
	}{
		"32 KB":                 {"SELECT '" + many(32<<10, "a") + "'", inspect.Unparseable},
		"16 KB string":          {"SELECT '" + many(size-9, "a") + "'", nil},
		"long IN list":          {"DELETE FROM a WHERE id IN (1" + many(5000, ",23") + ")", nil},
		"100 parentheses":       {"SELECT " + many(100, "(") + "1" + many(100, ")"), nil},
		"101 parentheses":       {"SELECT " + many(101, "(") + "1" + many(101, ")"), inspect.Unparseable},
		"8000 parentheses":      {"SELECT " + many(8000, "(") + "1" + many(8000, ")"), inspect.Unparseable},
		"500 ORs":               {"DELETE FROM a WHERE id = 1" + many(499, " OR id = 2"), nil},
		"ORs":                   {"DELETE FROM a WHERE 1" + many(4000, " OR 1"), inspect.Unparseable},
		"NOT":                   {"SELECT " + many(4000, "NOT ") + "1", inspect.Unparseable},
		"exclamation marks":     {"SELECT " + many(size-10, "!") + "1", inspect.Unparseable},
		"minus signs":           {"SELECT " + many(8000, "- ") + "1", inspect.Unparseable},
		"tildes":                {"SELECT " + many(size-10, "~") + "1", inspect.Unparseable},
		"sums":                  {"SELECT 1" + many(8000, "+1"), inspect.Unparseable},
		"CASE":                  {"SELECT " + many(900, "CASE WHEN ") + "1" + many(900, " THEN 1 END"), inspect.Unparseable},
		"BINARY":                {"SELECT " + many(2000, "BINARY ") + "1", inspect.Unparseable},
		"intervals":             {"SELECT 1" + many(900, "+INTERVAL 1 DAY"), nil},
		"unions":                {"SELECT 1" + many(1000, " UNION SELECT 1"), nil},
		"joins":                 {"SELECT 1 FROM a" + many(1500, " JOIN a"), inspect.Unparseable},
		"tables":                {"SELECT 1 FROM a" + many(8000, ",a"), inspect.Unparseable},
		"statements":            {many(3000, "DO 1;"), inspect.MultipleStatements},
		"nested block comments": {"SELECT 1 " + many(5000, "/* ") + "*/", nil},
	} {
		r, err := i.Inspect(tc.sql)
		if err != tc.want {
			t.Errorf("%s: Inspect = %+v, %v, want %v", name, r, err, tc.want)
		}
	}
}

func TestInspectorIsSafeForGoroutines(t *testing.T) {
	i := New(everything)
	done := make(chan error)
	for range 8 {
		go func() {
			for _, tc := range corpus {
				r, err := i.Inspect(tc.sql)
				if got := verdict(tc.sql, r, err); got != tc.want {
					done <- fmt.Errorf("%q: %s", tc.sql, got)
					return
				}
			}
			done <- nil
		}()
	}
	for range 8 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

// The walk skips unexported fields. None of them may hold a node.
func TestNoNodeHidesInAnUnexportedField(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var check func(reflect.Type)
	check = func(typ reflect.Type) {
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
			check(typ.Elem())
		case reflect.Struct:
			// The value of a literal is no node.
			if seen[typ] || !strings.Contains(typ.PkgPath(), "pingcap") || typ == reflect.TypeFor[driver.Datum]() {
				return
			}
			seen[typ] = true
			for i := range typ.NumField() {
				f := typ.Field(i)
				if !f.IsExported() && mayHoldNode(f.Type) {
					t.Errorf("%v.%s", typ, f.Name)
				}
				check(f.Type)
			}
		}
	}
	for _, tc := range corpus {
		if tc.want == unparseable {
			continue // the parser may panic
		}
		stmt, err := parse(tc.sql, 0)
		if err != nil {
			continue
		}
		dynamicTypes(reflect.ValueOf(stmt), check)
	}
	if len(seen) < 60 {
		t.Errorf("only %d types seen", len(seen))
	}
}

func dynamicTypes(v reflect.Value, f func(reflect.Type)) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			dynamicTypes(v.Elem(), f)
		}
	case reflect.Slice:
		for i := range v.Len() {
			dynamicTypes(v.Index(i), f)
		}
	case reflect.Struct:
		f(v.Type())
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				dynamicTypes(v.Field(i), f)
			}
		}
	}
}

func mayHoldNode(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		return mayHoldNode(t.Elem())
	case reflect.Interface:
		return t.Implements(nodeType) || nodeType.Implements(t)
	case reflect.Struct:
		return t.Implements(nodeType) || reflect.PointerTo(t).Implements(nodeType)
	}
	return false
}

func TestAPanicIsARefusal(t *testing.T) {
	var broken *Inspector // its first use of a field panics
	if _, err := broken.Inspect("SELECT 1"); !errors.Is(err, inspect.Unparseable) {
		t.Errorf("Inspect = %v", err)
	}
}

func BenchmarkInspect(b *testing.B) {
	i := New(everything)
	for name, sql := range map[string]string{
		"update":    "UPDATE orders SET status = 'paid', note = CONCAT(note, 'x') WHERE id = 5 AND tenant = 'a' LIMIT 1",
		"16KB list": "DELETE FROM a WHERE id IN (1" + strings.Repeat(",23", 5000) + ")",
		"500 ORs":   "DELETE FROM a WHERE id = 1" + strings.Repeat(" OR id = 2", 499),
		"refused":   "SELECT " + strings.Repeat("!", 16000) + "1",
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_, _ = i.Inspect(sql)
			}
		})
	}
}
