package loadgen

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"

	driver "github.com/go-sql-driver/mysql"
)

// prefixes of the databases that these tools may fill and drop.
var prefixes = []string{"af_load_", "af_rehearse_", "af_test_"}

// OwnDatabase creates the database of the DSN if it does not exist. It refuses one with
// another name or with tables, because the tools fill it and a rehearsal drops it.
func OwnDatabase(ctx context.Context, dsn string) error {
	cfg, err := driver.ParseDSN(dsn)
	if err != nil {
		return errors.New("the DSN cannot be read") // the error could show the password
	}
	name := cfg.DBName
	ok := slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(name, p) && len(name) > len(p) })
	if !ok || strings.ContainsFunc(name, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' }) {
		return fmt.Errorf("the database has to be one of its own, named %s and some of a-z, 0-9 and _; got %q", strings.Join(prefixes, "..., ")+"...", name)
	}
	db, err := server(ctx, dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := createDatabase(ctx, db, name); err != nil {
		return err
	}
	var tables int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = ?`, name).Scan(&tables); err != nil {
		return err
	}
	if tables > 0 {
		return fmt.Errorf("the database %s has %d tables; an empty one is needed", name, tables)
	}
	return nil
}

func createDatabase(ctx context.Context, db *sql.DB, name string) error {
	_, err := db.ExecContext(ctx, "CREATE DATABASE IF NOT EXISTS `"+name+"` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin")
	return err
}

// server connects without a database.
func server(ctx context.Context, dsn string) (*sql.DB, error) {
	cfg, err := driver.ParseDSN(dsn)
	if err != nil {
		return nil, errors.New("the DSN cannot be read")
	}
	cfg.DBName = ""
	return mysql.Open(ctx, cfg.FormatDSN())
}

// DatabaseReport holds what the whole server did during a load, not only for the gateway.
type DatabaseReport struct {
	LockWaits  int64   // times that a statement waited for a row
	LockWaitMS int64   // all of them together
	Commits    int64   // explicit ones
	Statements int64   //
	Deadlocks  *int64  `json:",omitempty"` // needs the PROCESS privilege
	PerAction  float64 // statements
	TopUsage   int64   // the largest sum of any principal in the ledger
}

// Counters reads the counters of the server.
func Counters(ctx context.Context, db *sql.DB) (DatabaseReport, error) {
	var r DatabaseReport
	rows, err := db.QueryContext(ctx, `SHOW GLOBAL STATUS WHERE Variable_name IN ('Innodb_row_lock_waits', 'Innodb_row_lock_time', 'Com_commit', 'Questions')`)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var value int64
		if err := rows.Scan(&name, &value); err != nil {
			return r, err
		}
		*map[string]*int64{"Innodb_row_lock_waits": &r.LockWaits, "Innodb_row_lock_time": &r.LockWaitMS, "Com_commit": &r.Commits, "Questions": &r.Statements}[name] = value
	}
	if err := rows.Err(); err != nil {
		return r, err
	}
	var deadlocks int64
	if db.QueryRowContext(ctx, `SELECT count FROM information_schema.innodb_metrics WHERE name = 'lock_deadlocks'`).Scan(&deadlocks) == nil {
		r.Deadlocks = &deadlocks
	}
	return r, nil
}

// Since returns what happened after an earlier reading, for a number of actions.
func (r DatabaseReport) Since(before DatabaseReport, actions int) DatabaseReport {
	r.LockWaits -= before.LockWaits
	r.LockWaitMS -= before.LockWaitMS
	r.Commits -= before.Commits
	r.Statements -= before.Statements
	if r.Deadlocks != nil && before.Deadlocks != nil {
		n := *r.Deadlocks - *before.Deadlocks
		r.Deadlocks = &n
	}
	r.PerAction = float64(r.Statements) / float64(max(actions, 1))
	return r
}

// CheckLedger compares the sums of the ledger with the limit. It is the view of the
// gateway; check has that of the downstream.
func CheckLedger(ctx context.Context, db *sql.DB, limit int64) (top int64, err error) {
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(reserved + settled), 0) FROM usage_ledger WHERE limit_name = ?`, limitName).Scan(&top); err != nil {
		return 0, err
	}
	if top > limit {
		return top, fmt.Errorf("the ledger has a sum of %d, more than the limit of %d", top, limit)
	}
	return top, nil
}
