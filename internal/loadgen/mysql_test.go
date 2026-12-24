package loadgen

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"

	driver "github.com/go-sql-driver/mysql"
)

const root = "../.."

func program(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "action-firewall")
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", path, root+"/cmd/action-firewall").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return path
}

// goCopier stands for mysqldump, which the containers of tests do not have.
type goCopier struct {
	dsn    string
	tables []table
}

type table struct {
	name, create string
	columns      []string
	rows         [][]any
}

func (c *goCopier) Point(context.Context) error { return errors.New("not here") }

func (c *goCopier) Backup(ctx context.Context) error {
	db, err := mysql.Open(ctx, c.dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	names, err := tx.QueryContext(ctx, "SHOW TABLES")
	if err != nil {
		return err
	}
	c.tables = nil
	for names.Next() {
		var t table
		if err := names.Scan(&t.name); err != nil {
			return err
		}
		c.tables = append(c.tables, t)
	}
	if err := names.Err(); err != nil {
		return err
	}
	for i := range c.tables {
		t := &c.tables[i]
		if err := tx.QueryRowContext(ctx, "SHOW CREATE TABLE `"+t.name+"`").Scan(&t.name, &t.create); err != nil {
			return err
		}
		if err := t.read(ctx, tx); err != nil {
			return fmt.Errorf("%s: %w", t.name, err)
		}
	}
	return nil
}

func (t *table) read(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, "SELECT * FROM `"+t.name+"`")
	if err != nil {
		return err
	}
	defer rows.Close()
	if t.columns, err = rows.Columns(); err != nil {
		return err
	}
	for rows.Next() {
		row, into := make([]any, len(t.columns)), make([]any, len(t.columns))
		for i := range row {
			into[i] = &row[i]
		}
		if err := rows.Scan(into...); err != nil {
			return err
		}
		for i, v := range row {
			if text, ok := v.([]byte); ok {
				row[i] = string(text) // JSON refuses binary strings
			}
		}
		t.rows = append(t.rows, row)
	}
	return rows.Err()
}

func (c *goCopier) Restore(ctx context.Context) error {
	db, err := mysql.Open(ctx, c.dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SET SESSION foreign_key_checks = 0"); err != nil {
		return err
	}
	for _, t := range c.tables {
		if _, err := conn.ExecContext(ctx, t.create); err != nil {
			return err
		}
		insert := "INSERT INTO `" + t.name + "` (`" + strings.Join(t.columns, "`, `") + "`) VALUES (?" + strings.Repeat(", ?", len(t.columns)-1) + ")"
		for _, row := range t.rows {
			if _, err := conn.ExecContext(ctx, insert, row...); err != nil {
				return fmt.Errorf("%s: %w", t.name, err)
			}
		}
	}
	return nil
}

func rehearse(t *testing.T, unguarded bool) error {
	t.Helper()
	dsn := mysqltest.Empty(t)
	cfg, err := driver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := OwnDatabase(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	s, backend, dir := newSetup(t, 3, 1_000_000)
	in := &Installation{Program: program(t), Migrations: root + "/migrations", Dir: dir, Setup: s, DSN: dsn}
	r := Rehearsal{In: in, Backend: backend, Copier: &goCopier{dsn: dsn}, Database: cfg.DBName, Unguarded: unguarded, Log: t.Output()}
	return r.Run(t.Context())
}

// Without the protection the downstream is asked again to do what was done after the
// backup. The rehearsal has to notice that, or its success would mean nothing.
func TestAnUnguardedRestoreSendsAgain(t *testing.T) {
	err := rehearse(t, true)
	if !errors.Is(err, ErrSentTwice) || !strings.HasSuffix(err.Error(), "after, queued, waiting") {
		t.Fatalf("err = %v", err)
	}
}

// A few actions through real processes. The load itself belongs to scripts/loadtest.
func TestSmallRunOnMySQL(t *testing.T) {
	dsn := mysqltest.Empty(t)
	s, backend, dir := newSetup(t, 3, 1500)
	in := &Installation{Program: program(t), Migrations: root + "/migrations", Dir: dir, Setup: s, DSN: dsn}
	t.Cleanup(func() {
		if err := in.StopAll(); err != nil {
			t.Error(err)
		}
	})
	if err := in.Migrate(); err != nil {
		t.Fatal(err)
	}
	l := Load{Clients: 4, Actions: 40, Approvals: 0.3, Repeats: 0.4, Settle: 90 * time.Second, Seed: 2}
	for _, role := range []string{"api", "api", "worker", "worker"} {
		p, err := in.Start(t.Context(), role)
		if err != nil {
			t.Fatal(err)
		}
		if role == "api" {
			l.Gateways = append(l.Gateways, p.URL)
		}
	}
	db, err := mysql.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	before, err := Counters(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Run(t.Context(), s, l, backend.Backend)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Problems) > 0 || rep.Succeeded == 0 || rep.Limited == 0 || rep.Replays == 0 {
		t.Errorf("%+v", rep)
	}
	after, err := Counters(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	if d := after.Since(before, rep.Actions); d.Commits <= 0 || d.PerAction <= 0 {
		t.Errorf("%+v", d)
	}
	if top, err := CheckLedger(t.Context(), db, s.ActorLimit); err != nil || top == 0 {
		t.Errorf("the ledger: %d, %v", top, err)
	}
	if _, err := CheckLedger(t.Context(), db, 1); err == nil {
		t.Error("a sum over the limit was not noticed")
	}
	if err := OwnDatabase(t.Context(), dsn); err == nil || !strings.Contains(err.Error(), "an empty one is needed") {
		t.Errorf("a database in use was accepted: %v", err)
	}
	if _, err := in.Do("audit", "verify"); err != nil {
		t.Error(err)
	}
	if raw, _ := os.ReadFile(in.running[0].LogPath); len(raw) == 0 {
		t.Error("nothing was logged")
	}
}
