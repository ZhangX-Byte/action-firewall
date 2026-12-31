// Package mysql is the MySQL 8.4 / InnoDB repository for the generic Action
// Intent state machine. It owns the tables of the files in migrations/. The
// types it implements are declared in internal/ports.
// Every transaction runs at READ COMMITTED; correctness relies on row locks
// (SELECT ... FOR UPDATE) and state-conditioned UPDATEs, not on isolation.
package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
	driver "github.com/go-sql-driver/mysql"
)

type Store struct {
	db      *sql.DB
	repeats atomic.Int64 // transactions that ran again, see database.InTx
	lifecycle.Actions
}

func New(db *sql.DB) *Store {
	s := &Store{db: db}
	s.Actions.DB = database{s}
	return s
}

func (s *Store) DB() *sql.DB { return s.db }

const (
	// sessionTimeout is how long MySQL keeps the transaction of a host that has
	// disappeared, in seconds. Its row locks hide an action from every sweep. A
	// wait_timeout in the DSN replaces it.
	sessionTimeout = "60"
	// maxIdleTime closes unused connections before MySQL does.
	maxIdleTime = 20 * time.Second
)

var errDSN = errors.New("the MySQL DSN does not have the form user:password@tcp(host:port)/database?option=value")

// Open opens MySQL with parseTime and UTC forced on, so DATETIME(6) values
// round-trip as UTC time.Time.
func Open(ctx context.Context, dsn string) (*sql.DB, error) {
	cfg, err := driver.ParseDSN(dsn)
	if err != nil {
		return nil, errDSN // the driver quotes the part that it does not understand, which can be the password
	}
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	cfg.MultiStatements = false
	if _, set := cfg.Params["wait_timeout"]; !set {
		if err := cfg.Apply(driver.AddParam("wait_timeout", sessionTimeout)); err != nil {
			return nil, fmt.Errorf("configure MySQL session: %w", err)
		}
	}
	connector, err := driver.NewConnector(cfg)
	if err != nil {
		return nil, fmt.Errorf("open MySQL: %w", err)
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(8)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(maxIdleTime)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping MySQL: %w", err)
	}
	return db, nil
}

// Ready reports whether the database answers and has the tables and indexes of this version.
// It reads no rows.
func (s *Store) Ready(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT i.reconcile_count, g.round, s.key_id, e.format_version, a.last_query_result, o.dead_at, u.settled,
  r.report_hash, h.seq, c.reason, v.beats, w.evaluations, i.escalated_at, g.delegation_id, t.assigned_at, d.ended_by, n.closed_at, l.last_hash, j.result
FROM action_intents i FORCE INDEX (ix_intents_created, ix_intents_tenant_tool_time), approval_grants g, idempotency_slots s, audit_events e, execution_attempts a, outbox_events o FORCE INDEX (ix_outbox_kind_due), usage_ledger u,
  policy_releases r, policy_heads h, policy_activations c, policy_versions v, policy_shadow_stats w,
  approval_reassignments t, approval_delegations d, audit_anchors n, audit_anchor_chains l, audit_jobs j LIMIT 0`)
	if err != nil {
		return fmt.Errorf("check schema: %w", err)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	watchRows, err := s.db.QueryContext(ctx, `SELECT wr.watch_version, wh.seq, wa.watch_version, aa.notify_status, ad.include_summary, ar.read_at
FROM watch_releases wr, watch_heads wh, watch_activations wa, action_alerts aa FORCE INDEX (ix_alerts_tenant_time), alert_deliveries ad, alert_reads ar LIMIT 0`)
	if err != nil {
		return fmt.Errorf("check watch schema: %w", err)
	}
	if err := watchRows.Close(); err != nil {
		return err
	}
	rows, err = s.db.QueryContext(ctx, "SELECT item_id,revision,payload FROM console_catalog LIMIT 0")
	if err != nil {
		return fmt.Errorf("check catalog schema: %w", err)
	}
	return rows.Close()
}

// ApplyMigration executes a migration file statement by statement on one
// connection (session variables used by the migration must persist).
func ApplyMigration(ctx context.Context, db *sql.DB, script string) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return applyMigration(ctx, conn, script)
}

func applyMigration(ctx context.Context, conn *sql.Conn, script string) error {
	for _, stmt := range splitStatements(script) {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migration statement %.60q: %w", stmt, err)
		}
	}
	return nil
}

func splitStatements(script string) []string {
	var lines []string
	for _, line := range strings.Split(script, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed == "" || strings.HasPrefix(trimmed, "--") {
			continue
		}
		lines = append(lines, line)
	}
	var out []string
	for _, stmt := range strings.Split(strings.Join(lines, "\n"), ";") {
		if stmt = strings.TrimSpace(stmt); stmt != "" {
			out = append(out, stmt)
		}
	}
	return out
}

type querier interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	if s == nil || s.db == nil {
		return errors.New("nil MySQL store")
	}
	return inTx(ctx, s.db, fn)
}

type beginner interface {
	BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
}

func inTx(ctx context.Context, db beginner, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	return nil
}

// inASCII reports whether an ascii column can contain the values. MySQL answers a
// comparison with others by an error instead of finding nothing.
func inASCII(values ...string) bool {
	return !slices.ContainsFunc(values, func(v string) bool { return !columns.ValidASCII(v, len(v)) })
}

func utc(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

func now(t time.Time) time.Time {
	if t.IsZero() {
		return utc(time.Now())
	}
	return utc(t)
}

func nullString(v string) sql.NullString { return sql.NullString{String: v, Valid: v != ""} }

func nullJSON(v []byte) any {
	if len(v) == 0 {
		return nil
	}
	return string(v)
}

func duplicateKey(err error) (string, bool) {
	var me *driver.MySQLError
	if errors.As(err, &me) && me.Number == 1062 {
		return me.Message, true
	}
	return "", false
}
