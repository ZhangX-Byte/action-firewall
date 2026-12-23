// Package mysql is the MySQL 8.4 / InnoDB repository for the generic Action
// Intent state machine. It owns three tables: idempotency_slots,
// action_intents and approval_grants (migrations/002_generic_intents_mysql.sql).
// Every transaction runs at READ COMMITTED; correctness relies on row locks
// (SELECT ... FOR UPDATE) and state-conditioned UPDATEs, not on isolation.
package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"action-firewall/internal/staging"
	driver "github.com/go-sql-driver/mysql"
)

var (
	ErrNotFound      = errors.New("intent not found")
	ErrConflict      = errors.New("intent state conflict")
	ErrReplay        = errors.New("nonce already used")
	ErrExpired       = errors.New("intent approval window has expired")
	ErrTokenReused   = errors.New("approval token already used")
	ErrInvalidRoute  = errors.New("approval route is not required for this intent")
	ErrGrantMismatch = errors.New("approval grant is not bound to the current action hash and policy version")
	ErrInvalidInput  = errors.New("invalid intent repository input")
)

var (
	asciiIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,128}$`)
	hex64Pattern   = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

func validASCIIID(v string) bool { return asciiIDPattern.MatchString(v) }
func validHex64(v string) bool   { return hex64Pattern.MatchString(v) }

func validUTF8ID(v string) bool {
	if v == "" || len(v) > 128 || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// ConflictError reports the current state and version when a CAS update
// affected no rows (for example a second approver or a concurrent executor).
type ConflictError struct {
	Current        staging.State
	CurrentVersion uint64
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("intent state conflict: current state is %s", e.Current)
}

func (e *ConflictError) Is(target error) bool { return target == ErrConflict }

type Store struct {
	db *sql.DB
}

func New(db *sql.DB) *Store { return &Store{db: db} }

func (s *Store) DB() *sql.DB { return s.db }

// Open opens MySQL with parseTime and UTC forced on, so DATETIME(6) values
// round-trip as UTC time.Time.
func Open(ctx context.Context, dsn string) (*sql.DB, error) {
	cfg, err := driver.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse MySQL DSN: %w", err)
	}
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	cfg.MultiStatements = false
	connector, err := driver.NewConnector(cfg)
	if err != nil {
		return nil, fmt.Errorf("open MySQL: %w", err)
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(8)
	db.SetConnMaxLifetime(30 * time.Minute)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping MySQL: %w", err)
	}
	return db, nil
}

// OpenFromEnv opens the database named by ACTION_FIREWALL_MYSQL_DSN. The DSN
// is runtime configuration and never enters source control.
func OpenFromEnv(ctx context.Context) (*sql.DB, error) {
	dsn := os.Getenv("ACTION_FIREWALL_MYSQL_DSN")
	if dsn == "" {
		return nil, errors.New("ACTION_FIREWALL_MYSQL_DSN is not set")
	}
	return Open(ctx, dsn)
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
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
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
