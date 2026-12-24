package mysql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	sqldriver "database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	// migrationLockWait is how long a replica waits for another one to migrate.
	migrationLockWait    = 2 * time.Minute
	migrationLockRelease = 5 * time.Second
)

// AppliedMigration records one migration file executed by AutoMigrate.
type AppliedMigration struct {
	Name      string
	Checksum  string
	AppliedAt time.Time
}

// AutoMigrate ensures schema_migrations exists and applies every *.sql file in
// dir in lexical filename order, recording the SHA-256 checksum of its content
// with LF line endings. Already applied migrations are skipped (idempotent). If
// a recorded migration's content changes, AutoMigrate fails closed.
//
// Replicas that start together take turns: a MySQL named lock lets one of them
// migrate while the others wait for at most migrationLockWait.
func AutoMigrate(ctx context.Context, db *sql.DB, dir string) ([]AppliedMigration, error) {
	return autoMigrate(ctx, db, dir, migrationLockWait)
}

func autoMigrate(ctx context.Context, db *sql.DB, dir string, lockWait time.Duration) ([]AppliedMigration, error) {
	if db == nil {
		return nil, errors.New("nil database")
	}
	if dir == "" {
		return nil, errors.New("migrations directory is required")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read migrations dir %q: %w", dir, err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, fmt.Errorf("no .sql migrations found in %q", dir)
	}

	// Everything below runs on the connection that owns the lock. If that session
	// dies, MySQL releases the lock and the migration stops with it.
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("open migration connection: %w", err)
	}
	defer conn.Close()
	release, err := lockMigrations(ctx, conn, lockWait)
	if err != nil {
		return nil, err
	}
	defer release()

	const createSchemaMigrations = `CREATE TABLE IF NOT EXISTS schema_migrations (
    name       VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    checksum   CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    applied_at DATETIME(6) NOT NULL,
    PRIMARY KEY (name)
) ENGINE = InnoDB`
	if _, err := conn.ExecContext(ctx, createSchemaMigrations); err != nil {
		return nil, fmt.Errorf("ensure schema_migrations: %w", err)
	}

	existing := make(map[string]string)
	rows, err := conn.QueryContext(ctx, `SELECT name, checksum FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("list schema_migrations: %w", err)
	}
	for rows.Next() {
		var name, sum string
		if err := rows.Scan(&name, &sum); err != nil {
			rows.Close()
			return nil, err
		}
		existing[name] = sum
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	var applied []AppliedMigration
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", name, err)
		}
		script := toLF(raw)
		sum := checksum(script)
		if prev, ok := existing[name]; ok {
			if !slices.Contains([]string{sum, checksum(raw), checksum(toCRLF(script))}, prev) {
				return nil, fmt.Errorf("migration %s checksum mismatch: recorded=%s current=%s", name, prev, sum)
			}
			continue
		}
		if err := applyMigration(ctx, conn, string(script)); err != nil {
			return nil, fmt.Errorf("apply migration %s: %w", name, err)
		}
		ts := utc(time.Now())
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO schema_migrations (name, checksum, applied_at) VALUES (?, ?, ?)`,
			name, sum, ts); err != nil {
			return nil, fmt.Errorf("record migration %s: %w", name, err)
		}
		applied = append(applied, AppliedMigration{Name: name, Checksum: sum, AppliedAt: ts})
	}
	return applied, nil
}

func checksum(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func toLF(content []byte) []byte { return bytes.ReplaceAll(content, []byte("\r\n"), []byte("\n")) }

// toCRLF rebuilds what a Windows checkout of LF content looked like. Databases
// first migrated from one have the checksum of that form on record.
func toCRLF(lf []byte) []byte { return bytes.ReplaceAll(lf, []byte("\n"), []byte("\r\n")) }

// migrationLockName scopes the lock to one database, because MySQL named locks
// are global to the server. The hash keeps it within 64 characters; lower case
// covers servers where the case of a database name does not matter.
func migrationLockName(database string) string {
	return "af_migrate_" + checksum([]byte(strings.ToLower(database)))[:32]
}

// lockMigrations takes the migration lock on conn, waiting for at most wait.
func lockMigrations(ctx context.Context, conn *sql.Conn, wait time.Duration) (release func(), err error) {
	var database sql.NullString
	if err := conn.QueryRowContext(ctx, `SELECT DATABASE()`).Scan(&database); err != nil {
		return nil, fmt.Errorf("read database name: %w", err)
	}
	if !database.Valid {
		return nil, errors.New("the MySQL DSN does not name a database")
	}
	name := migrationLockName(database.String)

	deadline := time.Now().Add(wait)
	for {
		// One second at a time, so a readTimeout in the DSN cannot cut the wait off.
		var got sql.NullInt64
		if err := conn.QueryRowContext(ctx, `SELECT GET_LOCK(?, 1)`, name).Scan(&got); err != nil {
			discard(conn)
			return nil, fmt.Errorf("take migration lock: %w", err)
		}
		if !got.Valid {
			discard(conn)
			return nil, errors.New("take migration lock: MySQL could not grant it")
		}
		if got.Int64 == 1 {
			break
		}
		if !time.Now().Before(deadline) {
			return nil, fmt.Errorf("another process has held the migration lock of %s for more than %s", database.String, wait)
		}
	}

	return func() {
		// Also release after ctx was cancelled; the pool may reuse this session.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), migrationLockRelease)
		defer cancel()
		var released sql.NullInt64
		err := conn.QueryRowContext(ctx, `SELECT RELEASE_LOCK(?)`, name).Scan(&released)
		if err != nil || released.Int64 != 1 {
			discard(conn)
		}
	}, nil
}

// discard closes the session behind conn instead of returning it to the pool,
// which makes MySQL drop every lock it holds.
func discard(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return sqldriver.ErrBadConn })
}
