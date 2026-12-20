package mysql

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// AppliedMigration records one migration file executed by AutoMigrate.
type AppliedMigration struct {
	Name      string
	Checksum  string
	AppliedAt time.Time
}

// AutoMigrate ensures schema_migrations exists and applies every *.sql file in
// dir in lexical filename order, recording its SHA-256 checksum. Already
// applied migrations are skipped (idempotent). If a recorded migration's file
// checksum changes, AutoMigrate fails closed.
func AutoMigrate(ctx context.Context, db *sql.DB, dir string) ([]AppliedMigration, error) {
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

	const createSchemaMigrations = `CREATE TABLE IF NOT EXISTS schema_migrations (
    name       VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    checksum   CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    applied_at DATETIME(6) NOT NULL,
    PRIMARY KEY (name)
) ENGINE = InnoDB`
	if _, err := db.ExecContext(ctx, createSchemaMigrations); err != nil {
		return nil, fmt.Errorf("ensure schema_migrations: %w", err)
	}

	existing := make(map[string]string)
	rows, err := db.QueryContext(ctx, `SELECT name, checksum FROM schema_migrations`)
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
		sumBytes := sha256.Sum256(raw)
		sum := hex.EncodeToString(sumBytes[:])
		if prev, ok := existing[name]; ok {
			if prev != sum {
				return nil, fmt.Errorf("migration %s checksum mismatch: recorded=%s current=%s", name, prev, sum)
			}
			continue
		}
		if err := ApplyMigration(ctx, db, string(raw)); err != nil {
			return nil, fmt.Errorf("apply migration %s: %w", name, err)
		}
		ts := utc(time.Now())
		if _, err := db.ExecContext(ctx,
			`INSERT INTO schema_migrations (name, checksum, applied_at) VALUES (?, ?, ?)`,
			name, sum, ts); err != nil {
			return nil, fmt.Errorf("record migration %s: %w", name, err)
		}
		applied = append(applied, AppliedMigration{Name: name, Checksum: sum, AppliedAt: ts})
	}
	return applied, nil
}
