package mysql

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func hashOf(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func migrationFiles(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(migrationsDir, "*.sql"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("migrations in %s = %v, %v", migrationsDir, paths, err)
	}
	return paths
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func recordedChecksum(t *testing.T, db *sql.DB, name string) string {
	t.Helper()
	var sum string
	if err := db.QueryRowContext(context.Background(), `SELECT checksum FROM schema_migrations WHERE name = ?`, name).Scan(&sum); err != nil {
		t.Fatal(err)
	}
	return sum
}

func assertMigrationLockFree(t *testing.T, db *sql.DB) {
	t.Helper()
	var name string
	if err := db.QueryRowContext(context.Background(), `SELECT DATABASE()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	var free int
	if err := db.QueryRowContext(context.Background(), `SELECT IS_FREE_LOCK(?)`, migrationLockName(name)).Scan(&free); err != nil {
		t.Fatal(err)
	}
	if free != 1 {
		t.Error("the migration lock is still held")
	}
}

func TestAutoMigrateRunsOnceAcrossReplicas(t *testing.T) {
	files := migrationFiles(t)
	dsn := NewEmptyDatabase(t)
	const replicas = 4
	pools := make([]*sql.DB, replicas)
	for i := range pools {
		pools[i] = OpenTestDB(t, dsn)
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		runs = map[string]int{}
	)
	start := make(chan struct{})
	for _, db := range pools {
		wg.Go(func() {
			<-start
			applied, err := AutoMigrate(context.Background(), db, migrationsDir)
			if err != nil {
				t.Errorf("AutoMigrate: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, m := range applied {
				runs[m.Name]++
			}
		})
	}
	close(start)
	wg.Wait()

	for _, path := range files {
		name := filepath.Base(path)
		if runs[name] != 1 {
			t.Errorf("%s ran %d times, want once", name, runs[name])
		}
		content := strings.ReplaceAll(readFile(t, path), "\r\n", "\n")
		if got := recordedChecksum(t, pools[0], name); got != hashOf(content) {
			t.Errorf("%s recorded checksum %s, want the hash of the LF content", name, got)
		}
	}
	assertMigrationLockFree(t, pools[0])
}

func TestAutoMigrateAcceptsChecksumFromWindowsCheckout(t *testing.T) {
	db := NewMigratedDB(t)
	for _, path := range migrationFiles(t) {
		lf := strings.ReplaceAll(readFile(t, path), "\r\n", "\n")
		if _, err := db.ExecContext(context.Background(), `UPDATE schema_migrations SET checksum = ? WHERE name = ?`,
			hashOf(strings.ReplaceAll(lf, "\n", "\r\n")), filepath.Base(path)); err != nil {
			t.Fatal(err)
		}
	}
	applied, err := AutoMigrate(context.Background(), db, migrationsDir)
	if err != nil || len(applied) != 0 {
		t.Fatalf("AutoMigrate over CRLF checksums = %+v, %v, want nothing to do", applied, err)
	}
}

func TestAutoMigrateChecksumVariants(t *testing.T) {
	ctx := context.Background()
	const lf = "-- demo\nCREATE TABLE demo (\n  id INT PRIMARY KEY\n);\n"
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")
	mixed := strings.Replace(lf, "\n", "\r\n", 1)
	db := OpenTestDB(t, NewEmptyDatabase(t))
	dir := t.TempDir()
	path := filepath.Join(dir, "001_demo.sql")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write(crlf)
	applied, err := AutoMigrate(ctx, db, dir)
	if err != nil || len(applied) != 1 || applied[0].Checksum != hashOf(lf) {
		t.Fatalf("first run = %+v, %v, want the LF checksum %s", applied, err, hashOf(lf))
	}
	for _, tc := range []struct{ name, recorded, file string }{
		{"LF record, CRLF file", lf, crlf},
		{"CRLF record, LF file", crlf, lf},
		{"mixed record, same file", mixed, mixed},
	} {
		if _, err := db.ExecContext(ctx, `UPDATE schema_migrations SET checksum = ?`, hashOf(tc.recorded)); err != nil {
			t.Fatal(err)
		}
		write(tc.file)
		if applied, err := AutoMigrate(ctx, db, dir); err != nil || len(applied) != 0 {
			t.Errorf("%s: AutoMigrate = %+v, %v, want nothing to do", tc.name, applied, err)
		}
	}

	write(strings.Replace(lf, "INT", "BIGINT", 1))
	if _, err := AutoMigrate(ctx, db, dir); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("an edited migration must be refused, got %v", err)
	}
	assertMigrationLockFree(t, db)
}

func TestAutoMigrateLockWaitIsBounded(t *testing.T) {
	ctx := context.Background()
	dsn := NewEmptyDatabase(t)
	db := OpenTestDB(t, dsn)
	other, err := OpenTestDB(t, dsn).Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	release, err := lockMigrations(ctx, other, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	begin := time.Now()
	if _, err := autoMigrate(ctx, db, migrationsDir, time.Second); err == nil || !strings.Contains(err.Error(), "migration lock") {
		t.Fatalf("AutoMigrate must give up while another replica migrates, got %v", err)
	}
	if waited := time.Since(begin); waited > 10*time.Second {
		t.Fatalf("AutoMigrate waited %s for the lock", waited)
	}
	var tables int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE()`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Fatalf("AutoMigrate created %d tables without the lock", tables)
	}

	release()
	if _, err := AutoMigrate(ctx, db, migrationsDir); err != nil {
		t.Fatalf("AutoMigrate after the lock was released: %v", err)
	}
}

func TestAutoMigrateReleasesLockAfterFailure(t *testing.T) {
	db := OpenTestDB(t, NewEmptyDatabase(t))
	db.SetMaxOpenConns(1) // also proves that one connection is enough
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "001_broken.sql"), []byte("CREATE TABLE broken (;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := AutoMigrate(ctx, db, dir); err == nil || !strings.Contains(err.Error(), "001_broken.sql") {
		t.Fatalf("a broken migration must be reported by name, got %v", err)
	}
	assertMigrationLockFree(t, db)
}
