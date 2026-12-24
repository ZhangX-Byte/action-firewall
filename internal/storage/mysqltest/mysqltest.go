// Package mysqltest gives a test a MySQL database of its own. Workers and sweeps
// act on every tenant, so in a shared database they would take the actions of tests
// that run at the same time.
package mysqltest

import (
	"context"
	"crypto/rand"
	"os"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"

	driver "github.com/go-sql-driver/mysql"
)

// Database is Empty with the current schema.
func Database(t *testing.T, migrationsDir string) (dsn string) {
	t.Helper()
	dsn = Empty(t)
	ctx := context.Background()
	db, err := mysql.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := mysql.AutoMigrate(ctx, db, migrationsDir); err != nil {
		t.Fatal(err)
	}
	return dsn
}

// Empty creates a database next to the one in ACTION_FIREWALL_MYSQL_DSN, drops it
// after the test and returns its DSN. Without that variable the test is skipped, or
// fails if REQUIRE_MYSQL_TESTS is 1.
func Empty(t *testing.T) (dsn string) {
	t.Helper()
	dsn = os.Getenv("ACTION_FIREWALL_MYSQL_DSN")
	if dsn == "" {
		if os.Getenv("REQUIRE_MYSQL_TESTS") == "1" {
			t.Fatal("REQUIRE_MYSQL_TESTS=1 but ACTION_FIREWALL_MYSQL_DSN is not set")
		}
		t.Skip("ACTION_FIREWALL_MYSQL_DSN is not set")
	}
	cfg, err := driver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	admin, err := mysql.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	cfg.DBName = "af_test_" + strings.ToLower(rand.Text())
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE `"+cfg.DBName+"` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "DROP DATABASE `"+cfg.DBName+"`"); err != nil {
			t.Errorf("drop %s: %v", cfg.DBName, err)
		}
	})
	return cfg.FormatDSN()
}
