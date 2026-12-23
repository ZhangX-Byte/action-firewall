package mysql

import (
	"context"
	"database/sql"
	"os"
	"testing"

	driver "github.com/go-sql-driver/mysql"
)

const migrationsDir = "../../../migrations"

// NewEmptyDatabase creates a private database next to the one in
// ACTION_FIREWALL_MYSQL_DSN, drops it after the test, and returns its DSN.
func NewEmptyDatabase(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("ACTION_FIREWALL_MYSQL_DSN")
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
	name := "af_test_" + randomHex(t, 8)
	cfg.DBName = ""
	admin := OpenTestDB(t, cfg.FormatDSN())
	if _, err := admin.ExecContext(context.Background(),
		"CREATE DATABASE `"+name+"` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "DROP DATABASE `"+name+"`"); err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
	})
	cfg.DBName = name
	return cfg.FormatDSN()
}

// OpenTestDB opens dsn and closes the pool after the test.
func OpenTestDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close db: %v", err)
		}
	})
	return db
}

// NewMigratedDB returns a private database with the current schema.
func NewMigratedDB(t *testing.T) *sql.DB {
	t.Helper()
	db := OpenTestDB(t, NewEmptyDatabase(t))
	if _, err := AutoMigrate(context.Background(), db, migrationsDir); err != nil {
		t.Fatal(err)
	}
	return db
}
