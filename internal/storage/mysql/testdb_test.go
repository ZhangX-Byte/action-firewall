package mysql

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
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

// PutV03 inserts a row the way v0.3 left it: without a lease, a next run or an
// attempt. ApprovalRules are the exception, NULL when empty.
func PutV03(t *testing.T, db *sql.DB, it staging.Intent, holdsSlot bool) {
	t.Helper()
	routes, err := json.Marshal(append([]string{}, it.RequiredRoutes...))
	if err != nil {
		t.Fatal(err)
	}
	exec(t, db, `INSERT INTO action_intents (tenant_id, action_id, actor_id, subject_id, tool_name, idempotency_key, nonce_hash,
  action_hash, policy_version, state, failure_class, failure_reason, action_payload, required_routes, approval_rules, executor_id,
  execution_attempt_id, expires_at, version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		it.TenantID, it.ActionID, it.ActorID, nullString(it.SubjectID), it.ToolName, it.IdempotencyKey, nullString(it.NonceHash),
		it.ActionHash, it.PolicyVersion, string(it.State), nullString(it.FailureClass), nullString(it.FailureReason), string(it.ActionPayload),
		string(routes), nullJSON(it.ApprovalRules), nullString(it.ExecutorID), nullString(it.ExecutionAttemptID),
		utc(it.ExpiresAt), it.Version, utc(it.CreatedAt), utc(it.UpdatedAt))
	if holdsSlot {
		exec(t, db, `INSERT INTO idempotency_slots (tenant_id, idempotency_key, current_action_id, generation, created_at, updated_at)
VALUES (?, ?, ?, 1, ?, ?)`, it.TenantID, it.IdempotencyKey, it.ActionID, utc(it.CreatedAt), utc(it.UpdatedAt))
	}
}

func randomHex(t *testing.T, bytes int) string {
	t.Helper()
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}
