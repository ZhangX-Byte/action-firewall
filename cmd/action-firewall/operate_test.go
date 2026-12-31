package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

func appendEvents(t *testing.T, log ports.AuditLog, tenant, action string, n int) {
	t.Helper()
	for i := range n {
		if err := log.AppendAudit(t.Context(), audit.Event{EventType: fmt.Sprintf("test.%d", i), OccurredAt: time.Now(), TenantID: tenant, ActionID: action}); err != nil {
			t.Fatal(err)
		}
	}
}

// brokenLog changes some records and cannot read others.
type brokenLog struct {
	ports.AuditLog
	err error
}

func (l brokenLog) AuditChain(ctx context.Context, tenant, action string, after uint64, limit int) ([]audit.Record, error) {
	if action == "act_unreadable" {
		return nil, l.err
	}
	records, err := l.AuditLog.AuditChain(ctx, tenant, action, after, limit)
	for i := range records {
		if records[i].Seq == 2 && strings.HasPrefix(action, "act_edited") {
			records[i].Payload = bytes.Replace(records[i].Payload, []byte("test.1"), []byte("test.9"), 1)
		}
	}
	return records, err
}

func exitCode(err error) int {
	var exit *exitError
	if errors.As(err, &exit) {
		return exit.code
	}
	if err != nil {
		return -1
	}
	return 0
}

func TestVerifyAudit(t *testing.T) {
	store := memory.New()
	appendEvents(t, store, "acme", "act_1", 3)
	appendEvents(t, store, "acme", "act_2", 1)
	appendEvents(t, store, "bravo", "act_edited_1", 3)
	appendEvents(t, store, "bravo", "act_edited_2", 2)
	appendEvents(t, store, "carol", "act_unreadable", 1)
	log := brokenLog{AuditLog: store, err: errors.New("connection lost")}
	for _, tc := range []struct {
		tenant, action string
		code           int
		says           []string
	}{
		{"acme", "", 0, []string{"2 chains with 4 events verified, 0 broken"}},
		{"acme", "act_1", 0, []string{"1 chains with 3 events verified, 0 broken"}},
		{"bravo", "", exitBrokenChain, []string{"bravo/act_edited_1 seq 2", "bravo/act_edited_2 seq 2", "2 broken"}},
		{"bravo", "act_1", exitUnverified, nil}, // a typo must not look like a success
		{"nobody", "", exitUnverified, nil},
		{"carol", "", exitUnverified, nil},
		{"", "", exitUnverified, []string{"bravo/act_edited_1 seq 2"}},
	} {
		var out bytes.Buffer
		err := verifyAudit(t.Context(), log, tc.tenant, tc.action, &out)
		if exitCode(err) != tc.code {
			t.Errorf("%q %q: %v\n%s", tc.tenant, tc.action, err, &out)
		}
		for _, text := range tc.says {
			if !strings.Contains(out.String(), text) {
				t.Errorf("%q %q does not say %q:\n%s", tc.tenant, tc.action, text, &out)
			}
		}
	}
	var out bytes.Buffer
	if err := verifyAudit(t.Context(), memory.New(), "", "", &out); err != nil || !strings.Contains(out.String(), "0 chains") {
		t.Errorf("a new installation: %v %s", err, &out)
	}
}

func TestVerifyAuditReadsEveryPage(t *testing.T) {
	store := memory.New()
	appendEvents(t, store, "acme", "act_long", ports.MaxBatch+5)
	for i := range ports.MaxBatch + 5 {
		appendEvents(t, store, "bravo", fmt.Sprintf("act_%d", i), 1)
	}
	var out bytes.Buffer
	want := fmt.Sprintf("%d chains with %d events verified, 0 broken", ports.MaxBatch+6, 2*(ports.MaxBatch+5))
	if err := verifyAudit(t.Context(), store, "", "", &out); err != nil || !strings.Contains(out.String(), want) {
		t.Fatalf("%v %s, want %s", err, &out, want)
	}
}

func TestMigrateV18RequiresTenantPreviewIndex(t *testing.T) {
	const current = "../../migrations"
	legacy := t.TempDir()
	files, err := filepath.Glob(current + "/*_mysql.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		name := filepath.Base(path)
		if name >= "013_" {
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(legacy, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dsn := mysqltest.Empty(t)
	t.Setenv("ACTION_FIREWALL_MYSQL_DSN", dsn)
	db, err := mysql.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := mysql.AutoMigrate(t.Context(), db, legacy); err != nil {
		t.Fatal(err)
	}
	store := mysql.New(db)
	if err := store.Ready(t.Context()); err == nil || !strings.Contains(err.Error(), "ix_intents_tenant_tool_time") {
		t.Fatalf("unexpected readiness for v1.8: %v", err)
	}
	var out bytes.Buffer
	if err := runMigrate([]string{"-migrations", legacy}, &out); err == nil || !strings.Contains(err.Error(), "-migrations") || strings.Contains(out.String(), "up to date") {
		t.Fatalf("old migration directory: %v, %s", err, &out)
	}
	for _, tenant := range []string{"acme", "bravo"} {
		_, err := db.Exec(`INSERT INTO action_intents (tenant_id, action_id, actor_id, tool_name, idempotency_key, action_hash,
			policy_version, state, action_payload, required_routes, expires_at, created_at, updated_at)
			VALUES (?, 'act_1', 'alice', 'refund', ?, ?, 'p1', 'PENDING_APPROVAL', '{}', '["ops"]', NOW(), NOW(), NOW())`,
			tenant, strings.Repeat("a", 64), strings.Repeat("b", 64))
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"applied 013_", "0 new migrations"} {
		out.Reset()
		if err := runMigrate([]string{"-migrations", current}, &out); err != nil || !strings.Contains(out.String(), want) {
			t.Fatalf("upgrade: %v, %s", err, &out)
		}
		if err := store.Ready(t.Context()); err != nil {
			t.Fatal(err)
		}
		for _, tenant := range []string{"acme", "bravo"} {
			items, err := store.RecentDecisions(t.Context(), ports.RecentFilter{TenantID: tenant, ToolName: "refund", Limit: 10})
			if err != nil || len(items) != 1 || items[0].TenantID != tenant || items[0].ActionID != "act_1" {
				t.Fatalf("tenant preview after upgrade: %+v, %v", items, err)
			}
		}
	}
}

func TestMigrateAndVerifyCommands(t *testing.T) {
	dsn := mysqltest.Database(t, "../../migrations")
	db, err := mysql.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// The tables refer to each other, so the order would change with every migration.
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var tables string
	if err := conn.QueryRowContext(t.Context(), "SELECT GROUP_CONCAT(table_name) FROM information_schema.tables WHERE table_schema = DATABASE()").Scan(&tables); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{"SET SESSION foreign_key_checks = 0", "DROP TABLE " + tables, "SET SESSION foreign_key_checks = 1"} {
		if _, err := conn.ExecContext(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	_ = conn.Close()
	t.Setenv("ACTION_FIREWALL_MYSQL_DSN", dsn)
	command := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(args, nil, &out)
		return out.String(), err
	}
	if out, err := command("migrate", "-migrations", "../../migrations"); err != nil || !strings.Contains(out, "applied 005") {
		t.Fatalf("migrate: %v\n%s", err, out)
	}
	if out, err := command("migrate", "-migrations", "../../migrations"); err != nil || !strings.Contains(out, "0 new") {
		t.Fatalf("migrate again: %v\n%s", err, out)
	}
	if _, err := command("migrate", "-migrations", t.TempDir()); err == nil {
		t.Error("migrated without migrations")
	}

	appendEvents(t, mysql.New(db), "acme", "act_1", 3)
	appendEvents(t, mysql.New(db), "bravo", "act_1", 2)
	if out, err := command("audit", "verify"); err != nil || !strings.Contains(out, "2 chains with 5 events verified") {
		t.Fatalf("verify: %v\n%s", err, out)
	}
	if _, err := db.Exec("DELETE FROM audit_events WHERE tenant_id = 'bravo' AND seq = 1"); err != nil {
		t.Fatal(err)
	}
	if out, err := command("audit", "verify"); exitCode(err) != exitBrokenChain || !strings.Contains(out, "bravo/act_1 seq 2: gap") {
		t.Errorf("a missing event: %v\n%s", err, out)
	}
	if out, err := command("audit", "verify", "-tenant", "acme"); err != nil {
		t.Errorf("verify one tenant: %v\n%s", err, out)
	}
	for _, args := range [][]string{{"audit"}, {"audit", "verify", "-action", "act_1"}, {"audit", "verify", "acme"}} {
		if _, err := command(args...); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
	t.Setenv("ACTION_FIREWALL_MYSQL_DSN", "")
	if _, err := command("audit", "verify"); exitCode(err) != exitUnverified {
		t.Errorf("without a database: %v", err)
	}
}
