package mysql

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func runMigration(t *testing.T, db *sql.DB, path string) {
	t.Helper()
	if err := ApplyMigration(context.Background(), db, readFile(t, path)); err != nil {
		t.Fatalf("%s: %v", filepath.Base(path), err)
	}
}

// schemaOf returns the definition of every table.
func schemaOf(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	rows, err := db.Query(`SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE()`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, ddl string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow("SHOW CREATE TABLE `"+name+"`").Scan(&name, &ddl); err != nil {
			t.Fatal(err)
		}
		out[name] = ddl
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func exec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("%.60s: %v", query, err)
	}
}

// Operators may apply the files by hand and again with AutoMigrate, so every one
// must be repeatable, also after later ones.
func TestMigrationsAreRepeatable(t *testing.T) {
	db := OpenTestDB(t, NewEmptyDatabase(t))
	for _, path := range migrationFiles(t) {
		runMigration(t, db, path)
		once := schemaOf(t, db)
		runMigration(t, db, path)
		if twice := schemaOf(t, db); fmt.Sprint(once) != fmt.Sprint(twice) {
			t.Errorf("%s changes the schema when it runs again:\n%v\n%v", filepath.Base(path), once, twice)
		}
	}
	first := schemaOf(t, db)
	for _, path := range migrationFiles(t) {
		runMigration(t, db, path)
	}
	if again := schemaOf(t, db); fmt.Sprint(first) != fmt.Sprint(again) {
		t.Errorf("the second pass over all migrations changed the schema:\n%v\n%v", first, again)
	}
	for _, table := range []string{"execution_attempts", "audit_events", "outbox_events", "usage_ledger", "policy_releases",
		"policy_heads", "policy_activations", "policy_versions", "policy_shadow_stats", "approval_reassignments", "approval_delegations",
		"audit_anchors", "audit_anchor_chains", "audit_jobs",
		"watch_releases", "watch_heads", "watch_activations", "action_alerts", "alert_deliveries", "alert_reads"} {
		if first[table] == "" {
			t.Errorf("table %s is missing", table)
		}
	}
}

func TestReliableExecutionMigrationKeepsV03Rows(t *testing.T) {
	ctx := context.Background()
	db := OpenTestDB(t, NewEmptyDatabase(t))
	files := migrationFiles(t)
	upgrade := slices.IndexFunc(files, func(path string) bool { return strings.HasPrefix(filepath.Base(path), "005_") })
	if upgrade < 0 {
		t.Fatal("migration 005 is missing")
	}
	for _, path := range files[:upgrade] {
		runMigration(t, db, path)
	}

	ts := time.Date(2026, 1, 2, 3, 4, 5, 678901000, time.UTC)
	hash := strings.Repeat("b", 64)
	states := map[staging.State]string{staging.Created: "", staging.PendingApproval: "", staging.Approved: "", staging.Rechecking: "",
		staging.Executing: "", staging.Succeeded: "", staging.Failed: staging.FailurePreExecution, staging.Expired: "",
		staging.Rejected: "", staging.Quarantined: "", staging.Unknown: staging.FailureDownstreamPending}
	for state, class := range states {
		id := "act_" + string(state)
		key := hashOf(id)
		exec(t, db, `INSERT INTO action_intents (tenant_id, action_id, actor_id, tool_name, idempotency_key, action_hash, policy_version,
  state, failure_class, action_payload, required_routes, expires_at, version, created_at, updated_at)
VALUES ('租户甲', ?, 'alice', 'refund', ?, ?, 'p1', ?, ?, '{"n":1}', '["finance"]', ?, 3, ?, ?)`,
			id, key, hash, string(state), nullString(class), ts, ts, ts)
		exec(t, db, `INSERT INTO idempotency_slots VALUES ('租户甲', ?, ?, 1, ?, ?)`, key, id, ts, ts)
		exec(t, db, `INSERT INTO approval_grants VALUES ('租户甲', ?, 'finance', ?, 'p1', 'bob', ?, NULL, ?, ?)`, id, hash, "apr_"+string(state), ts, ts)
	}
	store := New(db)
	// The store itself needs all migrations, so the rows are compared as JSON.
	columns := strings.Split(before008(intentColumns), ",")
	columns = slices.DeleteFunc(columns, func(c string) bool {
		return slices.Contains([]string{"approval_rules", "approval_round", "reservations", "lease_owner", "lease_until", "next_run_at",
			"claim_count", "reconcile_count"}, strings.TrimSpace(c))
	})
	rowOf := func(id string) string {
		t.Helper()
		var row string
		if err := db.QueryRow(`SELECT JSON_ARRAY(`+strings.Join(columns, ",")+`) FROM action_intents WHERE action_id = ?`, id).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	before := map[staging.State]string{}
	for state := range states {
		before[state] = rowOf("act_" + string(state))
	}

	for range 2 {
		for _, path := range files[upgrade:] {
			runMigration(t, db, path)
		}
		for state := range states {
			id := "act_" + string(state)
			if got := rowOf(id); got != before[state] {
				t.Errorf("%s changed:\n%s\n%s", state, before[state], got)
			}
			if it, err := store.GetIntent(ctx, "租户甲", id); err != nil || it.State != state || it.Version != 3 || it.ApprovalRound != 1 {
				t.Errorf("%s is read as %+v, %v", state, it, err)
			}
			var fresh bool
			if err := db.QueryRow(`SELECT approval_round = 1 AND claim_count = 0 AND reconcile_count = 0 AND approval_rules IS NULL
  AND reservations IS NULL AND lease_owner IS NULL AND lease_until IS NULL AND next_run_at IS NULL
  AND (SELECT round = 1 FROM approval_grants g WHERE g.tenant_id = i.tenant_id AND g.action_id = i.action_id)
  AND (SELECT key_id IS NULL FROM idempotency_slots s WHERE s.tenant_id = i.tenant_id AND s.idempotency_key = i.idempotency_key)
FROM action_intents i WHERE action_id = ?`, id).Scan(&fresh); err != nil {
				t.Fatal(err)
			}
			if !fresh {
				t.Errorf("%s: a new column has an unexpected value", state)
			}
		}
	}
	// The rows can be worked with.
	sweep := ports.SweepInput{Limit: 100, Now: ts.Add(time.Hour), Effects: func(it staging.Intent) (ports.Effects, error) {
		return ports.Effects{Audit: []audit.Event{{TenantID: it.TenantID, ActionID: it.ActionID, EventType: "x", State: string(it.State), OccurredAt: ts}}}, nil
	}}
	if got, err := store.ExpireOverdue(ctx, sweep); err != nil || len(got) != 2 {
		t.Errorf("ExpireOverdue = %d rows, %v, want PENDING_APPROVAL and APPROVED", len(got), err)
	}
	if got, err := store.ReleaseExpiredLeases(ctx, ports.LeaseSweepInput{SweepInput: sweep, LegacyExecutionLease: time.Minute}); err != nil || len(got) != 2 {
		t.Errorf("ReleaseExpiredLeases = %d rows, %v, want RECHECKING and EXECUTING", len(got), err)
	}
}

func TestReliableExecutionConstraints(t *testing.T) {
	db := NewMigratedDB(t)
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	hash := strings.Repeat("b", 64)
	exec(t, db, `INSERT INTO action_intents (tenant_id, action_id, actor_id, tool_name, idempotency_key, action_hash, policy_version,
  state, action_payload, required_routes, expires_at, created_at, updated_at)
VALUES ('t', 'a', 'alice', 'refund', ?, ?, 'p1', 'FAILED', '{}', '[]', ?, ?, ?)`, hash, hash, ts, ts, ts)
	const grant = `INSERT INTO approval_grants (tenant_id, action_id, route_id, round, action_hash, policy_version, approved_by, token_id, approved_at, expires_at)
VALUES ('t', 'a', 'finance', ?, ?, 'p1', 'bob', ?, ?, ?)`
	const event = `INSERT INTO audit_events (tenant_id, action_id, seq, event_id, event_type, occurred_at, payload, prev_hash, event_hash, format_version)
VALUES ('t', ?, ?, ?, 'x', ?, ?, ?, ?, 1)`
	// The JSON type would sort the keys and break the hash.
	const payload = `{"z":1,"a":"\u003c审批\u003e",  "n":1.0}`
	for _, step := range []struct {
		name  string
		ok    bool
		query string
		args  []any
	}{
		{"NOT_APPLIED", true, `UPDATE action_intents SET failure_class = 'NOT_APPLIED'`, nil},
		{"DOWNSTREAM_PENDING", true, `UPDATE action_intents SET failure_class = 'DOWNSTREAM_PENDING'`, nil},
		{"unknown class", false, `UPDATE action_intents SET failure_class = 'BOGUS'`, nil},
		{"round 1", true, grant, []any{1, hash, "apr_1", ts, ts}},
		{"round 2", true, grant, []any{2, hash, "apr_2", ts, ts}},
		{"round 2 twice", false, grant, []any{2, hash, "apr_3", ts, ts}},
		{"token twice", false, grant, []any{3, hash, "apr_1", ts, ts}},
		{"event without an intent", true, event, []any{"other", 1, "evt_1", ts, payload, hash, hash}},
		{"sequence number twice", false, event, []any{"other", 1, "evt_2", ts, payload, hash, hash}},
		{"event id twice", false, event, []any{"other", 2, "evt_1", ts, payload, hash, hash}},
	} {
		if _, err := db.Exec(step.query, step.args...); (err == nil) != step.ok {
			t.Errorf("%s: %v, allowed: %v", step.name, err, step.ok)
		}
	}
	var got string
	if err := db.QueryRow(`SELECT payload FROM audit_events`).Scan(&got); err != nil || got != payload {
		t.Errorf("payload came back as %s, %v", got, err)
	}
}

// A process that is ready must be able to work, so an old schema is not enough.
func TestReadyNeedsTheTablesOfThisVersion(t *testing.T) {
	db := OpenTestDB(t, NewEmptyDatabase(t))
	store := New(db)
	if err := store.Ready(t.Context()); err == nil {
		t.Fatal("ready without tables")
	}
	if _, err := AutoMigrate(t.Context(), db, migrationsDir); err != nil {
		t.Fatal(err)
	}
	if err := store.Ready(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Each step takes one table away and gives it back under the name it needs.
	for _, table := range append(append(append(slices.Clone(governanceTables), operationTables...), watchTables...), "usage_ledger") {
		exec(t, db, "RENAME TABLE "+table+" TO gone")
		if err := store.Ready(t.Context()); err == nil {
			t.Errorf("ready without %s", table)
		}
		exec(t, db, "RENAME TABLE gone TO "+table)
		if err := store.Ready(t.Context()); err != nil {
			t.Errorf("not ready with %s: %v", table, err)
		}
	}
	exec(t, db, "ALTER TABLE action_intents DROP COLUMN reconcile_count")
	if err := store.Ready(t.Context()); err == nil {
		t.Error("ready without a column")
	}
}
