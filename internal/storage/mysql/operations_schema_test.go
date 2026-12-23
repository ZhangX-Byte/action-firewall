package mysql

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
)

var operationTables = []string{"approval_reassignments", "approval_delegations", "audit_anchors", "audit_anchor_chains", "audit_jobs"}

// before008 leaves out the columns that migration 008 adds.
func before008(columns string) string {
	return strings.Replace(columns, " round_started_at, escalated_at,", "", 1)
}

func TestApprovalOperationsMigrationKeepsPartARows(t *testing.T) {
	db := OpenTestDB(t, NewEmptyDatabase(t))
	upgrade := upTo(t, db, "008_")
	ts := time.Date(2026, 1, 2, 3, 4, 5, 678901000, time.UTC)
	hash := strings.Repeat("b", 64)
	exec(t, db, `INSERT INTO action_intents (tenant_id, action_id, actor_id, tool_name, idempotency_key, action_hash, policy_version,
  state, action_payload, required_routes, manual_resolved_by, manual_resolved_at, quarantine_reviewed_by, quarantine_reviewed_at, expires_at, version, created_at, updated_at)
VALUES ('租户甲', 'act_1', 'alice', 'refund', ?, ?, 'p1', 'PENDING_APPROVAL', '{"n":1}', '["ops"]', 'Bob ', ?, 'erin', ?, ?, 3, ?, ?)`, hash, hash, ts, ts, ts, ts, ts)
	exec(t, db, `INSERT INTO approval_grants (tenant_id, action_id, route_id, round, action_hash, policy_version, approved_by, token_id, approved_at, expires_at)
VALUES ('租户甲', 'act_1', 'ops', 1, ?, 'p1', 'Bob', 'apr_1', ?, ?)`, hash, ts, ts)
	exec(t, db, `INSERT INTO audit_events (tenant_id, action_id, seq, event_id, event_type, occurred_at, payload, prev_hash, event_hash, format_version)
VALUES ('租户甲', 'act_1', 1, 'evt_1', 'x', ?, '{}', ?, ?, 1)`, ts, hash, hash)
	tables := schemaOf(t, db)
	rows := func() string {
		t.Helper()
		var out string
		if err := db.QueryRow(`SELECT JSON_ARRAY(` + before008(intentColumns) + `, (SELECT JSON_ARRAY(route_id, round, approved_by, token_id, token_hash, approved_at) FROM approval_grants),
  (SELECT COUNT(*) FROM audit_events)) FROM action_intents`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := rows()
	runMigration(t, db, upgrade)
	once := schemaOf(t, db)
	runMigration(t, db, upgrade)
	if twice := schemaOf(t, db); fmt.Sprint(once) != fmt.Sprint(twice) {
		t.Errorf("008 changes the schema when it runs again:\n%v\n%v", once, twice)
	}
	if after := rows(); after != before {
		t.Errorf("rows changed:\n%s\n%s", before, after)
	}
	it, err := New(db).GetIntent(t.Context(), "租户甲", "act_1")
	if err != nil || it.ManualResolvedBy != "Bob " || it.RoundStartedAt != nil || it.EscalatedAt != nil {
		t.Errorf("the row is read as %+v, %v", it, err)
	}

	for _, name := range operationTables {
		if once[name] == "" {
			t.Errorf("table %s is missing", name)
		}
		delete(once, name)
	}
	added := []string{"`ix_intents_escalation`", "`ix_audit_occurred`", "`round_started_at` datetime(6) DEFAULT NULL", "`escalated_at` datetime(6) DEFAULT NULL",
		"`on_behalf_of` varchar(128)", "`delegation_id` varchar(128)", "`chk_grant_delegation`"}
	people := []string{"`manual_resolved_by`", "`quarantine_reviewed_by`", "`approved_by`"}
	comparable := func(ddl string) string {
		var lines []string
		for _, line := range strings.Split(ddl, "\n") {
			line = strings.TrimSuffix(line, ",")
			if slices.ContainsFunc(added, func(s string) bool { return strings.Contains(line, s) }) {
				continue
			}
			if slices.ContainsFunc(people, func(s string) bool { return strings.HasPrefix(strings.TrimSpace(line), s) }) {
				line = strings.NewReplacer("ascii COLLATE ascii_bin", "X", "utf8mb4 COLLATE utf8mb4_0900_bin", "X").Replace(line)
			}
			lines = append(lines, strings.NewReplacer("_utf8mb4'", "'", "_ascii'", "'").Replace(line))
		}
		return strings.Join(lines, "\n")
	}
	for name, ddl := range tables {
		if comparable(once[name]) != comparable(ddl) {
			t.Errorf("008 changes %s:\n%s\n%s", name, ddl, once[name])
		}
		delete(once, name)
	}
	if len(once) != 0 {
		t.Errorf("008 adds unexpected tables: %v", once)
	}
}

func TestApprovalOperationsConstraints(t *testing.T) {
	db := NewMigratedDB(t)
	ts := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	hash := strings.Repeat("b", 64)
	exec(t, db, `INSERT INTO action_intents (tenant_id, action_id, actor_id, tool_name, idempotency_key, action_hash, policy_version,
  state, action_payload, required_routes, expires_at, created_at, updated_at) VALUES ('t', 'a', 'alice', 'refund', ?, ?, 'p1', 'PENDING_APPROVAL', '{}', '[]', ?, ?, ?)`, hash, hash, ts, ts, ts)
	const delegation = `INSERT INTO approval_delegations (tenant_id, delegation_id, route_id, delegator, delegate, reason, created_at, ends_at) VALUES ('t', ?, 'ops', ?, ?, '', ?, ?)`
	const grant = `INSERT INTO approval_grants (tenant_id, action_id, route_id, round, action_hash, policy_version, approved_by, on_behalf_of, delegation_id, token_id, approved_at, expires_at)
VALUES ('t', 'a', 'ops', ?, ?, 'p1', ?, ?, ?, ?, ?, ?)`
	const assignment = `INSERT INTO approval_reassignments VALUES ('t', ?, 'ops', ?, 'dave', 'bob', '', ?)`
	const anchor = `INSERT INTO audit_anchors VALUES (?, 1, 1, ?, ?, ?)`
	const line = `INSERT INTO audit_anchor_chains VALUES ('t', 'a', ?, ?, ?, 1)`
	for _, step := range []struct {
		name  string
		ok    bool
		query string
		args  []any
	}{
		{"14 days", true, delegation, []any{"d1", "bob", "dave", ts, ts.Add(14 * 24 * time.Hour)}},
		{"longer", false, delegation, []any{"d2", "bob", "dave", ts, ts.Add(14*24*time.Hour + time.Microsecond)}},
		{"no time", false, delegation, []any{"d2", "bob", "dave", ts, ts}},
		{"one person", false, delegation, []any{"d2", "bob", "bob", ts, ts.Add(time.Hour)}},
		{"names differ by a space", true, delegation, []any{"d3", "bob", "bob ", ts, ts.Add(time.Hour)}},
		{"the same id", false, delegation, []any{"d1", "bob", "dave", ts, ts.Add(time.Hour)}},
		{"ended by nobody", false, `UPDATE approval_delegations SET ended_at = ?`, []any{ts}},
		{"grant", true, grant, []any{1, hash, "审批人", nil, nil, "t1", ts, ts}},
		{"delegated grant", true, grant, []any{2, hash, "dave", "bob", "d1", "t2", ts, ts}},
		{"a grant for somebody without a delegation", false, grant, []any{3, hash, "dave", "bob", nil, "t3", ts, ts}},
		{"reassignment", true, assignment, []any{"a", 1, ts}},
		{"of the next round", true, assignment, []any{"a", 2, ts}},
		{"twice in a round", false, assignment, []any{"a", 1, ts}},
		{"of an unknown action", false, assignment, []any{"b", 1, ts}},
		{"anchor", true, anchor, []any{ts, hash, hash, ts}},
		{"the hour twice", false, anchor, []any{ts, hash, hash, ts}},
		{"line", true, line, []any{1, ts, hash}},
		{"a chain twice in an hour", false, line, []any{2, ts, hash}},
		{"an event in two anchors", false, line, []any{1, ts.Add(time.Hour), hash}},
	} {
		if _, err := db.Exec(step.query, step.args...); (err == nil) != step.ok {
			t.Errorf("%s: %v, allowed: %v", step.name, err, step.ok)
		}
	}
}

func TestApprovalOperationsFollowAnIndex(t *testing.T) {
	db := NewMigratedDB(t)
	ts := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	hash := strings.Repeat("b", 64)
	for i := range 60 {
		at := ts.Add(time.Duration(i) * time.Minute)
		id := fmt.Sprintf("act_%d", i)
		var round any
		if i%2 == 0 {
			round = at
		}
		exec(t, db, `INSERT INTO action_intents (tenant_id, action_id, actor_id, tool_name, idempotency_key, action_hash, policy_version,
  state, action_payload, required_routes, round_started_at, expires_at, created_at, updated_at) VALUES ('t', ?, 'alice', 'refund', ?, ?, 'p1', 'PENDING_APPROVAL', '{}', '[]', ?, ?, ?, ?)`,
			id, hashOf(id), hash, round, at.Add(time.Hour), at, at)
		exec(t, db, `INSERT INTO audit_events (tenant_id, action_id, seq, event_id, event_type, occurred_at, payload, prev_hash, event_hash, format_version)
VALUES ('t', ?, 1, ?, 'x', ?, '{}', ?, ?, 1)`, id, "evt_"+id, at, hash, hash)
		exec(t, db, `INSERT INTO audit_anchor_chains VALUES ('t', ?, 1, ?, ?, 1)`, id, at.Truncate(time.Hour).Add(time.Duration(i)*time.Hour), hash)
		exec(t, db, `INSERT INTO outbox_events (event_id, tenant_id, action_id, kind, payload, next_at, delivered_at, created_at) VALUES (?, 't', ?, 'x', '{}', ?, ?, ?)`, id, id, at, round, at)
		exec(t, db, `INSERT INTO usage_ledger VALUES ('t', 'refund', 'day', 's', ?, ?, ?, 0, ?)`, id, at, i%2, at)
	}
	exec(t, db, `ANALYZE TABLE action_intents, audit_events, audit_anchor_chains, outbox_events, usage_ledger`)
	for _, tc := range []struct {
		name, key, query string
		args             []any
		sorts            bool
	}{
		{"waiting rounds", "range:ix_intents_escalation", escalatableQuery, []any{"refund", ts, ts, 10}, false},
		{"rounds without a time", "range:ix_intents_escalation", escalatableOldQuery, []any{"refund", ts, ts, 10}, false},
		{"events of an hour", "range:ix_audit_occurred", anchorChainsQuery, []any{ts, ts, ts.Add(time.Minute)}, true},
		{"lines of an hour", "range:uq_anchor_line", anchoredChainsQuery, []any{ts, "t", "t", "act_1", 10}, false},
		{"delivered messages", "range:ix_outbox_due", deliveredQuery, []any{ts, 10}, false},
		{"ended windows", "range:ix_usage_window", endedUsageQuery, []any{ts, 10}, false},
	} {
		keys, remarks := planOf(t, db, tc.query, tc.args...)
		if !slices.Contains(keys, tc.key) || slices.ContainsFunc(keys, func(k string) bool { return strings.HasPrefix(k, "ALL:") && !tc.sorts }) ||
			!tc.sorts && (strings.Contains(remarks, "filesort") || strings.Contains(remarks, "temporary")) {
			t.Errorf("%s: %v %s, want %s", tc.name, keys, remarks, tc.key)
		}
	}
}

// Somebody who can write to the tables cuts, removes and rewrites chains. The lines say so.
func TestAnchorsShowWhatIsGone(t *testing.T) {
	db := NewMigratedDB(t)
	store := New(db)
	ts := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	for _, id := range []string{"cut", "gone", "kept", "rewritten"} {
		for range 2 {
			if err := store.AppendAudit(t.Context(), audit.Event{TenantID: "t", ActionID: id, EventType: "x", OccurredAt: ts}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, closed, err := store.CloseAnchor(t.Context(), ports.CloseAnchorInput{Now: ts.Add(time.Hour + ports.AnchorDelay)}); err != nil || !closed {
		t.Fatal(closed, err)
	}
	exec(t, db, `DELETE FROM audit_events WHERE action_id = 'gone' OR action_id = 'cut' AND seq = 2`)
	exec(t, db, `UPDATE audit_events SET event_hash = ? WHERE action_id = 'rewritten' AND seq = 2`, strings.Repeat("c", 64))
	lines, err := store.AnchoredChains(t.Context(), ts, audit.ChainHead{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	var fits []string
	for _, c := range lines {
		if c.Stored == c.Hash {
			fits = append(fits, c.ActionID)
		} else if (c.Stored == "") != (c.ActionID != "rewritten") {
			t.Errorf("%s: stored %q", c.ActionID, c.Stored)
		}
	}
	if len(lines) != 4 || !slices.Equal(fits, []string{"kept"}) {
		t.Errorf("%d lines, intact: %v", len(lines), fits)
	}
}
