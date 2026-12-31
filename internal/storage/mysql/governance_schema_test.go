package mysql

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
)

var governanceTables = []string{"policy_releases", "policy_heads", "policy_activations", "policy_versions", "policy_shadow_stats"}

// upTo applies every migration before the one with this prefix and returns the path
// of that one.
func upTo(t *testing.T, db *sql.DB, prefix string) string {
	t.Helper()
	files := migrationFiles(t)
	i := slices.IndexFunc(files, func(path string) bool { return strings.HasPrefix(filepath.Base(path), prefix) })
	if i < 0 {
		t.Fatalf("migration %s is missing", prefix)
	}
	for _, path := range files[:i] {
		runMigration(t, db, path)
	}
	return files[i]
}

func TestPolicyGovernanceMigrationKeepsV05Rows(t *testing.T) {
	db := OpenTestDB(t, NewEmptyDatabase(t))
	upgrade := upTo(t, db, "007_")
	ts := time.Date(2026, 1, 2, 3, 4, 5, 678901000, time.UTC)
	hash := strings.Repeat("b", 64)
	exec(t, db, `INSERT INTO action_intents (tenant_id, action_id, actor_id, tool_name, idempotency_key, action_hash, policy_version,
  state, action_payload, required_routes, reservations, expires_at, version, created_at, updated_at)
VALUES ('租户甲', 'act_1', 'alice', 'refund', ?, ?, 'p1', 'PENDING_APPROVAL', '{"n":1}', '["ops"]', '{"counters":{"c":3}}', ?, 3, ?, ?)`, hash, hash, ts, ts, ts)
	exec(t, db, `INSERT INTO idempotency_slots (tenant_id, idempotency_key, current_action_id, generation, created_at, updated_at)
VALUES ('租户甲', ?, 'act_1', 1, ?, ?)`, hash, ts, ts)
	exec(t, db, `INSERT INTO usage_ledger VALUES ('租户甲', 'refund', 'day', 's', 'user/alice', ?, 5, 7, ?)`, ts, ts)

	tables := schemaOf(t, db)
	rows := func() string {
		t.Helper()
		var out string
		if err := db.QueryRow(`SELECT JSON_ARRAY(` + before008(intentColumns) + `, (SELECT JSON_ARRAY(current_action_id, generation, key_id, updated_at) FROM idempotency_slots),
  (SELECT JSON_ARRAY(reserved, settled) FROM usage_ledger)) FROM action_intents`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := rows()
	runMigration(t, db, upgrade)
	exec(t, db, `INSERT INTO policy_heads (tool_name, seq, updated_at) VALUES ('refund', 0, ?)`, ts)
	exec(t, db, `INSERT INTO policy_versions (tool_name, policy_version, current_since) VALUES ('refund', 'p1', ?)`, ts)
	once := schemaOf(t, db)
	runMigration(t, db, upgrade)
	if twice := schemaOf(t, db); fmt.Sprint(once) != fmt.Sprint(twice) {
		t.Errorf("007 changes the schema when it runs again:\n%v\n%v", once, twice)
	}
	if after := rows(); after != before {
		t.Errorf("rows changed:\n%s\n%s", before, after)
	}
	var kept int
	if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM policy_heads) + (SELECT COUNT(*) FROM policy_versions)`).Scan(&kept); err != nil || kept != 2 {
		t.Errorf("after the second run %d rows are left, %v, want 2", kept, err)
	}

	// Everything else is as before, apart from three indexes. The server prints a check
	// constraint with another character set after any ALTER TABLE.
	for _, name := range governanceTables {
		if once[name] == "" {
			t.Errorf("table %s is missing", name)
		}
		delete(once, name)
	}
	without := func(ddl string) string {
		return strings.Join(slices.DeleteFunc(strings.Split(ddl, "\n"), func(line string) bool {
			return strings.Contains(line, "`ix_intents_policy`") || strings.Contains(line, "`ix_intents_tool_time`") || strings.Contains(line, "`ix_slots_key`")
		}), "\n")
	}
	for name, ddl := range tables {
		// The new key may have become the last line, which has no comma.
		plain := strings.NewReplacer(",\n", "\n", "_utf8mb4'", "'", "_ascii'", "'").Replace
		if plain(without(once[name])) != plain(ddl) {
			t.Errorf("007 changes %s:\n%s\n%s", name, ddl, once[name])
		}
		delete(once, name)
	}
	if len(once) != 0 {
		t.Errorf("007 adds unexpected tables: %v", once)
	}
}

func TestPolicyGovernanceConstraints(t *testing.T) {
	db := NewMigratedDB(t)
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	hash := strings.Repeat("b", 64)
	const draft = `INSERT INTO policy_releases (tool_name, release_id, state, policy_text, author, created_at, updated_at) VALUES (?, ?, 'DRAFT', ?, ?, ?, ?)`
	const checked = `UPDATE policy_releases SET policy_version = 'v2-1', base = '%s', report = '{}', report_hash = '%[1]s', validated_at = NOW(6) WHERE release_id = '%s'`
	largest := strings.Repeat("#", 64<<10)
	for _, step := range []struct {
		name  string
		ok    bool
		query string
		args  []any
	}{
		{"draft", true, draft, []any{"refund", "rel_1", largest, "root", ts, ts}},
		{"the same id for another tool", true, draft, []any{"payout", "rel_1", "x", "root", ts, ts}},
		{"the same id twice", false, draft, []any{"refund", "rel_1", "x", "root", ts, ts}},
		{"second draft", true, draft, []any{"refund", "rel_2", "x", "审批人", ts, ts}},
		{"unknown state", false, `UPDATE policy_releases SET state = 'LIVE' WHERE release_id = 'rel_1'`, nil},
		{"validated without a report", false, `UPDATE policy_releases SET state = 'VALIDATED' WHERE release_id = 'rel_1'`, nil},
		{"reports", true, fmt.Sprintf(checked, hash, "rel_1"), nil},
		{"report of the second", true, fmt.Sprintf(checked, hash, "rel_2"), nil},
		{"active without a reviewer", false, `UPDATE policy_releases SET state = 'ACTIVE' WHERE tool_name = 'refund' AND release_id = 'rel_1'`, nil},
		{"reviewed by the author", false, `UPDATE policy_releases SET state = 'APPROVED', reviewer = author, reviewed_at = NOW(6) WHERE tool_name = 'refund' AND release_id = 'rel_1'`, nil},
		{"one in shadow", true, `UPDATE policy_releases SET state = 'SHADOW' WHERE tool_name = 'refund' AND release_id = 'rel_1'`, nil},
		{"two in shadow", false, `UPDATE policy_releases SET state = 'SHADOW' WHERE tool_name = 'refund' AND release_id = 'rel_2'`, nil},
		{"shadow of another tool", true, `UPDATE policy_releases SET state = 'SHADOW' WHERE tool_name = 'payout'`, nil},
		{"one active", true, `UPDATE policy_releases SET state = 'ACTIVE', reviewer = 'boss', reviewed_at = NOW(6) WHERE tool_name = 'refund' AND release_id = 'rel_1'`, nil},
		{"two active", false, `UPDATE policy_releases SET state = 'ACTIVE', reviewer = 'boss', reviewed_at = NOW(6) WHERE tool_name = 'refund' AND release_id = 'rel_2'`, nil},
		{"two retired", true, `UPDATE policy_releases SET state = 'RETIRED', reviewer = 'boss', reviewed_at = NOW(6) WHERE tool_name = 'refund'`, nil},

		{"head", true, `INSERT INTO policy_heads (tool_name, seq, updated_at) VALUES ('refund', 0, ?)`, []any{ts}},
		{"a release before any activation", false, `UPDATE policy_heads SET release_id = 'rel_1'`, nil},
		{"an unknown release", false, `UPDATE policy_heads SET seq = 1, release_id = 'rel_9'`, nil},
		{"activated", true, `UPDATE policy_heads SET seq = 1, release_id = 'rel_1'`, nil},
		{"back to the files", true, `UPDATE policy_heads SET seq = 2, release_id = NULL`, nil},
		{"activation", true, `INSERT INTO policy_activations VALUES ('refund', 1, 'rel_1', 'boss', '', ?)`, []any{ts}},
		{"files without a reason", false, `INSERT INTO policy_activations VALUES ('refund', 2, NULL, 'boss', '', ?)`, []any{ts}},
		{"files", true, `INSERT INTO policy_activations VALUES ('refund', 2, NULL, 'boss', 'broken', ?)`, []any{ts}},
		{"the same seq", false, `INSERT INTO policy_activations VALUES ('refund', 2, NULL, 'boss', 'broken', ?)`, []any{ts}},
		{"seq 0", false, `INSERT INTO policy_activations VALUES ('refund', 0, NULL, 'boss', 'broken', ?)`, []any{ts}},

		{"version", true, `INSERT INTO policy_versions (tool_name, policy_version, current_since) VALUES ('refund', 'v2-1', ?)`, []any{ts}},
		{"two versions since the same time", false, `INSERT INTO policy_versions (tool_name, policy_version, current_since) VALUES ('refund', 'v2-2', ?)`, []any{ts}},
		{"another tool at the same time", true, `INSERT INTO policy_versions (tool_name, policy_version, current_since) VALUES ('payout', 'v2-1', ?)`, []any{ts}},

		{"count", true, `INSERT INTO policy_shadow_stats VALUES ('refund', 'rel_1', ?, 'allow', 'deny', 1)`, []any{ts}},
		{"unknown decision", false, `INSERT INTO policy_shadow_stats VALUES ('refund', 'rel_1', ?, 'allow', 'maybe', 1)`, []any{ts}},
	} {
		if _, err := db.Exec(step.query, step.args...); (err == nil) != step.ok {
			t.Errorf("%s: %v, allowed: %v", step.name, err, step.ok)
		}
	}
	var length int
	if err := db.QueryRow(`SELECT LENGTH(policy_text) FROM policy_releases WHERE tool_name = 'refund' AND release_id = 'rel_1'`).Scan(&length); err != nil || length != len(largest) {
		t.Errorf("the largest policy came back with %d bytes, %v", length, err)
	}
}

// The reads that section 11 adds have to follow an index, or a sweep would lock or
// read every waiting action.
func TestPolicyGovernanceIndexes(t *testing.T) {
	db := NewMigratedDB(t)
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	hash := strings.Repeat("b", 64)
	for i := range 60 {
		state, version := "PENDING_APPROVAL", "p1"
		if i%3 == 0 {
			state = "SUCCEEDED"
		}
		if i%10 == 1 {
			version = "p0"
		}
		key := hashOf(fmt.Sprint(i))
		exec(t, db, `INSERT INTO action_intents (tenant_id, action_id, actor_id, tool_name, idempotency_key, action_hash, policy_version,
  state, action_payload, required_routes, expires_at, created_at, updated_at) VALUES ('t', ?, 'alice', 'refund', ?, ?, ?, ?, '{}', '[]', ?, ?, ?)`,
			fmt.Sprintf("act_%d", i), key, hash, version, state, ts.Add(time.Hour), ts, ts)
		exec(t, db, `INSERT INTO idempotency_slots VALUES ('t', ?, ?, 1, ?, ?, ?)`, key, fmt.Sprintf("act_%d", i), ts, ts, nullString([]string{"", "k1", "k2"}[i%3]))
	}
	exec(t, db, `ANALYZE TABLE action_intents, idempotency_slots`)
	for i := range 20 {
		tool := fmt.Sprintf("tool_%d", i)
		exec(t, db, `INSERT INTO policy_heads (tool_name, seq, updated_at) VALUES (?, 0, ?)`, tool, ts)
		for v := range 3 {
			exec(t, db, `INSERT INTO policy_versions (tool_name, policy_version, current_since) VALUES (?, ?, ?)`, tool, fmt.Sprint("v", v), ts.Add(time.Duration(v)*time.Second))
		}
	}
	exec(t, db, `ANALYZE TABLE policy_heads, policy_versions`)
	slots := func(f ports.SlotFilter) (string, []any) { f.Limit = 10; return slotsPage(f) }
	firstPage, firstArgs := slots(ports.SlotFilter{KeyID: "k1"})
	nextPage, nextArgs := slots(ports.SlotFilter{KeyID: "k1", After: &ports.Slot{TenantID: "t", Key: hash, UpdatedAt: ts}})
	newest, newestArgs := slots(ports.SlotFilter{Newest: true})
	unnamed, unnamedArgs := slots(ports.SlotFilter{After: &ports.Slot{TenantID: "t", Key: hash, UpdatedAt: ts}})
	for _, tc := range []struct {
		name, key, query string
		args             []any
	}{
		{"next version of waiting actions", "range:ix_intents_policy", nextVersionQuery, []any{"refund", "p0"}},
		{"outdated actions", "range:ix_intents_policy", outdatedRetriesQuery, []any{"refund", "p0", ts, ts, 10}},
		{"outdated actions that were never tried", "ref:ix_intents_policy", outdatedUntriedQuery, []any{"refund", "p0", ts, 10}},
		{"latest actions", "range:ix_intents_tool_time", recentQuery, []any{"refund", ts, 10}},
		{"latest tenant actions", "range:ix_intents_tenant_tool_time", tenantRecentQuery, []any{"t", "refund", ts, 10}},
		{"key ids", "range:ix_slots_key", slotKeyIDsQuery, nil},
		{"slots of a key", "ref:ix_slots_key", firstPage, firstArgs},
		{"next slots of a key", "range:ix_slots_key", nextPage, nextArgs},
		{"newest slots without a key", "ref:ix_slots_key", newest, newestArgs},
		{"next slots without a key", "range:ix_slots_key", unnamed, unnamedArgs},
		{"head for a decision", "const:PRIMARY", headQuery + ` FOR SHARE`, []any{"tool_1"}},
		{"current version", "ref:uq_versions_current", currentVersionQuery, []any{"tool_1"}},
		{"current version for a change", "ref:uq_versions_current", currentVersionQuery + ` FOR UPDATE`, []any{"tool_1"}},
		{"all heads", "ref:uq_versions_current", fmt.Sprintf(headsQuery, ", ?"), []any{"tool_1", "tool_2"}},
	} {
		keys, remarks := planOf(t, db, tc.query, tc.args...)
		if !slices.Contains(keys, tc.key) || strings.Contains(remarks, "filesort") || strings.Contains(remarks, "temporary") {
			t.Errorf("%s: %v %s, want %s without sorting", tc.name, keys, remarks, tc.key)
		}
	}
}
