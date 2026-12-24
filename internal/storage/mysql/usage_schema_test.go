package mysql

import (
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestUsageLedgerMigrationKeepsV04Rows(t *testing.T) {
	db := OpenTestDB(t, NewEmptyDatabase(t))
	files := migrationFiles(t)
	upgrade := slices.IndexFunc(files, func(path string) bool { return strings.HasPrefix(filepath.Base(path), "006_") })
	if upgrade < 0 {
		t.Fatal("migration 006 is missing")
	}
	for _, path := range files[:upgrade] {
		runMigration(t, db, path)
	}
	ts := time.Date(2026, 1, 2, 3, 4, 5, 678901000, time.UTC)
	hash := strings.Repeat("b", 64)
	exec(t, db, `INSERT INTO action_intents (tenant_id, action_id, actor_id, tool_name, idempotency_key, action_hash, policy_version,
  state, action_payload, required_routes, reservations, expires_at, version, created_at, updated_at)
VALUES ('租户甲', 'act_1', 'alice', 'refund', ?, ?, 'p1', 'APPROVED', '{"n":1}', '[]', '{"counters":{"c":3}}', ?, 3, ?, ?)`, hash, hash, ts, ts, ts)
	exec(t, db, `INSERT INTO idempotency_slots (tenant_id, idempotency_key, current_action_id, generation, created_at, updated_at)
VALUES ('租户甲', ?, 'act_1', 1, ?, ?)`, hash, ts, ts)

	tables := schemaOf(t, db)
	rows := func() string {
		t.Helper()
		var out string
		if err := db.QueryRow(`SELECT JSON_ARRAY(` + before008(intentColumns) + `, (SELECT current_action_id FROM idempotency_slots)) FROM action_intents`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := rows()
	runMigration(t, db, files[upgrade])
	exec(t, db, `INSERT INTO usage_ledger VALUES ('租户甲', 'refund', 'day', 's', 'user/alice', ?, 5, 7, ?)`, ts, ts)
	runMigration(t, db, files[upgrade])
	if after := rows(); after != before {
		t.Errorf("rows changed:\n%s\n%s", before, after)
	}
	var sums string
	if err := db.QueryRow(`SELECT CONCAT(reserved, ' ', settled) FROM usage_ledger`).Scan(&sums); err != nil || sums != "5 7" {
		t.Errorf("after the second run the ledger has %q, %v", sums, err)
	}
	after := schemaOf(t, db)
	if after["usage_ledger"] == "" {
		t.Error("usage_ledger is missing")
	}
	delete(after, "usage_ledger")
	if fmt.Sprint(after) != fmt.Sprint(tables) {
		t.Errorf("006 changes other tables:\n%v\n%v", tables, after)
	}
}

func TestUsageLedgerConstraints(t *testing.T) {
	db := NewMigratedDB(t)
	ts := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	base := []any{"t", "refund", "day", "s1", "user/alice", ts, int64(1), int64(2), ts}
	const insert = `INSERT INTO usage_ledger VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	exec(t, db, insert, base...)
	for name, tc := range map[string]struct {
		column int
		value  any
		ok     bool
	}{
		"the same key":        {8, ts.Add(time.Hour), false},
		"another tenant":      {0, "T", true},
		"another tool":        {1, "payout", true},
		"counted submissions": {2, "#submissions", true},
		"another spec":        {3, "", true},
		"case of principal":   {4, "user/Alice", true},
		"trailing space":      {4, "user/alice ", true},
		"longest principal":   {4, strings.Repeat("角", 255), true},
		"too long":            {4, strings.Repeat("a", 256), false},
		"another window":      {5, time.Unix(0, 0).UTC(), true},
	} {
		row := slices.Clone(base)
		row[tc.column] = tc.value
		if _, err := db.Exec(insert, row...); (err == nil) != tc.ok {
			t.Errorf("%s: %v, allowed: %v", name, err, tc.ok)
		}
	}
	for name, tc := range map[string]struct {
		set string
		ok  bool
	}{
		"negative reserved": {"reserved = -1", false},
		"negative settled":  {"settled = -1", false},
		"largest":           {fmt.Sprintf("reserved = %d, settled = %[1]d", int64(math.MaxInt64)), true},
	} {
		if _, err := db.Exec(`UPDATE usage_ledger SET ` + tc.set); (err == nil) != tc.ok {
			t.Errorf("%s: %v, allowed: %v", name, err, tc.ok)
		}
	}
	// Go sorts keys by bytes, and rows must be locked in the order of the index.
	rows, err := db.Query(`SELECT principal FROM usage_ledger WHERE tenant_id = 't' AND tool_name = 'refund' AND limit_name = 'day' AND spec = 's1' ORDER BY principal`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var order []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			t.Fatal(err)
		}
		order = append(order, p)
	}
	if !slices.IsSorted(order) || len(order) < 4 {
		t.Errorf("order of principals: %q", order)
	}
}
