package mysql

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func TestIndexMigrationAddsOnlyIndexes(t *testing.T) {
	db := OpenTestDB(t, NewEmptyDatabase(t))
	upgrade := upTo(t, db, "009_")
	before := schemaOf(t, db)
	if err := New(db).Ready(t.Context()); err == nil || !strings.Contains(err.Error(), "ix_") {
		t.Errorf("ready without the indexes that the queries name: %v", err)
	}
	runMigration(t, db, upgrade)
	after := schemaOf(t, db)
	runMigration(t, db, upgrade)
	if again := schemaOf(t, db); fmt.Sprint(after) != fmt.Sprint(again) {
		t.Errorf("009 changes the schema when it runs again:\n%v\n%v", after, again)
	}
	added := map[string]string{
		"outbox_events":  "KEY `ix_outbox_kind_due` (`kind`,`delivered_at`,`dead_at`,`next_at`)",
		"action_intents": "KEY `ix_intents_created` (`tenant_id`,`created_at`,`action_id`)",
	}
	for name, ddl := range after {
		var left []string
		for _, line := range strings.Split(ddl, "\n") {
			if line = strings.TrimSuffix(line, ","); added[name] != "" && strings.TrimSpace(line) == added[name] {
				delete(added, name)
				continue
			}
			left = append(left, line)
		}
		if want := strings.ReplaceAll(before[name], ",\n", "\n"); strings.Join(left, "\n") != want {
			t.Errorf("009 changes %s:\n%s\n%s", name, want, ddl)
		}
	}
	if len(added) != 0 || len(after) != len(before) {
		t.Errorf("not added: %v", added)
	}
	// Apply remaining additive migrations (010+) and confirm Ready passes.
	for _, path := range migrationFiles(t) {
		runMigration(t, db, path)
	}
	if err := New(db).Ready(t.Context()); err != nil {
		t.Error(err)
	}
	// v0.6 names this one.
	exec(t, db, `SELECT 1 FROM outbox_events FORCE INDEX (ix_outbox_due) LIMIT 0`)
}

// The console asks for the newest actions again and again. That must not read all of them.
func TestListsReadOnlyTheirPage(t *testing.T) {
	db := NewMigratedDB(t)
	ts := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	const rows = 400
	var values []string
	var args []any
	for i := range rows {
		id := fmt.Sprintf("act_%03d", i*7%rows)
		state := staging.Rejected
		if i%100 == 0 {
			state = staging.PendingApproval
		}
		values = append(values, `('t', ?, 'alice', 'refund', ?, ?, 'p1', ?, '{}', '[]', ?, ?, ?)`)
		args = append(args, id, hashOf(id), strings.Repeat("b", 64), string(state), ts.Add(time.Hour), ts.Add(time.Duration(i/2)*time.Second), ts)
	}
	exec(t, db, `INSERT INTO action_intents (tenant_id, action_id, actor_id, tool_name, idempotency_key, action_hash, policy_version, state, action_payload, required_routes, expires_at, created_at, updated_at)
VALUES `+strings.Join(values, ", "), args...)
	exec(t, db, `ANALYZE TABLE action_intents`)

	keys, remarks := planOf(t, db, listQuery("tenant_id = ?", true), "t", 50, 0)
	if !slices.Contains(keys, "ref:ix_intents_created") || !slices.Contains(keys, "eq_ref:PRIMARY") || strings.Contains(remarks, "filesort") {
		t.Errorf("plan %v %s", keys, remarks)
	}
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	read := func() (n int) {
		t.Helper()
		if err := conn.QueryRowContext(t.Context(), `SELECT SUM(variable_value) FROM performance_schema.session_status WHERE variable_name IN ('Handler_read_key', 'Handler_read_next', 'Handler_read_prev', 'Handler_read_rnd_next', 'Handler_read_first', 'Handler_read_last')`).Scan(&n); err != nil {
			t.Skipf("the server does not tell what a session reads: %v", err)
		}
		return n
	}
	idle := -read() + read() // what the question itself reads
	began := read()
	page, err := conn.QueryContext(t.Context(), listQuery("tenant_id = ?", true), "t", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	for page.Next() {
	}
	if err := page.Close(); err != nil {
		t.Fatal(err)
	}
	if n := read() - began - idle; n > rows/2 {
		t.Errorf("a page of 50 of %d actions reads %d rows", rows, n)
	}

	// The order is that of the list, also between actions of the same time.
	store := New(db)
	for _, f := range []ports.ListIntentsFilter{{TenantID: "t", Limit: 60}, {TenantID: "t", Limit: 60, State: staging.Rejected}} {
		var all []staging.Intent
		for {
			f.Offset = len(all)
			got, total, err := store.ListIntents(t.Context(), f)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) == 0 {
				if int64(len(all)) != total {
					t.Errorf("%d of %d actions", len(all), total)
				}
				break
			}
			all = append(all, got...)
		}
		for i := 1; i < len(all); i++ {
			a, b := all[i-1], all[i]
			if a.CreatedAt.Before(b.CreatedAt) || a.CreatedAt.Equal(b.CreatedAt) && a.ActionID <= b.ActionID {
				t.Fatalf("%s %s before %s %s", a.ActionID, a.CreatedAt, b.ActionID, b.CreatedAt)
			}
		}
	}
}
