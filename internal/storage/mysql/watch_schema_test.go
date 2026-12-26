package mysql

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var watchTables = []string{"watch_releases", "watch_heads", "watch_activations", "action_alerts", "alert_deliveries", "alert_reads"}

func TestWatchAlertsMigrationIsAdditiveAndNoFKToIntents(t *testing.T) {
	db := OpenTestDB(t, NewEmptyDatabase(t))
	upgrade := upTo(t, db, "010_")
	before := schemaOf(t, db)

	runMigration(t, db, upgrade)
	after := schemaOf(t, db)
	runMigration(t, db, upgrade)
	if twice := schemaOf(t, db); fmt.Sprint(after) != fmt.Sprint(twice) {
		t.Errorf("010 changes the schema when it runs again:\n%v\n%v", after, twice)
	}

	// Verify 010 modifies zero pre-existing tables.
	for name, ddl := range before {
		if after[name] != ddl {
			t.Errorf("010 unexpectedly altered existing table %s:\n%s\n%s", name, ddl, after[name])
		}
		delete(after, name)
	}
	for _, name := range watchTables {
		if after[name] == "" {
			t.Errorf("010 did not create table %s", name)
		}
		delete(after, name)
	}
	if len(after) != 0 {
		t.Errorf("010 added unexpected tables: %v", after)
	}

	ts := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)
	// Confirm action_alerts has NO foreign key back to action_intents (decoupled C+ guarantee).
	exec(t, db, `INSERT INTO action_alerts (
		tenant_id, alert_id, action_id, tool_name, actor_id, target_type, target_id,
		watch_id, watch_name, watch_version, severity, stage, matched_fields,
		decision_at_alert, state_at_alert, shadow_mode, notify_status, created_at, updated_at
	) VALUES ('t1', 'alt_1', 'act_nonexistent', 'execute_sql', 'alice', 'db', 'prod',
		'w1', 'Delete Watch', 'wv1', 'critical', 'submitted', '["arguments.sql"]',
		'allow', 'APPROVED', FALSE, 'PENDING', ?, ?)`, ts, ts)

	// Verify CHECK constraints and single-ACTIVE virtual column constraint.
	hash := strings.Repeat("c", 64)
	const insRel = `INSERT INTO watch_releases (
		tenant_id, tool_name, release_id, state, watches_text, watch_version, base_version,
		report, report_hash, author, reason, created_at, activated_at, updated_at
	) VALUES (?, ?, ?, ?, 'v', 'wv1', 'wv0', '{}', ?, 'lead', ?, ?, ?, ?)`
	for _, tc := range []struct {
		name  string
		ok    bool
		query string
		args  []any
	}{
		{"invalid alert severity", false, `UPDATE action_alerts SET severity = 'fatal' WHERE alert_id = 'alt_1'`, nil},
		{"invalid alert notify_status", false, `UPDATE action_alerts SET notify_status = 'SENT' WHERE alert_id = 'alt_1'`, nil},
		{"duplicate watch+stage on same action", false, `INSERT INTO action_alerts (
			tenant_id, alert_id, action_id, tool_name, actor_id, target_type, target_id,
			watch_id, watch_name, watch_version, severity, stage, matched_fields,
			decision_at_alert, state_at_alert, shadow_mode, notify_status, created_at, updated_at
		) VALUES ('t1', 'alt_2', 'act_nonexistent', 'execute_sql', 'alice', 'db', 'prod',
			'w1', 'Delete Watch', 'wv1', 'critical', 'submitted', '[]',
			'allow', 'APPROVED', FALSE, 'NONE', ?, ?)`, []any{ts, ts}},
		{"active release t1", true, insRel, []any{"t1", "execute_sql", "r1", "ACTIVE", hash, "init", ts, ts, ts}},
		{"second active release same tenant+tool", false, insRel, []any{"t1", "execute_sql", "r2", "ACTIVE", hash, "dup", ts, ts, ts}},
		{"active release different tenant+same tool", true, insRel, []any{"t2", "execute_sql", "r1", "ACTIVE", hash, "init", ts, ts, ts}},
		{"empty publish reason forbidden", false, insRel, []any{"t1", "execute_sql", "r3", "RETIRED", hash, "", ts, ts, ts}},
	} {
		if _, err := db.Exec(tc.query, tc.args...); (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}

	// Verify index plan for tenant alert listing uses ix_alerts_tenant_time without filesort.
	for i := range 40 {
		exec(t, db, `INSERT INTO action_alerts (
			tenant_id, alert_id, action_id, tool_name, actor_id, target_type, target_id,
			watch_id, watch_name, watch_version, severity, stage, matched_fields,
			decision_at_alert, state_at_alert, shadow_mode, notify_status, created_at, updated_at
		) VALUES ('t1', ?, ?, 'execute_sql', 'alice', 'db', 'prod',
			'w1', 'Watch', 'wv1', 'high', 'submitted', '[]',
			'allow', 'APPROVED', FALSE, 'NONE', ?, ?)`,
			fmt.Sprintf("alt_p_%02d", i), fmt.Sprintf("act_p_%02d", i), ts.Add(time.Duration(i)*time.Second), ts)
	}
	exec(t, db, `ANALYZE TABLE action_alerts, alert_reads, action_intents`)
	keys, remarks := planOf(t, db, `
SELECT a.alert_id, r.read_at, i.state FROM action_alerts a FORCE INDEX (ix_alerts_tenant_time)
LEFT JOIN alert_reads r ON r.tenant_id = a.tenant_id AND r.approver_id = ? AND r.alert_id = a.alert_id
LEFT JOIN action_intents i ON i.tenant_id = a.tenant_id AND i.action_id = a.action_id
WHERE a.tenant_id = ? ORDER BY a.created_at DESC, a.alert_id DESC LIMIT 20 OFFSET 0`, "bob", "t1")
	if !slices.Contains(keys, "ref:ix_alerts_tenant_time") || strings.Contains(remarks, "filesort") {
		t.Errorf("alert list query plan = %v (%s), want ix_alerts_tenant_time without filesort", keys, remarks)
	}
}
