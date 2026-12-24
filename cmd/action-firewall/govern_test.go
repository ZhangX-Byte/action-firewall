package main

import (
	"database/sql"
	"io"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

// What these commands do is tested with real processes in internal/faulttest.
func TestWrongUseOfTheGovernanceCommands(t *testing.T) {
	const secret, other = "5f0c9d1e7a3b4c6d8e2f1a0b9c8d7e6f", "6f0c9d1e7a3b4c6d8e2f1a0b9c8d7e6f"
	for _, tc := range []struct {
		args []string
		env  map[string]string
		code int
		want string
	}{
		{[]string{"policy"}, nil, -1, "usage"},
		{[]string{"policy", "use-file"}, nil, -1, "usage"},
		{[]string{"policy", "use-file", "refund_order"}, nil, -1, "usage"},
		{[]string{"policy", "use-file", "refund_order", "-reason", " "}, nil, -1, "usage"},
		{[]string{"policy", "use-file", "-reason", "x"}, nil, -1, "usage"},
		{[]string{"policy", "use-file", "refund_order", "-reason", "x"}, nil, -1, "ACTION_FIREWALL_MYSQL_DSN"},
		{[]string{"secrets"}, nil, -1, "usage"},
		{[]string{"secrets", "rekey-slots", "now"}, nil, exitInterrupted, "takes no arguments"},
		{[]string{"secrets", "rekey-slots"}, nil, exitInterrupted, "_PREVIOUS are required"},
		// Demo mode would make up a current secret, and the slots would be lost with it.
		{[]string{"secrets", "rekey-slots"}, map[string]string{"ACTION_FIREWALL_DEMO_MODE": "true", "ACTION_FIREWALL_IDEMPOTENCY_SECRET_PREVIOUS": other}, exitInterrupted, "_PREVIOUS are required"},
		{[]string{"secrets", "rekey-slots"}, map[string]string{"ACTION_FIREWALL_IDEMPOTENCY_SECRET": secret, "ACTION_FIREWALL_IDEMPOTENCY_SECRET_PREVIOUS": "short"}, exitInterrupted, "at least 32 bytes"},
		{[]string{"secrets", "rekey-slots"}, map[string]string{"ACTION_FIREWALL_IDEMPOTENCY_SECRET": secret, "ACTION_FIREWALL_IDEMPOTENCY_SECRET_PREVIOUS": other}, exitInterrupted, "ACTION_FIREWALL_MYSQL_DSN"},
	} {
		clearSettings(t)
		setenv(t, tc.env)
		err := run(tc.args, nil, io.Discard)
		if err == nil || exitCode(err) != tc.code || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), other) {
			t.Errorf("%v: %v", tc.args, err)
		}
	}
}

// The previous secret must stay as long as anything needs it (mutant M31).
func TestTheExitCodeOfRekeySlots(t *testing.T) {
	const secret, other = "5f0c9d1e7a3b4c6d8e2f1a0b9c8d7e6f", "6f0c9d1e7a3b4c6d8e2f1a0b9c8d7e6f"
	dsn := mysqltest.Database(t, "../../migrations")
	clearSettings(t)
	setenv(t, map[string]string{"ACTION_FIREWALL_MYSQL_DSN": dsn, "ACTION_FIREWALL_IDEMPOTENCY_SECRET": secret, "ACTION_FIREWALL_IDEMPOTENCY_SECRET_PREVIOUS": other})
	args := []string{"secrets", "rekey-slots", "-actions-dir", copyActions(t)}
	var out strings.Builder
	if err := run(args, nil, &out); err != nil || !strings.Contains(out.String(), "0 slots converted") {
		t.Fatalf("without slots: %v\n%s", err, &out)
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("INSERT INTO idempotency_slots (tenant_id, idempotency_key, current_action_id, key_id, created_at, updated_at) VALUES ('t', ?, 'act_x', 'someoneelse', NOW(6), NOW(6))",
		strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(args, nil, &out); err == nil || exitCode(err) != exitNotConverted || !strings.Contains(out.String(), "someoneelse") {
		t.Errorf("a slot of a third secret: %v\n%s", err, &out)
	}
}

func TestPreviousSecrets(t *testing.T) {
	const name = "ACTION_FIREWALL_IDEMPOTENCY_SECRET"
	clearSettings(t)
	t.Setenv(name, "5f0c9d1e7a3b4c6d8e2f1a0b9c8d7e6f")
	if s, err := loadSecret(name, "", false); err != nil || s.Previous != nil {
		t.Errorf("outside of a rotation: %v", err)
	}
	t.Setenv(name+"_PREVIOUS", "6f0c9d1e7a3b4c6d8e2f1a0b9c8d7e6f")
	if s, err := loadSecret(name, "", false); err != nil || string(s.Previous) != "6f0c9d1e7a3b4c6d8e2f1a0b9c8d7e6f" {
		t.Errorf("during a rotation: %v", err)
	}
	for _, bad := range []string{"short", "demo-idempotency-secret-0123456789abcdef"} {
		t.Setenv(name+"_PREVIOUS", bad)
		if _, err := loadSecret(name, "", false); err == nil || !strings.Contains(err.Error(), name+"_PREVIOUS") || strings.Contains(err.Error(), bad) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
