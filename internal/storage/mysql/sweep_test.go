package mysql

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"action-firewall/internal/staging"
)

func TestSweepsSkipLockedRows(t *testing.T) {
	db := NewMigratedDB(t)
	store := New(db)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	create := func(state staging.State) staging.Intent {
		t.Helper()
		it, _, err := store.CreateIntent(ctx, CreateIntentInput{
			Intent: staging.Intent{
				TenantID: "tenant_a", ActionID: "act_" + randomHex(t, 8), ActorID: "actor_1",
				ToolName: "mutate_record", IdempotencyKey: randomHex(t, 32),
				ActionHash: strings.Repeat("b", 64), PolicyVersion: "policy-v1",
				ActionPayload: json.RawMessage(`{}`), ExpiresAt: ts,
			},
			Now: ts.Add(-time.Hour),
			Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
				return staging.InitialDecision{State: state, ClaimSlot: true}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	lockedDue, lockedStale := create(staging.PendingApproval), create(staging.Executing)
	create(staging.PendingApproval)
	freeStale := create(staging.Executing)

	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	for _, it := range []staging.Intent{lockedDue, lockedStale} {
		if _, err := getIntent(ctx, holder, it.TenantID, it.ActionID, true); err != nil {
			t.Fatal(err)
		}
	}

	if n, err := store.ExpireDueAll(ctx, ts, 10); err != nil || n != 1 {
		t.Fatalf("ExpireDueAll next to a locked row = %d, %v, want 1", n, err)
	}
	got, err := store.MarkStaleExecutionsUnknown(ctx, ts, ts, 10)
	if err != nil || len(got) != 1 || got[0].ActionID != freeStale.ActionID {
		t.Fatalf("MarkStaleExecutionsUnknown next to a locked row = %+v, %v", got, err)
	}

	if err := holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	if n, err := store.ExpireDueAll(ctx, ts, 10); err != nil || n != 1 {
		t.Fatalf("ExpireDueAll after the lock was released = %d, %v, want 1", n, err)
	}
	if got, err := store.MarkStaleExecutionsUnknown(ctx, ts, ts, 10); err != nil || len(got) != 1 {
		t.Fatalf("MarkStaleExecutionsUnknown after the lock was released = %d intents, %v, want 1", len(got), err)
	}
}
