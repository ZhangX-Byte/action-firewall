// Package storetest holds behaviour that every action store must share. The
// MySQL and in-memory stores run the same suite.
package storetest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
)

// Store is the part of the store contract that the suite covers.
type Store interface {
	CreateIntent(context.Context, mysql.CreateIntentInput) (staging.Intent, staging.DecisionContext, error)
	GetIntent(ctx context.Context, tenantID, actionID string) (staging.Intent, error)
	Transition(context.Context, mysql.TransitionInput) (staging.Intent, error)
	Reject(context.Context, mysql.RejectInput) (staging.Intent, error)
	ReviewQuarantine(context.Context, mysql.ReviewQuarantineInput) (staging.Intent, error)
	ResolveUnknown(context.Context, mysql.ResolveUnknownInput) (staging.Intent, error)
	ExpireDueAll(ctx context.Context, ts time.Time, limit int) (int64, error)
	MarkStaleExecutionsUnknown(ctx context.Context, staleBefore, ts time.Time, limit int) ([]staging.Intent, error)
}

// Run executes the suite. open must return an empty store each time, because
// sweeps act on every tenant.
func Run(t *testing.T, open func(*testing.T) Store) {
	for _, tc := range []struct {
		name string
		run  func(*testing.T, Store)
	}{
		{"ReasonsAreStoredByCharacter", testReasonsAreStoredByCharacter},
		{"ExpireDueAll", testExpireDueAll},
		{"ExpireDueAllReleasesTheSlot", testExpireDueAllReleasesTheSlot},
		{"ExpireDueAllLeavesARunningRecheck", testExpireDueAllLeavesARunningRecheck},
		{"MarkStaleExecutionsUnknown", testMarkStaleExecutionsUnknown},
		{"MarkStaleExecutionsUnknownKeepsTheSlot", testMarkStaleExecutionsUnknownKeepsTheSlot},
		{"SweepLimits", testSweepLimits},
		{"ConcurrentSweeps", testConcurrentSweeps},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, open(t)) })
	}
}

var (
	actionHash    = strings.Repeat("b", 64)
	policyVersion = "policy-v1"
	baseTime      = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
)

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

type intentSpec struct {
	tenant  string
	key     string // random when empty
	state   staging.State
	reason  string
	created time.Time // baseTime when zero
	expires time.Time // an hour after creation when zero
}

func submit(t *testing.T, store Store, spec intentSpec) (staging.Intent, staging.DecisionContext) {
	t.Helper()
	if spec.key == "" {
		spec.key = randomHex(t, 32)
	}
	if spec.created.IsZero() {
		spec.created = baseTime
	}
	if spec.expires.IsZero() {
		spec.expires = spec.created.Add(time.Hour)
	}
	it, dc, err := store.CreateIntent(context.Background(), mysql.CreateIntentInput{
		Intent: staging.Intent{
			TenantID: spec.tenant, ActionID: "act_" + randomHex(t, 8), ActorID: "actor_1",
			ToolName: "mutate_record", IdempotencyKey: spec.key, NonceHash: randomHex(t, 32),
			ActionHash: actionHash, PolicyVersion: policyVersion,
			ActionPayload: json.RawMessage(`{"op":"write"}`), ExpiresAt: spec.expires,
		},
		Now: spec.created,
		Decide: func(dc staging.DecisionContext) (staging.InitialDecision, error) {
			return staging.InitialDecision{
				State: spec.state, FailureReason: spec.reason, RequiredRoutes: []string{"ops"}, ClaimSlot: !dc.KeySeen,
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("create %s intent: %v", spec.state, err)
	}
	return it, dc
}

func moveTo(t *testing.T, store Store, it staging.Intent, path ...staging.State) staging.Intent {
	t.Helper()
	for _, to := range path {
		it = must(store.Transition(context.Background(), mysql.TransitionInput{
			TenantID: it.TenantID, ActionID: it.ActionID, From: it.State, To: to, ExpectedVersion: it.Version,
			ActionHash: it.ActionHash, PolicyVersion: it.PolicyVersion, Now: it.UpdatedAt,
		}))(t)
	}
	return it
}

func reload(t *testing.T, store Store, it staging.Intent) staging.Intent {
	t.Helper()
	return must(store.GetIntent(context.Background(), it.TenantID, it.ActionID))(t)
}

func testReasonsAreStoredByCharacter(t *testing.T, store Store) {
	ctx := context.Background()
	long := strings.Repeat("核对银行回单后人工处理🏥", 60)
	prefix := func(n int) string { return string([]rune(long)[:n]) }
	check := func(t *testing.T, field, got string, limit int) {
		t.Helper()
		if got != prefix(limit) {
			t.Errorf("%s holds %d characters (valid UTF-8: %v), want the first %d", field,
				utf8.RuneCountInString(got), utf8.ValidString(got), limit)
		}
	}
	tenant := "tenant_text"

	t.Run("CreateIntent", func(t *testing.T) {
		it, _ := submit(t, store, intentSpec{tenant: tenant, state: staging.Rejected, reason: long})
		check(t, "failure_reason", reload(t, store, it).FailureReason, 128)
	})
	t.Run("Transition", func(t *testing.T) {
		it, _ := submit(t, store, intentSpec{tenant: tenant, state: staging.Executing})
		_, err := store.Transition(ctx, mysql.TransitionInput{
			TenantID: tenant, ActionID: it.ActionID, From: staging.Executing, To: staging.Failed,
			ExpectedVersion: it.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
			FailureClass: staging.FailureDownstreamRejected, FailureReason: long, Now: baseTime,
		})
		if err != nil {
			t.Fatal(err)
		}
		check(t, "failure_reason", reload(t, store, it).FailureReason, 128)
	})
	t.Run("Reject", func(t *testing.T) {
		it, _ := submit(t, store, intentSpec{tenant: tenant, state: staging.PendingApproval})
		_, err := store.Reject(ctx, mysql.RejectInput{
			TenantID: tenant, ActionID: it.ActionID, ExpectedVersion: it.Version, ActionHash: actionHash,
			PolicyVersion: policyVersion, RejectedBy: "ops_1", Reason: long, Now: baseTime,
		})
		if err != nil {
			t.Fatal(err)
		}
		check(t, "failure_reason", reload(t, store, it).FailureReason, 128)
	})
	t.Run("ReviewQuarantine", func(t *testing.T) {
		it, _ := submit(t, store, intentSpec{tenant: tenant, state: staging.Quarantined})
		_, err := store.ReviewQuarantine(ctx, mysql.ReviewQuarantineInput{
			TenantID: tenant, ActionID: it.ActionID, To: staging.Rejected, ExpectedVersion: it.Version,
			ActionHash: actionHash, PolicyVersion: policyVersion, ReviewedBy: "sec_1", Reason: long, Now: baseTime,
		})
		if err != nil {
			t.Fatal(err)
		}
		check(t, "quarantine_review_reason", reload(t, store, it).QuarantineReviewReason, 256)
	})
	t.Run("ResolveUnknown", func(t *testing.T) {
		it, _ := submit(t, store, intentSpec{tenant: tenant, state: staging.Executing})
		it = moveTo(t, store, it, staging.Unknown)
		_, err := store.ResolveUnknown(ctx, mysql.ResolveUnknownInput{
			TenantID: tenant, ActionID: it.ActionID, To: staging.Failed, ExpectedVersion: it.Version,
			ActionHash: actionHash, PolicyVersion: policyVersion, ResolvedBy: "ops_1", Reason: long,
			EvidenceRef: "receipt_1", Now: baseTime,
		})
		if err != nil {
			t.Fatal(err)
		}
		check(t, "failure_reason", reload(t, store, it).FailureReason, 128)
	})
}

func testExpireDueAll(t *testing.T, store Store) {
	ctx := context.Background()
	deadline := baseTime.Add(10 * time.Minute)
	var due, kept []staging.Intent
	for _, tenant := range []string{"tenant_a", "tenant_b", "租户丙"} {
		create := func(state staging.State, expires time.Time, path ...staging.State) staging.Intent {
			it, _ := submit(t, store, intentSpec{tenant: tenant, state: state, expires: expires})
			return moveTo(t, store, it, path...)
		}
		due = append(due,
			create(staging.PendingApproval, deadline), // the deadline itself counts as passed
			create(staging.PendingApproval, deadline.Add(-time.Minute), staging.Approved),
			create(staging.PendingApproval, deadline.Add(-time.Minute), staging.Approved, staging.Rechecking),
		)
		kept = append(kept,
			create(staging.PendingApproval, deadline.Add(time.Microsecond)),
			create(staging.PendingApproval, deadline.Add(time.Minute), staging.Approved),
			create(staging.Executing, deadline.Add(-time.Minute)),
			create(staging.Executing, deadline.Add(-time.Minute), staging.Unknown),
			create(staging.Executing, deadline.Add(-time.Minute), staging.Succeeded),
			create(staging.Quarantined, deadline.Add(-time.Minute)),
			create(staging.Rejected, deadline.Add(-time.Minute)),
		)
	}

	if n := must(store.ExpireDueAll(ctx, deadline, 100))(t); n != int64(len(due)) {
		t.Fatalf("ExpireDueAll = %d, want %d", n, len(due))
	}
	for _, before := range due {
		after := reload(t, store, before)
		if after.State != staging.Expired || after.FailureReason != "APPROVAL_EXPIRED" || after.FailureClass != "" ||
			after.Version != before.Version+1 || !after.UpdatedAt.Equal(deadline) {
			t.Errorf("%s/%s after the sweep = %s %q class=%q version=%d updated=%s", before.TenantID, before.State,
				after.State, after.FailureReason, after.FailureClass, after.Version, after.UpdatedAt)
		}
	}
	for _, before := range kept {
		if after := reload(t, store, before); after.State != before.State || after.Version != before.Version {
			t.Errorf("%s/%s must not change, got %s version %d", before.TenantID, before.State, after.State, after.Version)
		}
	}
	if n := must(store.ExpireDueAll(ctx, deadline, 100))(t); n != 0 {
		t.Fatalf("a second sweep changed %d intents", n)
	}
}

func testExpireDueAllReleasesTheSlot(t *testing.T, store Store) {
	key := strings.Repeat("a", 64)
	submit(t, store, intentSpec{tenant: "tenant_a", key: key, state: staging.PendingApproval, expires: baseTime.Add(time.Minute)})
	if n := must(store.ExpireDueAll(context.Background(), baseTime.Add(time.Minute), 100))(t); n != 1 {
		t.Fatalf("ExpireDueAll = %d, want 1", n)
	}
	if _, dc := submit(t, store, intentSpec{tenant: "tenant_a", key: key, state: staging.PendingApproval}); dc.KeySeen {
		t.Fatal("an expired action still blocks its idempotency key")
	}
}

// A quarantine is usually released after the approval window has passed. The
// sweep must not close the action while it is being rechecked.
func testExpireDueAllLeavesARunningRecheck(t *testing.T, store Store) {
	ctx := context.Background()
	released := baseTime.Add(24 * time.Hour)
	it, _ := submit(t, store, intentSpec{tenant: "tenant_a", state: staging.Quarantined, expires: baseTime.Add(time.Minute)})
	it = must(store.ReviewQuarantine(ctx, mysql.ReviewQuarantineInput{
		TenantID: it.TenantID, ActionID: it.ActionID, To: staging.Rechecking, ExpectedVersion: it.Version,
		ActionHash: actionHash, PolicyVersion: policyVersion, ReviewedBy: "sec_1", Reason: "checked", Now: released,
	}))(t)
	for _, step := range []struct {
		after time.Duration
		want  int64
	}{{0, 0}, {mysql.RecheckGrace - time.Microsecond, 0}, {mysql.RecheckGrace, 1}} {
		if n := must(store.ExpireDueAll(ctx, released.Add(step.after), 100))(t); n != step.want {
			t.Fatalf("%s into the recheck: ExpireDueAll = %d, want %d (state %s)", step.after, n, step.want, reload(t, store, it).State)
		}
	}
}

func testMarkStaleExecutionsUnknown(t *testing.T, store Store) {
	ctx := context.Background()
	staleBefore := baseTime.Add(10 * time.Minute)
	ts := baseTime.Add(15 * time.Minute)
	var stale, kept []staging.Intent
	for _, tenant := range []string{"tenant_a", "tenant_b"} {
		create := func(state staging.State, created time.Time, path ...staging.State) staging.Intent {
			it, _ := submit(t, store, intentSpec{tenant: tenant, state: state, created: created})
			return moveTo(t, store, it, path...)
		}
		stale = append(stale,
			create(staging.Executing, staleBefore.Add(-time.Microsecond)),
			create(staging.PendingApproval, baseTime, staging.Approved, staging.Rechecking, staging.Executing),
		)
		kept = append(kept,
			create(staging.Executing, staleBefore), // strictly older only
			create(staging.Executing, staleBefore.Add(time.Minute)),
			create(staging.Executing, baseTime, staging.Unknown),
			create(staging.Executing, baseTime, staging.Succeeded),
			create(staging.PendingApproval, baseTime, staging.Approved, staging.Rechecking),
		)
	}

	got := must(store.MarkStaleExecutionsUnknown(ctx, staleBefore, ts, 100))(t)
	if len(got) != len(stale) {
		t.Fatalf("MarkStaleExecutionsUnknown returned %d intents, want %d", len(got), len(stale))
	}
	for _, before := range stale {
		i := slices.IndexFunc(got, func(it staging.Intent) bool { return it.ActionID == before.ActionID })
		if i < 0 {
			t.Fatalf("stale intent %s was not returned", before.ActionID)
		}
		after := reload(t, store, before)
		if after.State != staging.Unknown || after.FailureClass != staging.FailureDownstreamTimeout ||
			after.FailureReason != "EXECUTION_INTERRUPTED" || after.Version != before.Version+1 || !after.UpdatedAt.Equal(ts) {
			t.Errorf("stale intent after the sweep = %s %q class=%q version=%d updated=%s",
				after.State, after.FailureReason, after.FailureClass, after.Version, after.UpdatedAt)
		}
		if r := got[i]; r.TenantID != after.TenantID || r.State != after.State || r.FailureClass != after.FailureClass ||
			r.FailureReason != after.FailureReason || r.Version != after.Version || !r.UpdatedAt.Equal(after.UpdatedAt) ||
			r.ToolName != after.ToolName || string(r.ActionPayload) != string(after.ActionPayload) {
			t.Errorf("returned intent %+v differs from the stored one %+v", r, after)
		}
	}
	for _, before := range kept {
		if after := reload(t, store, before); after.State != before.State || after.Version != before.Version {
			t.Errorf("%s updated at %s must not change, got %s", before.State, before.UpdatedAt, after.State)
		}
	}
	if again := must(store.MarkStaleExecutionsUnknown(ctx, staleBefore, ts, 100))(t); len(again) != 0 {
		t.Fatalf("a second sweep returned %d intents", len(again))
	}

	if _, err := store.MarkStaleExecutionsUnknown(ctx, time.Time{}, ts, 100); !errors.Is(err, mysql.ErrInvalidInput) {
		t.Fatalf("a missing staleBefore must be refused, got %v", err)
	}
}

func testMarkStaleExecutionsUnknownKeepsTheSlot(t *testing.T, store Store) {
	ctx := context.Background()
	key := strings.Repeat("a", 64)
	it, _ := submit(t, store, intentSpec{tenant: "tenant_a", key: key, state: staging.Executing})
	ts := baseTime.Add(time.Hour)
	if got := must(store.MarkStaleExecutionsUnknown(ctx, ts, ts, 100))(t); len(got) != 1 {
		t.Fatalf("MarkStaleExecutionsUnknown returned %d intents, want 1", len(got))
	}
	// The executor that was presumed dead reports after all: its result must lose.
	if _, err := store.Transition(ctx, mysql.TransitionInput{
		TenantID: it.TenantID, ActionID: it.ActionID, From: staging.Executing, To: staging.Succeeded,
		ExpectedVersion: it.Version, ActionHash: actionHash, PolicyVersion: policyVersion, Now: ts,
	}); !errors.Is(err, mysql.ErrConflict) {
		t.Fatalf("a late result must conflict, got %v", err)
	}
	if _, dc := submit(t, store, intentSpec{tenant: "tenant_a", key: key, state: staging.Rejected}); !dc.KeySeen {
		t.Fatal("an interrupted execution released its idempotency key")
	}
}

func testSweepLimits(t *testing.T, store Store) {
	ctx := context.Background()
	ts := baseTime.Add(time.Hour)
	const rows = mysql.DefaultSweepLimit + 5
	for i := range rows {
		tenant := []string{"tenant_a", "tenant_b"}[i%2]
		submit(t, store, intentSpec{tenant: tenant, state: staging.PendingApproval, expires: ts})
		submit(t, store, intentSpec{tenant: tenant, state: staging.Executing})
	}
	for _, step := range []struct{ limit, want int }{{3, 3}, {0, mysql.DefaultSweepLimit}, {100, 2}, {100, 0}} {
		if n := must(store.ExpireDueAll(ctx, ts, step.limit))(t); n != int64(step.want) {
			t.Errorf("ExpireDueAll(limit %d) = %d, want %d", step.limit, n, step.want)
		}
		if got := must(store.MarkStaleExecutionsUnknown(ctx, ts, ts, step.limit))(t); len(got) != step.want {
			t.Errorf("MarkStaleExecutionsUnknown(limit %d) = %d, want %d", step.limit, len(got), step.want)
		}
	}
}

func testConcurrentSweeps(t *testing.T, store Store) {
	ctx := context.Background()
	ts := baseTime.Add(time.Hour)
	const rows, replicas, batch = 60, 4, 7
	var due, stale []staging.Intent
	for i := range rows {
		tenant := []string{"tenant_a", "tenant_b", "tenant_c"}[i%3]
		d, _ := submit(t, store, intentSpec{tenant: tenant, state: staging.PendingApproval, expires: ts})
		s, _ := submit(t, store, intentSpec{tenant: tenant, state: staging.Executing})
		due, stale = append(due, d), append(stale, s)
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		expired int64
		marked  = map[string]int{}
	)
	start := make(chan struct{})
	for range replicas {
		wg.Go(func() {
			<-start
			for {
				n, err := store.ExpireDueAll(ctx, ts, batch)
				if err != nil {
					t.Errorf("ExpireDueAll: %v", err)
					return
				}
				got, err := store.MarkStaleExecutionsUnknown(ctx, ts, ts, batch)
				if err != nil {
					t.Errorf("MarkStaleExecutionsUnknown: %v", err)
					return
				}
				mu.Lock()
				expired += n
				for _, it := range got {
					marked[it.ActionID]++
				}
				mu.Unlock()
				if n == 0 && len(got) == 0 {
					return
				}
			}
		})
	}
	close(start)
	wg.Wait()

	if expired != rows || len(marked) != rows {
		t.Fatalf("replicas expired %d and interrupted %d intents, want %d each", expired, len(marked), rows)
	}
	for _, before := range due {
		if after := reload(t, store, before); after.State != staging.Expired || after.Version != before.Version+1 {
			t.Errorf("due intent = %s version %d, want one EXPIRED update", after.State, after.Version)
		}
	}
	for _, before := range stale {
		after := reload(t, store, before)
		if marked[before.ActionID] != 1 || after.State != staging.Unknown || after.Version != before.Version+1 {
			t.Errorf("stale intent = %s version %d, returned %d times, want exactly once",
				after.State, after.Version, marked[before.ActionID])
		}
	}
}
