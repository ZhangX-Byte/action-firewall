package memory

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/facts"
	"action-firewall/internal/firewall"
	"action-firewall/internal/identity"
	"action-firewall/internal/policy"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
)

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestMemoryStoreParityAndConcurrency(t *testing.T) {
	ctx := context.Background()
	store := New()
	tenant := "tenant_mem"
	actionHash := strings.Repeat("b", 64)
	policyVersion := "policy-v1"
	idemKey := strings.Repeat("a", 64)
	ts := time.Now().UTC().Truncate(time.Microsecond)

	// 1. Concurrent CreateIntent on same idempotency_key: only one claims the slot.
	type cRes struct {
		it  staging.Intent
		dc  staging.DecisionContext
		err error
	}
	outs := make([]cRes, 2)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 2 {
		wg.Add(1)
		aid := "act_" + randHex(t, 6)
		nh := randHex(t, 32)
		go func(idx int, id, nonce string) {
			defer wg.Done()
			<-start
			it, dc, err := store.CreateIntent(ctx, mysql.CreateIntentInput{
				Intent: staging.Intent{
					TenantID: tenant, ActionID: id, ActorID: "actor_1", SubjectID: "subj_1",
					ToolName: "mutate", IdempotencyKey: idemKey, NonceHash: nonce,
					ActionHash: actionHash, PolicyVersion: policyVersion,
					ActionPayload: json.RawMessage(`{"op":"x"}`), ExpiresAt: ts.Add(10 * time.Minute),
				},
				Counters: []staging.CounterSpec{
					{Name: "actor_tool_10m", Dimension: staging.DimensionActor, Window: 10 * time.Minute},
					{Name: "subject_tool_1h", Dimension: staging.DimensionSubject, Window: time.Hour},
				},
				Now: ts,
				Decide: func(dc staging.DecisionContext) (staging.InitialDecision, error) {
					if dc.KeySeen {
						return staging.InitialDecision{State: staging.Rejected, FailureReason: "DUPLICATE"}, nil
					}
					return staging.InitialDecision{State: staging.PendingApproval, RequiredRoutes: []string{"finance", "security"}, ClaimSlot: true}, nil
				},
			})
			outs[idx] = cRes{it: it, dc: dc, err: err}
		}(i, aid, nh)
	}
	close(start)
	wg.Wait()

	var winner staging.Intent
	pendingCount, rejectedCount := 0, 0
	for _, o := range outs {
		if o.err != nil {
			t.Fatalf("unexpected create err: %v", o.err)
		}
		if o.it.State == staging.PendingApproval {
			winner = o.it
			pendingCount++
		} else if o.it.State == staging.Rejected {
			rejectedCount++
		}
	}
	if pendingCount != 1 || rejectedCount != 1 {
		t.Fatalf("expected 1 pending + 1 rejected, got %d / %d", pendingCount, rejectedCount)
	}

	// Self-exclusion check on SlotHolder.
	if _, blocks, err := store.SlotHolder(ctx, tenant, idemKey, winner.ActionID); err != nil || blocks {
		t.Fatalf("winner should not block itself: blocks=%v err=%v", blocks, err)
	}
	if _, blocks, err := store.SlotHolder(ctx, tenant, idemKey, "other_action"); err != nil || !blocks {
		t.Fatalf("winner should block other action: blocks=%v err=%v", blocks, err)
	}

	// 2. Nonce replay rejected.
	if _, _, err := store.CreateIntent(ctx, mysql.CreateIntentInput{
		Intent: staging.Intent{
			TenantID: tenant, ActionID: "act_replay", ActorID: "actor_1",
			ToolName: "mutate", IdempotencyKey: strings.Repeat("c", 64), NonceHash: winner.NonceHash,
			ActionHash: actionHash, PolicyVersion: policyVersion,
			ActionPayload: json.RawMessage(`{"op":"y"}`), ExpiresAt: ts.Add(10 * time.Minute),
		},
		Now: ts,
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
			return staging.InitialDecision{State: staging.Rejected}, nil
		},
	}); !errors.Is(err, mysql.ErrReplay) {
		t.Fatalf("expected ErrReplay, got %v", err)
	}

	// 3. Concurrent double-approval on same route: exactly one wins, second gets ErrConflict.
	errs := make([]error, 2)
	var awg sync.WaitGroup
	astart := make(chan struct{})
	for i := range 2 {
		awg.Add(1)
		tokID := "apr_" + randHex(t, 16)
		tokHash := randHex(t, 32)
		go func(idx int, tid, th string) {
			defer awg.Done()
			<-astart
			_, errs[idx] = store.Approve(ctx, mysql.ApproveInput{
				TenantID: tenant, ActionID: winner.ActionID, RouteID: "finance",
				ExpectedVersion: winner.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
				ApprovedBy: "fin_reviewer", TokenID: tid, TokenHash: th,
				GrantExpires: ts.Add(10 * time.Minute), Now: ts,
			})
		}(i, tokID, tokHash)
	}
	close(astart)
	awg.Wait()
	winCount, conflictCount := 0, 0
	for _, e := range errs {
		if e == nil {
			winCount++
		} else if errors.Is(e, mysql.ErrConflict) {
			conflictCount++
		} else {
			t.Fatalf("unexpected approve err: %v", e)
		}
	}
	if winCount != 1 || conflictCount != 1 {
		t.Fatalf("expected 1 approve win + 1 conflict, got %d / %d", winCount, conflictCount)
	}

	// Still PENDING_APPROVAL until second route ("security") arrives.
	mid, err := store.GetIntent(ctx, tenant, winner.ActionID)
	if err != nil || mid.State != staging.PendingApproval || mid.Version != 1 {
		t.Fatalf("expected PENDING_APPROVAL v1 after 1/2 routes, got %+v err=%v", mid, err)
	}
	finGrants, _ := store.ListGrants(ctx, tenant, winner.ActionID)
	if len(finGrants) != 1 {
		t.Fatalf("expected 1 grant, got %d", len(finGrants))
	}
	// Reused token ID rejected.
	if _, err := store.Approve(ctx, mysql.ApproveInput{
		TenantID: tenant, ActionID: winner.ActionID, RouteID: "security",
		ExpectedVersion: mid.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		ApprovedBy: "sec_reviewer", TokenID: finGrants[0].TokenID, TokenHash: randHex(t, 32),
		GrantExpires: ts.Add(10 * time.Minute), Now: ts,
	}); !errors.Is(err, mysql.ErrTokenReused) {
		t.Fatalf("expected ErrTokenReused, got %v", err)
	}
	// Second route flips to APPROVED.
	fullRes, err := store.Approve(ctx, mysql.ApproveInput{
		TenantID: tenant, ActionID: winner.ActionID, RouteID: "security",
		ExpectedVersion: mid.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		ApprovedBy: "sec_reviewer", TokenID: "apr_" + randHex(t, 16), TokenHash: randHex(t, 32),
		GrantExpires: ts.Add(10 * time.Minute), Now: ts,
	})
	if err != nil || !fullRes.FullyApproved || fullRes.Intent.State != staging.Approved || fullRes.Intent.Version != 2 {
		t.Fatalf("expected APPROVED v2, got %+v err=%v", fullRes, err)
	}

	// 4. UNKNOWN is terminal: cannot transition back to EXECUTING, can reconcile to SUCCEEDED/FAILED.
	unk, _, err := store.CreateIntent(ctx, mysql.CreateIntentInput{
		Intent: staging.Intent{
			TenantID: tenant, ActionID: "act_unk", ActorID: "actor_u",
			ToolName: "mutate", IdempotencyKey: strings.Repeat("d", 64), NonceHash: randHex(t, 32),
			ActionHash: actionHash, PolicyVersion: policyVersion,
			ActionPayload: json.RawMessage(`{}`), ExpiresAt: ts.Add(10 * time.Minute),
		},
		Now: ts,
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
			return staging.InitialDecision{State: staging.Executing, ClaimSlot: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	unk, err = store.Transition(ctx, mysql.TransitionInput{
		TenantID: tenant, ActionID: unk.ActionID, From: staging.Executing, To: staging.Unknown,
		ExpectedVersion: unk.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		FailureClass: staging.FailureDownstreamTimeout, FailureReason: "DOWNSTREAM_TIMEOUT", Now: ts,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Transition(ctx, mysql.TransitionInput{
		TenantID: tenant, ActionID: unk.ActionID, From: staging.Unknown, To: staging.Executing,
		ExpectedVersion: unk.Version, ActionHash: actionHash, PolicyVersion: policyVersion, Now: ts,
	}); !errors.Is(err, staging.ErrUnknownExecution) {
		t.Fatalf("expected ErrUnknownExecution returning to EXECUTING, got %v", err)
	}
	if _, err := store.ResolveUnknown(ctx, mysql.ResolveUnknownInput{
		TenantID: tenant, ActionID: unk.ActionID, To: staging.Failed,
		ExpectedVersion: unk.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		ResolvedBy: "ops_admin", Reason: "missing evidence", Now: ts,
	}); !errors.Is(err, mysql.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput without evidence_ref, got %v", err)
	}
	resolved, err := store.ResolveUnknown(ctx, mysql.ResolveUnknownInput{
		TenantID: tenant, ActionID: unk.ActionID, To: staging.Failed,
		ExpectedVersion: unk.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		ResolvedBy: "ops_admin", Reason: "confirmed not applied", EvidenceRef: "bank_query_001", Now: ts,
	})
	if err != nil || resolved.State != staging.Failed || resolved.FailureClass != staging.FailureManualReconciled ||
		resolved.ManualResolveEvidenceRef != "bank_query_001" {
		t.Fatalf("unexpected ResolveUnknown result: %+v err=%v", resolved, err)
	}

	// 5. Time-window counter query (excludes self).
	counts, err := store.CountIntents(ctx, []staging.CounterSpec{
		{Name: "actor_tool_10m", Dimension: staging.DimensionActor, Window: 10 * time.Minute},
		{Name: "subject_tool_1h", Dimension: staging.DimensionSubject, Window: time.Hour},
	}, tenant, "actor_1", "subj_1", "mutate", ts, winner.ActionID)
	if err != nil || counts["actor_tool_10m"] != 1 || counts["subject_tool_1h"] != 1 {
		t.Fatalf("unexpected counters (excluding winner): %+v err=%v", counts, err)
	}

	// 6. Reset clears all state.
	store.Reset()
	byState, err := store.CountByState(ctx, tenant)
	if err != nil || len(byState) != 0 {
		t.Fatalf("expected empty store after Reset, got %+v err=%v", byState, err)
	}
}

func TestResolveUnknownTruncatesEvidenceAtUTF8Boundary(t *testing.T) {
	ctx := context.Background()
	store := New()
	const (
		tenantID    = "tenant_utf8"
		actionID    = "act_utf8"
		actionHash  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		policyVer   = "policy-v1"
		idempotency = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		nonceHash   = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	)
	now := time.Now().UTC().Truncate(time.Microsecond)
	it, _, err := store.CreateIntent(ctx, mysql.CreateIntentInput{
		Intent: staging.Intent{
			TenantID: tenantID, ActionID: actionID, ActorID: "operator",
			ToolName: "reconcile", IdempotencyKey: idempotency, NonceHash: nonceHash,
			ActionHash: actionHash, PolicyVersion: policyVer, ActionPayload: json.RawMessage(`{}`),
			ExpiresAt: now.Add(time.Minute),
		},
		Now: now,
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
			return staging.InitialDecision{State: staging.Executing, ClaimSlot: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	it, err = store.Transition(ctx, mysql.TransitionInput{
		TenantID: tenantID, ActionID: actionID, From: staging.Executing, To: staging.Unknown,
		ExpectedVersion: it.Version, ActionHash: actionHash, PolicyVersion: policyVer,
		FailureClass: staging.FailureDownstreamTimeout, FailureReason: "DOWNSTREAM_TIMEOUT", Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := store.ResolveUnknown(ctx, mysql.ResolveUnknownInput{
		TenantID: tenantID, ActionID: actionID, To: staging.Succeeded,
		ExpectedVersion: it.Version, ActionHash: actionHash, PolicyVersion: policyVer,
		ResolvedBy: "operator", Reason: "verified", EvidenceRef: strings.Repeat("界", 100), Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Repeat("界", 85)
	if got.ManualResolveEvidenceRef != want || len(got.ManualResolveEvidenceRef) != 255 || !utf8.ValidString(got.ManualResolveEvidenceRef) {
		t.Fatalf("evidence_ref = %q (%d bytes), want valid UTF-8 prefix of 255 bytes", got.ManualResolveEvidenceRef, len(got.ManualResolveEvidenceRef))
	}
}

type toggleFacts struct {
	mu    sync.Mutex
	owner string
	risk  bool
}

func (f *toggleFacts) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	snap := facts.Snapshot{
		TenantID:      q.TenantID,
		Target:        q.Target,
		Facts:         map[string]any{"owner_id": f.owner, "high_risk": f.risk},
		SourceVersion: "v1",
		ObservedAt:    time.Now().UTC(),
	}
	h, err := facts.Hash(snap)
	if err != nil {
		return facts.Snapshot{}, err
	}
	snap.SnapshotHash = h
	return snap, nil
}

func TestMemoryStoreQuarantineReleaseNeverBypassesDeny(t *testing.T) {
	def, err := envelope.LoadActionDefinition([]byte(`
tool:
  name: update_item
  version: "1"
target_type: item
arguments:
  required: [amount]
  properties:
    amount:
      type: integer
      minimum: 1
idempotency:
  key_arguments: [amount]
facts:
  requested: [owner_id, high_risk]
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(`
tool:
  name: update_item
  version: "1"
policies:
  - id: owner-deny
    condition: 'context.actor.id != facts["owner_id"]'
    decision: deny
    reason_code: OWNER_MISMATCH
  - id: risk-q
    condition: 'facts["high_risk"] == true'
    decision: quarantine
    reason_code: RISK_FLAG
  - id: allow-ok
    condition: 'action.arguments["amount"] > 0'
    decision: allow
    reason_code: OK
`), def)
	if err != nil {
		t.Fatal(err)
	}
	store := New()
	fp := &toggleFacts{owner: "alice", risk: true}
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		Audit:             &audit.Memory{},
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{Engine: engine, Facts: fp}); err != nil {
		t.Fatal(err)
	}
	sub, err := svc.Submit(context.Background(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool:      envelope.ToolRef{Name: "update_item", Version: "1"},
			Target:    envelope.TargetRef{Type: "item", ID: "i1"},
			Arguments: json.RawMessage(`{"amount":10}`),
		},
	})
	if err != nil || sub.Intent.State != staging.Quarantined {
		t.Fatalf("expected QUARANTINED, got %+v err=%v", sub.Intent, err)
	}
	// Flip owner while quarantined -> release MUST still hit deny OWNER_MISMATCH!
	fp.mu.Lock()
	fp.owner = "bob"
	fp.mu.Unlock()
	rel, err := svc.ReleaseQuarantine(context.Background(), "t1", sub.ActionID, "recheck", "sec_1", "reviewed")
	if err != nil || rel.Intent.State != staging.Rejected || rel.Evaluation.Reason != "OWNER_MISMATCH" {
		t.Fatalf("quarantine release MUST NOT bypass deny: state=%s reason=%s err=%v",
			rel.Intent.State, rel.Evaluation.Reason, err)
	}
}
