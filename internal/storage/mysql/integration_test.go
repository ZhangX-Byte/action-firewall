package mysql

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"action-firewall/internal/staging"
)

func randomHex(t *testing.T, bytes int) string {
	t.Helper()
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

func TestMySQLThreeTableStateMachineAndConcurrency(t *testing.T) {
	if os.Getenv("ACTION_FIREWALL_MYSQL_DSN") == "" {
		if os.Getenv("REQUIRE_MYSQL_TESTS") == "1" {
			t.Fatal("REQUIRE_MYSQL_TESTS=1 but ACTION_FIREWALL_MYSQL_DSN is not set")
		}
		t.Skip("ACTION_FIREWALL_MYSQL_DSN is not set")
	}
	ctx := context.Background()
	db, err := OpenFromEnv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	store := New(db)
	tenantID := "tenant_repo_" + randomHex(t, 8)
	// LIFO cleanup order: register db.Close FIRST so row deletion runs BEFORE closing db.
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close db: %v", err)
		}
	})
	t.Cleanup(func() {
		cleanCtx := context.Background()
		for _, q := range []string{
			"DELETE FROM approval_grants WHERE tenant_id = ?",
			"DELETE FROM idempotency_slots WHERE tenant_id = ?",
			"DELETE FROM action_intents WHERE tenant_id = ?",
		} {
			if _, err := db.ExecContext(cleanCtx, q, tenantID); err != nil {
				t.Errorf("cleanup %q failed: %v", q, err)
			}
		}
	})

	idemKey := strings.Repeat("a", 64)
	actionHash := strings.Repeat("b", 64)
	policyVersion := "policy-v1"
	now := time.Now().UTC().Truncate(time.Microsecond)

	// 0. Format & charset validation rejects malformed inputs before opening a transaction.
	if _, _, err := store.CreateIntent(ctx, CreateIntentInput{
		Intent: staging.Intent{
			TenantID: tenantID, ActionID: "act_bad", ActorID: "actor_1",
			ToolName: "mutate_record", IdempotencyKey: "not-64-hex",
			ActionHash: actionHash, PolicyVersion: policyVersion,
			ActionPayload: json.RawMessage(`{}`), ExpiresAt: now.Add(time.Minute),
		},
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
			return staging.InitialDecision{State: staging.Rejected}, nil
		},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for non-hex idempotency_key, got %v", err)
	}

	// 1. Concurrent CreateIntent on the same idempotency_key: only one claims the slot.
	type createOut struct {
		intent staging.Intent
		dc     staging.DecisionContext
		err    error
	}
	creates := make([]createOut, 2)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 2 {
		wg.Add(1)
		actID := "act_" + randomHex(t, 8)
		nonceHash := randomHex(t, 32)
		go func(idx int, aid, nh string) {
			defer wg.Done()
			<-start
			it, dc, callErr := store.CreateIntent(ctx, CreateIntentInput{
				Intent: staging.Intent{
					TenantID: tenantID, ActionID: aid, ActorID: "actor_1", SubjectID: "subj_1",
					ToolName: "mutate_record", IdempotencyKey: idemKey, NonceHash: nh,
					ActionHash: actionHash, PolicyVersion: policyVersion,
					ActionPayload: json.RawMessage(`{"op":"write"}`),
					ExpiresAt:     now.Add(10 * time.Minute),
				},
				Counters: []staging.CounterSpec{
					{Name: "actor_tool_10m", Dimension: staging.DimensionActor, Window: 10 * time.Minute},
					{Name: "subject_tool_1h", Dimension: staging.DimensionSubject, Window: time.Hour},
				},
				Now: now,
				Decide: func(dc staging.DecisionContext) (staging.InitialDecision, error) {
					if dc.KeySeen {
						return staging.InitialDecision{State: staging.Rejected, FailureReason: "DUPLICATE"}, nil
					}
					return staging.InitialDecision{
						State: staging.PendingApproval, RequiredRoutes: []string{"ops"}, ClaimSlot: true,
					}, nil
				},
			})
			creates[idx] = createOut{intent: it, dc: dc, err: callErr}
		}(i, actID, nonceHash)
	}
	close(start)
	wg.Wait()

	var winner staging.Intent
	var pendingCount, rejectedCount int
	for _, c := range creates {
		if c.err != nil {
			t.Fatalf("CreateIntent failed: %v", c.err)
		}
		switch c.intent.State {
		case staging.PendingApproval:
			pendingCount++
			winner = c.intent
		case staging.Rejected:
			rejectedCount++
		}
	}
	if pendingCount != 1 || rejectedCount != 1 {
		t.Fatalf("expected 1 PENDING_APPROVAL and 1 REJECTED, got %+v", creates)
	}

	// 2. Concurrent Approve on the same required route: one wins, one gets ConflictError.
	approveErrs := make([]error, 2)
	startApprove := make(chan struct{})
	for i := range 2 {
		wg.Add(1)
		tokID := "tok_" + randomHex(t, 8)
		tokHash := randomHex(t, 32)
		who := []string{"approver_a", "approver_b"}[i]
		go func(idx int, approver, tid, th string) {
			defer wg.Done()
			<-startApprove
			_, callErr := store.Approve(ctx, ApproveInput{
				TenantID: tenantID, ActionID: winner.ActionID, RouteID: "ops",
				ExpectedVersion: winner.Version,
				ActionHash:      actionHash, PolicyVersion: policyVersion,
				ApprovedBy: approver, TokenID: tid, TokenHash: th,
				GrantExpires: now.Add(10 * time.Minute), Now: now,
			})
			approveErrs[idx] = callErr
		}(i, who, tokID, tokHash)
	}
	close(startApprove)
	wg.Wait()

	var successes, conflicts int
	for _, err := range approveErrs {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrConflict):
			conflicts++
		default:
			t.Fatalf("unexpected approval error: %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("approval successes=%d conflicts=%d", successes, conflicts)
	}

	// 3. APPROVED -> RECHECKING -> EXECUTING -> UNKNOWN (non-retryable) -> ResolveUnknown with strict ExpectedVersion CAS.
	approved, err := store.GetIntent(ctx, tenantID, winner.ActionID)
	if err != nil || approved.State != staging.Approved {
		t.Fatalf("expected APPROVED intent, got %+v err=%v", approved, err)
	}
	// Stale version must fail CAS with ErrConflict.
	if _, err := store.Transition(ctx, TransitionInput{
		TenantID: tenantID, ActionID: winner.ActionID, From: staging.Approved, To: staging.Rechecking,
		ExpectedVersion: approved.Version + 99, ActionHash: actionHash, PolicyVersion: policyVersion, Now: now,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected stale ExpectedVersion to fail with ErrConflict, got %v", err)
	}
	rechecking, err := store.Transition(ctx, TransitionInput{
		TenantID: tenantID, ActionID: winner.ActionID, From: staging.Approved, To: staging.Rechecking,
		ExpectedVersion: approved.Version, ActionHash: actionHash, PolicyVersion: policyVersion, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	executing, err := store.Transition(ctx, TransitionInput{
		TenantID: tenantID, ActionID: winner.ActionID, From: staging.Rechecking, To: staging.Executing,
		ExpectedVersion: rechecking.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		ExecutorID: "exec_1", AttemptID: "att_1", Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	unknownIntent, err := store.Transition(ctx, TransitionInput{
		TenantID: tenantID, ActionID: winner.ActionID, From: staging.Executing, To: staging.Unknown,
		ExpectedVersion: executing.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		FailureClass: staging.FailureDownstreamTimeout, FailureReason: "DOWNSTREAM_TIMEOUT", Now: now,
	})
	if err != nil || unknownIntent.State != staging.Unknown {
		t.Fatalf("transition to UNKNOWN = %+v, err=%v", unknownIntent, err)
	}
	if _, err := store.Transition(ctx, TransitionInput{
		TenantID: tenantID, ActionID: winner.ActionID, From: staging.Unknown, To: staging.Executing,
		ExpectedVersion: unknownIntent.Version, ActionHash: actionHash, PolicyVersion: policyVersion, Now: now,
	}); !errors.Is(err, staging.ErrUnknownExecution) {
		t.Fatalf("expected ErrUnknownExecution, got %v", err)
	}
	if _, err := store.ResolveUnknown(ctx, ResolveUnknownInput{
		TenantID: tenantID, ActionID: winner.ActionID, To: staging.Succeeded,
		ExpectedVersion: unknownIntent.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		ResolvedBy: "oncall_1", Reason: "CONFIRMED_DOWNSTREAM", Now: now,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput without evidence_ref, got %v", err)
	}
	reconciled, err := store.ResolveUnknown(ctx, ResolveUnknownInput{
		TenantID: tenantID, ActionID: winner.ActionID, To: staging.Succeeded,
		ExpectedVersion: unknownIntent.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		ResolvedBy: "oncall_1", Reason: "CONFIRMED_DOWNSTREAM", EvidenceRef: "bank_receipt_001",
		Result: json.RawMessage(`{"reconciled":true}`), Now: now,
	})
	if err != nil || reconciled.State != staging.Succeeded || reconciled.ManualResolvedBy != "oncall_1" ||
		reconciled.ManualResolveEvidenceRef != "bank_receipt_001" {
		t.Fatalf("ResolveUnknown = %+v, err=%v", reconciled, err)
	}

	// 4. ExpireDue locks candidates and expires each row via CAS.
	expIntent, _, err := store.CreateIntent(ctx, CreateIntentInput{
		Intent: staging.Intent{
			TenantID: tenantID, ActionID: "act_exp_" + randomHex(t, 6), ActorID: "actor_1",
			ToolName: "mutate_record", IdempotencyKey: strings.Repeat("c", 64), NonceHash: randomHex(t, 32),
			ActionHash: actionHash, PolicyVersion: policyVersion,
			ActionPayload: json.RawMessage(`{"op":"exp"}`), ExpiresAt: now.Add(-time.Second),
		},
		Now: now,
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
			return staging.InitialDecision{State: staging.PendingApproval, RequiredRoutes: []string{"ops"}, ClaimSlot: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	expiredN, err := store.ExpireDue(ctx, tenantID, now)
	if err != nil || expiredN != 1 {
		t.Fatalf("ExpireDue count=%d err=%v", expiredN, err)
	}
	afterExp, err := store.GetIntent(ctx, tenantID, expIntent.ActionID)
	if err != nil || afterExp.State != staging.Expired || afterExp.Version != expIntent.Version+1 {
		t.Fatalf("expired intent = %+v err=%v", afterExp, err)
	}

	// 5. Quarantine manual review CAS (QUARANTINED -> REJECTED and QUARANTINED -> RECHECKING) + ListIntents/CountByState.
	qRej, _, err := store.CreateIntent(ctx, CreateIntentInput{
		Intent: staging.Intent{
			TenantID: tenantID, ActionID: "act_qr_rej_" + randomHex(t, 4), ActorID: "actor_q",
			ToolName: "mutate_record", IdempotencyKey: strings.Repeat("d", 64), NonceHash: randomHex(t, 32),
			ActionHash: actionHash, PolicyVersion: policyVersion,
			ActionPayload: json.RawMessage(`{"op":"q1"}`), ExpiresAt: now.Add(10 * time.Minute),
		},
		Now: now,
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
			return staging.InitialDecision{State: staging.Quarantined, FailureReason: "FREQ", ClaimSlot: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Stale version fails CAS.
	if _, err := store.ReviewQuarantine(ctx, ReviewQuarantineInput{
		TenantID: tenantID, ActionID: qRej.ActionID, To: staging.Rejected,
		ExpectedVersion: qRej.Version + 5, ActionHash: actionHash, PolicyVersion: policyVersion,
		ReviewedBy: "sec_1", Reason: "stale", Now: now,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on stale quarantine review, got %v", err)
	}
	qAfterRej, err := store.ReviewQuarantine(ctx, ReviewQuarantineInput{
		TenantID: tenantID, ActionID: qRej.ActionID, To: staging.Rejected,
		ExpectedVersion: qRej.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		ReviewedBy: "sec_1", Reason: "confirmed abuse", Now: now,
	})
	if err != nil || qAfterRej.State != staging.Rejected || qAfterRej.FailureClass != staging.FailureManualReconciled ||
		qAfterRej.QuarantineReviewedBy != "sec_1" || qAfterRej.QuarantineReviewReason != "confirmed abuse" {
		t.Fatalf("ReviewQuarantine -> REJECTED = %+v err=%v", qAfterRej, err)
	}

	qRel, _, err := store.CreateIntent(ctx, CreateIntentInput{
		Intent: staging.Intent{
			TenantID: tenantID, ActionID: "act_qr_rel_" + randomHex(t, 4), ActorID: "actor_q",
			ToolName: "mutate_record", IdempotencyKey: strings.Repeat("e", 64), NonceHash: randomHex(t, 32),
			ActionHash: actionHash, PolicyVersion: policyVersion,
			ActionPayload: json.RawMessage(`{"op":"q2"}`), ExpiresAt: now.Add(10 * time.Minute),
		},
		Now: now,
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
			return staging.InitialDecision{State: staging.Quarantined, FailureReason: "FREQ", ClaimSlot: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	qAfterRel, err := store.ReviewQuarantine(ctx, ReviewQuarantineInput{
		TenantID: tenantID, ActionID: qRel.ActionID, To: staging.Rechecking,
		ExpectedVersion: qRel.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		ReviewedBy: "sec_2", Reason: "verified ticket", Now: now,
	})
	if err != nil || qAfterRel.State != staging.Rechecking || qAfterRel.QuarantineReviewedBy != "sec_2" {
		t.Fatalf("ReviewQuarantine -> RECHECKING = %+v err=%v", qAfterRel, err)
	}

	listed, total, err := store.ListIntents(ctx, ListIntentsFilter{TenantID: tenantID, ActorID: "actor_q", Limit: 10})
	if err != nil || total != 2 || len(listed) != 2 {
		t.Fatalf("ListIntents total=%d len=%d err=%v", total, len(listed), err)
	}
	byState, err := store.CountByState(ctx, tenantID)
	if err != nil || byState[staging.Rechecking] < 1 || byState[staging.Expired] < 1 {
		t.Fatalf("CountByState = %+v err=%v", byState, err)
	}

	// 6. P1-6: free-text reasons and result_payload are redacted BEFORE persistence in MySQL.
	const synMarker = "af_syn_approval_secret_999"
	redRej, _, err := store.CreateIntent(ctx, CreateIntentInput{
		Intent: staging.Intent{
			TenantID: tenantID, ActionID: "act_red_rej_" + randomHex(t, 4), ActorID: "actor_red",
			ToolName: "mutate_record", IdempotencyKey: strings.Repeat("f", 64), NonceHash: randomHex(t, 32),
			ActionHash: actionHash, PolicyVersion: policyVersion,
			ActionPayload: json.RawMessage(`{"op":"red"}`), ExpiresAt: now.Add(10 * time.Minute),
		},
		Now: now,
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
			return staging.InitialDecision{State: staging.PendingApproval, RequiredRoutes: []string{"ops"}, ClaimSlot: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reject(ctx, RejectInput{
		TenantID: tenantID, ActionID: redRej.ActionID, ExpectedVersion: redRej.Version,
		ActionHash: actionHash, PolicyVersion: policyVersion,
		RejectedBy: "ops_1", Reason: "denied due to approval_token=" + synMarker, Now: now,
	}); err != nil {
		t.Fatal(err)
	}
	var dbFailureReason string
	if err := db.QueryRowContext(ctx, `SELECT failure_reason FROM action_intents WHERE tenant_id = ? AND action_id = ?`,
		tenantID, redRej.ActionID).Scan(&dbFailureReason); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dbFailureReason, synMarker) || !strings.Contains(dbFailureReason, "[REDACTED]") {
		t.Fatalf("MySQL failure_reason not properly redacted: %q", dbFailureReason)
	}

	redQ, _, err := store.CreateIntent(ctx, CreateIntentInput{
		Intent: staging.Intent{
			TenantID: tenantID, ActionID: "act_red_q_" + randomHex(t, 4), ActorID: "actor_red",
			ToolName: "mutate_record", IdempotencyKey: strings.Repeat("1", 64), NonceHash: randomHex(t, 32),
			ActionHash: actionHash, PolicyVersion: policyVersion,
			ActionPayload: json.RawMessage(`{"op":"redq"}`), ExpiresAt: now.Add(10 * time.Minute),
		},
		Now: now,
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
			return staging.InitialDecision{State: staging.Quarantined, FailureReason: "FREQ", ClaimSlot: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReviewQuarantine(ctx, ReviewQuarantineInput{
		TenantID: tenantID, ActionID: redQ.ActionID, To: staging.Rejected,
		ExpectedVersion: redQ.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		ReviewedBy: "sec_1", Reason: "note approval_token=" + synMarker, Now: now,
	}); err != nil {
		t.Fatal(err)
	}
	var dbQReason string
	if err := db.QueryRowContext(ctx, `SELECT quarantine_review_reason FROM action_intents WHERE tenant_id = ? AND action_id = ?`,
		tenantID, redQ.ActionID).Scan(&dbQReason); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dbQReason, synMarker) || !strings.Contains(dbQReason, "[REDACTED]") {
		t.Fatalf("MySQL quarantine_review_reason not properly redacted: %q", dbQReason)
	}

	redExec, _, err := store.CreateIntent(ctx, CreateIntentInput{
		Intent: staging.Intent{
			TenantID: tenantID, ActionID: "act_red_ex_" + randomHex(t, 4), ActorID: "actor_red",
			ToolName: "mutate_record", IdempotencyKey: strings.Repeat("2", 64), NonceHash: randomHex(t, 32),
			ActionHash: actionHash, PolicyVersion: policyVersion,
			ActionPayload: json.RawMessage(`{"op":"redex"}`), ExpiresAt: now.Add(10 * time.Minute),
		},
		Now: now,
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
			return staging.InitialDecision{State: staging.Executing, ClaimSlot: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	realTokID := "apr_" + randomHex(t, 16)
	signedTok, err := staging.IssueApprovalToken([]byte("0123456789abcdef0123456789abcdef"), staging.ApprovalClaims{
		TokenID: realTokID, TenantID: tenantID, ActionID: redExec.ActionID, RouteID: "ops",
		ActionHash: actionHash, PolicyVersion: policyVersion, ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	realTokHash := staging.TokenHash(signedTok)
	if _, err := store.Transition(ctx, TransitionInput{
		TenantID: tenantID, ActionID: redExec.ActionID, From: staging.Executing, To: staging.Succeeded,
		ExpectedVersion: redExec.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		Result: json.RawMessage(`{"ok":true,"token_id":"` + realTokID + `","token_hash":"` + realTokHash + `","approval_token":"` + signedTok + `","note":"ref ` + realTokID + ` approval_token=` + synMarker + `","bad_ref":{"token_id":"` + signedTok + `"}}`),
		Now:    now,
	}); err != nil {
		t.Fatal(err)
	}
	var dbResult string
	if err := db.QueryRowContext(ctx, `SELECT CAST(result_payload AS CHAR) FROM action_intents WHERE tenant_id = ? AND action_id = ?`,
		tenantID, redExec.ActionID).Scan(&dbResult); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(dbResult), &decoded); err != nil {
		t.Fatalf("unmarshal MySQL result_payload %q: %v", dbResult, err)
	}
	badRef, _ := decoded["bad_ref"].(map[string]any)
	if strings.Contains(dbResult, synMarker) || strings.Contains(dbResult, signedTok) ||
		!strings.Contains(dbResult, "[REDACTED]") ||
		decoded["token_id"] != realTokID || decoded["token_hash"] != realTokHash ||
		decoded["approval_token"] != "[REDACTED]" || badRef["token_id"] != "[REDACTED]" {
		t.Fatalf("MySQL result_payload redaction/whitelist mismatch: %s", dbResult)
	}

	// 7. v0.2.3: DOWNSTREAM_PENDING CHECK constraint, redacted fact_snapshot, and redacted manual_resolve_evidence_ref.
	pendIntent, _, err := store.CreateIntent(ctx, CreateIntentInput{
		Intent: staging.Intent{
			TenantID: tenantID, ActionID: "act_pend_" + randomHex(t, 4), ActorID: "actor_pend",
			ToolName: "mutate_record", IdempotencyKey: strings.Repeat("3", 64), NonceHash: randomHex(t, 32),
			ActionHash: actionHash, PolicyVersion: policyVersion,
			ActionPayload: json.RawMessage(`{"op":"pend"}`),
			FactSnapshot:  json.RawMessage(`{"owner_id":"alice","token_id":"` + realTokID + `","note":"Bearer sk-fact-leak-123456 approval_token=` + synMarker + `"}`),
			ExpiresAt:     now.Add(10 * time.Minute),
		},
		Now: now,
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
			return staging.InitialDecision{State: staging.Executing, ClaimSlot: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var dbFactSnap string
	if err := db.QueryRowContext(ctx, `SELECT CAST(fact_snapshot AS CHAR) FROM action_intents WHERE tenant_id = ? AND action_id = ?`,
		tenantID, pendIntent.ActionID).Scan(&dbFactSnap); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dbFactSnap, synMarker) || strings.Contains(dbFactSnap, "sk-fact-leak-123456") ||
		!strings.Contains(dbFactSnap, "[REDACTED]") || !strings.Contains(dbFactSnap, realTokID) {
		t.Fatalf("MySQL fact_snapshot redaction/whitelist mismatch: %s", dbFactSnap)
	}
	unkPending, err := store.Transition(ctx, TransitionInput{
		TenantID: tenantID, ActionID: pendIntent.ActionID, From: staging.Executing, To: staging.Unknown,
		ExpectedVersion: pendIntent.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		FailureClass: staging.FailureDownstreamPending, FailureReason: "DOWNSTREAM_PENDING", Now: now,
	})
	if err != nil || unkPending.State != staging.Unknown || unkPending.FailureClass != staging.FailureDownstreamPending {
		t.Fatalf("transition to UNKNOWN/DOWNSTREAM_PENDING = %+v err=%v", unkPending, err)
	}
	recPending, err := store.ResolveUnknown(ctx, ResolveUnknownInput{
		TenantID: tenantID, ActionID: pendIntent.ActionID, To: staging.Succeeded,
		ExpectedVersion: unkPending.Version, ActionHash: actionHash, PolicyVersion: policyVersion,
		ResolvedBy:  "ops_1",
		Reason:      "verified bank transfer",
		EvidenceRef: "bank_ref_" + realTokID + " approval_token=" + synMarker + " Bearer sk-ev-leak-123456",
		Now:         now,
	})
	if err != nil || recPending.State != staging.Succeeded {
		t.Fatalf("ResolveUnknown on DOWNSTREAM_PENDING = %+v err=%v", recPending, err)
	}
	var dbEvRef string
	if err := db.QueryRowContext(ctx, `SELECT manual_resolve_evidence_ref FROM action_intents WHERE tenant_id = ? AND action_id = ?`,
		tenantID, pendIntent.ActionID).Scan(&dbEvRef); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dbEvRef, synMarker) || strings.Contains(dbEvRef, "sk-ev-leak-123456") ||
		!strings.Contains(dbEvRef, "[REDACTED]") || !strings.Contains(dbEvRef, realTokID) {
		t.Fatalf("MySQL manual_resolve_evidence_ref redaction/whitelist mismatch: %q", dbEvRef)
	}
}
