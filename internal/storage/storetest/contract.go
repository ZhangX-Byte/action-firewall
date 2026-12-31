// Package storetest holds behaviour that every action store must share. The
// MySQL and in-memory stores run the same suite.
package storetest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Harness is an empty store under test.
type Harness struct {
	Store ports.Store
	// PutV03 stores the row as v0.3 left it: no lease, no next_run_at and no
	// attempt, version and times as given. ApprovalRules are stored unchecked,
	// NULL when empty. The slot points to the action only if holdsSlot is set.
	PutV03 func(t *testing.T, it staging.Intent, holdsSlot bool)
	// DropUsage deletes every row of the usage ledger, like a cleanup that went too
	// far.
	DropUsage func(t *testing.T)
	// DropIntent deletes an action that has no grants and no attempts, but not its slot.
	DropIntent func(t *testing.T, it staging.Intent)
}

// Run executes the contract of ports.Store. open must return an empty
// store each time, because workers and sweepers act on every tenant.
func Run(t *testing.T, open func(*testing.T) Harness) {
	for _, tc := range []struct {
		name string
		run  func(fixture)
	}{
		{"StageStoresTheDecision", testStageStoresTheDecision},
		{"StageRefusesWrongDecisions", testStageRefusesWrongDecisions},
		{"StageReplaysTheHolder", testStageReplaysTheHolder},
		{"StageRejectsOtherDuplicates", testStageRejectsOtherDuplicates},
		{"StageExpiresAnOverdueHolder", testStageExpiresAnOverdueHolder},
		{"StageRefusesAUsedNonce", testStageRefusesAUsedNonce},
		{"ConcurrentStagesClaimTheSlotOnce", testConcurrentStagesClaimTheSlotOnce},
		{"StageLeavesARunningRecheck", testStageLeavesARunningRecheck},
		{"StageIsOneTransaction", testStageIsOneTransaction},

		{"ChangesFollowTheCommonRules", testChangesFollowTheCommonRules},
		{"StaleRefsConflict", testStaleRefsConflict},
		{"WrongStatesConflict", testWrongStatesConflict},
		{"OtherTenantsAreNotFound", testOtherTenantsAreNotFound},
		{"FailedEffectsLeaveNoTrace", testFailedEffectsLeaveNoTrace},
		{"OverdueActionsExpireInsteadOfChanging", testOverdueActionsExpireInsteadOfChanging},
		{"ReturnedRowsAreCopies", testReturnedRowsAreCopies},
		{"MalformedIdsAreInvalidInput", testMalformedIdsAreInvalidInput},
		{"OddJSONIsStored", testOddJSONIsStored},
		{"AbortedCallsLeaveNoTrace", testAbortedCallsLeaveNoTrace},

		{"ReasonsAreStoredByCharacter", testReasonsAreStoredByCharacter},
		{"SecretsAreNotStored", testSecretsAreNotStored},
		{"Queries", testQueries},
		{"CountersOfTheSubmission", testCountersOfTheSubmission},

		{"ClaimNextTakesTheOldestDue", testClaimNextTakesTheOldestDue},
		{"ConcurrentClaimsAreDisjoint", testConcurrentClaimsAreDisjoint},
		{"BeginExecutionStoresTheAttempt", testBeginExecutionStoresTheAttempt},
		{"BeginExecutionNeedsTheSlot", testBeginExecutionNeedsTheSlot},
		{"ConcurrentBeginsSendOnce", testConcurrentBeginsSendOnce},
		{"SettleOutcomes", testSettleOutcomes},
		{"LateResults", testLateResults},

		{"RecheckLeaseExpiry", testRecheckLeaseExpiry},
		{"ExecutionLeaseExpiry", testExecutionLeaseExpiry},
		{"RowsWithoutALease", testRowsWithoutALease},
		{"ExpireOverdue", testExpireOverdue},
		{"ConcurrentContractSweeps", testConcurrentContractSweeps},
		{"OneBadRowDoesNotStopABatch", testOneBadRowDoesNotStopABatch},

		{"EveryRouteIsNeeded", testEveryRouteIsNeeded},
		{"DistinctApprovers", testDistinctApprovers},
		{"ConcurrentGrantsOfOneRoute", testConcurrentGrantsOfOneRoute},
		{"ATokenIsUsedOnce", testATokenIsUsedOnce},
		{"RefusedGrantsKeepTheToken", testRefusedGrantsKeepTheToken},
		{"ANewRoundNeedsNewGrants", testANewRoundNeedsNewGrants},
		{"UnreadableRulesForbid", testUnreadableRulesForbid},
		{"QuarantineReview", testQuarantineReview},

		{"ReconciliationClaims", testReconciliationClaims},
		{"ReconciliationSettles", testReconciliationSettles},
		{"ReconciliationDefers", testReconciliationDefers},
		{"ReconciliationOfV03", testReconciliationOfV03},
		{"ManualResolution", testManualResolution},
		{"NotAppliedAllowsANewAction", testNotAppliedAllowsANewAction},

		{"AuditChains", testAuditChains},
		{"AuditPayloadsKeepTheirBytes", testAuditPayloadsKeepTheirBytes},
		{"AppendAudit", testAppendAudit},
		{"ConcurrentAppends", testConcurrentAppends},
		{"SearchAudit", testSearchAudit},
		{"SearchAuditOddities", testSearchAuditOddities},
		{"ExportAudit", testExportAudit},
		{"AuditHeads", testAuditHeads},

		{"OutboxDelivery", testOutboxDelivery},
		{"OutboxFailures", testOutboxFailures},
		{"OutboxRefusesMistakes", testOutboxRefusesMistakes},
		{"ConcurrentOutboxClaims", testConcurrentOutboxClaims},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := open(t)
			tc.run(fixture{T: t, s: h.Store, putV03: h.PutV03, ctx: t.Context(), now: baseTime})
		})
	}
	runUsage(t, open)
	runOperations(t, open)
	runWatches(t, open)
}

// ---------------------------------------------------------------------------
// Fixture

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

const (
	window = 5 * time.Minute
	// maxPolls ends a loop that waits for rows which a broken store never returns.
	maxPolls = 10_000
)

type fixture struct {
	*testing.T
	s      ports.Store
	putV03 func(*testing.T, staging.Intent, bool)
	ctx    context.Context
	now    time.Time
	// limits are asked for by every action that the fixture stages.
	limits    []staging.LimitReservation
	dropUsage func(*testing.T)
}

func (f fixture) at(d time.Duration) fixture { f.now = f.now.Add(d); return f }

// messages claims the due messages of all kinds.
func (f fixture) messages(now time.Time, lease time.Duration, limit int) (all []ports.OutboxEvent) {
	f.Helper()
	for _, kind := range []string{"approval", "result", "channel", "anchor", "x"} {
		got := must(f.s.ClaimOutbox(f.ctx, kind, now, lease, limit))(f.T)
		for _, m := range got {
			if m.Kind != kind {
				f.Errorf("a claim of the kind %q returned %+v", kind, m)
			}
		}
		all = append(all, got...)
	}
	return all
}

// note is the smallest valid effect of a change.
func note(after staging.Intent) (ports.Effects, error) {
	return ports.Effects{Audit: []audit.Event{{
		TenantID: after.TenantID, ActionID: after.ActionID, EventType: "test.changed", State: string(after.State),
		ActorID: after.ActorID, Tool: after.ToolName, OccurredAt: after.UpdatedAt,
	}}}, nil
}

// adding returns fx plus an attempt change, except for an expiry.
func adding(fx ports.EffectsFunc, change ports.AttemptChange) ports.EffectsFunc {
	if fx == nil {
		return nil
	}
	return func(after staging.Intent) (ports.Effects, error) {
		out, err := fx(after)
		if after.State != staging.Expired {
			out.Attempt = &change
		}
		return out, err
	}
}

func rulesFor(routes ...string) *staging.ApprovalRules {
	rules := &staging.ApprovalRules{Routes: map[string]staging.RouteRule{}}
	for _, r := range routes {
		rules.Routes[r] = staging.RouteRule{DisallowSelfApproval: true}
	}
	return rules
}

func (f fixture) allow() staging.InitialDecision {
	return staging.InitialDecision{State: staging.Approved, ClaimSlot: true, PermitUntil: f.now.Add(window), ApprovalRules: rulesFor()}
}

func ask(routes ...string) staging.InitialDecision {
	return staging.InitialDecision{State: staging.PendingApproval, RequiredRoutes: routes, ClaimSlot: true, ApprovalRules: rulesFor(routes...)}
}

func quarantine() staging.InitialDecision {
	return staging.InitialDecision{State: staging.Quarantined, FailureReason: "RISKY", ClaimSlot: true,
		ApprovalRules: &staging.ApprovalRules{QuarantineRuleIDs: []string{"r_risky"}}}
}

func refuse() staging.InitialDecision {
	return staging.InitialDecision{State: staging.Rejected, FailureReason: "DENIED"}
}

func (f fixture) input(d staging.InitialDecision, edits ...func(*ports.StageInput)) ports.StageInput {
	in := ports.StageInput{
		Intent: staging.Intent{
			TenantID: "tenant_a", ActionID: "act_" + randomHex(f.T, 8), ActorID: "alice", SubjectID: "carol", ToolName: "refund",
			IdempotencyKey: randomHex(f.T, 32), NonceHash: randomHex(f.T, 32), ActionHash: actionHash, PolicyVersion: policyVersion,
			ActionPayload: json.RawMessage(`{"amount":1}`), ExpiresAt: f.now.Add(30 * time.Minute),
		},
		Limits:  f.limits,
		Now:     f.now,
		Decide:  func(staging.DecisionContext) (staging.InitialDecision, error) { return d, nil },
		Effects: note,
	}
	for _, edit := range edits {
		edit(&in)
	}
	return in
}

func (f fixture) stage(d staging.InitialDecision, edits ...func(*ports.StageInput)) staging.Intent {
	f.Helper()
	return must(f.s.StageIntent(f.ctx, f.input(d, edits...)))(f.T).Intent
}

func (f fixture) claimInput(limit int) ports.ClaimInput {
	return ports.ClaimInput{WorkerID: "worker_1", Lease: ports.DefaultRecheckLease, Limit: limit, Now: f.now, Effects: note}
}

// claimed, executing and unknown expect no other APPROVED action.
func (f fixture) claimed(edits ...func(*ports.StageInput)) staging.Intent {
	f.Helper()
	it := f.stage(f.allow(), edits...)
	got := must(f.s.ClaimNext(f.ctx, f.claimInput(2)))(f.T)
	if len(got) != 1 || got[0].ActionID != it.ActionID || got[0].State != staging.Rechecking {
		f.Fatalf("ClaimNext = %+v, want only %s", got, it.ActionID)
	}
	return got[0]
}

func (f fixture) beginInput(ref ports.Ref, fx ports.EffectsFunc) ports.BeginInput {
	return ports.BeginInput{
		Ref: ref, WorkerID: "worker_1", ExecutorID: "executor_1", AttemptID: "att_" + randomHex(f.T, 8), Lease: 50 * time.Second,
		Evaluation: json.RawMessage(`{"decision":"allow"}`), Now: f.now,
		Effects: adding(fx, ports.AttemptChange{Start: &ports.AttemptStart{WorkerID: "worker_1", CredentialExpiresAt: f.now.Add(time.Minute)}}),
	}
}

func (f fixture) executing(edits ...func(*ports.StageInput)) staging.Intent {
	f.Helper()
	return must(f.s.BeginExecution(f.ctx, f.beginInput(ports.RefOf(f.claimed(edits...)), note)))(f.T)
}

func (f fixture) settleInput(ref ports.Ref, attemptID string, to staging.State, class string, fx ports.EffectsFunc) ports.SettleInput {
	in := ports.SettleInput{Ref: ref, AttemptID: attemptID, To: to, FailureClass: class, Result: json.RawMessage(`{"receipt":"r1"}`), Now: f.now,
		Effects: adding(fx, ports.AttemptChange{Finish: &ports.AttemptFinish{SentAt: f.now, Detail: json.RawMessage(`{"receipt":"r1"}`)}})}
	if to != staging.Succeeded {
		in.FailureReason = "BECAUSE"
	}
	if to == staging.Unknown {
		in.NextRunAt = f.now.Add(30 * time.Second)
	}
	return in
}

func (f fixture) unknown(edits ...func(*ports.StageInput)) staging.Intent {
	f.Helper()
	it := f.executing(edits...)
	return must(f.s.SettleExecution(f.ctx, f.settleInput(ports.RefOf(it), it.ExecutionAttemptID, staging.Unknown, staging.FailureDownstreamTimeout, note)))(f.T)
}

func (f fixture) grantInput(ref ports.Ref, route, approver string, fx ports.EffectsFunc) ports.GrantInput {
	return ports.GrantInput{Ref: ref, RouteID: route, Round: 1, ApprovedBy: approver, TokenID: "apr_" + randomHex(f.T, 16), TokenHash: randomHex(f.T, 32),
		TokenExpires: f.now.Add(time.Minute), PermitUntil: f.now.Add(window), Now: f.now, Effects: fx}
}

func (f fixture) quarantineInput(ref ports.Ref, fx ports.EffectsFunc) ports.QuarantineInput {
	return ports.QuarantineInput{Ref: ref, ReviewedBy: "bob", Reason: "checked", PermitUntil: f.now.Add(window), Now: f.now, Effects: fx}
}

func (f fixture) resolveInput(ref ports.Ref, outcome ports.Resolution, fx ports.EffectsFunc) ports.ResolveInput {
	return ports.ResolveInput{Ref: ref, Outcome: outcome, ResolvedBy: "bob", Reason: "bank said so", EvidenceRef: "receipt_1",
		CredentialTTL: time.Minute, Now: f.now, Effects: fx}
}

func (f fixture) reconcileInput(ref ports.Ref, to staging.State, class string, fx ports.EffectsFunc) ports.ReconcileInput {
	in := ports.ReconcileInput{Ref: ref, To: to, FailureClass: class, EvidenceRef: "query:1", Now: f.now,
		Effects: adding(fx, ports.AttemptChange{Query: &ports.AttemptQuery{Result: "ANSWER"}})}
	if to == staging.Failed {
		in.FailureReason = "BECAUSE"
	}
	return in
}

func (f fixture) sweepInput() ports.SweepInput {
	return ports.SweepInput{Limit: 100, Now: f.now, Effects: note}
}

func (f fixture) leaseInput() ports.LeaseSweepInput {
	return ports.LeaseSweepInput{SweepInput: f.sweepInput(), LegacyExecutionLease: 50 * time.Second}
}

func (f fixture) reload(it staging.Intent) staging.Intent {
	f.Helper()
	return must(f.s.GetIntent(f.ctx, it.TenantID, it.ActionID))(f.T)
}

func (f fixture) chain(tenantID, actionID string) []audit.Record {
	f.Helper()
	records := must(f.s.AuditChain(f.ctx, tenantID, actionID, 0, ports.MaxBatch))(f.T)
	if _, err := audit.VerifyChain(audit.ChainHead{}, records); err != nil {
		f.Fatal(err)
	}
	return records
}

func (f fixture) attempt(it staging.Intent) ports.Attempt {
	f.Helper()
	list := must(f.s.ListAttempts(f.ctx, it.TenantID, it.ActionID))(f.T)
	if len(list) != 1 {
		f.Fatalf("%s has %d attempts, want 1", it.ActionID, len(list))
	}
	return list[0]
}

func (f fixture) slotHeld(it staging.Intent) bool {
	f.Helper()
	_, held, err := f.s.SlotHolder(f.ctx, it.TenantID, it.IdempotencyKey, "act_other")
	if err != nil {
		f.Fatal(err)
	}
	return held
}

func (f fixture) wantConflict(name string, got staging.Intent, err error, current staging.Intent) {
	f.Helper()
	var conflict *ports.ConflictError
	if !errors.As(err, &conflict) || !errors.Is(err, ports.ErrConflict) || conflict.Current != current.State || conflict.CurrentVersion != current.Version ||
		got.ActionID != current.ActionID || got.State != current.State || got.Version != current.Version {
		f.Errorf("%s = %s version %d, %v, want a conflict with %s version %d", name, got.State, got.Version, err, current.State, current.Version)
	}
	f.wantUnchanged(name, current)
}

func (f fixture) wantUnchanged(name string, before staging.Intent) {
	f.Helper()
	if after := f.reload(before); show(after) != show(before) {
		f.Errorf("%s changed the row:\n%s\n%s", name, show(before), show(after))
	}
}

// show prints a row so that equal rows look equal: pointers are followed, JSON
// columns have sorted keys, and empty values, nil or not, are left out.
func show(it staging.Intent) string {
	b, _ := json.Marshal(it)
	var fields map[string]any
	_ = json.Unmarshal(b, &fields)
	for name, value := range fields {
		if list, ok := value.([]any); value == nil || ok && len(list) == 0 {
			delete(fields, name)
		}
	}
	b, _ = json.Marshal(fields)
	return string(b)
}

func asJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func sameTime(got *time.Time, want time.Time) bool { return got != nil && got.Equal(want) }

func ids(list []staging.Intent) []string {
	out := make([]string, len(list))
	for i, it := range list {
		out[i] = it.ActionID
	}
	return out
}

// parallel runs fn in n goroutines that start together.
func parallel(n int, fn func(i int)) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() { <-start; fn(i) })
	}
	close(start)
	wg.Wait()
}

// ---------------------------------------------------------------------------
// Submission

func testStageStoresTheDecision(f fixture) {
	for _, d := range []staging.InitialDecision{f.allow(), ask("secret_ops", "finance"), quarantine(), refuse()} {
		in := f.input(d)
		res := must(f.s.StageIntent(f.ctx, in))(f.T)
		it := res.Intent
		if res.Replayed || res.Context.KeySeen || show(it) != show(f.reload(it)) {
			f.Errorf("%s: result %+v differs from the stored row %s", d.State, res, show(f.reload(it)))
		}
		expires := in.Intent.ExpiresAt
		if d.State == staging.Approved {
			expires = d.PermitUntil
		}
		if it.State != d.State || it.FailureReason != d.FailureReason || it.FailureClass != "" || it.Version != 0 || it.ApprovalRound != 1 ||
			it.ClaimCount != 0 || it.LeaseUntil != nil || !it.ExpiresAt.Equal(expires) || !it.CreatedAt.Equal(f.now) || !it.UpdatedAt.Equal(f.now) {
			f.Errorf("%s was stored as %s", d.State, show(it))
		}
		if d.State == staging.Approved != sameTime(it.NextRunAt, f.now) {
			f.Errorf("%s: next_run_at = %v", d.State, it.NextRunAt)
		}
		if f.slotHeld(it) != d.ClaimSlot {
			f.Errorf("%s: slot held = %v", d.State, !d.ClaimSlot)
		}
		if d.ApprovalRules == nil {
			if len(it.ApprovalRules) != 0 {
				f.Errorf("%s: approval_rules = %s, want none", d.State, it.ApprovalRules)
			}
		} else if rules, err := staging.ParseApprovalRules(it.ApprovalRules); err != nil || fmt.Sprint(rules) != fmt.Sprint(*d.ApprovalRules) {
			// A route called secret_ops must survive: approval_rules are not redacted.
			f.Errorf("%s: approval_rules = %s, %v", d.State, it.ApprovalRules, err)
		}
		if records := f.chain(it.TenantID, it.ActionID); len(records) != 1 || records[0].EventType != "test.changed" {
			f.Errorf("%s: chain = %+v", d.State, records)
		}
	}
}

func testStageRefusesWrongDecisions(f fixture) {
	executing := f.allow()
	executing.State = staging.Executing
	noSlot := f.allow()
	noSlot.ClaimSlot = false
	boom := errors.New("boom")
	for name, tc := range map[string]struct {
		edit func(*ports.StageInput)
		want error
	}{
		"executing":    {func(in *ports.StageInput) { in.Decide = decide(executing) }, ports.ErrInvalidDecision},
		"without slot": {func(in *ports.StageInput) { in.Decide = decide(noSlot) }, ports.ErrInvalidDecision},
		"failed decision": {func(in *ports.StageInput) {
			in.Decide = func(staging.DecisionContext) (staging.InitialDecision, error) { return refuse(), boom }
		}, boom},
		"failed effects": {func(in *ports.StageInput) {
			in.Effects = func(staging.Intent) (ports.Effects, error) { return ports.Effects{}, boom }
		}, boom},
		"no effects":    {func(in *ports.StageInput) { in.Effects = nil }, ports.ErrInvalidInput},
		"malformed key": {func(in *ports.StageInput) { in.Intent.IdempotencyKey = "short" }, ports.ErrInvalidInput},
	} {
		in := f.input(f.allow(), tc.edit)
		if _, err := f.s.StageIntent(f.ctx, in); !errors.Is(err, tc.want) {
			f.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
		if _, err := f.s.GetIntent(f.ctx, in.Intent.TenantID, in.Intent.ActionID); !errors.Is(err, ports.ErrNotFound) {
			f.Errorf("%s: the action was stored (%v)", name, err)
		}
		if f.slotHeld(in.Intent) || len(f.chain(in.Intent.TenantID, in.Intent.ActionID)) != 0 {
			f.Errorf("%s left a slot or an event behind", name)
		}
	}
}

func decide(d staging.InitialDecision) func(staging.DecisionContext) (staging.InitialDecision, error) {
	return func(staging.DecisionContext) (staging.InitialDecision, error) { return d, nil }
}

// again repeats the business action of it with a new action id.
func again(it staging.Intent) func(*ports.StageInput) {
	return func(in *ports.StageInput) {
		in.Intent.TenantID, in.Intent.IdempotencyKey, in.Intent.ActionHash, in.Intent.ActorID = it.TenantID, it.IdempotencyKey, it.ActionHash, it.ActorID
	}
}

func testStageReplaysTheHolder(f fixture) {
	succeeded := f.executing()
	succeeded = must(f.s.SettleExecution(f.ctx, f.settleInput(ports.RefOf(succeeded), succeeded.ExecutionAttemptID, staging.Succeeded, "", note)))(f.T)
	unknown := f.unknown()
	for _, holder := range []staging.Intent{unknown, succeeded, f.claimed(), f.stage(ask("ops")), f.stage(quarantine()), f.stage(f.allow())} {
		in := f.input(f.allow(), again(holder), func(in *ports.StageInput) {
			in.Intent.PolicyVersion = "policy-v2"
			in.Intent.NonceHash = holder.NonceHash // a client that repeats the identical request
			in.Decide = func(staging.DecisionContext) (staging.InitialDecision, error) {
				f.Errorf("%s: Decide was called for a replay", holder.State)
				return refuse(), nil
			}
			in.Effects = func(staging.Intent) (ports.Effects, error) {
				f.Errorf("%s: Effects were called for a replay", holder.State)
				return ports.Effects{}, nil
			}
		})
		res := must(f.s.StageIntent(f.ctx, in))(f.T)
		if !res.Replayed || !res.Context.KeySeen || show(res.Intent) != show(holder) {
			f.Errorf("%s: replay = %v %s, want %s", holder.State, res.Replayed, show(res.Intent), show(holder))
		}
		f.wantUnchanged("a replay", holder)
		if _, err := f.s.GetIntent(f.ctx, in.Intent.TenantID, in.Intent.ActionID); !errors.Is(err, ports.ErrNotFound) {
			f.Errorf("%s: the replay stored a row (%v)", holder.State, err)
		}
		q := ports.ReplayQuery{TenantID: holder.TenantID, IdempotencyKey: holder.IdempotencyKey, ActionHash: holder.ActionHash, ActorID: holder.ActorID, Now: f.now}
		if it, ok, err := f.s.FindReplay(f.ctx, q); err != nil || !ok || it.ActionID != holder.ActionID {
			f.Errorf("%s: FindReplay = %s, %v, %v", holder.State, it.ActionID, ok, err)
		}
		for name, edit := range map[string]func(*ports.ReplayQuery){
			"hash": func(q *ports.ReplayQuery) { q.ActionHash = strings.Repeat("c", 64) }, "actor": func(q *ports.ReplayQuery) { q.ActorID = "mallory" },
			"tenant": func(q *ports.ReplayQuery) { q.TenantID = "tenant_b" }, "key": func(q *ports.ReplayQuery) { q.IdempotencyKey = randomHex(f.T, 32) },
		} {
			other := q
			edit(&other)
			if _, ok, err := f.s.FindReplay(f.ctx, other); ok || err != nil {
				f.Errorf("%s: FindReplay with another %s = %v, %v", holder.State, name, ok, err)
			}
		}
	}
}

func testStageRejectsOtherDuplicates(f fixture) {
	holder := f.stage(ask("ops"))
	for name, edit := range map[string]func(*ports.StageInput){
		"hash":  func(in *ports.StageInput) { in.Intent.ActionHash = strings.Repeat("c", 64) },
		"actor": func(in *ports.StageInput) { in.Intent.ActorID = "mallory" },
	} {
		// While the slot is held nothing but a rejection may be stored.
		if _, err := f.s.StageIntent(f.ctx, f.input(f.allow(), again(holder), edit)); !errors.Is(err, ports.ErrInvalidDecision) {
			f.Errorf("another %s: a permitted duplicate = %v, want ErrInvalidDecision", name, err)
		}
		res := must(f.s.StageIntent(f.ctx, f.input(refuse(), again(holder), edit)))(f.T)
		if res.Replayed || !res.Context.KeySeen || res.Context.Holder == nil || res.Context.Holder.ActionID != holder.ActionID || res.Intent.State != staging.Rejected {
			f.Errorf("another %s = %+v", name, res)
		}
	}
	if it, held, err := f.s.SlotHolder(f.ctx, holder.TenantID, holder.IdempotencyKey, "act_other"); err != nil || !held || it.ActionID != holder.ActionID {
		f.Errorf("the slot moved to %+v, %v, %v", it, held, err)
	}
	// Another tenant has its own slots.
	if res := must(f.s.StageIntent(f.ctx, f.input(f.allow(), again(holder), func(in *ports.StageInput) { in.Intent.TenantID = "tenant_b" })))(f.T); res.Replayed || res.Context.KeySeen {
		f.Errorf("tenant_b was blocked by tenant_a: %+v", res)
	}
}

func testStageExpiresAnOverdueHolder(f fixture) {
	for _, d := range []staging.InitialDecision{f.allow(), ask("ops")} {
		holder := f.stage(d)
		later := f.at(holder.ExpiresAt.Sub(f.now)) // the deadline itself counts as passed
		q := ports.ReplayQuery{TenantID: holder.TenantID, IdempotencyKey: holder.IdempotencyKey, ActionHash: holder.ActionHash, ActorID: holder.ActorID, Now: later.now}
		if _, ok, err := f.s.FindReplay(f.ctx, q); ok || err != nil {
			f.Errorf("%s: FindReplay of an overdue holder = %v, %v", d.State, ok, err)
		}
		res := must(f.s.StageIntent(f.ctx, later.input(later.allow(), again(holder))))(f.T)
		if res.Replayed || res.Context.KeySeen || res.Intent.State != staging.Approved || !f.slotHeld(res.Intent) {
			f.Errorf("%s: a new action after the deadline = %+v", d.State, res)
		}
		if len(res.Expired) != 1 || show(res.Expired[0]) != show(f.reload(holder)) {
			f.Errorf("%s: the expired holder is not reported: %+v", d.State, res.Expired)
		}
		if old := f.reload(holder); old.State != staging.Expired || old.Version != holder.Version+1 || len(f.chain(old.TenantID, old.ActionID)) != 2 {
			f.Errorf("%s: overdue holder = %s", d.State, show(old))
		}
	}
}

func testStageRefusesAUsedNonce(f fixture) {
	first := f.stage(f.allow())
	in := f.input(f.allow(), func(in *ports.StageInput) { in.Intent.NonceHash = first.NonceHash })
	if _, err := f.s.StageIntent(f.ctx, in); !errors.Is(err, ports.ErrReplay) {
		f.Errorf("a used nonce = %v, want ErrReplay", err)
	}
	if f.slotHeld(in.Intent) || len(f.chain(in.Intent.TenantID, in.Intent.ActionID)) != 0 {
		f.Error("the refused action left a slot or an event behind")
	}
	if _, err := f.s.StageIntent(f.ctx, f.input(f.allow(), func(in *ports.StageInput) { in.Intent.ActionID = first.ActionID })); !errors.Is(err, ports.ErrConflict) {
		f.Errorf("a used action id = %v, want ErrConflict", err)
	}
	f.wantUnchanged("a refused action", first)
}

func testConcurrentStagesClaimTheSlotOnce(f fixture) {
	const calls = 100
	first := f.input(f.allow()).Intent
	var fresh, replayed, refused atomic.Int32
	inputs := make([]ports.StageInput, calls)
	for i := range inputs {
		inputs[i] = f.input(refuse(), again(first), func(in *ports.StageInput) {
			if i%4 == 0 { // the same key for something else
				in.Intent.ActionHash = strings.Repeat("c", 64)
			}
			in.Decide = func(dc staging.DecisionContext) (staging.InitialDecision, error) {
				if dc.KeySeen {
					return refuse(), nil
				}
				return f.allow(), nil
			}
		})
	}
	parallel(calls, func(i int) {
		res, err := f.s.StageIntent(f.ctx, inputs[i])
		switch {
		case err != nil:
			f.Error(err)
		case res.Replayed && res.Intent.ActionHash == inputs[i].Intent.ActionHash && res.Intent.State == staging.Approved:
			replayed.Add(1)
		case res.Intent.ActionID != inputs[i].Intent.ActionID:
			f.Errorf("call %d got %s", i, show(res.Intent))
		case res.Intent.State == staging.Approved:
			fresh.Add(1)
		default:
			refused.Add(1)
		}
	})
	if fresh.Load() != 1 || fresh.Load()+replayed.Load()+refused.Load() != calls {
		f.Errorf("%d actions hold the slot, %d replays, %d refusals", fresh.Load(), replayed.Load(), refused.Load())
	}
	// Replays leave no row, so neither a list nor a counter sees them.
	stored := int64(fresh.Load() + refused.Load())
	if _, n, err := f.s.ListIntents(f.ctx, ports.ListIntentsFilter{TenantID: first.TenantID}); err != nil || n != stored {
		f.Errorf("%d rows, %v, want %d", n, err, stored)
	}
	spec, _ := staging.LookupCounter("actor_tool_1h")
	if n := must(f.s.CountIntents(f.ctx, []staging.CounterSpec{spec}, first.TenantID, first.ActorID, "", first.ToolName, f.now, ""))(f.T)[spec.Name]; n != stored {
		f.Errorf("the counter is %d, want %d", n, stored)
	}
}

// ---------------------------------------------------------------------------
// Rules that every change of one action follows

type mutation struct {
	name          string
	from          func(fixture) staging.Intent
	run           func(f fixture, ref ports.Ref, attemptID string, fx ports.EffectsFunc) (staging.Intent, error)
	to            staging.State
	class, reason string
	expires       bool // the overdue rule applies
}

func mutations() []mutation {
	finish := func(edit func(fixture, *ports.FinishRecheckInput)) func(fixture, ports.Ref, string, ports.EffectsFunc) (staging.Intent, error) {
		return func(f fixture, ref ports.Ref, _ string, fx ports.EffectsFunc) (staging.Intent, error) {
			in := ports.FinishRecheckInput{Ref: ref, Evaluation: json.RawMessage(`{"decision":"x"}`), Now: f.now, Effects: fx,
				Facts: ports.FactRecord{SnapshotHash: strings.Repeat("d", 64), SourceVersion: "v7", Snapshot: json.RawMessage(`{"paid":true}`)}}
			edit(f, &in)
			return f.s.FinishRecheck(f.ctx, in)
		}
	}
	grant := func(f fixture, ref ports.Ref, _ string, fx ports.EffectsFunc) (staging.Intent, error) {
		res, err := f.s.GrantApproval(f.ctx, f.grantInput(ref, "ops", "bob", fx))
		return res.Intent, err
	}
	pending := func(f fixture) staging.Intent { return f.stage(ask("ops")) }
	twoRoutes := func(f fixture) staging.Intent { return f.stage(ask("ops", "finance")) }
	cancel := func(f fixture, ref ports.Ref, _ string, fx ports.EffectsFunc) (staging.Intent, error) {
		return f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ref, Now: f.now, Effects: fx})
	}
	quarantined := func(f fixture) staging.Intent { return f.stage(quarantine()) }
	return []mutation{
		{"claim", func(f fixture) staging.Intent { return f.stage(f.allow()) }, func(f fixture, ref ports.Ref, _ string, fx ports.EffectsFunc) (staging.Intent, error) {
			return f.s.ClaimIntent(f.ctx, ports.ClaimIntentInput{Ref: ref, WorkerID: "worker_1", Lease: ports.DefaultRecheckLease, Now: f.now, Effects: fx})
		}, staging.Rechecking, "", "", true},
		{"recheck asks again", func(f fixture) staging.Intent { return f.claimed() }, finish(func(f fixture, in *ports.FinishRecheckInput) {
			in.To, in.RequiredRoutes, in.ApprovalRules, in.ExpiresAt = staging.PendingApproval, []string{"ops"}, rulesFor("ops"), f.now.Add(time.Hour)
		}), staging.PendingApproval, "", "", false},
		{"recheck quarantines", func(f fixture) staging.Intent { return f.claimed() }, finish(func(_ fixture, in *ports.FinishRecheckInput) {
			in.To, in.FailureClass, in.FailureReason = staging.Quarantined, staging.FailurePreExecution, "FACTS_DOWN"
		}), staging.Quarantined, staging.FailurePreExecution, "FACTS_DOWN", false},
		{"recheck denies", func(f fixture) staging.Intent { return f.claimed() }, finish(func(_ fixture, in *ports.FinishRecheckInput) {
			in.To, in.FailureReason = staging.Rejected, "DENIED"
		}), staging.Rejected, "", "DENIED", false},
		{"begin", func(f fixture) staging.Intent { return f.claimed() }, func(f fixture, ref ports.Ref, _ string, fx ports.EffectsFunc) (staging.Intent, error) {
			return f.s.BeginExecution(f.ctx, f.beginInput(ref, fx))
		}, staging.Executing, "", "", true},
		{"settle", func(f fixture) staging.Intent { return f.executing() }, func(f fixture, ref ports.Ref, attemptID string, fx ports.EffectsFunc) (staging.Intent, error) {
			return f.s.SettleExecution(f.ctx, f.settleInput(ref, attemptID, staging.Failed, staging.FailureDownstreamRejected, fx))
		}, staging.Failed, staging.FailureDownstreamRejected, "BECAUSE", false},
		{"grant the last route", pending, grant, staging.Approved, "", "", true},
		{"grant one of two routes", twoRoutes, grant, staging.PendingApproval, "", "", true},
		{"reassign", pending, func(f fixture, ref ports.Ref, _ string, fx ports.EffectsFunc) (staging.Intent, error) {
			return f.s.ReassignRoute(f.ctx, f.reassignInput(ref, "ops", "bob", "dave", fx))
		}, staging.PendingApproval, "", "", true},
		{"deny", pending, func(f fixture, ref ports.Ref, _ string, fx ports.EffectsFunc) (staging.Intent, error) {
			return f.s.DenyApproval(f.ctx, ports.DenyInput{Ref: ref, DeniedBy: "bob", Now: f.now, Effects: fx})
		}, staging.Rejected, "", ports.ReasonApprovalRejected, true},
		{"cancel pending", pending, cancel, staging.Rejected, "", ports.ReasonCallerCancelled, true},
		{"cancel approved", func(f fixture) staging.Intent { return f.stage(f.allow()) }, cancel, staging.Rejected, "", ports.ReasonCallerCancelled, true},
		{"release quarantine", quarantined, func(f fixture, ref ports.Ref, _ string, fx ports.EffectsFunc) (staging.Intent, error) {
			return f.s.ReleaseQuarantine(f.ctx, f.quarantineInput(ref, fx))
		}, staging.Approved, "", "", false},
		{"close quarantine", quarantined, func(f fixture, ref ports.Ref, _ string, fx ports.EffectsFunc) (staging.Intent, error) {
			return f.s.CloseQuarantine(f.ctx, f.quarantineInput(ref, fx))
		}, staging.Rejected, staging.FailureManualReconciled, ports.ReasonQuarantineRejected, false},
		{"reconcile", func(f fixture) staging.Intent { return f.unknown() }, func(f fixture, ref ports.Ref, _ string, fx ports.EffectsFunc) (staging.Intent, error) {
			return f.s.SettleReconciliation(f.ctx, f.reconcileInput(ref, staging.Succeeded, "", fx))
		}, staging.Succeeded, "", "", false},
		{"defer", func(f fixture) staging.Intent { return f.unknown() }, func(f fixture, ref ports.Ref, _ string, fx ports.EffectsFunc) (staging.Intent, error) {
			return f.s.DeferReconciliation(f.ctx, ports.DeferInput{Ref: ref, NextRunAt: f.now.Add(time.Minute), Now: f.now, Effects: fx})
		}, staging.Unknown, staging.FailureDownstreamTimeout, "BECAUSE", false},
		{"resolve manually", func(f fixture) staging.Intent { return f.unknown() }, func(f fixture, ref ports.Ref, _ string, fx ports.EffectsFunc) (staging.Intent, error) {
			return f.s.ResolveManually(f.ctx, f.resolveInput(ref, ports.ResolvedSucceeded, fx))
		}, staging.Succeeded, staging.FailureManualReconciled, "bank said so", false},
	}
}

func testChangesFollowTheCommonRules(f fixture) {
	for _, m := range mutations() {
		before := m.from(f)
		later := f.at(5 * time.Second)
		events := len(f.chain(before.TenantID, before.ActionID))
		var committed staging.Intent
		after, err := m.run(later, ports.RefOf(before), before.ExecutionAttemptID, func(it staging.Intent) (ports.Effects, error) {
			committed = it
			return note(it)
		})
		if err != nil {
			f.Errorf("%s: %v", m.name, err)
			continue
		}
		if show(after) != show(f.reload(before)) || show(after) != show(committed) {
			f.Errorf("%s: returned, stored and announced rows differ:\n%s\n%s\n%s", m.name, show(after), show(f.reload(before)), show(committed))
		}
		if after.State != m.to || after.FailureClass != m.class || after.FailureReason != m.reason || after.Version != before.Version+1 || !after.UpdatedAt.Equal(later.now) {
			f.Errorf("%s = %s", m.name, show(after))
		}
		if leased := after.State == staging.Rechecking || after.State == staging.Executing; leased != (after.LeaseUntil != nil) || leased != (after.LeaseOwner != "") {
			f.Errorf("%s: lease = %q until %v", m.name, after.LeaseOwner, after.LeaseUntil)
		}
		if after.State == staging.Approved {
			if !sameTime(after.NextRunAt, later.now) || !after.ExpiresAt.Equal(later.now.Add(window)) || after.ClaimCount != 0 {
				f.Errorf("%s: a fresh permit = %s", m.name, show(after))
			}
		} else if (after.NextRunAt != nil) != (after.State == staging.Unknown) {
			f.Errorf("%s: next_run_at = %v", m.name, after.NextRunAt)
		}
		records := f.chain(before.TenantID, before.ActionID)
		if len(records) != events+1 {
			f.Errorf("%s: %d events after %d", m.name, len(records), events)
		} else if ev, err := records[events].Event(); err != nil || ev.State != string(m.to) {
			f.Errorf("%s: event = %+v, %v", m.name, ev, err)
		}
		if before.State == staging.Approved || after.State == staging.Approved {
			f.drain()
		}
	}
}

// drain cancels every APPROVED action, so that the next claim finds only its own.
func (f fixture) drain() {
	f.Helper()
	list, _, err := f.s.ListIntents(f.ctx, ports.ListIntentsFilter{TenantID: "tenant_a", State: staging.Approved})
	if err != nil {
		f.Fatal(err)
	}
	for _, it := range list {
		must(f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(it), Now: f.now, Effects: note}))(f.T)
	}
}

func testStaleRefsConflict(f fixture) {
	for _, m := range mutations() {
		before := m.from(f)
		ref := ports.RefOf(before)
		ref.Version++
		got, err := m.run(f, ref, before.ExecutionAttemptID, note)
		f.wantConflict(m.name+" with another version", got, err, before)
		ref = ports.RefOf(before)
		ref.PolicyVersion = "policy-v0"
		if got, err = m.run(f, ref, before.ExecutionAttemptID, note); strings.HasPrefix(m.name, "grant") {
			if !errors.Is(err, ports.ErrGrantMismatch) {
				f.Errorf("%s for another policy version = %v, want ErrGrantMismatch", m.name, err)
			}
			f.wantUnchanged(m.name, before)
		} else {
			f.wantConflict(m.name+" for another policy version", got, err, before)
		}
		f.drain()
	}
}

func testWrongStatesConflict(f fixture) {
	closed := f.stage(refuse())
	for _, m := range mutations() {
		got, err := m.run(f, ports.RefOf(closed), "att_none", note)
		f.wantConflict(m.name+" on REJECTED", got, err, closed)
	}
	// Quarantined actions cannot be cancelled by their caller.
	q := f.stage(quarantine())
	got, err := f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(q), Now: f.now, Effects: note})
	f.wantConflict("cancel on QUARANTINED", got, err, q)
}

func testOtherTenantsAreNotFound(f fixture) {
	for _, m := range mutations() {
		before := m.from(f)
		ref := ports.RefOf(before)
		ref.TenantID = "tenant_b"
		if _, err := m.run(f, ref, before.ExecutionAttemptID, note); !errors.Is(err, ports.ErrNotFound) {
			f.Errorf("%s across tenants = %v, want ErrNotFound", m.name, err)
		}
		f.wantUnchanged(m.name, before)
		f.drain()
	}
}

func testFailedEffectsLeaveNoTrace(f fixture) {
	boom := errors.New("boom")
	other := f.post(ports.OutboxMessage{ID: "msg_taken", Kind: "result", Payload: json.RawMessage(`{}`), NotBefore: f.now.Add(time.Hour)})
	takenEvent := f.chain(other.TenantID, other.ActionID)[0].EventID
	for _, m := range mutations() {
		before := m.from(f)
		events := len(f.chain(before.TenantID, before.ActionID))
		attempts := asJSON(must(f.s.ListAttempts(f.ctx, before.TenantID, before.ActionID))(f.T))
		for name, tc := range map[string]struct {
			fx   ports.EffectsFunc
			want error
		}{
			"callback error": {func(staging.Intent) (ports.Effects, error) { return ports.Effects{}, boom }, boom},
			"no event":       {func(staging.Intent) (ports.Effects, error) { return ports.Effects{}, nil }, ports.ErrInvalidEffects},
			"secret in an event": {func(it staging.Intent) (ports.Effects, error) {
				fx, _ := note(it)
				second := fx.Audit[0]
				second.Details = map[string]any{"approval_token": "x"}
				fx.Audit = append(fx.Audit, second)
				fx.Outbox = []ports.OutboxMessage{{Kind: "result", Payload: json.RawMessage(`{}`)}}
				return fx, nil
			}, audit.ErrSensitiveField},
			"used event id": {func(it staging.Intent) (ports.Effects, error) {
				fx, _ := note(it)
				fx.Audit = append(fx.Audit, fx.Audit[0])
				fx.Audit[1].EventID = takenEvent
				return fx, nil
			}, ports.ErrInvalidEffects},
			// The last insert of the transaction fails.
			"used message id": {func(it staging.Intent) (ports.Effects, error) {
				fx, _ := note(it)
				fx.Outbox = []ports.OutboxMessage{{Kind: "result", Payload: json.RawMessage(`{}`)}, {ID: "msg_taken", Kind: "result", Payload: json.RawMessage(`{}`)}}
				return fx, nil
			}, ports.ErrInvalidEffects},
		} {
			if _, err := m.run(f, ports.RefOf(before), before.ExecutionAttemptID, tc.fx); !errors.Is(err, tc.want) {
				f.Errorf("%s, %s: got %v, want %v", m.name, name, err, tc.want)
			}
			f.wantUnchanged(m.name+", "+name, before)
		}
		if n := len(f.chain(before.TenantID, before.ActionID)); n != events {
			f.Errorf("%s: %d events were kept", m.name, n-events)
		}
		if after := asJSON(must(f.s.ListAttempts(f.ctx, before.TenantID, before.ActionID))(f.T)); after != attempts {
			f.Errorf("%s: attempts = %s, want %s", m.name, after, attempts)
		}
		if !f.slotHeld(before) {
			f.Errorf("%s: the slot was released", m.name)
		}
		if len(must(f.s.ListGrants(f.ctx, before.TenantID, before.ActionID))(f.T)) != 0 {
			f.Errorf("%s: a grant was kept", m.name)
		}
		if _, err := m.run(f, ports.RefOf(before), before.ExecutionAttemptID, note); err != nil {
			f.Errorf("%s after the failures: %v", m.name, err)
		}
		f.drain()
	}
	if left := f.messages(f.now, time.Minute, 100); len(left) != 0 {
		f.Errorf("%d messages of failed changes were kept", len(left))
	}
}

func testOverdueActionsExpireInsteadOfChanging(f fixture) {
	for _, m := range mutations() {
		if !m.expires {
			continue
		}
		before := m.from(f)
		ref := ports.RefOf(before)
		ref.Version += 7 // the deadline is checked first
		late := f.at(before.ExpiresAt.Sub(f.now))
		got, err := m.run(late, ref, before.ExecutionAttemptID, note)
		want := ports.ReasonApprovalExpired
		if before.State != staging.PendingApproval {
			want = ports.ReasonExecutionWindowExpired
		}
		if !errors.Is(err, ports.ErrExpired) || got.State != staging.Expired || got.FailureReason != want || got.Version != before.Version+1 ||
			got.LeaseUntil != nil || got.NextRunAt != nil || show(got) != show(f.reload(before)) || f.slotHeld(got) {
			f.Errorf("%s after the deadline = %s, %v", m.name, show(got), err)
		}
		if attempts := must(f.s.ListAttempts(f.ctx, before.TenantID, before.ActionID))(f.T); len(attempts) != 0 {
			f.Errorf("%s after the deadline started an attempt", m.name)
		}
	}
}

func testReturnedRowsAreCopies(f fixture) {
	it := f.stage(ask("ops"))
	want := show(it)
	it.RequiredRoutes[0], it.ActionPayload[1] = "changed", 'X'
	if got := show(f.reload(it)); got != want {
		f.Errorf("a caller changed the stored row to %s", got)
	}
	records := f.chain(it.TenantID, it.ActionID)
	records[0].Payload[0] = 'X'
	f.chain(it.TenantID, it.ActionID)
}

// ---------------------------------------------------------------------------
// Workers

func testClaimNextTakesTheOldestDue(f fixture) {
	tenant := func(id string) func(*ports.StageInput) {
		return func(in *ports.StageInput) { in.Intent.TenantID = id }
	}
	third := f.at(2*time.Second).stage(f.at(2*time.Second).allow(), tenant("tenant_a"))
	first := f.stage(f.allow(), tenant("tenant_z"))
	second := f.at(time.Second).stage(f.at(time.Second).allow(), tenant("tenant_b"))
	shortLived := f.allow()
	shortLived.PermitUntil = f.now.Add(5 * time.Second)
	overdue := f.stage(shortLived)
	future := f.at(time.Hour).stage(f.at(time.Hour).allow())
	waiting := f.stage(ask("ops"))

	f = f.at(5 * time.Second)
	got := must(f.s.ClaimNext(f.ctx, f.claimInput(2)))(f.T)
	if want := []string{first.ActionID, second.ActionID}; !slices.Equal(ids(got), want) {
		f.Fatalf("first claim = %v, want %v", ids(got), want)
	}
	it := got[0]
	if it.State != staging.Rechecking || it.LeaseOwner != "worker_1" || !sameTime(it.LeaseUntil, f.now.Add(ports.DefaultRecheckLease)) || it.NextRunAt != nil ||
		it.ClaimCount != 1 || it.Version != first.Version+1 || !it.ExpiresAt.Equal(first.ExpiresAt) || show(it) != show(f.reload(it)) {
		f.Errorf("claimed row = %s", show(it))
	}
	if n := len(f.chain(it.TenantID, it.ActionID)); n != 2 {
		f.Errorf("a claim must be audited, chain has %d events", n)
	}
	if got := must(f.s.ClaimNext(f.ctx, f.claimInput(10)))(f.T); !slices.Equal(ids(got), []string{third.ActionID}) {
		f.Errorf("second claim = %v, want %s", ids(got), third.ActionID)
	}
	for _, it := range []staging.Intent{overdue, future, waiting} {
		f.wantUnchanged("ClaimNext", it)
	}
	if _, err := f.s.ClaimNext(f.ctx, ports.ClaimInput{}); !errors.Is(err, ports.ErrInvalidInput) {
		f.Errorf("an empty claim = %v, want ErrInvalidInput", err)
	}
	if _, err := f.s.ClaimIntent(f.ctx, ports.ClaimIntentInput{}); !errors.Is(err, ports.ErrInvalidInput) {
		f.Errorf("an empty claim of one action = %v, want ErrInvalidInput", err)
	}
	// Whoever permitted an action may take it at once, whatever is due before it.
	one := must(f.s.ClaimIntent(f.ctx, ports.ClaimIntentInput{Ref: ports.RefOf(future), WorkerID: "worker_2", Lease: time.Minute, Now: f.now, Effects: note}))(f.T)
	if one.State != staging.Rechecking || one.LeaseOwner != "worker_2" || !sameTime(one.LeaseUntil, f.now.Add(time.Minute)) || one.ClaimCount != 1 ||
		!one.ExpiresAt.Equal(future.ExpiresAt) || show(one) != show(f.reload(future)) {
		f.Errorf("ClaimIntent = %s", show(one))
	}
}

func testConcurrentClaimsAreDisjoint(f fixture) {
	const rows, workers = 200, 20
	for range rows {
		f.stage(f.allow())
	}
	var mu sync.Mutex
	claims := map[string]int{}
	parallel(workers, func(int) {
		for range maxPolls {
			got, err := f.s.ClaimNext(f.ctx, f.claimInput(3))
			if err != nil {
				f.Error(err)
				return
			}
			mu.Lock()
			for _, it := range got {
				claims[it.ActionID]++
			}
			done := len(claims) == rows
			mu.Unlock()
			// Rows locked by others are skipped, so an empty batch is not the end.
			if done {
				return
			}
		}
	})
	if len(claims) != rows {
		f.Errorf("%d actions were claimed, want %d", len(claims), rows)
	}
	for id, n := range claims {
		it := must(f.s.GetIntent(f.ctx, "tenant_a", id))(f.T)
		if n != 1 || it.ClaimCount != 1 || it.Version != 1 || len(f.chain("tenant_a", id)) != 2 {
			f.Errorf("%s was claimed %d times: %s", id, n, show(it))
		}
	}
}

func testBeginExecutionStoresTheAttempt(f fixture) {
	before := f.claimed()
	f = f.at(time.Second)
	in := f.beginInput(ports.RefOf(before), note)
	in.Facts = ports.FactRecord{SnapshotHash: strings.Repeat("d", 64), SourceVersion: "v7", Snapshot: json.RawMessage(`{"password":"hunter2"}`)}
	it := must(f.s.BeginExecution(f.ctx, in))(f.T)
	if it.ExecutionAttemptID != in.AttemptID || it.ExecutorID != "executor_1" || it.LeaseOwner != "worker_1" || !sameTime(it.LeaseUntil, f.now.Add(in.Lease)) ||
		!strings.Contains(string(it.ResultPayload), "allow") || it.FactSnapshotHash != in.Facts.SnapshotHash || it.FactSourceVersion != "v7" ||
		len(it.FactSnapshot) == 0 || strings.Contains(string(it.FactSnapshot), "hunter2") {
		f.Errorf("executing row = %s", show(it))
	}
	a := f.attempt(it)
	if a.TenantID != it.TenantID || a.ActionID != it.ActionID || a.AttemptID != in.AttemptID || a.WorkerID != "worker_1" || !a.CreatedAt.Equal(f.now) ||
		!a.CredentialExpiresAt.Equal(f.now.Add(time.Minute)) || a.SentAt != nil || a.FinishedAt != nil || a.Outcome != "" || a.Late || a.QueryCount != 0 {
		f.Errorf("attempt = %+v", a)
	}
}

func testBeginExecutionNeedsTheSlot(f fixture) {
	it := f.input(f.allow()).Intent
	it.State, it.CreatedAt, it.UpdatedAt = staging.Rechecking, f.now, f.now
	f.putV03(f.T, it, false)
	before := f.reload(it)
	if _, err := f.s.BeginExecution(f.ctx, f.beginInput(ports.RefOf(before), note)); !errors.Is(err, ports.ErrSlotLost) {
		f.Errorf("an execution without a slot = %v, want ErrSlotLost", err)
	}
	f.wantUnchanged("BeginExecution without a slot", before)

	// The same with a slot that another action took.
	other := f.stage(f.allow(), again(it))
	if _, err := f.s.BeginExecution(f.ctx, f.beginInput(ports.RefOf(before), note)); !errors.Is(err, ports.ErrSlotLost) {
		f.Errorf("an execution with the slot of %s = %v, want ErrSlotLost", other.ActionID, err)
	}
}

func testConcurrentBeginsSendOnce(f fixture) {
	it := f.claimed()
	inputs := make([]ports.BeginInput, 8)
	for i := range inputs {
		inputs[i] = f.beginInput(ports.RefOf(it), note)
	}
	var mu sync.Mutex
	won := 0
	parallel(len(inputs), func(i int) {
		_, err := f.s.BeginExecution(f.ctx, inputs[i])
		mu.Lock()
		defer mu.Unlock()
		if err == nil {
			won++
		} else if !errors.Is(err, ports.ErrConflict) {
			f.Error(err)
		}
	})
	if won != 1 {
		f.Errorf("%d workers may send the action, want 1", won)
	}
	f.attempt(it)
}

func testSettleOutcomes(f fixture) {
	for _, tc := range []struct {
		to      staging.State
		class   string
		outcome ports.AttemptOutcome
		held    bool
	}{
		{staging.Succeeded, "", ports.AttemptSucceeded, true},
		{staging.Failed, staging.FailureDownstreamRejected, ports.AttemptRejected, false},
		{staging.Failed, staging.FailurePreExecution, ports.AttemptNotSent, false},
		{staging.Unknown, staging.FailureDownstreamTimeout, ports.AttemptUnknown, true},
		{staging.Unknown, staging.FailureDownstreamPending, ports.AttemptUnknown, true},
	} {
		before := f.executing()
		later := f.at(time.Second)
		in := later.settleInput(ports.RefOf(before), before.ExecutionAttemptID, tc.to, tc.class, note)
		it := must(f.s.SettleExecution(f.ctx, in))(f.T)
		if it.State != tc.to || it.FailureClass != tc.class || !strings.Contains(string(it.ResultPayload), "r1") || f.slotHeld(it) != tc.held {
			f.Errorf("%s %s = %s, slot held %v", tc.to, tc.class, show(it), f.slotHeld(it))
		}
		if tc.to == staging.Unknown && !sameTime(it.NextRunAt, in.NextRunAt) {
			f.Errorf("next_run_at = %v, want %s", it.NextRunAt, in.NextRunAt)
		}
		a := f.attempt(it)
		if a.Outcome != tc.outcome || a.Late || !sameTime(a.FinishedAt, later.now) || !sameTime(a.SentAt, later.now) || !strings.Contains(string(a.OutcomeDetail), "r1") {
			f.Errorf("%s %s: attempt = %+v", tc.to, tc.class, a)
		}
		// The writer that lost its answer finds its own write.
		got, err := f.s.SettleExecution(f.ctx, in)
		f.wantConflict("the same result again", got, err, it)
	}

	it := f.executing()
	in := f.settleInput(ports.RefOf(it), "att_other", staging.Succeeded, "", note)
	got, err := f.s.SettleExecution(f.ctx, in)
	f.wantConflict("the result of another attempt", got, err, it)
}

func testLateResults(f fixture) {
	late := f.at(time.Hour)
	for _, tc := range []struct {
		name     string
		resolved bool // by a person before the result arrives
		to       staging.State
		class    string
		want     staging.State
	}{
		{"success", false, staging.Succeeded, "", staging.Succeeded},
		{"refusal", false, staging.Failed, staging.FailureDownstreamRejected, staging.Failed},
		{"not sent", false, staging.Failed, staging.FailurePreExecution, staging.Unknown},
		{"timeout", false, staging.Unknown, staging.FailureDownstreamTimeout, staging.Unknown},
		{"success after a person decided", true, staging.Succeeded, "", staging.Failed},
	} {
		started := f.executing()
		swept := must(f.s.ReleaseExpiredLeases(f.ctx, late.leaseInput()))(f.T)
		if len(swept) != 1 || swept[0].State != staging.Unknown {
			f.Fatalf("%s: sweep = %v", tc.name, ids(swept))
		}
		before := swept[0]
		if tc.resolved {
			before = must(f.s.ResolveManually(f.ctx, late.resolveInput(ports.RefOf(before), ports.ResolvedFailed, note)))(f.T)
		}
		// The input is the one whose SettleExecution lost.
		in := late.settleInput(ports.RefOf(started), started.ExecutionAttemptID, tc.to, tc.class, note)
		if _, err := f.s.SettleExecution(f.ctx, in); !errors.Is(err, ports.ErrConflict) {
			f.Fatalf("%s: a late settle = %v, want a conflict", tc.name, err)
		}
		events := len(f.chain(before.TenantID, before.ActionID))
		it := must(f.s.RecordLateResult(f.ctx, in))(f.T)
		if it.State != tc.want || show(it) != show(f.reload(it)) || len(f.chain(it.TenantID, it.ActionID)) != events+1 {
			f.Errorf("%s = %s", tc.name, show(it))
		}
		if tc.want == before.State {
			f.wantUnchanged(tc.name, before)
		} else if it.Version != before.Version+1 || it.FailureClass != tc.class || it.ManualResolvedBy != "" || it.NextRunAt != nil ||
			it.ManualResolveEvidenceRef != ports.LateResultEvidence+started.ExecutionAttemptID || !strings.Contains(string(it.ResultPayload), "r1") {
			f.Errorf("%s: evidence = %s", tc.name, show(it))
		}
		outcome, _ := ports.OutcomeOf(tc.to, tc.class)
		if a := f.attempt(it); a.Outcome != outcome || !a.Late || !sameTime(a.FinishedAt, late.now) {
			f.Errorf("%s: attempt = %+v", tc.name, a)
		}
		got, err := f.s.RecordLateResult(f.ctx, in)
		f.wantConflict(tc.name+" twice", got, err, it)
		in.AttemptID = "att_other"
		if _, err := f.s.RecordLateResult(f.ctx, in); !errors.Is(err, ports.ErrNotFound) {
			f.Errorf("%s: a foreign attempt = %v, want ErrNotFound", tc.name, err)
		}
	}
}

// ---------------------------------------------------------------------------
// Deadlines

func testRecheckLeaseExpiry(f fixture) {
	long := f.allow()
	long.PermitUntil = f.now.Add(time.Hour)
	it := f.stage(long)
	for claim := 1; claim <= ports.MaxClaims; claim++ {
		got := must(f.s.ClaimNext(f.ctx, f.claimInput(1)))(f.T)
		if len(got) != 1 || got[0].ClaimCount != uint32(claim) {
			f.Fatalf("claim %d = %+v", claim, got)
		}
		early := f.at(ports.DefaultRecheckLease - time.Microsecond)
		if swept := must(f.s.ReleaseExpiredLeases(f.ctx, early.leaseInput()))(f.T); len(swept) != 0 {
			f.Fatalf("a live lease was taken away: %v", ids(swept))
		}
		f = f.at(ports.DefaultRecheckLease)
		swept := must(f.s.ReleaseExpiredLeases(f.ctx, f.leaseInput()))(f.T)
		if len(swept) != 1 || show(swept[0]) != show(f.reload(it)) || swept[0].LeaseUntil != nil || swept[0].LeaseOwner != "" ||
			swept[0].ClaimCount != uint32(claim) || !swept[0].ExpiresAt.Equal(it.ExpiresAt) {
			f.Fatalf("sweep %d = %+v", claim, swept)
		}
		// The first worker wakes up after all. It must not be able to send.
		if _, err := f.s.BeginExecution(f.ctx, f.beginInput(ports.RefOf(got[0]), note)); !errors.Is(err, ports.ErrConflict) {
			f.Fatalf("a worker without a lease = %v, want a conflict", err)
		}
		if claim < ports.MaxClaims {
			if swept[0].State != staging.Approved || !sameTime(swept[0].NextRunAt, f.now) {
				f.Fatalf("after claim %d = %s", claim, show(swept[0]))
			}
			continue
		}
		if swept[0].State != staging.Quarantined || swept[0].FailureClass != staging.FailurePreExecution || swept[0].FailureReason != ports.ReasonRecheckAttemptsExhausted {
			f.Fatalf("after the last claim = %s", show(swept[0]))
		}
		released := must(f.s.ReleaseQuarantine(f.ctx, f.quarantineInput(ports.RefOf(swept[0]), note)))(f.T)
		if released.ClaimCount != 0 {
			f.Errorf("a release must grant new claims, claim_count = %d", released.ClaimCount)
		}
	}
}

func testExecutionLeaseExpiry(f fixture) {
	it := f.executing()
	early, due := f.at(50*time.Second-time.Microsecond), f.at(50*time.Second)
	if swept := must(f.s.ReleaseExpiredLeases(f.ctx, early.leaseInput()))(f.T); len(swept) != 0 {
		f.Fatalf("a running execution was interrupted: %v", ids(swept))
	}
	swept := must(f.s.ReleaseExpiredLeases(f.ctx, due.leaseInput()))(f.T)
	first, _ := ports.ReconcileDelay(0)
	if len(swept) != 1 || swept[0].State != staging.Unknown || swept[0].FailureClass != staging.FailureDownstreamTimeout ||
		swept[0].FailureReason != ports.ReasonExecutionLeaseExpired || !sameTime(swept[0].NextRunAt, due.now.Add(first)) || swept[0].LeaseUntil != nil {
		f.Fatalf("sweep = %+v", swept)
	}
	if !f.slotHeld(it) {
		f.Error("an interrupted execution released its slot")
	}
	if a := f.attempt(it); a.Outcome != "" || a.FinishedAt != nil {
		f.Errorf("the attempt must stay open for a late result: %+v", a)
	}
	if swept := must(f.s.ReleaseExpiredLeases(f.ctx, due.leaseInput()))(f.T); len(swept) != 0 {
		f.Errorf("a second sweep changed %v", ids(swept))
	}
}

func testRowsWithoutALease(f fixture) {
	put := func(state staging.State, age time.Duration) staging.Intent {
		it := f.input(f.allow()).Intent
		it.State, it.CreatedAt, it.UpdatedAt, it.Version = state, f.now.Add(-age), f.now.Add(-age), 3
		if state == staging.Executing {
			it.ExecutorID, it.ExecutionAttemptID = "old", "att_"+it.ActionID
		}
		f.putV03(f.T, it, true)
		return f.reload(it)
	}
	fresh := []staging.Intent{put(staging.Rechecking, ports.DefaultRecheckLease-time.Microsecond), put(staging.Executing, 50*time.Second-time.Microsecond)}
	recheck, execution := put(staging.Rechecking, ports.DefaultRecheckLease), put(staging.Executing, 50*time.Second)

	swept := must(f.s.ReleaseExpiredLeases(f.ctx, f.leaseInput()))(f.T)
	if len(swept) != 2 || f.reload(recheck).State != staging.Approved || f.reload(execution).State != staging.Unknown {
		f.Errorf("sweep = %v, recheck %s, execution %s", ids(swept), f.reload(recheck).State, f.reload(execution).State)
	}
	for _, it := range fresh {
		f.wantUnchanged("the sweep", it)
	}
	// APPROVED rows of v0.3 have no next_run_at. They are claimed like others.
	approved := put(staging.Approved, time.Hour)
	if got := must(f.s.ClaimNext(f.ctx, f.claimInput(10)))(f.T); !slices.Equal(ids(got), []string{approved.ActionID, recheck.ActionID}) {
		f.Errorf("claim = %v, want %s and %s", ids(got), approved.ActionID, recheck.ActionID)
	}
	// Their executions can be reconciled, but have no attempt row.
	later := f.at(time.Hour)
	got := must(f.s.ClaimReconciliations(f.ctx, ports.ReconcileClaim{Lease: time.Minute, Limit: 10, Now: later.now}))(f.T)
	if len(got) != 1 || got[0].Intent.ActionID != execution.ActionID || got[0].Attempt != nil {
		f.Fatalf("reconciliations = %+v", got)
	}
	// Without a known credential expiry no amount of time makes it safe.
	muchLater := later.at(1000 * time.Hour)
	in := muchLater.reconcileInput(ports.RefOf(got[0].Intent), staging.Failed, staging.FailureNotApplied, note)
	if _, err := f.s.SettleReconciliation(f.ctx, in); !errors.Is(err, ports.ErrCredentialLive) {
		f.Errorf("NOT_APPLIED without an attempt row = %v, want ErrCredentialLive", err)
	}
	in = later.reconcileInput(ports.RefOf(got[0].Intent), staging.Succeeded, "", note)
	if it, err := f.s.SettleReconciliation(f.ctx, in); err != nil || it.State != staging.Succeeded {
		f.Errorf("reconciliation of a v0.3 execution = %s, %v", it.State, err)
	}
}

func testExpireOverdue(f fixture) {
	tenant := func(id string) func(*ports.StageInput) {
		return func(in *ports.StageInput) { in.Intent.TenantID = id }
	}
	var due []staging.Intent
	kept := []staging.Intent{f.claimed(), f.executing(), f.unknown(), f.stage(quarantine()), f.stage(refuse())}
	for _, id := range []string{"tenant_a", "tenant_b", "租户丙"} {
		due = append(due, f.stage(ask("ops"), tenant(id)), f.stage(f.allow(), tenant(id)))
	}
	late := f.at(30 * time.Minute)
	kept = append(kept, late.at(-window+time.Microsecond).stage(late.at(-window+time.Microsecond).allow()))

	limited := late.sweepInput()
	limited.Limit = 2
	if got := must(f.s.ExpireOverdue(f.ctx, limited))(f.T); len(got) != 2 {
		f.Errorf("ExpireOverdue with limit 2 changed %d", len(got))
	}
	if got := must(f.s.ExpireOverdue(f.ctx, late.sweepInput()))(f.T); len(got) != len(due)-2 {
		f.Errorf("ExpireOverdue changed %d, want the other %d", len(got), len(due)-2)
	}
	for _, before := range due {
		want := map[staging.State]string{staging.PendingApproval: ports.ReasonApprovalExpired, staging.Approved: ports.ReasonExecutionWindowExpired}[before.State]
		if after := f.reload(before); after.State != staging.Expired || after.FailureReason != want || after.FailureClass != "" || after.Version != before.Version+1 ||
			after.NextRunAt != nil || f.slotHeld(after) || len(f.chain(after.TenantID, after.ActionID)) != 2 {
			f.Errorf("%s %s = %s", before.TenantID, before.State, show(after))
		}
	}
	for _, before := range kept {
		f.wantUnchanged("ExpireOverdue", before)
	}
	if got := must(f.s.ExpireOverdue(f.ctx, late.sweepInput()))(f.T); len(got) != 0 {
		f.Errorf("a second sweep changed %d", len(got))
	}
}

func testConcurrentContractSweeps(f fixture) {
	const rows = 40
	for i := range rows {
		f.stage(ask("ops"), func(in *ports.StageInput) { in.Intent.TenantID = []string{"tenant_a", "tenant_b"}[i%2] })
	}
	late := f.at(time.Hour)
	var mu sync.Mutex
	swept := map[string]int{}
	parallel(4, func(int) {
		in := late.sweepInput()
		in.Limit = 3
		for range maxPolls {
			got, err := f.s.ExpireOverdue(f.ctx, in)
			if err != nil {
				f.Error(err)
				return
			}
			mu.Lock()
			for _, it := range got {
				swept[it.ActionID]++
			}
			done := len(swept) == rows
			mu.Unlock()
			if done {
				return
			}
		}
	})
	if len(swept) != rows {
		f.Errorf("%d actions expired, want %d", len(swept), rows)
	}
	for id, n := range swept {
		if n != 1 {
			f.Errorf("%s expired %d times", id, n)
		}
	}
}

func testOneBadRowDoesNotStopABatch(f fixture) {
	// The bad row is due first, so that a store that stops there changes nothing.
	bad := f.stage(ask("ops"), func(in *ports.StageInput) { in.Intent.ExpiresAt = f.now.Add(time.Minute) })
	good, last := f.stage(ask("ops")), f.stage(ask("ops"))
	boom := errors.New("boom")
	in := f.at(time.Hour).sweepInput()
	in.Effects = func(after staging.Intent) (ports.Effects, error) {
		if after.ActionID == bad.ActionID {
			return ports.Effects{}, boom
		}
		return note(after)
	}
	got, err := f.s.ExpireOverdue(f.ctx, in)
	if !errors.Is(err, boom) || len(got) != 2 {
		f.Errorf("sweep = %v, %v, want two rows next to the error", ids(got), err)
	}
	f.wantUnchanged("a failed row", bad)
	if n := len(f.chain(bad.TenantID, bad.ActionID)); n != 1 {
		f.Errorf("the failed row has %d events, want 1", n)
	}
	if f.reload(good).State != staging.Expired || f.reload(last).State != staging.Expired {
		f.Error("the other rows were not expired")
	}
}

// ---------------------------------------------------------------------------
// People

func testEveryRouteIsNeeded(f fixture) {
	it := f.stage(ask("ops", "finance"))
	in := f.grantInput(ports.RefOf(it), "ops", "bob", note)
	first := must(f.s.GrantApproval(f.ctx, in))(f.T)
	if first.FullyApproved || first.Intent.State != staging.PendingApproval || first.Intent.ApprovedAt != nil || !first.Intent.ExpiresAt.Equal(it.ExpiresAt) {
		f.Errorf("one of two routes = %+v", first)
	}
	if g := first.Grant; g.RouteID != "ops" || g.Round != 1 || g.ApprovedBy != "bob" || g.TokenID != in.TokenID || g.TokenHash != in.TokenHash ||
		g.ActionHash != it.ActionHash || g.PolicyVersion != it.PolicyVersion || !g.ApprovedAt.Equal(f.now) || !g.ExpiresAt.Equal(in.TokenExpires) {
		f.Errorf("grant = %+v", g)
	}
	// The first token has expired by now, its grant has not.
	later := f.at(2 * time.Minute)
	last := must(f.s.GrantApproval(f.ctx, later.grantInput(ports.RefOf(first.Intent), "finance", "bob", note)))(f.T)
	if !last.FullyApproved || last.Intent.State != staging.Approved || !sameTime(last.Intent.ApprovedAt, later.now) || !last.Intent.ExpiresAt.Equal(later.now.Add(window)) {
		f.Errorf("both routes = %+v", last)
	}
	grants := must(f.s.ListGrants(f.ctx, it.TenantID, it.ActionID))(f.T)
	if len(last.Intent.CurrentGrants(grants)) != 2 {
		f.Errorf("grants = %+v", grants)
	}
}

func testDistinctApprovers(f fixture) {
	d := ask("ops", "finance")
	d.ApprovalRules.DistinctApprovers = true
	it := must(f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(f.stage(d)), "ops", "Bob", note)))(f.T).Intent
	again := f.grantInput(ports.RefOf(it), "finance", " bob ", note)
	if _, err := f.s.GrantApproval(f.ctx, again); !errors.Is(err, ports.ErrSameApprover) {
		f.Errorf("the same person = %v, want ErrSameApprover", err)
	}
	f.wantUnchanged("a refused grant", it)
	again.ApprovedBy = "dave" // the token was not used up
	if res := must(f.s.GrantApproval(f.ctx, again))(f.T); !res.FullyApproved {
		f.Errorf("a second person = %+v", res)
	}

	// The tool may have become stricter since the action was stored.
	it = must(f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(f.stage(ask("ops", "finance"))), "ops", "Bob", note)))(f.T).Intent
	again = f.grantInput(ports.RefOf(it), "finance", " bob ", note)
	again.DistinctApprovers = true
	if _, err := f.s.GrantApproval(f.ctx, again); !errors.Is(err, ports.ErrSameApprover) {
		f.Errorf("the same person under a new rule = %v, want ErrSameApprover", err)
	}
	f.wantUnchanged("a refused grant", it)
}

func testRefusedGrantsKeepTheToken(f fixture) {
	used := f.grantInput(ports.RefOf(f.stage(ask("ops"))), "ops", "bob", note)
	must(f.s.GrantApproval(f.ctx, used))(f.T)

	it := f.stage(ask("ops", "finance"))
	good := f.grantInput(ports.RefOf(it), "ops", "bob", note)
	for name, tc := range map[string]struct {
		edit func(*ports.GrantInput)
		want error
	}{
		"other hash":      {func(in *ports.GrantInput) { in.ActionHash = strings.Repeat("c", 64) }, ports.ErrGrantMismatch},
		"other round":     {func(in *ports.GrantInput) { in.Round = 2 }, ports.ErrGrantMismatch},
		"other route":     {func(in *ports.GrantInput) { in.RouteID = "legal" }, ports.ErrInvalidRoute},
		"stale version":   {func(in *ports.GrantInput) { in.Version += 3 }, ports.ErrConflict},
		"used token id":   {func(in *ports.GrantInput) { in.TokenID = used.TokenID }, ports.ErrTokenReused},
		"used token hash": {func(in *ports.GrantInput) { in.TokenHash = used.TokenHash }, ports.ErrTokenReused},
		"expired token":   {func(in *ports.GrantInput) { in.TokenExpires = in.Now }, staging.ErrInvalidToken},
	} {
		in := good
		tc.edit(&in)
		if _, err := f.s.GrantApproval(f.ctx, in); !errors.Is(err, tc.want) {
			f.Errorf("%s = %v, want %v", name, err, tc.want)
		}
		f.wantUnchanged(name, it)
	}
	good.Round = 0 // a token of v0.3 names no round
	res := must(f.s.GrantApproval(f.ctx, good))(f.T)
	next := f.grantInput(ports.RefOf(res.Intent), "ops", "dave", note)
	got, err := f.s.GrantApproval(f.ctx, next)
	f.wantConflict("the same route twice", got.Intent, err, res.Intent)
	next.RouteID = "finance"
	must(f.s.GrantApproval(f.ctx, next))(f.T)
}

func testANewRoundNeedsNewGrants(f fixture) {
	it := f.stage(ask("ops", "finance"))
	unused := f.grantInput(ports.RefOf(it), "finance", "erin", note) // a token of round 1 that stays unused
	for _, route := range []string{"ops", "finance"} {
		it = must(f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(it), route, "bob", note)))(f.T).Intent
	}
	it = must(f.s.ClaimNext(f.ctx, f.claimInput(1)))(f.T)[0]
	deadline := f.now.Add(45 * time.Minute)
	it = must(f.s.FinishRecheck(f.ctx, ports.FinishRecheckInput{Ref: ports.RefOf(it), To: staging.PendingApproval, RequiredRoutes: []string{"finance"},
		ExpiresAt: deadline, ApprovalRules: rulesFor("finance"), Now: f.now, Effects: note}))(f.T)
	if it.ApprovalRound != 2 || !slices.Equal(it.RequiredRoutes, []string{"finance"}) || !it.ExpiresAt.Equal(deadline) ||
		len(it.CurrentGrants(must(f.s.ListGrants(f.ctx, it.TenantID, it.ActionID))(f.T))) != 0 {
		f.Errorf("second round = %s", show(it))
	}
	unused.Ref = ports.RefOf(it)
	if _, err := f.s.GrantApproval(f.ctx, unused); !errors.Is(err, ports.ErrGrantMismatch) {
		f.Errorf("a token of the first round = %v, want ErrGrantMismatch", err)
	}
	in := f.grantInput(ports.RefOf(it), "finance", "bob", note)
	in.Round = 2
	if res := must(f.s.GrantApproval(f.ctx, in))(f.T); !res.FullyApproved || res.Grant.Round != 2 || res.Intent.ClaimCount != 0 {
		f.Errorf("grant of the second round = %+v", res)
	}
	if all := must(f.s.ListGrants(f.ctx, it.TenantID, it.ActionID))(f.T); len(all) != 3 {
		f.Errorf("%d grants are left, the old ones are history and must stay", len(all))
	}
}

func testUnreadableRulesForbid(f fixture) {
	for rules, want := range map[string]error{``: nil, `{"distinct_approvers":"yes"}`: staging.ErrUnreadableRules, `{"new_restriction":true}`: staging.ErrUnreadableRules} {
		it := f.input(f.allow()).Intent
		it.State, it.RequiredRoutes, it.CreatedAt, it.UpdatedAt, it.ApprovalRules = staging.PendingApproval, []string{"ops"}, f.now, f.now, json.RawMessage(rules)
		f.putV03(f.T, it, true)
		if _, err := f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(f.reload(it)), "ops", "bob", note)); !errors.Is(err, want) {
			f.Errorf("rules %q: got %v, want %v", rules, err, want)
		}
	}
}

func testQuarantineReview(f fixture) {
	for _, release := range []bool{true, false} {
		before := f.stage(quarantine())
		late := f.at(24 * time.Hour) // long after expires_at, which does not matter here
		review, held := f.s.CloseQuarantine, false
		if release {
			review, held = f.s.ReleaseQuarantine, true
		}
		it := must(review(f.ctx, late.quarantineInput(ports.RefOf(before), note)))(f.T)
		if it.QuarantineReviewedBy != "bob" || it.QuarantineReviewReason != "checked" || !sameTime(it.QuarantineReviewedAt, late.now) || f.slotHeld(it) != held {
			f.Errorf("release %v = %s", release, show(it))
		}
		if rules, err := staging.ParseApprovalRules(it.ApprovalRules); err != nil || !slices.Equal(rules.QuarantineRuleIDs, []string{"r_risky"}) {
			f.Errorf("release %v lost the waived rules: %s, %v", release, it.ApprovalRules, err)
		}
	}
	noWindow := f.quarantineInput(ports.RefOf(f.stage(quarantine())), note)
	noWindow.PermitUntil = time.Time{}
	if _, err := f.s.ReleaseQuarantine(f.ctx, noWindow); !errors.Is(err, ports.ErrInvalidInput) {
		f.Errorf("a release without a window = %v, want ErrInvalidInput", err)
	}
}

// ---------------------------------------------------------------------------
// Reconciliation

func testReconciliationClaims(f fixture) {
	second := f.at(time.Second).unknown()
	first := f.unknown()
	silent := f.executing()
	in := f.settleInput(ports.RefOf(silent), silent.ExecutionAttemptID, staging.Unknown, staging.FailureDownstreamPending, note)
	in.NextRunAt = time.Time{} // nobody to ask
	must(f.s.SettleExecution(f.ctx, in))(f.T)

	claim := func(now time.Time) []ports.Reconciliation {
		f.Helper()
		return must(f.s.ClaimReconciliations(f.ctx, ports.ReconcileClaim{Lease: time.Minute, Limit: 10, Now: now}))(f.T)
	}
	if got := claim(first.NextRunAt.Add(-time.Microsecond)); len(got) != 0 {
		f.Errorf("%d actions were claimed too early", len(got))
	}
	now := *second.NextRunAt
	got := claim(now)
	if len(got) != 2 || got[0].Intent.ActionID != first.ActionID || got[1].Intent.ActionID != second.ActionID {
		f.Fatalf("claim = %+v", got)
	}
	r := got[0]
	if r.Attempt == nil || r.Attempt.AttemptID != first.ExecutionAttemptID || r.Intent.State != staging.Unknown || r.Intent.ReconcileCount != 1 ||
		r.Intent.Version != first.Version+1 || !sameTime(r.Intent.NextRunAt, now.Add(time.Minute)) || r.Intent.FailureReason != first.FailureReason ||
		show(r.Intent) != show(f.reload(first)) {
		f.Errorf("claimed row = %s, attempt %+v", show(r.Intent), r.Attempt)
	}
	if got := claim(now); len(got) != 0 {
		f.Errorf("%d actions were claimed twice", len(got))
	}
	// The claimer died: due again after the lease.
	if got := claim(now.Add(time.Minute)); len(got) != 2 || got[0].Intent.ReconcileCount != 2 {
		f.Errorf("claim after the lease = %+v", got)
	}
	// The answer of the first claimer comes too late.
	if _, err := f.s.SettleReconciliation(f.ctx, f.reconcileInput(ports.RefOf(r.Intent), staging.Succeeded, "", note)); !errors.Is(err, ports.ErrConflict) {
		f.Errorf("an answer after the lease = %v, want a conflict", err)
	}
}

func testReconciliationSettles(f fixture) {
	for _, tc := range []struct {
		to    staging.State
		class string
		held  bool
	}{{staging.Succeeded, "", true}, {staging.Failed, staging.FailureDownstreamRejected, false}, {staging.Failed, staging.FailureNotApplied, false}} {
		before := f.unknown()
		// The credential lives for one minute from the start of the execution.
		safe := f.at(time.Minute + ports.CredentialSkew)
		in := safe.reconcileInput(ports.RefOf(before), tc.to, tc.class, note)
		if tc.class == staging.FailureNotApplied {
			if _, err := f.s.SettleReconciliation(f.ctx, in); !errors.Is(err, ports.ErrCredentialLive) {
				f.Errorf("NOT_APPLIED with a live credential = %v, want ErrCredentialLive", err)
			}
			f.wantUnchanged("NOT_APPLIED too early", before)
			safe = safe.at(time.Microsecond)
			in = safe.reconcileInput(ports.RefOf(before), tc.to, tc.class, note)
		}
		it := must(f.s.SettleReconciliation(f.ctx, in))(f.T)
		if it.State != tc.to || it.FailureClass != tc.class || it.ManualResolveEvidenceRef != "query:1" || it.ManualResolvedBy != "" || it.ManualResolvedAt != nil ||
			it.NextRunAt != nil || f.slotHeld(it) != tc.held {
			f.Errorf("%s %s = %s, slot held %v", tc.to, tc.class, show(it), f.slotHeld(it))
		}
		if a := f.attempt(it); a.QueryCount != 1 || a.LastQueryResult != "ANSWER" || !sameTime(a.LastQueryAt, safe.now) || a.Outcome != ports.AttemptUnknown {
			f.Errorf("%s: attempt = %+v", tc.to, a)
		}
	}
	noEvidence := f.reconcileInput(ports.RefOf(f.unknown()), staging.Succeeded, "", note)
	noEvidence.EvidenceRef = ""
	if _, err := f.s.SettleReconciliation(f.ctx, noEvidence); !errors.Is(err, staging.ErrMissingEvidence) {
		f.Errorf("no evidence = %v, want ErrMissingEvidence", err)
	}
}

func testReconciliationDefers(f fixture) {
	it := f.unknown()
	for i, next := range []time.Time{f.now.Add(time.Minute), {}} {
		in := ports.DeferInput{Ref: ports.RefOf(it), NextRunAt: next, Now: f.now, Effects: adding(note, ports.AttemptChange{Query: &ports.AttemptQuery{Result: "IN_PROGRESS"}})}
		it = must(f.s.DeferReconciliation(f.ctx, in))(f.T)
		if it.State != staging.Unknown || it.FailureClass != staging.FailureDownstreamTimeout || it.FailureReason != "BECAUSE" || (it.NextRunAt == nil) != next.IsZero() {
			f.Errorf("deferred to %s = %s", next, show(it))
		}
		if a := f.attempt(it); a.QueryCount != uint32(i+1) || a.LastQueryResult != "IN_PROGRESS" {
			f.Errorf("attempt = %+v", a)
		}
	}
	if got := must(f.s.ClaimReconciliations(f.ctx, ports.ReconcileClaim{Lease: time.Minute, Limit: 10, Now: f.now.Add(1000 * time.Hour)}))(f.T); len(got) != 0 {
		f.Errorf("an exhausted action was claimed again: %+v", got)
	}
	if !f.slotHeld(it) {
		f.Error("an exhausted action released its slot")
	}

	// A claimer that could ask nobody has used up nothing, however often that happens.
	other := f.unknown()
	for i := range ports.MaxReconcileQueries + 2 {
		at := f.at(time.Duration(i+1) * time.Hour)
		claimed := must(f.s.ClaimReconciliations(f.ctx, ports.ReconcileClaim{Lease: time.Minute, Limit: 10, Now: at.now}))(f.T)
		if len(claimed) != 1 || claimed[0].Intent.ReconcileCount != 1 {
			f.Fatalf("claim %d = %+v", i, claimed)
		}
		it := must(f.s.DeferReconciliation(f.ctx, ports.DeferInput{Ref: ports.RefOf(claimed[0].Intent), NextRunAt: at.now.Add(time.Hour), Unasked: true, Now: at.now, Effects: note}))(f.T)
		if it.ReconcileCount != 0 || it.State != staging.Unknown || !sameTime(it.NextRunAt, at.now.Add(time.Hour)) || it.ActionID != other.ActionID {
			f.Fatalf("deferred without a query = %s", show(it))
		}
	}
	if a := f.attempt(other); a.QueryCount != 0 {
		f.Errorf("%d queries that nobody made", a.QueryCount)
	}
}

func testManualResolution(f fixture) {
	expired := time.Minute + ports.CredentialSkew + time.Microsecond
	legacy := func() staging.Intent {
		it := f.input(f.allow()).Intent
		it.State, it.FailureClass, it.CreatedAt, it.UpdatedAt = staging.Unknown, staging.FailureDownstreamTimeout, f.now, f.now
		f.putV03(f.T, it, true)
		return f.reload(it)
	}
	for _, tc := range []struct {
		outcome ports.Resolution
		to      staging.State
		class   string
		held    bool
	}{
		{ports.ResolvedSucceeded, staging.Succeeded, staging.FailureManualReconciled, true},
		{ports.ResolvedFailed, staging.Failed, staging.FailureManualReconciled, true},
		{ports.ResolvedNotApplied, staging.Failed, staging.FailureNotApplied, false},
	} {
		for name, before := range map[string]staging.Intent{"v0.4": f.unknown(), "v0.3": legacy()} {
			if tc.outcome == ports.ResolvedNotApplied {
				early := f.at(expired - time.Microsecond)
				if _, err := f.s.ResolveManually(f.ctx, early.resolveInput(ports.RefOf(before), tc.outcome, note)); !errors.Is(err, ports.ErrCredentialLive) {
					f.Errorf("%s: NOT_APPLIED with a live credential = %v, want ErrCredentialLive", name, err)
				}
				f.wantUnchanged("NOT_APPLIED too early", before)
			}
			late := f.at(expired)
			it := must(f.s.ResolveManually(f.ctx, late.resolveInput(ports.RefOf(before), tc.outcome, note)))(f.T)
			if it.State != tc.to || it.FailureClass != tc.class || it.FailureReason != "bank said so" || it.ManualResolvedBy != "bob" ||
				!sameTime(it.ManualResolvedAt, late.now) || it.ManualResolveEvidenceRef != "receipt_1" || f.slotHeld(it) != tc.held {
				f.Errorf("%s %s = %s, slot held %v", name, tc.outcome, show(it), f.slotHeld(it))
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Audit

func (f fixture) event(tenantID, actionID, eventType string, at time.Time) audit.Event {
	return audit.Event{TenantID: tenantID, ActionID: actionID, EventType: eventType, OccurredAt: at}
}

func testAuditChains(f fixture) {
	it := f.unknown()
	it = must(f.s.ResolveManually(f.ctx, f.resolveInput(ports.RefOf(it), ports.ResolvedSucceeded, note)))(f.T)
	var states []string
	for _, r := range f.chain(it.TenantID, it.ActionID) {
		ev := must(r.Event())(f.T)
		states = append(states, ev.State)
	}
	if want := []string{"APPROVED", "RECHECKING", "EXECUTING", "UNKNOWN", "SUCCEEDED"}; !slices.Equal(states, want) {
		f.Errorf("chain = %v, want %v", states, want)
	}
	page := must(f.s.AuditChain(f.ctx, it.TenantID, it.ActionID, 2, 2))(f.T)
	if len(page) != 2 || page[0].Seq != 3 || page[1].Seq != 4 {
		f.Errorf("page = %+v", page)
	}
	if other := must(f.s.AuditChain(f.ctx, "tenant_b", it.ActionID, 0, 10))(f.T); len(other) != 0 {
		f.Errorf("tenant_b sees %d events of tenant_a", len(other))
	}
}

func testAppendAudit(f fixture) {
	it := f.stage(ask("ops"))
	for _, actionID := range []string{it.ActionID, "act_never_stored"} {
		before := len(f.chain("tenant_a", actionID))
		ev := f.event("tenant_a", actionID, "approval.invalid_token", f.now)
		if err := f.s.AppendAudit(f.ctx, ev, ev); err != nil {
			f.Fatal(err)
		}
		if n := len(f.chain("tenant_a", actionID)); n != before+2 {
			f.Errorf("%s has %d events, want %d", actionID, n, before+2)
		}
	}
	f.wantUnchanged("AppendAudit", it)

	good := f.event("tenant_a", "act_batch", "x", f.now)
	secret, foreign, malformed := good, good, good
	secret.Details, foreign.ActionID, malformed.ActionID = map[string]any{"password": "x"}, "act_other", "no spaces allowed"
	for name, batch := range map[string][]audit.Event{"nothing": nil, "secret": {good, secret}, "two actions": {good, foreign}, "malformed id": {malformed}} {
		if err := f.s.AppendAudit(f.ctx, batch...); err == nil {
			f.Errorf("%s was accepted", name)
		}
	}
	if n := len(f.chain("tenant_a", "act_batch")); n != 0 {
		f.Errorf("%d events of refused batches were kept", n)
	}
}

func testConcurrentAppends(f fixture) {
	it := f.stage(ask("a", "b", "c", "d"))
	const writers, each = 6, 5
	parallel(writers, func(i int) {
		for range each {
			for _, actionID := range []string{it.ActionID, "act_never_stored"} {
				if err := f.s.AppendAudit(f.ctx, f.event("tenant_a", actionID, "noise", f.now)); err != nil {
					f.Errorf("AppendAudit: %v", err)
				}
			}
		}
		// Noise must not make a state change fail.
		if i < 4 {
			in := f.grantInput(ports.RefOf(it), []string{"a", "b", "c", "d"}[i], "bob", note)
			for {
				_, err := f.s.GrantApproval(f.ctx, in)
				var conflict *ports.ConflictError
				if errors.As(err, &conflict) && conflict.CurrentVersion != in.Version {
					in.Version = conflict.CurrentVersion
					continue
				}
				if err != nil {
					f.Errorf("GrantApproval: %v", err)
				}
				return
			}
		}
	})
	if n := len(f.chain("tenant_a", it.ActionID)); n != 1+4+writers*each {
		f.Errorf("%d events, want %d", n, 1+4+writers*each)
	}
	if n := len(f.chain("tenant_a", "act_never_stored")); n != writers*each {
		f.Errorf("%d events without an intent, want %d", n, writers*each)
	}
}

// history appends six events to tenant_a and one to tenant_b. It returns the
// expected order, newest first.
func (f fixture) history() []string {
	f.Helper()
	for i, ev := range []audit.Event{
		{EventType: "e1", ActionID: "act_1", ActorID: "alice", Tool: "refund", State: "APPROVED", Decision: "allow"},
		{EventType: "e2", ActionID: "act_1", ActorID: "bob", Tool: "refund", State: "EXECUTING"},
		{EventType: "e3", ActionID: "act_2", ActorID: "alice", Tool: "ban", State: "REJECTED", Decision: "deny"},
	} {
		ev.TenantID, ev.OccurredAt = "tenant_a", f.now.Add(time.Duration(i)*time.Second)
		if err := f.s.AppendAudit(f.ctx, ev); err != nil {
			f.Fatal(err)
		}
	}
	// Three at the same instant: action id, then sequence decide.
	same := f.now.Add(time.Minute)
	for _, err := range []error{
		f.s.AppendAudit(f.ctx, f.event("tenant_a", "act_9", "e4", same)),
		f.s.AppendAudit(f.ctx, f.event("tenant_a", "act_8", "e5", same), f.event("tenant_a", "act_8", "e6", same)),
		f.s.AppendAudit(f.ctx, f.event("tenant_b", "act_1", "foreign", same)),
	} {
		if err != nil {
			f.Fatal(err)
		}
	}
	return []string{"e4", "e6", "e5", "e3", "e2", "e1"}
}

func types(events []audit.Event) []string {
	out := make([]string, len(events))
	for i, ev := range events {
		out[i] = ev.EventType
	}
	return out
}

func testSearchAudit(f fixture) {
	all := f.history()
	for _, tc := range []struct {
		q     audit.Query
		want  []string
		total int
	}{
		{audit.Query{}, all, 6},
		{audit.Query{Limit: 2}, all[:2], 6},
		{audit.Query{Limit: 2, Offset: 4}, all[4:], 6},
		{audit.Query{OldestSince: f.now.Add(time.Second), Limit: 2}, []string{"e2", "e3"}, 5},
		{audit.Query{OldestSince: f.now.Add(time.Minute), Limit: 2, Offset: 1}, []string{"e6", "e4"}, 3},
		{audit.Query{OldestSince: f.now.Add(time.Minute + time.Nanosecond)}, nil, 0},
		{audit.Query{OldestSince: f.now.Add(2 * time.Minute)}, nil, 0},
		{audit.Query{Offset: 6}, nil, 6},
		{audit.Query{ActionID: "act_1"}, []string{"e2", "e1"}, 2},
		{audit.Query{EventType: "e3"}, []string{"e3"}, 1},
		{audit.Query{ActorID: "alice"}, []string{"e3", "e1"}, 2},
		{audit.Query{ActorID: "ALICE"}, nil, 0},
		{audit.Query{Tool: "refund"}, []string{"e2", "e1"}, 2},
		{audit.Query{State: "REJECTED"}, []string{"e3"}, 1},
		{audit.Query{Decision: "allow"}, []string{"e1"}, 1},
		{audit.Query{ActorID: "alice", Tool: "refund"}, []string{"e1"}, 1},
		{audit.Query{Tool: "%"}, nil, 0},
	} {
		tc.q.TenantID = "tenant_a"
		events, total, err := f.s.SearchAudit(f.ctx, tc.q)
		if err != nil || total != tc.total || !slices.Equal(types(events), tc.want) {
			f.Errorf("%+v = %v, total %d, %v, want %v, total %d", tc.q, types(events), total, err, tc.want, tc.total)
		}
		for _, ev := range events {
			if ev.EventID == "" || len(ev.EventHash) != 64 {
				f.Errorf("event without an id or a hash: %+v", ev)
			}
		}
	}
	if _, _, err := f.s.SearchAudit(f.ctx, audit.Query{}); !errors.Is(err, ports.ErrInvalidInput) {
		f.Errorf("a search without a tenant = %v, want ErrInvalidInput", err)
	}
}

func testExportAudit(f fixture) {
	all := f.history()
	export := func(q audit.Query, each func(audit.Event) error) ([]string, error) {
		q.TenantID = "tenant_a"
		var got []string
		err := f.s.ExportAudit(f.ctx, q, func(ev audit.Event) error {
			got = append(got, ev.EventType)
			return each(ev)
		})
		return got, err
	}
	// The store must be usable while an export runs.
	reading := func(ev audit.Event) error {
		_, err := f.s.AuditChain(f.ctx, ev.TenantID, ev.ActionID, 0, 10)
		return err
	}
	if got, err := export(audit.Query{Offset: 3}, reading); err != nil || !slices.Equal(got, all) {
		f.Errorf("export = %v, %v, want %v", got, err, all)
	}
	if got, err := export(audit.Query{Limit: 4, ActorID: "alice"}, reading); err != nil || !slices.Equal(got, []string{"e3", "e1"}) {
		f.Errorf("filtered export = %v, %v", got, err)
	}
	if got, err := export(audit.Query{Limit: 4}, reading); err != nil || !slices.Equal(got, all[:4]) {
		f.Errorf("limited export = %v, %v", got, err)
	}
	boom := errors.New("boom")
	if got, err := export(audit.Query{}, func(audit.Event) error { return boom }); !errors.Is(err, boom) || len(got) != 1 {
		f.Errorf("aborted export = %v, %v", got, err)
	}
	if err := f.s.ExportAudit(f.ctx, audit.Query{}, reading); !errors.Is(err, ports.ErrInvalidInput) {
		f.Errorf("an export without a tenant = %v, want ErrInvalidInput", err)
	}
}

func testAuditHeads(f fixture) {
	f.history()
	var got []string
	var after audit.ChainHead
	for {
		page := must(f.s.AuditHeads(f.ctx, after, 2))(f.T)
		if len(page) == 0 {
			break
		}
		for _, head := range page {
			records := f.chain(head.TenantID, head.ActionID)
			if last := records[len(records)-1].Head(); last != head {
				f.Errorf("head = %+v, want %+v", head, last)
			}
			got = append(got, head.TenantID+"/"+head.ActionID)
		}
		after = page[len(page)-1]
	}
	if want := []string{"tenant_a/act_1", "tenant_a/act_2", "tenant_a/act_8", "tenant_a/act_9", "tenant_b/act_1"}; !slices.Equal(got, want) {
		f.Errorf("chains = %v, want %v", got, want)
	}
}

// ---------------------------------------------------------------------------
// Outbox

func (f fixture) post(messages ...ports.OutboxMessage) staging.Intent {
	f.Helper()
	return f.stage(ask("ops"), func(in *ports.StageInput) {
		in.Effects = func(after staging.Intent) (ports.Effects, error) {
			fx, err := note(after)
			fx.Outbox = messages
			return fx, err
		}
	})
}

func testOutboxDelivery(f fixture) {
	// The bytes are signed at delivery, so they must come back unchanged.
	const payload = `{"z":1,  "a":"审批"}`
	it := f.post(
		ports.OutboxMessage{ID: "evt_later", Kind: "result", Payload: json.RawMessage(`{}`), NotBefore: f.now.Add(time.Minute)},
		ports.OutboxMessage{Kind: "approval", Payload: json.RawMessage(payload)},
	)
	claim := func(now time.Time) []ports.OutboxEvent {
		f.Helper()
		return f.messages(now, 30*time.Second, 10)
	}
	got := claim(f.now)
	if len(got) != 1 || got[0].ID == "" || got[0].TenantID != it.TenantID || got[0].ActionID != it.ActionID || got[0].Kind != "approval" ||
		string(got[0].Payload) != payload || got[0].Attempts != 1 || !got[0].NextAt.Equal(f.now.Add(30*time.Second)) || !got[0].CreatedAt.Equal(f.now) {
		f.Fatalf("claim = %+v", got)
	}
	if again := claim(f.now); len(again) != 0 {
		f.Errorf("a claimed message was handed out twice: %+v", again)
	}
	// The deliverer died: due again after the lease.
	if again := claim(f.now.Add(30 * time.Second)); len(again) != 1 || again[0].ID != got[0].ID || again[0].Attempts != 2 {
		f.Fatalf("claim after the lease = %+v", again)
	}
	// The first deliverer was only slow. The message did arrive.
	for range 2 {
		if err := f.s.MarkDelivered(f.ctx, got[0].ID, f.now); err != nil {
			f.Errorf("MarkDelivered: %v", err)
		}
	}
	if err := f.s.MarkDelivered(f.ctx, "evt_none", f.now); !errors.Is(err, ports.ErrNotFound) {
		f.Errorf("an unknown message = %v, want ErrNotFound", err)
	}
	if left := claim(f.now.Add(time.Hour)); len(left) != 1 || left[0].ID != "evt_later" {
		f.Errorf("claim after the delivery = %+v", left)
	}
}

func testOutboxFailures(f fixture) {
	it := f.post(ports.OutboxMessage{ID: "evt_1", Kind: "result", Payload: json.RawMessage(`{}`)})
	claim := func(now time.Time) []ports.OutboxEvent {
		f.Helper()
		return f.messages(now, 30*time.Second, 10)
	}
	claim(f.now)
	failure := ports.DeliveryFailure{EventID: "evt_1", Attempts: 1, Error: "Bearer abcdefghijkl refused " + strings.Repeat("审", 600)}
	next := f.now.Add(10 * time.Minute)
	if err := f.s.RescheduleOutbox(f.ctx, failure, next); err != nil {
		f.Fatal(err)
	}
	if early := claim(next.Add(-time.Microsecond)); len(early) != 0 {
		f.Errorf("claimed before its time: %+v", early)
	}
	got := claim(next)
	if len(got) != 1 || got[0].Attempts != 2 || strings.Contains(got[0].LastError, "abcdefgh") || len([]rune(got[0].LastError)) != 512 {
		f.Fatalf("second attempt = %+v", got)
	}
	dead := f.event(it.TenantID, it.ActionID, "outbox.dead", next)
	// The report of the first attempt is outdated.
	if err := f.s.RescheduleOutbox(f.ctx, failure, next); !errors.Is(err, ports.ErrConflict) {
		f.Errorf("an outdated reschedule = %v, want ErrConflict", err)
	}
	if err := f.s.MarkDead(f.ctx, failure, next, dead); !errors.Is(err, ports.ErrConflict) {
		f.Errorf("an outdated MarkDead = %v, want ErrConflict", err)
	}
	failure.Attempts = 2
	secret := dead
	secret.Details = map[string]any{"token": "x"}
	if err := f.s.MarkDead(f.ctx, failure, next, secret); !errors.Is(err, audit.ErrSensitiveField) {
		f.Errorf("MarkDead with an unusable event = %v", err)
	}
	if n := len(f.chain(it.TenantID, it.ActionID)); n != 1 {
		f.Errorf("refused calls left %d events", n-1)
	}
	if err := f.s.MarkDead(f.ctx, failure, next, dead); err != nil {
		f.Fatal(err)
	}
	if records := f.chain(it.TenantID, it.ActionID); len(records) != 2 || records[1].EventType != "outbox.dead" {
		f.Errorf("chain = %+v", records)
	}
	if left := claim(next.Add(1000 * time.Hour)); len(left) != 0 {
		f.Errorf("a dead message was handed out: %+v", left)
	}
	if err := f.s.MarkDelivered(f.ctx, "evt_1", next); !errors.Is(err, ports.ErrConflict) {
		f.Errorf("a dead message was delivered: %v", err)
	}
}

func testConcurrentOutboxClaims(f fixture) {
	const rows = 40
	for range rows {
		f.post(ports.OutboxMessage{Kind: "result", Payload: json.RawMessage(`{}`)})
	}
	var mu sync.Mutex
	claims := map[string]int{}
	parallel(4, func(int) {
		for range maxPolls {
			got, err := f.s.ClaimOutbox(f.ctx, "result", f.now, time.Minute, 3)
			if err != nil {
				f.Error(err)
				return
			}
			mu.Lock()
			for _, m := range got {
				claims[m.ID]++
			}
			done := len(claims) == rows
			mu.Unlock()
			if done {
				return
			}
		}
	})
	if len(claims) != rows {
		f.Errorf("%d messages were handed out, want %d", len(claims), rows)
	}
	for id, n := range claims {
		if n != 1 {
			f.Errorf("%s was handed out %d times", id, n)
		}
	}
}
