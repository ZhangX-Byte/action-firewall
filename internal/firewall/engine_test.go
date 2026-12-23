package firewall

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/webhook"
)

func queuedMode(c *Config) { c.Queued, c.SyncWait = true, -1 }

// newQueuedRig drives the worker steps by hand.
func newQueuedRig(t *testing.T, exec executor.Executor, fp facts.Provider) *rig {
	t.Helper()
	return newRig(t, exec, fp, queuedMode)
}

func (r *rig) usePolicy(t *testing.T, policyYAML string, exec executor.Executor, tweak func(*ActionRegistration)) {
	t.Helper()
	r.useDefinition(t, r.reg().Engine.Definition(), policyYAML, exec, tweak)
}

func (r *rig) useDefinition(t *testing.T, def envelope.ActionDefinition, policyYAML string, exec executor.Executor, tweak func(*ActionRegistration)) {
	t.Helper()
	engine, err := policy.Compile([]byte(policyYAML), def)
	if err != nil {
		t.Fatal(err)
	}
	reg := r.reg()
	reg.Engine, reg.Executor = engine, exec
	if tweak != nil {
		tweak(&reg)
	}
	if err := r.svc.RegisterAction(reg); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) submit(t *testing.T, target, amount string) Submission {
	t.Helper()
	sub, err := r.svc.Submit(t.Context(), rigRequest(target, amount))
	if err != nil {
		t.Fatal(err)
	}
	return sub
}

// work processes everything that is due, once.
func (r *rig) work(t *testing.T) (last Submission) {
	t.Helper()
	claimed, err := r.svc.Claim(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range claimed {
		if last, err = r.svc.Process(t.Context(), it); err != nil && !errors.Is(err, ErrRecheckFailed) {
			t.Fatal(err)
		}
	}
	return last
}

func (r *rig) approve(t *testing.T, actionID, route, who string) error {
	t.Helper()
	token, err := r.svc.IssueApprovalToken(t.Context(), "acme", actionID, route)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.svc.Approve(t.Context(), ApprovalCallback{TenantID: "acme", ActionID: actionID, ApprovedBy: who, Token: token})
	return err
}

func (r *rig) history(t *testing.T, actionID string) (types []string) {
	t.Helper()
	chain, err := r.store.AuditChain(t.Context(), "acme", actionID, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range chain {
		ev, err := row.Event()
		if err != nil {
			t.Fatal(err)
		}
		types = append(types, ev.EventType)
	}
	return types
}

func TestQueuedSubmitLeavesTheExecutionToAWorker(t *testing.T) {
	exec := &countingExec{}
	r := newQueuedRig(t, exec, nil)
	sub := r.submit(t, "db1", "10")
	if sub.Intent.State != staging.Approved || !sub.Running() || sub.Message == "" || sub.Executed || exec.calls != 0 {
		t.Fatalf("submission = %+v calls=%d", sub, exec.calls)
	}
	if actions, _ := r.svc.Due(); len(actions) != 1 {
		t.Fatal("the worker is not woken")
	}
	done := r.work(t)
	if done.Intent.State != staging.Succeeded || !done.Executed || string(done.ExecutionResult) != `{"applied":true}` || exec.calls != 1 {
		t.Fatalf("processed = %+v calls=%d", done, exec.calls)
	}
	if got := r.history(t, "act_db1"); !slices.Equal(got, []string{"action.evaluated", "action.claimed", "recheck.allowed", "action.executed"}) {
		t.Fatalf("history = %v", got)
	}
	attempts, err := r.store.ListAttempts(t.Context(), "acme", "act_db1")
	if err != nil || len(attempts) != 1 || attempts[0].SentAt == nil || attempts[0].FinishedAt == nil {
		t.Fatalf("attempts = %+v, %v", attempts, err)
	}
}

func TestPermitsAreCheckedAgainBeforeExecution(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(t *testing.T, r *rig, risky *bool, exec executor.Executor)
		want   staging.State
		reason string
	}{
		"facts changed": {func(_ *testing.T, _ *rig, risky *bool, _ executor.Executor) { *risky = true }, staging.Quarantined, "RISKY"},
		"policy changed": {func(t *testing.T, r *rig, _ *bool, exec executor.Executor) {
			r.usePolicy(t, strings.Replace(rigPolicy, "decision: allow\n    reason_code: SMALL", "decision: deny\n    reason_code: FROZEN", 1), exec, nil)
		}, staging.Rejected, "FROZEN"},
		"window passed": {func(_ *testing.T, r *rig, _ *bool, _ executor.Executor) {
			r.svc.now = func() time.Time { return time.Now().Add(ports.DefaultExecutionWindow + time.Second) }
			r.svc.Sweep(context.Background())
		}, staging.Expired, ports.ReasonExecutionWindowExpired},
		"executor removed": {func(t *testing.T, r *rig, _ *bool, _ executor.Executor) { r.usePolicy(t, rigPolicy, nil, nil) },
			staging.Rejected, "EXECUTOR_UNAVAILABLE"},
		"shadow mode": {func(_ *testing.T, r *rig, _ *bool, _ executor.Executor) { r.svc.shadowMode = true }, staging.Rejected, "SHADOW_ALLOW"},
		"tool removed": {func(t *testing.T, r *rig, _ *bool, _ executor.Executor) {
			r.svc.tools.remove("run_change")
			r.work(t) // others may have it
			var later time.Duration
			r.svc.now = func() time.Time { return time.Now().Add(later) }
			for ; later < deadAfter; later += PolicyPoll {
				if err := r.svc.refreshPolicies(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
		}, staging.Quarantined, "RECHECK_UNKNOWN_TOOL"},
		"slot lost": {func(_ *testing.T, r *rig, _ *bool, _ executor.Executor) {
			r.store.hook = func(method string, _ int, _ bool) error {
				if method == "BeginExecution" {
					return ports.ErrSlotLost
				}
				return nil
			}
		}, staging.Rejected, "IDEMPOTENCY_SLOT_LOST"},
	} {
		t.Run(name, func(t *testing.T) {
			logBuffer(t)
			exec, risky := &countingExec{}, false
			r := newQueuedRig(t, exec, rigFacts(func() bool { return risky }))
			r.submit(t, "db1", "10")
			tc.change(t, r, &risky, exec)
			r.work(t)
			if got := r.intent(t, "act_db1"); got.State != tc.want || got.FailureReason != tc.reason || exec.calls != 0 {
				t.Fatalf("state=%s reason=%s calls=%d, want %s %s", got.State, got.FailureReason, exec.calls, tc.want, tc.reason)
			}
		})
	}
}

func TestReplayHasNoSideEffects(t *testing.T) {
	exec, fetches := &countingExec{}, 0
	base := rigFacts(func() bool { return false })
	r := newRig(t, exec, factFunc(func(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
		fetches++
		return base(ctx, q)
	}), nil)
	first := r.submit(t, "db1", "10")
	events, stats := len(r.audit.Events()), r.svc.EvalStats("acme").TotalEvaluations
	again := rigRequest("db1", "10")
	again.ActionID = "act_again"
	sub, err := r.svc.Submit(t.Context(), again)
	if err != nil || !sub.Replayed || sub.ActionID != first.ActionID || !sub.Executed || string(sub.ExecutionResult) != `{"applied":true}` {
		t.Fatalf("replay = %+v, %v", sub, err)
	}
	if fetches != 2 || exec.calls != 1 || len(r.audit.Events()) != events || r.svc.EvalStats("acme").TotalEvaluations != stats {
		t.Fatalf("a replay left traces: fetches=%d calls=%d events=%d", fetches, exec.calls, len(r.audit.Events())-events)
	}
	if _, err := r.store.Store.GetIntent(t.Context(), "acme", "act_again"); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("a replay was stored: %v", err)
	}

	other := rigRequest("db1", "10")
	other.ActionID, other.Binding.Actor.ID = "act_other", "mallory"
	sub, err = r.svc.Submit(t.Context(), other)
	if err != nil || sub.Replayed || !sub.IdempotencyConflict || sub.Intent.State != staging.Rejected || sub.Evaluation.Reason != "DUPLICATE_ACTION" {
		t.Fatalf("conflict = %+v, %v", sub, err)
	}
	if raw, _ := json.Marshal(sub); strings.Contains(string(raw), first.ActionID) || strings.Contains(string(raw), "alice") {
		t.Fatalf("the holder is disclosed: %s", raw)
	}
}

func TestConcurrentIdenticalSubmissionsExecuteOnce(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	r := newRig(t, execFunc(func(ctx context.Context, req executor.Request) (json.RawMessage, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		return succeed(ctx, req)
	}), nil, nil)
	var all sync.WaitGroup
	fresh := 0
	for range 20 {
		all.Go(func() {
			req := rigRequest("db1", "10")
			req.ActionID = ""
			sub, err := r.svc.Submit(context.Background(), req)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			} else if !sub.Replayed {
				fresh++
			}
		})
	}
	all.Wait()
	if calls != 1 || fresh != 1 {
		t.Fatalf("calls=%d fresh=%d", calls, fresh)
	}
}

const twoRoutePolicy = `
tool: {name: run_change, version: "1"}
policies:
  - {id: ops, condition: 'action.arguments["amount"] > 100', decision: approve, reason_code: LARGE, approval_route: ops, disallow_self_approval: true}
  - {id: risk, condition: 'action.arguments["amount"] > 100', decision: approve, reason_code: LARGE, approval_route: risk}
  - {id: extra, condition: 'facts["risky"] == true', decision: approve, reason_code: NOW_RISKY, approval_route: security}
  - {id: small, condition: 'action.arguments["amount"] <= 100', decision: allow, reason_code: SMALL}
`

func TestDistinctApprovers(t *testing.T) {
	exec := &countingExec{}
	r := newQueuedRig(t, exec, nil)
	r.usePolicy(t, twoRoutePolicy, exec, func(reg *ActionRegistration) { reg.DistinctApprovers = true })
	r.submit(t, "db1", "500")
	if err := r.approve(t, "act_db1", "risk", "bob"); err != nil {
		t.Fatal(err)
	}
	if err := r.approve(t, "act_db1", "ops", " BOB "); !errors.Is(err, ports.ErrSameApprover) {
		t.Fatalf("err = %v", err)
	}
	if err := r.approve(t, "act_db1", "ops", "carol"); err != nil {
		t.Fatal(err)
	}
	if r.work(t).Intent.State != staging.Succeeded || exec.calls != 1 {
		t.Fatal("the approved action was not executed")
	}

	// Without the rule one person may cover both routes.
	r.usePolicy(t, twoRoutePolicy, exec, func(reg *ActionRegistration) { reg.DistinctApprovers = false })
	r.submit(t, "db2", "500")
	for _, route := range []string{"ops", "risk"} {
		if err := r.approve(t, "act_db2", route, "bob"); err != nil {
			t.Fatal(err)
		}
	}
}

// Two approvers decide at the same time. The loser reads the row again and must
// check the rules of that row, not of the one it has read before.
func TestApproveChecksTheRulesAgainAfterAConflict(t *testing.T) {
	exec, risky := &countingExec{}, false
	r := newQueuedRig(t, exec, rigFacts(func() bool { return risky }))
	r.usePolicy(t, twoRoutePolicy, exec, func(reg *ActionRegistration) { reg.DistinctApprovers = true })
	r.submit(t, "db1", "500")
	racer := func(actionID, route, who string) {
		r.store.hook = func(method string, _ int, committed bool) error {
			if method == "GrantApproval" && !committed {
				r.store.hook = nil
				if err := r.approve(t, actionID, route, who); err != nil {
					t.Errorf("racing approval: %v", err)
				}
			}
			return nil
		}
	}
	racer("act_db1", "risk", "bob")
	if err := r.approve(t, "act_db1", "ops", "bob"); !errors.Is(err, ports.ErrSameApprover) {
		t.Fatalf("one person covered both routes: %v", err)
	}
	if got := r.intent(t, "act_db1"); got.State != staging.PendingApproval {
		t.Fatalf("state = %s", got.State)
	}
	r.submit(t, "db2", "500")
	racer("act_db2", "risk", "bob")
	if err := r.approve(t, "act_db2", "ops", "carol"); err != nil {
		t.Fatalf("the second approver lost for no reason: %v", err)
	}
	if got := r.intent(t, "act_db2"); got.State != staging.Approved {
		t.Fatalf("state = %s", got.State)
	}
}

// Facts change after the approval, so the recheck asks for another route. The new
// round needs every route, and tokens of the old one are worthless.
func TestNewRoundNeedsEveryRouteAgain(t *testing.T) {
	exec, risky := &countingExec{}, false
	r := newQueuedRig(t, exec, rigFacts(func() bool { return risky }))
	r.usePolicy(t, twoRoutePolicy, exec, nil)
	r.submit(t, "db1", "500")
	old, err := r.svc.IssueApprovalToken(t.Context(), "acme", "act_db1", "ops")
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"ops", "risk"} {
		if err := r.approve(t, "act_db1", route, "bob"); err != nil {
			t.Fatal(err)
		}
	}
	risky = true
	r.work(t)
	got := r.intent(t, "act_db1")
	slices.Sort(got.RequiredRoutes)
	if got.State != staging.PendingApproval || got.ApprovalRound != 2 || !slices.Equal(got.RequiredRoutes, []string{"ops", "risk", "security"}) {
		t.Fatalf("state=%s round=%d routes=%v", got.State, got.ApprovalRound, got.RequiredRoutes)
	}
	if _, err := r.svc.Approve(t.Context(), ApprovalCallback{TenantID: "acme", ActionID: "act_db1", ApprovedBy: "carol", Token: old}); err == nil {
		t.Fatal("a token of the first round is still accepted")
	}
	if err := r.approve(t, "act_db1", "ops", "alice"); !errors.Is(err, ErrSelfApprovalForbidden) {
		t.Fatalf("the new round forgot the rules: %v", err)
	}
	for _, route := range got.RequiredRoutes {
		if r.work(t); exec.calls != 0 {
			t.Fatal("executed before every route was granted")
		}
		if err := r.approve(t, "act_db1", route, "carol"); err != nil {
			t.Fatal(err)
		}
	}
	if r.work(t); exec.calls != 1 || r.intent(t, "act_db1").State != staging.Succeeded {
		t.Fatalf("calls=%d state=%s", exec.calls, r.intent(t, "act_db1").State)
	}
}

const twoQuarantines = `
tool: {name: run_change, version: "1"}
policies:
  - {id: big, condition: 'action.arguments["amount"] > 100', decision: quarantine, reason_code: BIG}
  - {id: risky, condition: 'facts["risky"] == true', decision: quarantine, reason_code: RISKY}
  - {id: ok, condition: 'action.arguments["amount"] > 0', decision: allow, reason_code: OK}
`

// A release waives what the reviewer has seen, and nothing that turns up later.
func TestQuarantineReleaseWaivesOnlyWhatWasReviewed(t *testing.T) {
	exec, risky := &countingExec{}, false
	r := newQueuedRig(t, exec, rigFacts(func() bool { return risky }))
	r.usePolicy(t, twoQuarantines, exec, nil)
	r.submit(t, "db1", "500")
	release := func() {
		t.Helper()
		sub, err := r.svc.ReleaseQuarantine(t.Context(), QuarantineReview{TenantID: "acme", ActionID: "act_db1", Mode: "recheck", ReviewedBy: "bob", Reason: "checked"})
		if err != nil || sub.Intent.State != staging.Approved {
			t.Fatalf("state=%s err=%v", sub.Intent.State, err)
		}
		r.work(t)
	}
	risky = true
	release()
	if got := r.intent(t, "act_db1"); got.State != staging.Quarantined || got.FailureReason != "RISKY" || exec.calls != 0 {
		t.Fatalf("state=%s reason=%s calls=%d", got.State, got.FailureReason, exec.calls)
	}
	release()
	if got := r.intent(t, "act_db1"); got.State != staging.Succeeded || exec.calls != 1 {
		t.Fatalf("state=%s reason=%s calls=%d", got.State, got.FailureReason, exec.calls)
	}
}

// The reviewer releases what they saw. If the action was quarantined again
// meanwhile, for another reason, their click must not count.
func TestStaleQuarantineReleaseIsAConflict(t *testing.T) {
	r := newQueuedRig(t, &countingExec{}, rigFacts(func() bool { return true }))
	r.submit(t, "db1", "10")
	raced := &racingStore{strictStore: r.store}
	raced.before = func(ctx context.Context) {
		it := r.intent(t, "act_db1")
		if _, err := r.store.ReleaseQuarantine(ctx, ports.QuarantineInput{Ref: ports.RefOf(it), ReviewedBy: "bob", Reason: "x",
			PermitUntil: time.Now().Add(time.Hour), Now: time.Now(), Effects: r.svc.journal(time.Now()).effects(r.svc.claimEffect(time.Now()))}); err != nil {
			t.Error(err)
		}
	}
	r.svc.store = raced
	if _, err := r.svc.ReleaseQuarantine(t.Context(), QuarantineReview{TenantID: "acme", ActionID: "act_db1", Mode: "recheck", ReviewedBy: "carol", Reason: "checked"}); !errors.Is(err, ports.ErrConflict) {
		t.Fatalf("err = %v", err)
	}
}

type racingStore struct {
	*strictStore
	before func(context.Context)
}

func (s *racingStore) ReleaseQuarantine(ctx context.Context, in ports.QuarantineInput) (staging.Intent, error) {
	s.before(ctx)
	return s.strictStore.ReleaseQuarantine(ctx, in)
}

func TestCallersSeeAndCancelOnlyTheirOwnActions(t *testing.T) {
	exec := &countingExec{}
	r := newQueuedRig(t, exec, nil)
	r.submit(t, "db1", "500")
	alice := rigRequest("db1", "500").Binding
	stranger, elsewhere := alice, alice
	stranger.Actor.ID, elsewhere.TenantID = "mallory", "other"
	for _, b := range []struct {
		name string
		do   func() error
	}{
		{"status of another actor", func() error { _, err := r.svc.Status(t.Context(), stranger, "act_db1"); return err }},
		{"status of another tenant", func() error { _, err := r.svc.Status(t.Context(), elsewhere, "act_db1"); return err }},
		{"status of nothing", func() error { _, err := r.svc.Status(t.Context(), alice, "act_none"); return err }},
		{"cancel by another actor", func() error { _, err := r.svc.Cancel(t.Context(), stranger, "act_db1"); return err }},
	} {
		if err := b.do(); !errors.Is(err, ports.ErrNotFound) {
			t.Errorf("%s: %v", b.name, err)
		}
	}
	if sub, err := r.svc.Status(t.Context(), alice, "act_db1"); err != nil || sub.Evaluation.Decision != policy.Approve || sub.Intent.State != staging.PendingApproval {
		t.Fatalf("status = %+v, %v", sub, err)
	}
	if sub, err := r.svc.Cancel(t.Context(), alice, "act_db1"); err != nil || sub.Intent.State != staging.Rejected || sub.Intent.FailureReason != ports.ReasonCallerCancelled {
		t.Fatalf("cancel = %s %s, %v", sub.Intent.State, sub.Intent.FailureReason, err)
	}
	r.submit(t, "db2", "10")
	claimed, _ := r.svc.Claim(t.Context(), 1)
	if sub, err := r.svc.Cancel(t.Context(), alice, "act_db2"); !errors.Is(err, ports.ErrConflict) || sub.Intent.State != staging.Rechecking {
		t.Fatalf("a running action was cancelled: %s, %v", sub.Intent.State, err)
	}
	if _, err := r.svc.Process(t.Context(), claimed[0]); err != nil || exec.calls != 1 {
		t.Fatalf("calls=%d err=%v", exec.calls, err)
	}
	// A cancelled action frees its slot.
	again := rigRequest("db1", "500")
	again.ActionID = "act_db1_again"
	if sub, err := r.svc.Submit(t.Context(), again); err != nil || sub.Replayed || sub.Intent.State != staging.PendingApproval {
		t.Fatalf("resubmission = %+v, %v", sub, err)
	}
}

// scripted is a downstream whose answers a test decides.
type scripted struct {
	execute func(executor.Request) (json.RawMessage, error)
	query   func(executor.QueryRequest) (executor.QueryResult, error)
	sent    int
	asked   []executor.QueryRequest
}

func (s *scripted) Execute(_ context.Context, r executor.Request) (json.RawMessage, error) {
	s.sent++
	return s.execute(r)
}

func (s *scripted) Query(_ context.Context, r executor.QueryRequest) (executor.QueryResult, error) {
	s.asked = append(s.asked, r)
	return s.query(r)
}

func timesOut(executor.Request) (json.RawMessage, error) { return nil, executor.ErrUnknownResult }

func (r *rig) reconcile(t *testing.T) int {
	t.Helper()
	due, err := r.svc.ClaimReconciliations(t.Context(), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range due {
		if err := r.svc.Reconcile(t.Context(), d); err != nil {
			t.Fatal(err)
		}
	}
	return len(due)
}

func TestReconciliation(t *testing.T) {
	answer := func(status executor.QueryStatus, verifies bool) func(executor.QueryRequest) (executor.QueryResult, error) {
		return func(executor.QueryRequest) (executor.QueryResult, error) {
			return executor.QueryResult{Status: status, VerifiesCredential: verifies, Detail: json.RawMessage(`{"receipt":"r1"}`)}, nil
		}
	}
	for _, tc := range []struct {
		name    string
		query   func(executor.QueryRequest) (executor.QueryResult, error)
		queries int
		state   staging.State
		class   string
	}{
		{"applied", answer(executor.QueryApplied, false), 1, staging.Succeeded, ""},
		{"rejected", answer(executor.QueryRejected, false), 1, staging.Failed, staging.FailureDownstreamRejected},
		// Queries after 30s and 90s. The credential of 60s has to be expired for
		// more than 30s, which only the third query can tell.
		{"not applied", answer(executor.QueryNotApplied, true), 3, staging.Failed, staging.FailureNotApplied},
		{"not applied, but the request may still land", answer(executor.QueryNotApplied, false), ports.MaxReconcileQueries, staging.Unknown, staging.FailureDownstreamTimeout},
		{"in progress", answer(executor.QueryInProgress, true), ports.MaxReconcileQueries, staging.Unknown, staging.FailureDownstreamTimeout},
		{"errors", func(executor.QueryRequest) (executor.QueryResult, error) {
			return executor.QueryResult{Status: executor.QueryApplied}, errors.New("connection refused")
		}, ports.MaxReconcileQueries, staging.Unknown, staging.FailureDownstreamTimeout},
		{"panics", func(executor.QueryRequest) (executor.QueryResult, error) { panic("boom") }, ports.MaxReconcileQueries, staging.Unknown, staging.FailureDownstreamTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logBuffer(t)
			synctest.Test(t, func(t *testing.T) {
				down := &scripted{execute: timesOut, query: tc.query}
				r := newQueuedRig(t, down, nil)
				r.submit(t, "db1", "10")
				r.work(t)
				if n := r.reconcile(t); n != 0 {
					t.Fatal("asked at once")
				}
				for range 2 * 3600 {
					time.Sleep(time.Second)
					r.reconcile(t)
				}
				got := r.intent(t, "act_db1")
				if got.State != tc.state || got.FailureClass != tc.class || len(down.asked) != tc.queries || down.sent != 1 {
					t.Fatalf("state=%s class=%s queries=%d sent=%d", got.State, got.FailureClass, len(down.asked), down.sent)
				}
				exhausted := len(r.events("action.reconcile_exhausted"))
				if tc.state == staging.Unknown {
					if exhausted != 1 || got.NextRunAt != nil {
						t.Fatalf("exhausted=%d next=%v", exhausted, got.NextRunAt)
					}
				} else if exhausted != 0 || got.ManualResolveEvidenceRef != "query:"+got.ExecutionAttemptID || got.ManualResolvedBy != "" ||
					len(r.events("action.reconciled")) != 1 {
					t.Fatalf("evidence=%q by=%q exhausted=%d", got.ManualResolveEvidenceRef, got.ManualResolvedBy, exhausted)
				}
				asked := down.asked[0]
				if asked.AttemptID != got.ExecutionAttemptID || asked.IdempotencyKey != got.IdempotencyKey || asked.ActionHash != got.ActionHash {
					t.Fatalf("query = %+v", asked)
				}
				scope, err := base64.RawURLEncoding.DecodeString(strings.Split(asked.Credential, ".")[0])
				if err != nil || !strings.Contains(string(scope), `"purpose":"query"`) {
					t.Fatalf("credential scope = %s, %v", scope, err)
				}
			})
		})
	}
}

func TestUnknownResultsWithoutAQueryWaitForAPerson(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		exec := execFunc(func(context.Context, executor.Request) (json.RawMessage, error) {
			return nil, executor.ErrUnknownResult
		})
		r := newQueuedRig(t, exec, nil)
		r.submit(t, "db1", "10")
		if got := r.work(t).Intent; got.State != staging.Unknown || got.NextRunAt != nil {
			t.Fatalf("state=%s next=%v", got.State, got.NextRunAt)
		}
		resolve := func(who string) error {
			_, err := r.svc.ResolveUnknown(t.Context(), "acme", "act_db1", ports.ResolvedNotApplied, who, "bank says no", "ticket_1")
			return err
		}
		if err := resolve(" ALICE"); !errors.Is(err, ErrSelfReviewForbidden) {
			t.Fatalf("the requester declared their own action as not applied: %v", err)
		}
		if err := resolve("bob"); !errors.Is(err, ports.ErrCredentialLive) {
			t.Fatalf("the request may still land: %v", err)
		}
		time.Sleep(2 * time.Minute)
		if err := resolve("bob"); err != nil {
			t.Fatal(err)
		}
		got := r.intent(t, "act_db1")
		if got.State != staging.Failed || got.FailureClass != staging.FailureNotApplied || got.ManualResolvedBy != "bob" {
			t.Fatalf("intent = %+v", got)
		}
		again := rigRequest("db1", "10")
		again.ActionID = "act_again"
		if sub, err := r.svc.Submit(t.Context(), again); err != nil || sub.Replayed || sub.Intent.State != staging.Approved {
			t.Fatalf("the slot is not free: %+v, %v", sub, err)
		}
	})
}

// An execution whose worker died is asked about as well.
func TestInterruptedExecutionsAreReconciled(t *testing.T) {
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		down := &scripted{execute: func(executor.Request) (json.RawMessage, error) { return json.RawMessage(`{}`), nil },
			query: func(executor.QueryRequest) (executor.QueryResult, error) {
				return executor.QueryResult{Status: executor.QueryApplied}, nil
			}}
		r := newQueuedRig(t, down, nil)
		r.submit(t, "db1", "10")
		r.crash("SettleExecution")
		claimed, _ := r.svc.Claim(t.Context(), 1)
		if _, err := r.svc.Process(t.Context(), claimed[0]); err == nil {
			t.Fatal("the crash is not noticed")
		}
		r.store.hook = nil
		time.Sleep(time.Minute)
		r.svc.Sweep(t.Context())
		for range 60 {
			time.Sleep(time.Second)
			r.reconcile(t)
		}
		if got := r.intent(t, "act_db1"); got.State != staging.Succeeded || down.sent != 1 || len(down.asked) != 1 {
			t.Fatalf("state=%s sent=%d asked=%d", got.State, down.sent, len(down.asked))
		}
	})
}

type fakeSender struct {
	mu     sync.Mutex
	bodies []string
	ids    []string
	err    error
}

func (f *fakeSender) Send(_ context.Context, eventID string, body []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ids, f.bodies = append(f.ids, eventID), append(f.bodies, string(body))
	return f.err
}

func (r *rig) deliver(t *testing.T) int {
	t.Helper()
	var due []ports.OutboxEvent
	for _, kind := range []string{MessageApproval, MessageResult, MessageChannel} {
		got, err := r.svc.ClaimMessages(t.Context(), kind, 10)
		if err != nil {
			t.Fatal(err)
		}
		due = append(due, got...)
	}
	for _, m := range due {
		if strings.Contains(string(m.Payload), "eyJ") {
			t.Fatalf("a token is stored: %s", m.Payload)
		}
		if err := r.svc.Deliver(t.Context(), m); err != nil {
			t.Fatal(err)
		}
	}
	return len(due)
}

func TestWebhooksAreDeliveredFromTheOutbox(t *testing.T) {
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		approvals, results := &fakeSender{}, &fakeSender{}
		r := newRig(t, execFunc(succeed), nil, func(c *Config) {
			queuedMode(c)
			c.ApprovalWebhook, c.ResultWebhook = approvals, results
		})
		req := rigRequest("db1", "500")
		req.Action.IntentSummary = "password=hunter2"
		if _, err := r.svc.Submit(t.Context(), req); err != nil {
			t.Fatal(err)
		}
		if len(approvals.bodies) != 0 {
			t.Fatal("delivered inside the request")
		}
		if _, messages := r.svc.Due(); len(messages) != 1 {
			t.Fatal("the worker is not woken")
		}
		approvals.err = errors.New("connection to https://hooks.example/secret-path refused")
		r.deliver(t)
		approvals.err = nil
		if n := r.deliver(t); n != 0 {
			t.Fatal("repeated without a delay")
		}
		time.Sleep(5 * time.Second)
		r.deliver(t)
		if len(approvals.bodies) != 2 || approvals.ids[0] != approvals.ids[1] || strings.Contains(approvals.bodies[1], "hunter2") {
			t.Fatalf("approval deliveries: %v %v", approvals.ids, approvals.bodies)
		}
		var body ApprovalRequest
		if err := json.Unmarshal([]byte(approvals.bodies[1]), &body); err != nil {
			t.Fatal(err)
		}
		if body.EventID != approvals.ids[1] || body.ActionID != "act_db1" || body.Round != 1 || len(body.Routes) != 1 || body.Routes[0].RouteID != "ops" {
			t.Fatalf("body = %+v", body)
		}
		if _, err := r.svc.Approve(t.Context(), ApprovalCallback{TenantID: "acme", ActionID: "act_db1", ApprovedBy: "bob", Token: body.Routes[0].Token}); err != nil {
			t.Fatalf("the delivered token does not work: %v", err)
		}
		r.work(t)
		r.deliver(t)
		var result ResultMessage
		if len(results.bodies) != 1 || json.Unmarshal([]byte(results.bodies[0]), &result) != nil || result.EventID != results.ids[0] ||
			result.State != staging.Succeeded || !slices.Equal(result.Approvers, []string{"bob"}) || string(result.Result) != `{"status":"SUCCEEDED"}` {
			t.Fatalf("result deliveries: %v", results.bodies)
		}
		if n := len(r.events("notification.sent")); n != 2 {
			t.Fatalf("%d deliveries audited", n)
		}

		// Nobody is asked about an action that was decided before the delivery.
		r.submit(t, "db2", "500")
		if _, err := r.svc.Reject(t.Context(), "acme", "act_db2", "bob", "no"); err != nil {
			t.Fatal(err)
		}
		r.deliver(t)
		if len(approvals.bodies) != 2 || len(results.bodies) != 2 {
			t.Fatalf("approvals=%d results=%d", len(approvals.bodies), len(results.bodies))
		}
	})
}

func TestDeadMessages(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		tries int
	}{
		{"permanent errors at once", &webhook.Error{Reason: "http_status_410", Status: 410, Permanent: true}, 1},
		{"others after the last retry", &webhook.Error{Reason: "http_status_500", Status: 500}, maxDeliveryAttempts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				log := logBuffer(t)
				hook := &fakeSender{err: tc.err}
				secret, err := keys.NewRing([]byte(secondSecret), nil)
				if err != nil {
					t.Fatal(err)
				}
				r := newRig(t, execFunc(succeed), nil, func(c *Config) { queuedMode(c); c.ResultWebhook, c.WebhookKeys = hook, secret })
				r.submit(t, "db1", "10")
				r.work(t)
				for range 2 * 360 {
					r.deliver(t)
					time.Sleep(10 * time.Second)
				}
				dead := r.events("notification.failed")
				if len(hook.ids) != tc.tries || len(dead) != 1 || dead[0].Reason != tc.err.(*webhook.Error).Reason {
					t.Fatalf("tries=%d dead=%+v", len(hook.ids), dead)
				}
				if text := log.String(); strings.Count(text, "gives up a message") != 1 || !strings.Contains(text, "action_id=act_db1") ||
					!strings.Contains(text, "key_id="+secret.Current().ID()) {
					t.Errorf("log: %s", text)
				}
			})
		})
	}
	if deliveryDelay(1) != 5*time.Second || deliveryDelay(3) != 20*time.Second || deliveryDelay(11) != 15*time.Minute {
		t.Fatal("the back-off is not that of the ADR")
	}
}

func TestConfigurationMistakesFailEarly(t *testing.T) {
	r := newRig(t, nil, nil, nil)
	good := Config{Store: r.store, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef")}
	for name, tweak := range map[string]func(*Config){
		"no store":     func(c *Config) { c.Store = nil },
		"short secret": func(c *Config) { c.IdempotencySecret = []byte("short") },
		"hook in queued mode": func(c *Config) {
			c.Queued = true
			c.ApprovalHook = func(context.Context, ApprovalDispatch) error { return nil }
		},
		"webhook in inline":     func(c *Config) { c.ResultWebhook = &fakeSender{} },
		"executor id not ASCII": func(c *Config) { c.ExecutorID = "über" },
	} {
		cfg := good
		tweak(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
}

// Rows of v0.3 have no approval rules, only the stored evaluation.
func TestRulesOfOldRows(t *testing.T) {
	old := staging.Intent{ResultPayload: json.RawMessage(`{"decision":"approve","self_approval_disallowed":{"ops":true}}`)}
	if !selfApprovalForbidden(old, "ops") || selfApprovalForbidden(old, "risk") {
		t.Error("the stored evaluation is ignored")
	}
	old.ApprovalRules = json.RawMessage(`{"routes":`)
	if !selfApprovalForbidden(old, "risk") {
		t.Error("unreadable rules permit self-approval")
	}
	old = staging.Intent{ResultPayload: json.RawMessage(`{"decision":"quarantine","hits":[{"rule_id":"a","decision":"quarantine"},{"rule_id":"b","decision":"approve"}]}`)}
	if got := waivedRules(old); !slices.Equal(got, []string{"a"}) {
		t.Errorf("waived = %v", got)
	}
	old.ApprovalRules = json.RawMessage(`{"routes":`)
	if got := waivedRules(old); len(got) != 0 {
		t.Errorf("unreadable rules waive %v", got)
	}
}
