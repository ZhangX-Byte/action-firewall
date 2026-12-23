package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/storetest"
)

// The tests in this file cover ADR 0001 section 10 as far as the engine is concerned.

// limitedPolicy lets one actor change 100 a day and asks for a review above 50.
const limitedPolicy = `
tool: {name: run_change, version: "1"}
policies:
  - {id: day, condition: 'usage["day_amount"] + action.arguments["amount"] > 100', decision: deny, reason_code: DAY_LIMIT}
  - {id: large, condition: 'action.arguments["amount"] > 50', decision: approve, reason_code: LARGE, approval_route: ops}
  - {id: small, condition: 'action.arguments["amount"] <= 50', decision: allow, reason_code: SMALL}
`

// openRoutePolicy leaves everything about the reviewers to the bundle.
var openRoutePolicy = strings.Replace(twoRoutePolicy, ", disallow_self_approval: true", "", 1)

var dayAmount = staging.Limit{Name: "day_amount", Dimension: staging.DimensionActor, Window: staging.WindowDay, Sum: "arguments.amount", Timezone: "Asia/Shanghai"}

func open() bundle.Access { return bundle.Access{Tenants: []string{"*"}, Callers: []string{"*"}} }

// useBundle replaces the tool of the rig by a bundle.
func (r *rig) useBundle(t *testing.T, policyYAML string, opts policy.Options, exec executor.Executor, tweak func(*bundle.Bundle)) {
	t.Helper()
	reg := r.reg()
	engine, err := policy.CompileWith([]byte(policyYAML), reg.Engine.Definition(), opts)
	if err != nil {
		t.Fatal(err)
	}
	b := bundle.Bundle{Engine: engine, Access: open(), Facts: &bundle.Facts{Protocol: facts.ProtocolV2, MaxAge: time.Minute},
		Executor: bundle.Executor{Protocol: executor.ProtocolV2}}
	if tweak != nil {
		tweak(&b)
	}
	r.svc.tools.remove("run_change")
	if err := r.svc.RegisterBundle(b, reg.Facts, exec, nil); err != nil {
		t.Fatal(err)
	}
}

func newLimitedRig(t *testing.T, exec executor.Executor) *rig {
	r := newQueuedRig(t, exec, nil)
	r.useBundle(t, limitedPolicy, policy.Options{Limits: []staging.Limit{dayAmount}}, exec, nil)
	return r
}

func (r *rig) wantState(t *testing.T, actionID string, state staging.State, reason string) {
	t.Helper()
	if it := r.intent(t, actionID); it.State != state || it.FailureReason != reason {
		t.Errorf("%s is %s %s, want %s %s", actionID, it.State, it.FailureReason, state, reason)
	}
	storetest.CheckLedger(t, r.store, "acme")
}

func TestAccessIsForTheAgentOrElseTheActor(t *testing.T) {
	alice, bot := envelope.Principal{Type: "user", ID: "alice"}, &envelope.Principal{Type: "agent", ID: "bot"}
	for _, tc := range []struct {
		name   string
		access bundle.Access
		agent  *envelope.Principal
		want   bool
	}{
		{"everybody", open(), nil, true},
		{"the actor", bundle.Access{Tenants: []string{"acme"}, Callers: []string{"alice"}}, nil, true},
		{"the agent", bundle.Access{Tenants: []string{"acme"}, Callers: []string{"bot"}}, bot, true},
		{"an agent of a listed actor", bundle.Access{Tenants: []string{"acme"}, Callers: []string{"alice"}}, bot, false},
		{"the actor of a listed agent", bundle.Access{Tenants: []string{"acme"}, Callers: []string{"bot"}}, nil, false},
		{"another tenant", bundle.Access{Tenants: []string{"other"}, Callers: []string{"*"}}, nil, false},
		{"an agent without a name", bundle.Access{Tenants: []string{"*"}, Callers: []string{"alice"}}, &envelope.Principal{Type: "agent"}, false},
		{"a forgotten list", bundle.Access{}, nil, false}, // never the same as no list
	} {
		r := newQueuedRig(t, &countingExec{}, nil)
		r.useBundle(t, rigPolicy, policy.Options{}, &countingExec{}, func(b *bundle.Bundle) { b.Access = tc.access })
		reg := r.reg()
		if got := reg.permits("acme", tc.agent, alice); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
		req := rigRequest("db1", "5")
		req.Binding.Agent = tc.agent
		if got := len(r.svc.DefinitionsFor(req.Binding)) == 1; got != tc.want {
			t.Errorf("%s: listed = %v", tc.name, got)
		}
		_, err := r.svc.Submit(t.Context(), req)
		if got := !errors.Is(err, ErrUnknownTool); got != tc.want && tc.name != "an agent without a name" {
			t.Errorf("%s: %v", tc.name, err)
		}
	}

	// Without a bundle a tool is open, as in v0.4.
	r := newQueuedRig(t, &countingExec{}, nil)
	if defs := r.svc.DefinitionsFor(rigRequest("db1", "5").Binding); len(defs) != 1 {
		t.Error("a tool without a bundle is not open")
	}
	if _, isBundle := r.reg().Bundle(); isBundle {
		t.Error("a registration without a bundle has one")
	}
}

func TestAForbiddenToolLooksUnknown(t *testing.T) {
	asked := 0
	r := newQueuedRig(t, &countingExec{}, factFunc(func(context.Context, facts.Query) (facts.Snapshot, error) {
		asked++
		return facts.Snapshot{}, errors.New("not needed")
	}))
	r.useBundle(t, rigPolicy, policy.Options{}, &countingExec{}, func(b *bundle.Bundle) { b.Access.Callers = []string{"support-agent"} })
	forbidden, unknown := rigRequest("db1", "5"), rigRequest("db1", "5")
	unknown.Action.Tool.Name = "no_such_tool"
	_, err1 := r.svc.Submit(t.Context(), forbidden)
	_, err2 := r.svc.Submit(t.Context(), unknown)
	kind1, code1 := ClassifySubmitError(err1)
	kind2, code2 := ClassifySubmitError(err2)
	if kind1 != ErrorUnknownTool || kind1 != kind2 || code1 != code2 || strings.Replace(err1.Error(), "run_change", "no_such_tool", 1) != err2.Error() {
		t.Errorf("forbidden: %v, unknown: %v", err1, err2)
	}
	if asked != 0 || r.store.count("StageIntent") != 0 {
		t.Error("a refused caller got as far as the facts")
	}
	denied := r.events("action.access_denied")
	if len(denied) != 1 || denied[0].Tool != "run_change" || denied[0].ActorID != "alice" || denied[0].Decision != "deny" {
		t.Fatalf("events = %+v", denied)
	}
	if got := r.history(t, "act_db1"); !slices.Equal(got, []string{"action.access_denied"}) {
		t.Errorf("stored history = %v", got)
	}
}

func TestABundleCannotLoseItsAccessList(t *testing.T) {
	r := newQueuedRig(t, &countingExec{}, nil)
	plain := r.reg()
	b := bundle.Bundle{Engine: plain.Engine, Access: open()}
	if err := r.svc.RegisterBundle(b, plain.Facts, &countingExec{}, nil); err == nil {
		t.Error("a bundle replaced a tool")
	}
	r.useBundle(t, rigPolicy, policy.Options{}, &countingExec{}, nil)
	if err := r.svc.RegisterAction(ActionRegistration{Engine: plain.Engine, Facts: plain.Facts}); err == nil {
		t.Error("a registration that is open to everybody replaced a bundle")
	}
	other := newQueuedRig(t, &countingExec{}, nil).svc
	other.tools.remove("run_change")
	if err := other.RegisterBundle(b, plain.Facts, nil, nil); err == nil {
		t.Error("a bundle without an executor was registered")
	}
	b.Executor.Timeout = 55 * time.Second // the credential lives for a minute
	if err := other.RegisterBundle(b, plain.Facts, &countingExec{}, nil); err == nil {
		t.Error("a timeout that contradicts the credential was accepted")
	}
}

// An action whose caller has lost access ends without a question to anybody. What it
// had reserved is free again.
func TestTheRecheckLooksAtTheAccessAgain(t *testing.T) {
	exec, asked := &countingExec{}, 0
	r := newQueuedRig(t, exec, factFunc(func(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
		asked++
		return rigFacts(func() bool { return false })(ctx, q)
	}))
	limits := policy.Options{Limits: []staging.Limit{dayAmount}}
	revoke := func(b *bundle.Bundle) { b.Access.Callers = []string{"bob"} }
	r.useBundle(t, limitedPolicy, limits, exec, nil)
	r.submit(t, "db1", "20")
	r.submit(t, "db2", "60")
	asked = 0
	r.useBundle(t, limitedPolicy, limits, exec, revoke)
	if err := r.approve(t, "act_db2", "ops", "bob"); err != nil {
		t.Fatal(err)
	}
	r.work(t)
	if asked != 0 || exec.calls != 0 {
		t.Errorf("%d questions and %d executions for somebody without access", asked, exec.calls)
	}
	version := r.reg().Engine.Version()
	for _, id := range []string{"act_db1", "act_db2"} {
		r.wantState(t, id, staging.Rejected, "ACCESS_REVOKED")
		sub, err := r.svc.Status(t.Context(), rigRequest("", "").Binding, id) // reading needs no access
		if err != nil || sub.Status().Reason != "ACCESS_REVOKED" || sub.Evaluation.PolicyVersion != version {
			t.Errorf("status = %+v, %v", sub.Status(), err)
		}
	}
	if ev := r.events("recheck.denied"); len(ev) != 2 || ev[0].Reason != "ACCESS_REVOKED" || ev[0].Decision != "deny" {
		t.Errorf("events = %+v", ev)
	}

	// With the access back, the same action is a new one and the limit is free.
	r.useBundle(t, limitedPolicy, limits, exec, nil)
	again := rigRequest("db1", "20")
	again.ActionID = "act_again"
	if sub, err := r.svc.Submit(t.Context(), again); err != nil || sub.Replayed || sub.Intent.State != staging.Approved {
		t.Fatalf("%+v, %v", sub, err)
	}
	if e, err := r.svc.Explain(t.Context(), r.intent(t, "act_again")); err != nil || e.Limits[0].Before != 0 {
		t.Errorf("%+v, %v", e, err)
	}
	// Cancelling needs no access either.
	r.useBundle(t, limitedPolicy, limits, exec, revoke)
	if _, err := r.svc.Cancel(t.Context(), again.Binding, "act_again"); err != nil {
		t.Error(err)
	}
}

func TestLimitsCountWhatWasPermittedBefore(t *testing.T) {
	exec := &countingExec{}
	r := newLimitedRig(t, exec)
	now := time.Date(2026, 3, 1, 15, 59, 0, 0, time.UTC) // a minute before midnight in Shanghai
	r.svc.now = func() time.Time { return now }

	r.submit(t, "db1", "40")
	r.submit(t, "db2", "60")
	if sub := r.submit(t, "db3", "1"); sub.Intent.State != staging.Rejected || sub.Evaluation.Reason != "DAY_LIMIT" {
		t.Fatalf("one more than permitted: %s %s", sub.Intent.State, sub.Evaluation.Reason)
	}
	// The recheck of the first ones does not see the later ones.
	if err := r.approve(t, "act_db2", "ops", "bob"); err != nil {
		t.Fatal(err)
	}
	r.work(t)
	r.wantState(t, "act_db1", staging.Succeeded, "")
	r.wantState(t, "act_db2", staging.Succeeded, "")
	if sub := r.submit(t, "db4", "1"); sub.Evaluation.Reason != "DAY_LIMIT" {
		t.Errorf("settled amounts do not count: %+v", sub.Evaluation)
	}

	now = now.Add(time.Minute)
	if sub := r.submit(t, "db5", "50"); sub.Intent.State != staging.Approved {
		t.Errorf("the next day: %s %s", sub.Intent.State, sub.Evaluation.Reason)
	}
	// Somebody else has a limit of their own.
	other := rigRequest("db6", "50")
	other.Binding.Actor.ID = "bob"
	if sub, err := r.svc.Submit(t.Context(), other); err != nil || sub.Intent.State != staging.Approved {
		t.Errorf("%+v, %v", sub, err)
	}
	r.work(t)
	storetest.CheckLedger(t, r.store, "acme")
	if exec.calls != 4 {
		t.Errorf("%d executions", exec.calls)
	}
}

// The day of an action is that of its submission, also if a slow fact provider or an
// approval takes it over midnight.
func TestTheWindowIsThatOfTheDecision(t *testing.T) {
	exec := &countingExec{}
	now := time.Date(2026, 3, 1, 15, 59, 0, 0, time.UTC)
	r := newQueuedRig(t, exec, factFunc(func(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
		now = now.Add(2 * time.Minute)
		snap, err := rigFacts(func() bool { return false })(ctx, q)
		snap.ObservedAt = now
		return snap, err
	}))
	r.svc.now = func() time.Time { return now }
	r.useBundle(t, limitedPolicy, policy.Options{Limits: []staging.Limit{dayAmount}}, exec, nil)
	r.submit(t, "db1", "60")
	e, err := r.svc.Explain(t.Context(), r.intent(t, "act_db1"))
	if err != nil || len(e.Limits) != 1 || !e.Limits[0].WindowStart.Equal(time.Date(2026, 3, 1, 16, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v, %v", e, err)
	}
	now = now.Add(20 * time.Minute)
	if err := r.approve(t, "act_db1", "ops", "bob"); err != nil {
		t.Fatal(err)
	}
	r.work(t)
	r.wantState(t, "act_db1", staging.Succeeded, "")
}

func TestARecheckWithoutTheSumsDenies(t *testing.T) {
	exec := &countingExec{}
	r := newLimitedRig(t, exec)
	r.submit(t, "db1", "20")
	claimed, err := r.svc.Claim(t.Context(), 1)
	if err != nil || len(claimed) != 1 {
		t.Fatal(claimed, err)
	}
	for name, stored := range map[string]string{"lost": "", "unreadable": `{"limits":7}`, "of another definition": `{"limits":[{"name":"day_amount","spec":"0"}]}`} {
		it := claimed[0]
		it.Reservations = json.RawMessage(stored)
		res, failure := r.svc.recheck(t.Context(), it, r.reg(), true, false, new(factSheet))
		if failure != nil || res.eval.Decision != policy.Deny || res.eval.Reason != "MISSING_OR_INVALID_USAGE" {
			t.Errorf("%s: %+v %v", name, res.eval, failure)
		}
	}
}

func TestALimitBySubjectNeedsASubject(t *testing.T) {
	asked := 0
	r := newQueuedRig(t, &countingExec{}, factFunc(func(context.Context, facts.Query) (facts.Snapshot, error) {
		asked++
		return facts.Snapshot{}, errors.New("not needed")
	}))
	bySubject := dayAmount
	bySubject.Dimension = staging.DimensionSubject
	r.useBundle(t, limitedPolicy, policy.Options{Limits: []staging.Limit{bySubject}}, &countingExec{}, nil)
	req := rigRequest("db1", "5")
	req.Binding.Subject = nil
	_, err := r.svc.Submit(t.Context(), req)
	if kind, code := ClassifySubmitError(err); kind != ErrorInvalid || code != "subject_required" || asked != 0 {
		t.Errorf("%v -> %v %s after %d questions", err, kind, code, asked)
	}
	req.Binding.Subject = &envelope.Principal{Type: strings.Repeat("t", 255), ID: "s"}
	_, err = r.svc.Submit(t.Context(), req)
	if kind, code := ClassifySubmitError(err); kind != ErrorInvalid || code != "unusable_identity" {
		t.Errorf("%v -> %v %s", err, kind, code)
	}
}

func TestFactQueriesNameTheAction(t *testing.T) {
	var asked []facts.Query
	age := time.Duration(0)
	var r *rig
	r = newQueuedRig(t, &countingExec{}, factFunc(func(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
		asked = append(asked, q)
		snap, err := rigFacts(func() bool { return false })(ctx, q)
		snap.ObservedAt = r.svc.clock().Add(-age)
		return snap, err
	}))
	r.useBundle(t, rigPolicy, policy.Options{}, &countingExec{}, func(b *bundle.Bundle) { b.Facts.MaxAge = 5 * time.Minute })
	r.svc.factMaxAge = time.Minute // of the tools without a bundle
	age = 4 * time.Minute
	r.submit(t, "db1", " 5 ")
	r.work(t)
	it := r.intent(t, "act_db1")
	if it.State != staging.Succeeded || len(asked) != 2 {
		t.Fatalf("%s %s after %d questions", it.State, it.FailureReason, len(asked))
	}
	for _, q := range asked {
		if q.ActionHash != it.ActionHash || q.Tool != (envelope.ToolRef{Name: "run_change", Version: "1"}) || string(q.Arguments) != `{"amount":5}` {
			t.Errorf("query = %+v", q)
		}
	}
	age = 6 * time.Minute
	if sub := r.submit(t, "db2", "5"); sub.Evaluation.Reason != "MISSING_OR_INVALID_FACTS" {
		t.Errorf("facts that are too old: %+v", sub.Evaluation)
	}
}

// Each tool has its own timeout: the call, its lease and the budgets follow it.
func TestTheExecutionTimeoutOfABundle(t *testing.T) {
	for _, timeout := range []time.Duration{5 * time.Second, 45 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			var r *rig
			exec := execFunc(func(ctx context.Context, req executor.Request) (json.RawMessage, error) {
				if it := r.intent(t, req.Envelope.ActionID); !it.LeaseUntil.Equal(r.svc.clock().Add(timeout + ports.ExecutionLeaseMargin)) {
					t.Errorf("the lease ends at %s", it.LeaseUntil)
				}
				<-ctx.Done()
				return nil, ctx.Err()
			})
			r = newQueuedRig(t, exec, nil)
			r.useBundle(t, rigPolicy, policy.Options{}, exec, func(b *bundle.Bundle) { b.Executor.Timeout = timeout })
			r.submit(t, "db1", "5")
			start := time.Now()
			r.work(t)
			if took := time.Since(start); took != timeout {
				t.Errorf("the call lasted %s, want %s", took, timeout)
			}
			r.wantState(t, "act_db1", staging.Unknown, "DOWNSTREAM_TIMEOUT")
			// A tool without a timeout, or one that is gone, may still need the global one.
			longest := max(timeout, defaultExecutionTimeout)
			if got := r.svc.ExecutionBudget(); got != longest+writeBackTimeout {
				t.Errorf("budget = %s", got)
			}
			if got := r.svc.ProcessingBudget(); got != recheckTimeout+longest+writeBackTimeout {
				t.Errorf("processing budget = %s", got)
			}
		})
	}
}

func TestBundlesForbidSelfApproval(t *testing.T) {
	restricted := strings.Replace(rigPolicy, "approval_route: ops", "approval_route: ops\n    disallow_self_approval: true", 1)
	for _, tc := range []struct {
		name, policy string
		allow        bool
		want         error
	}{
		{"by default", rigPolicy, false, ErrSelfApprovalForbidden},
		{"policy and bundle", restricted, false, ErrSelfApprovalForbidden},
		{"left to the policy, which forbids it", restricted, true, ErrSelfApprovalForbidden},
		{"left to the policy, which does not", rigPolicy, true, nil},
	} {
		r := newQueuedRig(t, &countingExec{}, nil)
		r.useBundle(t, tc.policy, policy.Options{}, &countingExec{}, func(b *bundle.Bundle) { b.Approval.AllowSelfApproval = tc.allow })
		sub := r.submit(t, "db1", "500")
		if got := sub.Evaluation.SelfApprovalDisallowed["ops"]; got != (tc.want != nil) {
			t.Errorf("%s: the answer says %v", tc.name, got)
		}
		if selfApprovalForbidden(r.intent(t, "act_db1"), "ops") != (tc.want != nil) {
			t.Errorf("%s: the stored rules say something else", tc.name)
		}
		if err := r.approve(t, "act_db1", "ops", "Alice"); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}

	// A round that a recheck opens has the same rule.
	risky := true
	r := newQueuedRig(t, &countingExec{}, rigFacts(func() bool { return risky }))
	r.useBundle(t, rigPolicy, policy.Options{}, &countingExec{}, nil)
	r.submit(t, "db1", "500")
	if _, err := r.svc.ReleaseQuarantine(t.Context(), QuarantineReview{TenantID: "acme", ActionID: "act_db1", Mode: "recheck", ReviewedBy: "bob", Reason: "ok"}); err != nil {
		t.Fatal(err)
	}
	risky = false
	if sub := r.work(t); !sub.Evaluation.SelfApprovalDisallowed["ops"] || !selfApprovalForbidden(sub.Intent, "ops") {
		t.Errorf("the second round is stored without the rule: %+v", sub.Evaluation)
	}
	if err := r.approve(t, "act_db1", "ops", "alice"); !errors.Is(err, ErrSelfApprovalForbidden) {
		t.Errorf("second round: %v", err)
	}
}

func TestBundlesAskForDistinctApprovers(t *testing.T) {
	r := newQueuedRig(t, &countingExec{}, nil)
	r.useBundle(t, twoRoutePolicy, policy.Options{}, &countingExec{}, func(b *bundle.Bundle) { b.Approval.DistinctApprovers = true })
	r.submit(t, "db1", "500")
	if err := r.approve(t, "act_db1", "ops", "bob"); err != nil {
		t.Fatal(err)
	}
	if err := r.approve(t, "act_db1", "risk", "bob"); !errors.Is(err, ports.ErrSameApprover) {
		t.Errorf("err = %v", err)
	}
}

// Whoever makes a tool stricter expects that to hold at once, also for actions that wait
// (ADR 0001 section 10, Approval). The policy version does not show such a change.
func TestStricterReviewsApplyToWaitingActions(t *testing.T) {
	strict := func(b *bundle.Bundle) { b.Approval = bundle.Approval{DistinctApprovers: true} }
	loose := func(b *bundle.Bundle) { b.Approval.AllowSelfApproval = true }
	for name, start := range map[string]func(*rig, executor.Executor){
		"a bundle that allowed it": func(r *rig, exec executor.Executor) { r.useBundle(t, openRoutePolicy, policy.Options{}, exec, loose) },
		"a tool without a bundle":  func(r *rig, exec executor.Executor) { r.usePolicy(t, openRoutePolicy, exec, nil) },
	} {
		// The change comes before any approval.
		exec := &countingExec{}
		r := newQueuedRig(t, exec, nil)
		start(r, exec)
		r.submit(t, "db1", "500")
		r.useBundle(t, openRoutePolicy, policy.Options{}, exec, strict)
		it := r.intent(t, "act_db1")
		if got := r.svc.OpenReviews(it, nil, nil, "alice").Approve; len(got) != 0 {
			t.Errorf("%s: the requester is offered %v", name, got)
		}
		if err := r.approve(t, "act_db1", "ops", "alice"); !errors.Is(err, ErrSelfApprovalForbidden) {
			t.Errorf("%s: own approval: %v", name, err)
		}
		if err := r.approve(t, "act_db1", "ops", "bob"); err != nil {
			t.Fatal(err)
		}
		grants, _ := r.store.ListGrants(t.Context(), "acme", "act_db1")
		if got := r.svc.OpenReviews(r.intent(t, "act_db1"), grants, nil, "bob").Approve; len(got) != 0 {
			t.Errorf("%s: the same person is offered %v", name, got)
		}
		if err := r.approve(t, "act_db1", "risk", "bob"); !errors.Is(err, ports.ErrSameApprover) {
			t.Errorf("%s: one person for both routes: %v", name, err)
		}

		// The change comes after the approvals and before the recheck.
		for target, who := range map[string][2]string{"own": {"alice", "bob"}, "same": {"bob", "bob"}, "fine": {"bob", "carol"}} {
			exec := &countingExec{}
			r := newQueuedRig(t, exec, nil)
			start(r, exec)
			r.submit(t, target, "500")
			id := "act_" + target
			for i, route := range []string{"ops", "risk"} {
				if err := r.approve(t, id, route, who[i]); err != nil {
					t.Fatal(err)
				}
			}
			r.useBundle(t, openRoutePolicy, policy.Options{}, exec, strict)
			r.work(t)
			it := r.intent(t, id)
			if target == "fine" {
				if it.State != staging.Succeeded || exec.calls != 1 {
					t.Errorf("%s: approvals that keep to the new rules gave %s", name, it.State)
				}
				continue
			}
			if it.State != staging.PendingApproval || it.ApprovalRound != 2 || len(it.RequiredRoutes) != 2 || exec.calls != 0 {
				t.Errorf("%s, %s: %s in round %d with routes %v, %d executions", name, target, it.State, it.ApprovalRound, it.RequiredRoutes, exec.calls)
			}
			if ev := r.events("recheck.reapproval_required"); len(ev) != 1 || fmt.Sprint(ev[0].Details["void_approvals"]) != "1" {
				t.Errorf("%s, %s: the audit log does not say why: %+v", name, target, ev)
			}
			if err := r.approve(t, id, "ops", "alice"); !errors.Is(err, ErrSelfApprovalForbidden) {
				t.Errorf("%s, %s: own approval in the new round: %v", name, target, err)
			}
		}
	}

	// If the policy has changed as well, no approval counts and a new round starts.
	r := newQueuedRig(t, &countingExec{}, nil)
	r.useBundle(t, openRoutePolicy, policy.Options{}, &countingExec{}, loose)
	r.submit(t, "db1", "500")
	for _, route := range []string{"ops", "risk"} {
		if err := r.approve(t, "act_db1", route, "alice"); err != nil {
			t.Fatal(err)
		}
	}
	r.useBundle(t, twoRoutePolicy, policy.Options{}, &countingExec{}, strict)
	r.work(t)
	r.wantState(t, "act_db1", staging.PendingApproval, "")
	if it := r.intent(t, "act_db1"); it.ApprovalRound != 2 || it.PolicyVersion != r.reg().Engine.Version() {
		t.Errorf("round %d with the version %s", it.ApprovalRound, it.PolicyVersion)
	}
}

// If the bundle of an action is removed while it waits, nothing can check it any more.
// It never executes: like every recheck that cannot be done it goes to a person
// (ADR 0001 section 3), who can close it, or release it once the bundle is back. Nobody was
// asked meanwhile about what had been sent before, so that can still be done.
func TestTheBundleOfAWaitingActionIsRemoved(t *testing.T) {
	log := logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		lost := &scripted{execute: timesOut, query: func(executor.QueryRequest) (executor.QueryResult, error) {
			return executor.QueryResult{Status: executor.QueryApplied}, nil
		}}
		r := newLimitedRig(t, lost)
		wait := func(d time.Duration) {
			t.Helper()
			for range d / PolicyPoll {
				time.Sleep(PolicyPoll)
				if err := r.svc.refreshPolicies(t.Context()); err != nil {
					t.Fatal(err)
				}
				r.reconcile(t)
			}
		}
		r.submit(t, "db0", "5")
		r.work(t)
		r.wantState(t, "act_db0", staging.Unknown, "DOWNSTREAM_TIMEOUT")
		r.submit(t, "db1", "10")
		r.submit(t, "db2", "60")
		reg := r.reg()
		r.svc.tools.remove("run_change")

		if err := r.approve(t, "act_db2", "ops", "bob"); err != nil {
			t.Fatal(err)
		}
		r.work(t) // others may have the bundle
		r.wantState(t, "act_db1", staging.Approved, "")
		if it := r.intent(t, "act_db1"); it.ClaimCount != 0 || it.NextRunAt == nil {
			t.Errorf("a claim that was given back counts: %+v", it)
		}
		wait(deadAfter)
		r.work(t)
		for _, id := range []string{"act_db1", "act_db2"} {
			r.wantState(t, id, staging.Quarantined, "RECHECK_UNKNOWN_TOOL")
			if e, err := r.svc.Explain(t.Context(), r.intent(t, id)); err != nil || len(e.Limits) != 1 || e.Limits[0].State != staging.ReservationHeld ||
				e.Limits[0].Dimension != staging.DimensionActor {
				t.Errorf("%s: %+v, %v", id, e, err)
			}
		}
		if n := strings.Count(log.String(), "a tool that it does not have"); n != 1 {
			t.Errorf("%d warnings: %s", n, log)
		}
		r.wantState(t, "act_db0", staging.Unknown, "DOWNSTREAM_TIMEOUT")
		release := func(id, mode string) {
			t.Helper()
			if _, err := r.svc.ReleaseQuarantine(t.Context(), QuarantineReview{TenantID: "acme", ActionID: id, Mode: mode, ReviewedBy: "bob", Reason: "checked"}); err != nil {
				t.Fatal(err)
			}
		}
		release("act_db2", "reject")
		if it := r.intent(t, "act_db2"); it.State != staging.Rejected {
			t.Errorf("closed as %s", it.State)
		}
		release("act_db1", "recheck") // too early
		r.work(t)
		r.wantState(t, "act_db1", staging.Quarantined, "RECHECK_UNKNOWN_TOOL")

		// Longer than all queries take together.
		wait(24 * time.Hour)
		it := r.intent(t, "act_db0")
		if it.State != staging.Unknown || it.NextRunAt == nil || it.ReconcileCount != 0 || len(lost.asked) != 0 || len(r.events("action.reconcile_exhausted")) != 0 {
			t.Errorf("without its bundle: %s, next query %v, %d queries", it.State, it.NextRunAt, it.ReconcileCount)
		}
		if n := len(r.events("action.reconcile_deferred")); n < 10 || n > 50 {
			t.Errorf("%d events in a day", n)
		}

		exec := &countingExec{}
		done := reg
		done.Executor = exec
		r.svc.tools.put("run_change", done)
		release("act_db1", "recheck")
		r.work(t)
		r.wantState(t, "act_db1", staging.Succeeded, "")
		if exec.calls != 1 {
			t.Errorf("%d executions", exec.calls)
		}
		r.svc.tools.put("run_change", reg)
		wait(time.Hour)
		if len(lost.asked) != 1 {
			t.Errorf("asked %d times after the bundle was back", len(lost.asked))
		}
		r.wantState(t, "act_db0", staging.Succeeded, "")
	})
}

// While processes are replaced, the older ones do not know a tool that is new, nor that one
// can be asked about it now. They leave both to the newer ones.
func TestOldWorkersLeaveNewToolsToOthers(t *testing.T) {
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		down := &scripted{execute: timesOut, query: func(executor.QueryRequest) (executor.QueryResult, error) {
			return executor.QueryResult{Status: executor.QueryApplied}, nil
		}}
		r := newQueuedRig(t, down, nil)
		r.load(t)
		old := r.another(t, rigPolicy, &countingExec{})
		older := old.reg()
		older.Executor = execFunc(succeed) // cannot be asked
		old.svc.tools.remove("run_change")
		live := func(d time.Duration, alive ...*rig) {
			t.Helper()
			for range d / PolicyPoll {
				time.Sleep(PolicyPoll)
				for _, p := range alive {
					if err := p.svc.refreshPolicies(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		// It is asked again and again, much longer than deadAfter, but never decides.
		r.submit(t, "db1", "10")
		for range 50 {
			old.work(t)
			r.wantState(t, "act_db1", staging.Approved, "")
			live(PolicyPoll, r, old)
		}
		returned := old.events("action.claim_returned")
		if len(returned) < 40 || slices.ContainsFunc(returned, func(e audit.Event) bool { return e.Reason != "UNKNOWN_TOOL" }) {
			t.Errorf("returned %d times: %+v", len(returned), returned)
		}
		r.work(t)
		r.wantState(t, "act_db1", staging.Unknown, "DOWNSTREAM_TIMEOUT")

		// It has the tool now, but not what tells whom to ask.
		old.svc.tools.put("run_change", older)
		live(30*time.Second, r, old)
		if n := old.reconcile(t); n != 1 {
			t.Fatalf("%d queries are due", n)
		}
		if it := r.intent(t, "act_db1"); it.NextRunAt == nil || it.ReconcileCount != 0 {
			t.Errorf("an old worker has given up: %+v", it)
		}
		live(time.Minute, r, old)
		r.reconcile(t)
		r.wantState(t, "act_db1", staging.Succeeded, "")

		// If the endpoint stays away, a person has to look, as after a query that nobody answers.
		r.submit(t, "db2", "10")
		r.work(t)
		for range queryGrace * 3 / time.Minute {
			live(time.Minute, r, old)
			old.reconcile(t)
		}
		if it := r.intent(t, "act_db2"); it.State != staging.Unknown || it.NextRunAt != nil || len(old.events("action.reconcile_exhausted")) != 1 {
			t.Errorf("nobody can be asked: %+v", it)
		}
	})
}

type stubInspector struct {
	cfg    inspect.Config
	report inspect.Report
	err    error
}

func (s *stubInspector) Config() inspect.Config                 { return s.cfg }
func (s *stubInspector) Inspect(string) (inspect.Report, error) { return s.report, s.err }

// An endpoint may run what it is sent, for example to count rows. It must never see a
// statement that the inspector refuses.
func TestNobodyIsAskedAboutARefusedStatement(t *testing.T) {
	asked := 0
	r := newQueuedRig(t, &countingExec{}, factFunc(func(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
		asked++
		return rigFacts(func() bool { return false })(ctx, q)
	}))
	def, err := envelope.LoadActionDefinition([]byte(strings.NewReplacer("required: [amount]", "required: [amount, sql]",
		"  properties:\n", "  properties:\n    sql: {type: string}\n").Replace(rigDefinition)), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	r.useDefinition(t, def, rigPolicy, &countingExec{}, nil)
	inspector := &stubInspector{cfg: inspect.Config{Kind: inspect.KindMySQL, Argument: "sql", AllowStatements: []string{"UPDATE"}},
		report: inspect.Report{Statement: "UPDATE"}}
	r.useBundle(t, rigPolicy, policy.Options{Inspector: inspector}, &countingExec{}, nil)
	submit := func(target string) {
		t.Helper()
		req := rigRequest(target, "5")
		req.Action.Arguments = json.RawMessage(`{"amount":5,"sql":"x"}`)
		if _, err := r.svc.Submit(t.Context(), req); err != nil {
			t.Fatal(err)
		}
	}
	submit("db1")
	if asked != 1 {
		t.Fatalf("asked %d times about a good statement", asked)
	}
	for _, tc := range []struct {
		name      string
		err       error
		statement string
	}{{"refused", inspect.MultipleStatements, "UPDATE"}, {"other_statement", nil, "DELETE"}} {
		inspector.err, inspector.report.Statement = tc.err, tc.statement
		submit(tc.name)
		if it := r.intent(t, "act_"+tc.name); it.State != staging.Rejected || !strings.HasPrefix(it.FailureReason, "SQL_") || asked != 1 {
			t.Errorf("%s: %s %s, asked %d times", tc.name, it.State, it.FailureReason, asked)
		}
	}
	// So does the recheck, should another release of the parser refuse more.
	r.work(t)
	r.wantState(t, "act_db1", staging.Rejected, "SQL_STATEMENT_NOT_ALLOWED")
	if asked != 1 {
		t.Errorf("the recheck asked about a refused statement")
	}
}

func TestReviewersSeeWhatTheRulesWereTold(t *testing.T) {
	const definition = `
tool: {name: run_change, version: "1"}
target_type: database
arguments:
  required: [amount, sql]
  properties: {amount: {type: integer, minimum: 0, maximum: 100}, sql: {type: string}}
idempotency: {key_arguments: [amount]}
`
	const rules = `
tool: {name: run_change, version: "1"}
policies:
  - {id: tokens, condition: 'usage["tokens"] > 9007199254740993', decision: deny, reason_code: TOKENS}
  - {id: tables, condition: '!("orders" in inspect.tables)', decision: deny, reason_code: WRONG_TABLE}
  - {id: named, condition: 'inspect.has_where', decision: allow, reason_code: NAMED}
`
	def, err := envelope.LoadActionDefinition([]byte(definition), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	exec := &countingExec{}
	r := newQueuedRig(t, exec, nil)
	inspector := &stubInspector{cfg: inspect.Config{Kind: inspect.KindMySQL, Argument: "sql", AllowStatements: []string{"UPDATE"}},
		report: inspect.Report{Statement: "UPDATE", HasWhere: true, Tables: []string{"orders"}}}
	reg := r.reg()
	reg.Engine, err = policy.Compile([]byte("tool: {name: run_change, version: \"1\"}\npolicies: [{id: a, condition: 'true', decision: allow, reason_code: A}]"), def)
	if err != nil {
		t.Fatal(err)
	}
	r.svc.tools.put("run_change", reg)
	// The name of a limit is free and may look like that of a secret.
	tokens := staging.Limit{Name: "tokens", Dimension: staging.DimensionTenant, Window: staging.WindowHour, Sum: "arguments.amount"}
	r.useBundle(t, rules, policy.Options{Limits: []staging.Limit{tokens}, Inspector: inspector}, exec, nil)
	now := time.Date(2026, 3, 1, 10, 30, 0, 0, time.UTC)
	r.svc.now = func() time.Time { return now }
	submit := func(target, amount string) Submission {
		t.Helper()
		req := rigRequest(target, amount)
		req.Action.Arguments = json.RawMessage(`{"sql":"UPDATE orders SET a = 1 WHERE id = 1","amount":` + amount + `}`)
		sub, err := r.svc.Submit(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		return sub
	}
	want := func(amount, before int64, state staging.ReservationStatus) []LimitUse {
		return []LimitUse{{Name: "tokens", Dimension: staging.DimensionTenant, Window: staging.WindowHour, Principal: "tenant/acme",
			WindowStart: now.Truncate(time.Hour), Amount: amount, Before: before, State: state}}
	}
	check := func(id string, limits []LimitUse, inspected bool) {
		t.Helper()
		e, err := r.svc.Explain(t.Context(), r.intent(t, id))
		if err != nil || !reflect.DeepEqual(e.Limits, limits) || (e.Inspection != nil) != inspected {
			t.Errorf("%s: %+v, %v, want %+v", id, e, err, limits)
		}
		if inspected && (e.Inspection.Statement != "UPDATE" || !slices.Equal(e.Inspection.Tables, []string{"orders"}) || e.Inspection.Functions == nil) {
			t.Errorf("%s: inspection = %+v", id, e.Inspection)
		}
	}

	if sub := submit("db1", "7"); sub.Evaluation.Inspection == nil {
		t.Error("the evaluation has no inspection")
	}
	check("act_db1", want(7, 0, staging.ReservationHeld), true)
	// others stands for the many actions that it takes to reach such a sum.
	others := func(id string, amount int64) {
		t.Helper()
		it := r.intent(t, "act_db1")
		it.ActionID, it.IdempotencyKey, it.NonceHash = id, fmt.Sprintf("%064x", amount), fmt.Sprintf("%064x", amount)
		if _, err := r.store.StageIntent(t.Context(), ports.StageInput{Intent: it, Now: now,
			Limits: []staging.LimitReservation{{Name: "tokens", Spec: tokens.Spec(), Principal: "tenant/acme", WindowStart: now.Truncate(time.Hour), Amount: amount}},
			Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
				return staging.InitialDecision{State: staging.PendingApproval, RequiredRoutes: []string{"ops"}, ApprovalRules: &staging.ApprovalRules{Routes: map[string]staging.RouteRule{"ops": {}}}, ClaimSlot: true}, nil
			},
			Effects: func(after staging.Intent) (ports.Effects, error) {
				return r.svc.journal(now).effects(func(staging.Intent) effect {
					return effect{events: []audit.Event{r.svc.event(after, "action.evaluated", now, nil)}}
				})(after)
			}}); err != nil {
			t.Fatal(err)
		}
	}
	r.work(t)
	r.wantState(t, "act_db1", staging.Succeeded, "") // the answer has replaced the evaluation
	check("act_db1", want(7, 0, staging.ReservationSettled), true)
	for _, eventType := range []string{"action.evaluated", "recheck.allowed"} {
		if ev := r.events(eventType)[0]; ev.Details["limits"] == nil || ev.Details["inspection"] == nil {
			t.Errorf("%s = %+v", eventType, ev.Details)
		}
	}
	// A refused action holds nothing, but one can see why it was refused.
	const large = 9007199254740994 // the sum with db1 is no float64
	others("act_large", large)
	submit("db2", "7")
	r.wantState(t, "act_db2", staging.Rejected, "TOKENS")
	check("act_db2", want(7, large+7, staging.ReservationReleased), true)
	others("act_rest", math.MaxInt64-large-7)
	submit("db3", "7")
	r.wantState(t, "act_db3", staging.Rejected, "LIMIT_OVERFLOW")
	inspector.err = inspect.TableNotAllowed
	submit("db4", "7")
	r.wantState(t, "act_db4", staging.Rejected, "SQL_TABLE_NOT_ALLOWED")
	check("act_db4", want(7, math.MaxInt64, staging.ReservationReleased), false)

	// Nobody has to look for what cannot be there.
	plain := newQueuedRig(t, exec, nil)
	plain.submit(t, "db1", "5")
	if e, err := plain.svc.Explain(t.Context(), plain.intent(t, "act_db1")); err != nil || e.Limits != nil || e.Inspection != nil {
		t.Errorf("%+v, %v", e, err)
	}
	for _, ev := range plain.audit.Events() {
		if _, has := ev.Details["limits"]; has {
			t.Error("an event of a tool without limits has some")
		}
	}
}
