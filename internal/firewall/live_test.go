package firewall

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// reg is what the tool of the rig works with now.
func (r *rig) reg() ActionRegistration {
	reg, _ := r.svc.tools.get("run_change")
	return reg
}

// sweep is one round of both loops of a worker that look after waiting actions (ADR 0001
// section 11).
func (r *rig) sweep(t *testing.T) {
	r.svc.Sweep(t.Context())
	r.svc.Reevaluate(t.Context())
}

func (g *registry) remove(name string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.tools, name)
	g.order = slices.DeleteFunc(g.order, func(n string) bool { return n == name })
}

// another is a second process on the same store, with its own files.
func (r *rig) another(t *testing.T, policyYAML string, exec executor.Executor) *rig {
	t.Helper()
	o := newQueuedRig(t, exec, nil)
	o.store, o.svc.store = r.store, r.store
	o.usePolicy(t, policyYAML, exec, nil)
	return o
}

var ann, ben = PolicyAdmin{ID: "ann", TenantID: "acme"}, PolicyAdmin{ID: "ben", TenantID: "acme"}

// approved takes a policy text through draft, validation and approval.
func (r *rig) approved(t *testing.T, policyYAML string) release.Release {
	t.Helper()
	rel, err := r.svc.CreateRelease(t.Context(), "run_change", policyYAML, ann)
	if err != nil {
		t.Fatal(err)
	}
	step := ReleaseStep{Tool: "run_change", ReleaseID: rel.ID, Revision: rel.Revision, By: ann}
	if rel, err = r.svc.ValidateRelease(t.Context(), step); err != nil {
		t.Fatal(err)
	}
	step.Revision, step.By, step.Reason, step.Acknowledged = rel.Revision, ben, "urgent", rel.ReportHash
	if rel, err = r.svc.ApproveRelease(t.Context(), step); err != nil {
		t.Fatal(err)
	}
	return rel
}

// activate makes a policy text the active one, seen by this process only.
func (r *rig) activate(t *testing.T, policyYAML string) release.Release {
	t.Helper()
	rel := r.approved(t, policyYAML)
	if _, err := r.svc.ActivateRelease(t.Context(), Activation{Tool: "run_change", ReleaseID: rel.ID, Replaces: r.reg().seq, By: ben}); err != nil {
		t.Fatal(err)
	}
	return rel
}

func (r *rig) policyHistory(t *testing.T) (types []string) {
	t.Helper()
	chain, err := r.store.AuditChain(t.Context(), release.AuditTenant, release.AuditAction("run_change"), 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.VerifyChain(audit.ChainHead{TenantID: release.AuditTenant, ActionID: release.AuditAction("run_change")}, chain); err != nil {
		t.Error(err)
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

// These are the rig policy with another answer to small changes.
var (
	smallDenied      = strings.Replace(rigPolicy, "decision: allow\n    reason_code: SMALL", "decision: deny\n    reason_code: FROZEN", 1)
	smallAsks        = strings.Replace(rigPolicy, "decision: allow\n    reason_code: SMALL", "decision: approve\n    reason_code: ASK\n    approval_route: risk", 1)
	smallQuarantined = strings.Replace(rigPolicy, "decision: allow\n    reason_code: SMALL", "decision: quarantine\n    reason_code: ODD", 1)
	allAllowed       = strings.Replace(strings.Replace(rigPolicy, "decision: approve", "decision: allow", 1), "    approval_route: ops\n", "", 1)
	largeAsksRisk    = strings.Replace(rigPolicy, "approval_route: ops", "approval_route: risk", 1)
)

// A process that has not heard of an activation yet must not decide under the old policy,
// neither at a submission nor before it sends.
func TestAnActivationCountsAtOnceEverywhere(t *testing.T) {
	exec, asked := &countingExec{}, 0
	a := newQueuedRig(t, exec, nil)
	b := newQueuedRig(t, exec, factFunc(func(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
		asked++
		return rigFacts(func() bool { return false })(ctx, q)
	}))
	b.store, b.svc.store = a.store, a.store
	b.submit(t, "db1", "5") // permitted under the files
	a.activate(t, smallDenied)
	asked = 0
	sub := b.submit(t, "db2", "5")
	if sub.Intent.State != staging.Rejected || sub.Intent.FailureReason != "FROZEN" || sub.Intent.PolicyVersion != a.reg().Engine.Version() {
		t.Errorf("submitted as %s %s", sub.Intent.State, sub.Intent.FailureReason)
	}
	if asked != 1 {
		t.Errorf("fresh facts were fetched %d times", asked)
	}
	if p := b.reg().Policy(); p.Seq != 1 || p.ReleaseID == "" || !p.FileIgnored || string(b.reg().PolicyYAML) != smallDenied {
		t.Errorf("policy = %+v", p)
	}

	a.activate(t, smallQuarantined)
	b.work(t)
	b.wantState(t, "act_db1", staging.Quarantined, "ODD")
	if exec.calls != 0 {
		t.Error("an action was sent under a policy that had been replaced")
	}
}

func TestFactsThatAreTooOldAreFetchedAgain(t *testing.T) {
	a := newQueuedRig(t, &countingExec{}, nil)
	asked, now := 0, time.Now()
	b := newRig(t, &countingExec{}, factFunc(func(_ context.Context, q facts.Query) (facts.Snapshot, error) {
		asked++
		return facts.Snapshot{TenantID: q.TenantID, Target: q.Target, Facts: map[string]any{"risky": false}, SourceVersion: "v1", ObservedAt: now}, nil
	}), func(c *Config) { queuedMode(c); c.FactMaxAge, c.Now = time.Minute, func() time.Time { return now } })
	b.store, b.svc.store = a.store, a.store
	b.submit(t, "db1", "5")
	a.activate(t, smallAsks)
	asked = 0
	a.store.hook = func(method string, _ int, committed bool) error {
		if method == "StageIntent" && !committed {
			a.store.hook = nil
			now = now.Add(2 * time.Minute) // a slow database
		}
		return nil
	}
	if sub := b.submit(t, "db2", "5"); sub.Intent.State != staging.PendingApproval || asked != 2 {
		t.Errorf("%s, asked %d times", sub.Intent.State, asked)
	}
}

func TestEndlessActivationsEndInARetryableError(t *testing.T) {
	r := newQueuedRig(t, &countingExec{}, nil)
	r.submit(t, "db0", "5")
	moved := &ports.PolicyMovedError{ToolName: "run_change", Seq: 9}
	r.store.hook = func(method string, _ int, committed bool) error {
		if !committed && (method == "StageIntent" || method == "BeginExecution") {
			return moved
		}
		return nil
	}
	before := r.store.count("StageIntent")
	_, err := r.svc.Submit(t.Context(), rigRequest("db1", "5"))
	if kind, _ := ClassifySubmitError(err); kind != ErrorInternal || !errors.Is(err, ports.ErrPolicyMoved) || r.store.count("StageIntent")-before != maxPolicyTries {
		t.Errorf("err = %v after %d tries", err, r.store.count("StageIntent")-before)
	}
	if _, err := r.store.Store.GetIntent(t.Context(), "acme", "act_db1"); !errors.Is(err, ports.ErrNotFound) {
		t.Errorf("something was stored: %v", err)
	}
	// A claimed action goes back, since nothing has failed.
	r.work(t)
	it := r.intent(t, "act_db0")
	if it.State != staging.Approved || it.ClaimCount != 0 || it.NextRunAt == nil || !it.NextRunAt.After(r.svc.clock()) {
		t.Errorf("%s, %d claims, next at %v", it.State, it.ClaimCount, it.NextRunAt)
	}
}

// What becomes of a waiting action follows from the new policy alone.
func TestWaitingActionsAreEvaluatedAgain(t *testing.T) {
	for _, tc := range []struct {
		name, amount, next string
		approve            bool // before the change
		state              staging.State
		reason             string
		routes             []string
	}{
		{"permitted, still allowed", "5", allAllowed, false, staging.Succeeded, "", nil},
		{"permitted, now denied", "5", smallDenied, false, staging.Rejected, "FROZEN", nil},
		{"permitted, now needs approval", "5", smallAsks, false, staging.PendingApproval, "", []string{"risk"}},
		{"permitted, now quarantined", "5", smallQuarantined, false, staging.Quarantined, "ODD", nil},
		{"approved, the approval does not count", "500", largeAsksRisk, true, staging.PendingApproval, "", []string{"risk"}},
		{"approved, needs none any more", "500", allAllowed, true, staging.Succeeded, "", nil},
		{"waiting, now allowed", "500", allAllowed, false, staging.Succeeded, "", nil},
		{"waiting, another route", "500", largeAsksRisk, false, staging.PendingApproval, "", []string{"risk"}},
		{"waiting, now denied", "500", strings.Replace(allAllowed, "decision: allow\n    reason_code: LARGE", "decision: deny\n    reason_code: TOO_LARGE", 1), false, staging.Rejected, "TOO_LARGE", nil},
		{"waiting, now quarantined", "500", strings.Replace(allAllowed, "decision: allow\n    reason_code: LARGE", "decision: quarantine\n    reason_code: ODD", 1), false, staging.Quarantined, "ODD", nil},
	} {
		for _, how := range []string{"release", "files"} {
			t.Run(tc.name+" by "+how, func(t *testing.T) {
				exec := &countingExec{}
				r := newQueuedRig(t, exec, nil)
				first := r.submit(t, "db1", tc.amount).Intent
				if tc.approve {
					if err := r.approve(t, "act_db1", "ops", "bob"); err != nil {
						t.Fatal(err)
					}
				}
				if how == "release" {
					r.activate(t, tc.next)
				} else {
					r.usePolicy(t, tc.next, exec, nil)
				}
				r.sweep(t)
				r.work(t)
				r.wantState(t, "act_db1", tc.state, tc.reason)
				it := r.intent(t, "act_db1")
				if it.PolicyVersion != r.reg().Engine.Version() || !slices.Equal(it.RequiredRoutes, tc.routes) && tc.state == staging.PendingApproval {
					t.Errorf("version %s, routes %v", it.PolicyVersion, it.RequiredRoutes)
				}
				if tc.state == staging.PendingApproval && it.ApprovalRound != 2 {
					t.Errorf("round %d", it.ApprovalRound)
				}
				if first.State == staging.PendingApproval && !tc.approve && tc.state == staging.PendingApproval && !it.ExpiresAt.Equal(first.ExpiresAt) {
					t.Error("the deadline has moved")
				}
				ev := r.events("policy.reevaluated")
				if len(ev) != 1 || ev[0].Details["from_version"] != first.PolicyVersion || ev[0].Details["to_version"] != it.PolicyVersion || ev[0].State == "" {
					t.Errorf("events = %+v", ev)
				}
				// Nothing is evaluated a second time.
				version := it.Version
				r.sweep(t)
				r.work(t)
				if it := r.intent(t, "act_db1"); it.Version != version {
					t.Errorf("changed again to %s", it.State)
				}
			})
		}
	}
}

// A reviewer has seen the rules of the old policy, so nothing of the new one is waived.
func TestAReleaseUnderAnotherPolicyWaivesNothing(t *testing.T) {
	exec := &countingExec{}
	r := newQueuedRig(t, exec, rigFacts(func() bool { return true }))
	r.submit(t, "db1", "5")
	release := func() error {
		_, err := r.svc.ReleaseQuarantine(t.Context(), QuarantineReview{TenantID: "acme", ActionID: "act_db1", Mode: "recheck", ReviewedBy: "bob", Reason: "checked"})
		return err
	}
	r.activate(t, strings.Replace(rigPolicy, "RISKY", "VERY_RISKY", 1))
	r.sweep(t)
	r.wantState(t, "act_db1", staging.Quarantined, "RISKY") // it stays
	if err := release(); err != nil {
		t.Fatal(err)
	}
	r.work(t)
	r.wantState(t, "act_db1", staging.Quarantined, "VERY_RISKY")
	if err := release(); err != nil {
		t.Fatal(err)
	}
	r.work(t)
	r.wantState(t, "act_db1", staging.Succeeded, "")
	if exec.calls != 1 {
		t.Errorf("%d executions", exec.calls)
	}
}

func TestAnApprovalOfAnOutdatedVersionIsRefused(t *testing.T) {
	now := time.Now()
	r := newQueuedRig(t, &countingExec{}, nil)
	r.svc.now = func() time.Time { return now }
	r.submit(t, "db1", "500")
	r.submit(t, "db2", "500")
	r.activate(t, largeAsksRisk)
	r.store.hook = nil
	if err := r.approve(t, "act_db2", "ops", "bob"); !errors.Is(err, ErrPolicyChanged) {
		t.Fatalf("err = %v", err)
	}
	it := r.intent(t, "act_db2")
	if grants, err := r.store.ListGrants(t.Context(), "acme", "act_db2"); err != nil || len(grants) != 0 || it.State != staging.PendingApproval || it.Version != 0 {
		t.Errorf("%s v%d with the grants %v, %v", it.State, it.Version, grants, err)
	}
	if it.NextRunAt == nil || it.NextRunAt.After(r.svc.clock()) {
		t.Errorf("next at %v", it.NextRunAt)
	}
	r.sweep(t)
	if err := r.approve(t, "act_db2", "risk", "bob"); err != nil {
		t.Error(err)
	}
}

// If the facts cannot be fetched the action stays as it is until the next try.
func TestAFailedNewEvaluationIsTriedAgain(t *testing.T) {
	logBuffer(t)
	now, down := time.Now(), false
	r := newQueuedRig(t, &countingExec{}, factFunc(func(_ context.Context, q facts.Query) (facts.Snapshot, error) {
		if down {
			return facts.Snapshot{}, errors.New("down")
		}
		return facts.Snapshot{TenantID: q.TenantID, Target: q.Target, Facts: map[string]any{"risky": false}, SourceVersion: "v1", ObservedAt: now}, nil
	}))
	r.svc.now = func() time.Time { return now }
	r.submit(t, "db1", "500")
	r.activate(t, largeAsksRisk)
	down = true
	r.sweep(t)
	if it := r.intent(t, "act_db1"); it.State != staging.PendingApproval || it.Version != 0 || it.NextRunAt == nil {
		t.Fatalf("%s v%d", it.State, it.Version)
	}
	down = false
	r.sweep(t)
	if it := r.intent(t, "act_db1"); it.Version != 0 {
		t.Error("tried again at once")
	}
	now = now.Add(time.Minute)
	r.sweep(t)
	if it := r.intent(t, "act_db1"); it.ApprovalRound != 2 {
		t.Errorf("round %d", it.ApprovalRound)
	}
}

func TestOtherLimitsInvalidateAPermit(t *testing.T) {
	exec := &countingExec{}
	r := newLimitedRig(t, exec)
	r.submit(t, "db1", "5")
	r.submit(t, "db2", "60")
	hourly := dayAmount
	hourly.Window = staging.WindowHour
	r.useBundle(t, limitedPolicy, policy.Options{Limits: []staging.Limit{hourly}}, exec, nil)
	r.sweep(t)
	r.work(t)
	r.wantState(t, "act_db1", staging.Rejected, "PERMIT_INVALIDATED")
	r.wantState(t, "act_db2", staging.Rejected, "PERMIT_INVALIDATED")
	if exec.calls != 0 {
		t.Errorf("%d executions", exec.calls)
	}
}

// ---------------------------------------------------------------------------
// Two processes with different files

// The process that announced last decides about the waiting actions of the other one,
// which leaves them alone. So nothing is rewritten back and forth, and people are asked
// at most once per change of the policy.
func TestOnlyTheCurrentVersionEvaluatesAgain(t *testing.T) {
	logBuffer(t)
	exec, now := &countingExec{}, time.Now()
	old := newQueuedRig(t, exec, nil)
	clock := func() time.Time { return now }
	old.svc.now = clock
	for _, target := range []string{"db1", "db2", "db3"} {
		old.submit(t, target, "500")
	}
	old.submit(t, "db4", "5")
	current := old.another(t, largeAsksRisk, exec)
	current.svc.now = clock

	// tick is what both processes do all the time.
	tick := func(processes ...*rig) {
		t.Helper()
		for range 6 {
			now = now.Add(11 * time.Second)
			for _, p := range processes {
				if err := p.svc.refreshPolicies(t.Context()); err != nil {
					t.Fatal(err)
				}
				p.sweep(t)
				p.work(t)
			}
		}
	}
	rounds := func(want uint32) {
		t.Helper()
		for _, id := range []string{"act_db1", "act_db2", "act_db3"} {
			if it := old.intent(t, id); it.ApprovalRound != want || it.State != staging.PendingApproval {
				t.Errorf("%s is %s in round %d, want %d", id, it.State, it.ApprovalRound, want)
			}
		}
	}
	tick(old, current)
	rounds(2)
	// The old process still takes submissions, and theirs is a version of its own.
	if sub := old.submit(t, "db5", "500"); sub.Intent.PolicyVersion != old.reg().Engine.Version() {
		t.Errorf("version %s", sub.Intent.PolicyVersion)
	}
	if err := old.approve(t, "act_db1", "risk", "bob"); !errors.Is(err, ErrPolicyChanged) {
		t.Errorf("approved by the old process: %v", err)
	}
	if it := current.intent(t, "act_db1"); it.State != staging.PendingApproval {
		t.Errorf("%s", it.State)
	}
	tick(old, current)
	rounds(2)
	if it := old.intent(t, "act_db5"); it.ApprovalRound != 2 {
		t.Errorf("round %d", it.ApprovalRound)
	}

	// The old process restarts. That is a change of the policy, too, but only one.
	again := old.another(t, rigPolicy, exec)
	again.svc.now = clock
	tick(again, current)
	rounds(3)
	tick(current, again)
	rounds(3)
	if err := current.approve(t, "act_db1", "ops", "bob"); !errors.Is(err, ErrPolicyChanged) {
		t.Errorf("approved by a process that is not current: %v", err)
	}
	if err := again.approve(t, "act_db1", "ops", "bob"); err != nil {
		t.Error(err)
	}
	// A permit of the current process is given back by the other one, and nothing counts
	// as a failed claim.
	now = now.Add(time.Second)
	current.work(t)
	if it := current.intent(t, "act_db1"); it.State != staging.Approved || it.ClaimCount != 0 {
		t.Errorf("%s after %d claims", it.State, it.ClaimCount)
	}
	again.work(t) // too early
	now = now.Add(returnDelay)
	again.work(t)
	current.wantState(t, "act_db1", staging.Succeeded, "")
}

func TestAProcessThatIsNotCurrentReleasesNothing(t *testing.T) {
	old := newQueuedRig(t, &countingExec{}, rigFacts(func() bool { return true }))
	current := old.another(t, largeAsksRisk, &countingExec{})
	if sub, err := current.svc.Submit(t.Context(), rigRequest("db0", "5")); err != nil || sub.Intent.State != staging.Approved {
		t.Fatal(sub.Intent.State, err)
	}
	old.submit(t, "db1", "5")     // announces itself as the current one
	current.reload(t)             // like a restart
	current.submit(t, "db2", "5") // so this version is current again
	it := old.intent(t, "act_db1")
	if it.State != staging.Quarantined {
		t.Fatal(it.State)
	}
	review := QuarantineReview{TenantID: "acme", ActionID: "act_db1", Mode: "recheck", ReviewedBy: "bob", Reason: "checked"}
	third := old.another(t, smallAsks, &countingExec{})
	if err := third.svc.LoadPolicies(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := current.svc.ReleaseQuarantine(t.Context(), review); !errors.Is(err, ErrPolicyChanged) {
		t.Errorf("err = %v", err)
	}
	if _, err := third.svc.ReleaseQuarantine(t.Context(), review); err != nil {
		t.Errorf("the current process: %v", err)
	}
}

// reload registers the tool again, as a restart with the same files does.
func (r *rig) reload(t *testing.T) {
	t.Helper()
	_, files, _, _ := r.svc.tools.view("run_change")
	r.svc.tools.put("run_change", files)
	if err := r.svc.LoadPolicies(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------------------
// Releases, files and deployments

func TestAReleaseThatDoesNotCompileMakesOnlyItsToolUnavailable(t *testing.T) {
	logBuffer(t)
	exec := &countingExec{}
	r := newQueuedRig(t, exec, nil)
	r.submit(t, "db1", "5")
	r.submit(t, "db2", "500")
	rel := r.activate(t, strings.Replace(rigPolicy, `facts["risky"] == true`, `facts["risky"] == true && action.arguments["amount"] > 0`, 1))

	// Another deployment has limits that no rule of the release reads.
	other := newLimitedRig(t, exec)
	other.store, other.svc.store = r.store, r.store
	err := other.svc.LoadPolicies(t.Context())
	if !errors.Is(err, ErrPolicyUnavailable) || !strings.Contains(err.Error(), "policy use-file run_change") || !strings.Contains(err.Error(), rel.ID) {
		t.Fatalf("err = %v", err)
	}
	if why := other.svc.UnavailableTools(); len(why) != 1 || !strings.Contains(why["run_change"], rel.ID) {
		t.Errorf("unavailable = %v", why)
	}
	_, err = other.svc.Submit(t.Context(), rigRequest("db3", "5"))
	if kind, code := ClassifySubmitError(err); kind != ErrorInternal || code != "policy_unavailable" {
		t.Errorf("submit: %v %s, %v", kind, code, err)
	}
	if err := other.approve(t, "act_db2", "ops", "bob"); !errors.Is(err, ErrPolicyUnavailable) {
		t.Errorf("approve: %v", err)
	}
	other.work(t)
	if it := r.intent(t, "act_db1"); it.State != staging.Approved || exec.calls != 0 {
		t.Errorf("%s after %d executions", it.State, exec.calls)
	}
	if _, err := other.svc.Reject(t.Context(), "acme", "act_db2", "bob", "no"); err != nil {
		t.Errorf("a rejection needs no policy: %v", err)
	}

	// The way out.
	if _, err := UsePolicyFile(t.Context(), r.store, "run_change", "operator", " ", time.Now()); !errors.Is(err, release.ErrReasonRequired) {
		t.Errorf("without a reason: %v", err)
	}
	if _, err := UsePolicyFile(t.Context(), r.store, "run_change", "operator", "the release does not fit", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := other.svc.LoadPolicies(t.Context()); err != nil || len(other.svc.UnavailableTools()) != 0 {
		t.Errorf("after use-file: %v", err)
	}
	other.submit(t, "db4", "5")
	if got := r.policyHistory(t); got[len(got)-1] != "policy.files_restored" {
		t.Errorf("history = %v", got)
	}
}

func TestAChangedBaseIsAuditedOnce(t *testing.T) {
	logBuffer(t)
	r := newQueuedRig(t, &countingExec{}, nil)
	r.activate(t, smallAsks)
	for range 2 {
		other := newQueuedRig(t, &countingExec{}, nil)
		other.store, other.svc.store = r.store, r.store
		def := other.reg().Engine.Definition()
		def.ApprovalTTL = time.Hour
		other.useDefinition(t, def, rigPolicy, &countingExec{}, nil)
		if err := other.svc.LoadPolicies(t.Context()); err != nil {
			t.Fatal(err)
		}
		if sub := other.submit(t, "db1", "5"); sub.Intent.RequiredRoutes[0] != "risk" {
			t.Error("the release is not used")
		}
	}
	if got := r.policyHistory(t); !slices.Equal(got, []string{"policy.release_created", "policy.validated", "policy.approved", "policy.activated", "policy.base_changed"}) {
		t.Errorf("history = %v", got)
	}
}

func TestReleasesNeedTwoAdmins(t *testing.T) {
	r := newQueuedRig(t, &countingExec{}, nil)
	r.submit(t, "db1", "5")
	var bad *PolicyTextError
	if _, err := r.svc.CreateRelease(t.Context(), "run_change", "tool: {}", ann); !errors.As(err, &bad) {
		t.Errorf("a text that does not compile: %v", err)
	}
	if _, err := r.svc.CreateRelease(t.Context(), "other", rigPolicy, ann); !errors.Is(err, ErrUnknownTool) {
		t.Errorf("an unknown tool: %v", err)
	}
	rel, err := r.svc.CreateRelease(t.Context(), "run_change", largeAsksRisk, ann)
	if err != nil {
		t.Fatal(err)
	}
	step := ReleaseStep{Tool: "run_change", ReleaseID: rel.ID, By: ann}
	if rel, err = r.svc.ValidateRelease(t.Context(), step); err != nil {
		t.Fatal(err)
	}
	if report, err := release.ParseReport(rel.Report); err != nil || report.Replayed != 1 || report.Unchanged["allow"] != 1 || len(report.Rules) == 0 {
		t.Errorf("report = %+v, %v", report, err)
	}
	if _, err := r.svc.ShadowRelease(t.Context(), step); !errors.Is(err, ports.ErrConflict) {
		t.Errorf("an old revision: %v", err)
	}
	step.Revision = rel.Revision
	if rel, err = r.svc.ShadowRelease(t.Context(), step); err != nil {
		t.Fatal(err)
	}
	if r.reg().shadow == nil || r.reg().shadow.id != rel.ID {
		t.Error("the shadow is not evaluated")
	}
	step.Revision = rel.Revision
	if _, err := r.svc.ApproveRelease(t.Context(), step); !errors.Is(err, release.ErrSameAuthor) {
		t.Errorf("approved by the author: %v", err)
	}
	step.By, step.Acknowledged = ben, rel.ReportHash // another route is a finding
	if rel, err = r.svc.ApproveRelease(t.Context(), step); err != nil {
		t.Fatal(err)
	}
	if r.reg().shadow != nil {
		t.Error("the shadow goes on")
	}
	first := Activation{Tool: "run_change", ReleaseID: rel.ID, Replaces: 7, By: ben}
	if _, err := r.svc.ActivateRelease(t.Context(), first); !errors.Is(err, ports.ErrPolicyMoved) {
		t.Errorf("a wrong seq: %v", err)
	}
	first.Replaces = 0
	if _, err := r.svc.RollbackRelease(t.Context(), first); !errors.Is(err, release.ErrTransition) {
		t.Errorf("a rollback to something that never was active: %v", err)
	}
	if _, err := r.svc.ActivateRelease(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	r.activate(t, smallDenied)
	back := Activation{Tool: "run_change", ReleaseID: rel.ID, Replaces: 2, By: ann}
	if _, err := r.svc.RollbackRelease(t.Context(), back); !errors.Is(err, release.ErrReasonRequired) {
		t.Errorf("a rollback without a reason: %v", err)
	}
	back.Reason = "refunds are blocked"
	if _, err := r.svc.RollbackRelease(t.Context(), back); err != nil {
		t.Fatal(err)
	}
	if string(r.reg().PolicyYAML) != largeAsksRisk {
		t.Error("the rolled back policy is not in use")
	}
	want := []string{"policy.release_created", "policy.validated", "policy.shadow_started", "policy.approved", "policy.activated",
		"policy.release_created", "policy.validated", "policy.approved", "policy.activated", "policy.rolled_back"}
	if got := r.policyHistory(t); !slices.Equal(got, want) {
		t.Errorf("history = %v", got)
	}
}

// ---------------------------------------------------------------------------
// Polling and shadow

func TestPoliciesArePolledAndShadowsCounted(t *testing.T) {
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		exec := &countingExec{}
		a := newQueuedRig(t, exec, nil)
		b := a.another(t, rigPolicy, exec)
		if err := b.svc.LoadPolicies(t.Context()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); b.svc.RunPolicies(ctx) }()
		rel, err := a.svc.CreateRelease(t.Context(), "run_change", smallDenied, ann)
		if err != nil {
			t.Fatal(err)
		}
		step := ReleaseStep{Tool: "run_change", ReleaseID: rel.ID, By: ann}
		if rel, err = a.svc.ValidateRelease(t.Context(), step); err != nil {
			t.Fatal(err)
		}
		step.Revision = rel.Revision
		if _, err = a.svc.ShadowRelease(t.Context(), step); err != nil {
			t.Fatal(err)
		}
		time.Sleep(PolicyPoll + time.Second)
		synctest.Wait()

		if sub := b.submit(t, "db1", "5"); sub.Intent.State != staging.Approved {
			t.Errorf("the shadow has changed an answer: %s", sub.Intent.State)
		}
		b.work(t)
		b.submit(t, "db2", "500")
		if err := b.approve(t, "act_db2", "ops", "bob"); err != nil {
			t.Fatal(err)
		}
		b.work(t) // the approval counts for the shadow, too
		time.Sleep(PolicyPoll + time.Second)
		synctest.Wait()
		counts, err := a.store.ShadowCounts(t.Context(), "run_change", rel.ID)
		got := map[string]uint64{}
		for _, c := range counts {
			got[c.Active+" to "+c.Shadow] += c.Evaluations
		}
		if err != nil || got["allow to deny"] != 2 || got["approve to approve"] != 1 || got["allow to allow"] != 1 || len(got) != 3 {
			t.Errorf("counts = %v, %v", got, err)
		}

		a.activate(t, largeAsksRisk)
		time.Sleep(PolicyPoll + time.Second)
		synctest.Wait()
		if b.reg().seq != 1 || string(b.reg().PolicyYAML) != largeAsksRisk {
			t.Errorf("the activation did not arrive: %+v", b.reg().Policy())
		}
		cancel()
		<-done
	})
}
