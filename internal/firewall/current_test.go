package firewall

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Which version is current (ADR 0001 section 11). Every process of these tests has a poll
// every PolicyPoll, all with one clock.

type fleet struct {
	t   *testing.T
	now time.Time
}

func newFleet(t *testing.T) *fleet {
	logBuffer(t)
	return &fleet{t: t, now: time.Now()}
}

func (f *fleet) add(r *rig) *rig {
	r.svc.now = func() time.Time { return f.now }
	return r
}

// run lets time pass for the processes that are alive.
func (f *fleet) run(d time.Duration, alive ...*rig) {
	f.t.Helper()
	for end := f.now.Add(d); f.now.Before(end); {
		f.now = f.now.Add(PolicyPoll)
		for _, r := range alive {
			if err := r.svc.refreshPolicies(f.t.Context()); err != nil {
				f.t.Fatal(err)
			}
		}
	}
}

func (f *fleet) current(r *rig) (version string, since time.Time) {
	f.t.Helper()
	heads, err := r.store.PolicyHeads(f.t.Context(), []string{"run_change"})
	if err != nil {
		f.t.Fatal(err)
	}
	return heads[0].Current, heads[0].CurrentSince
}

func (f *fleet) want(what string, r *rig) {
	f.t.Helper()
	if got, _ := f.current(r); got != r.reg().Engine.Version() {
		f.t.Errorf("%s: the current version is %q", what, got)
	}
}

func (r *rig) load(t *testing.T) {
	t.Helper()
	if err := r.svc.LoadPolicies(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// longer gives a process another definition, so that a release has another version there.
func (r *rig) longer(t *testing.T) *rig {
	def := r.reg().Engine.Definition()
	def.ApprovalTTL = 3 * time.Hour
	r.useDefinition(t, def, rigPolicy, &countingExec{}, nil)
	return r
}

// The last pod of the old deployment may be the one that loads an activation last. When it
// is gone, a new one has to look after the waiting actions.
func TestTheOldPodLoadsAnActivationLast(t *testing.T) {
	f := newFleet(t)
	old := f.add(newQueuedRig(t, &countingExec{}, nil))
	old.load(t)
	old.submit(t, "db1", "500")
	fresh := f.add(old.another(t, rigPolicy, &countingExec{}).longer(t))
	fresh.load(t)
	fresh.activate(t, largeAsksRisk)
	f.run(PolicyPoll, fresh, old)
	f.want("after the activation", old)

	f.run(deadAfter-PolicyPoll, fresh) // old has renewed nothing yet, and will not
	f.want("too early", old)
	f.run(2*PolicyPoll, fresh)
	f.want("after the end of the old pod", fresh)
	fresh.sweep(t)
	if it := fresh.intent(t, "act_db1"); it.PolicyVersion != fresh.reg().Engine.Version() || it.ApprovalRound != 2 {
		t.Errorf("round %d under %s", it.ApprovalRound, it.PolicyVersion)
	}
}

func TestADeploymentThatWasGivenUp(t *testing.T) {
	log := logBuffer(t)
	f := &fleet{t: t, now: time.Now()}
	old := f.add(newQueuedRig(t, &countingExec{}, nil))
	old.load(t)
	f.run(time.Minute, old)
	next := f.add(old.another(t, largeAsksRisk, &countingExec{}))
	next.load(t)
	f.run(10*time.Minute, old, next)
	f.want("both are alive", next)
	since := f.now
	f.run(deadAfter+renewAfter+2*PolicyPoll, old)
	f.want("the new one is gone", old)
	if _, at := f.current(old); at.Before(since.Add(deadAfter - renewAfter - 2*PolicyPoll)) {
		t.Errorf("taken over after %s", at.Sub(since))
	}
	text := log.String()
	if !strings.Contains(text, "takes_over_after=2m0s") || !strings.Contains(text, "evaluates waiting actions from now on") || strings.Contains(text, "restart") {
		t.Errorf("log: %s", text)
	}
}

// A process that stood still is not current any more, and accepts that.
func TestASuspendedProcessComesBack(t *testing.T) {
	f := newFleet(t)
	a := f.add(newQueuedRig(t, &countingExec{}, nil))
	b := f.add(a.another(t, largeAsksRisk, &countingExec{}))
	b.load(t)
	a.load(t)
	f.run(time.Minute, a, b)
	f.want("before", a)
	f.run(3*time.Minute, b)
	f.want("while a is suspended", b)
	_, since := f.current(b)
	f.run(time.Hour, a, b)
	f.want("an hour later", b)
	if _, at := f.current(b); !at.Equal(since) {
		t.Error("the versions alternate")
	}

	// The one that watches was suspended: it has not seen that nobody gave a sign.
	f.run(PolicyPoll, a, b)
	f.now = f.now.Add(3 * time.Minute) // both, for example with their database
	f.run(PolicyPoll, a)
	f.want("a wakes up first", b)
	f.run(10*time.Minute, a, b)
	f.want("b is alive", b)
	if _, at := f.current(b); !at.Equal(since) {
		t.Error("the version has changed")
	}
}

func TestTwoVersionsThatAreAlive(t *testing.T) {
	f := newFleet(t)
	a := f.add(newQueuedRig(t, &countingExec{}, nil))
	b := f.add(a.another(t, largeAsksRisk, &countingExec{}))
	twin := f.add(a.another(t, largeAsksRisk, &countingExec{}))
	for _, r := range []*rig{a, b, twin} {
		r.load(t)
	}
	version, since := f.current(b)
	before := a.store.count("SetCurrentVersion")
	f.run(time.Hour, a, b, twin)
	if got, at := f.current(b); got != version || !at.Equal(since) {
		t.Errorf("%s since %s", got, at.Sub(since))
	}
	if n := a.store.count("SetCurrentVersion") - before; n != 0 {
		t.Errorf("%d tries to take over from a living version", n)
	}
	// Both processes of the version share its sign, so there is one write in 30s.
	if n := a.store.count("RenewCurrentVersion"); n < 100 || n > 2*120 {
		t.Errorf("%d signs of life in an hour", n)
	}
	// One of them is enough.
	f.run(10*time.Minute, a, twin)
	f.want("one of two", twin)
}

// Two processes with different versions see the end of a third one at the same time.
func TestOnlyOneProcessTakesOver(t *testing.T) {
	f := newFleet(t)
	a := f.add(newQueuedRig(t, &countingExec{}, nil))
	b := f.add(a.another(t, largeAsksRisk, &countingExec{}))
	gone := f.add(a.another(t, allAllowed, &countingExec{}))
	for _, r := range []*rig{a, b, gone} {
		r.load(t)
	}
	f.run(PolicyPoll, a, b, gone)
	_, before := f.current(a)
	f.run(3*time.Minute, a, b)
	f.want("the first one", a)
	_, since := f.current(a)
	f.run(time.Hour, b, a)
	f.want("an hour later", a)
	if _, at := f.current(a); !at.Equal(since) || !since.After(before) {
		t.Error("the second one has taken over, too")
	}
}

func TestAProcessWithoutAUsableReleaseNeverTakesOver(t *testing.T) {
	f := newFleet(t)
	r := f.add(newQueuedRig(t, &countingExec{}, nil))
	r.load(t)
	r.activate(t, strings.Replace(rigPolicy, `facts["risky"] == true`, `facts["risky"] == true && action.arguments["amount"] > 0`, 1))
	version, since := f.current(r)
	other := f.add(newLimitedRig(t, &countingExec{}))
	other.store, other.svc.store = r.store, r.store
	if err := other.svc.refreshPolicies(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(other.svc.UnavailableTools()) != 1 {
		t.Fatal("the release fits")
	}
	f.run(time.Hour, other)
	if got, at := f.current(r); got != version || !at.Equal(since) {
		t.Errorf("the current version is %s", got)
	}
}

// Whoever keeps the policy locked does not keep a process from deciding.
func TestAnAnnouncementThatHasToWait(t *testing.T) {
	f := newFleet(t)
	r := f.add(newQueuedRig(t, &countingExec{}, nil))
	r.load(t)
	busy := true
	r.store.hook = func(method string, _ int, committed bool) error {
		if busy && !committed && method == "SetCurrentVersion" {
			return ports.ErrPolicyBusy
		}
		return nil
	}
	next := f.add(r.another(t, smallDenied, &countingExec{}))
	next.load(t)
	if sub := next.submit(t, "db1", "5"); sub.Intent.FailureReason != "FROZEN" {
		t.Errorf("%s %s", sub.Intent.State, sub.Intent.FailureReason)
	}
	f.run(time.Minute, r, next)
	f.want("still locked", r)
	if n := r.store.count("SetCurrentVersion"); n > 5 {
		t.Errorf("%d tries in a minute", n)
	}
	busy = false
	f.run(renewAfter+PolicyPoll, r, next)
	f.want("announced later", next) // although the other version is alive

	busy = true
	next.reload(t)
	f.run(time.Hour, r, next)
	f.want("the same version again", next)
}

// tool registers another tool in the process.
func (r *rig) tool(t *testing.T, name, policyYAML string, fp facts.Provider) {
	t.Helper()
	def, err := envelope.LoadActionDefinition([]byte(strings.Replace(rigDefinition, "name: run_change", "name: "+name, 1)), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	r.useDefinition(t, def, strings.Replace(policyYAML, "name: run_change", "name: "+name, 1), &countingExec{}, func(reg *ActionRegistration) {
		if fp != nil {
			reg.Facts = fp
		}
	})
}

// serve does not start if a release does not compile. Such a process must not have become
// the current one for its other tools.
func TestAFailedStartAnnouncesNothing(t *testing.T) {
	f := newFleet(t)
	r := f.add(newQueuedRig(t, &countingExec{}, nil))
	r.tool(t, "another", rigPolicy, nil)
	r.load(t)
	r.activate(t, strings.Replace(rigPolicy, `facts["risky"] == true`, `facts["risky"] == true && action.arguments["amount"] > 0`, 1))
	versions := func() string {
		heads, err := r.store.PolicyHeads(t.Context(), []string{"another", "run_change"})
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(heads[0].Current, heads[0].Beat, heads[1].Current, heads[1].Beat)
	}
	before := versions()
	for _, order := range []string{"first", "last"} {
		other := f.add(newLimitedRig(t, &countingExec{}))
		if order == "last" {
			broken := other.reg()
			other.svc.tools.remove("run_change")
			other.tool(t, "another", largeAsksRisk, broken.Facts)
			other.svc.tools.put("run_change", broken)
		} else {
			other.tool(t, "another", largeAsksRisk, nil)
		}
		other.store, other.svc.store = r.store, r.store
		if err := other.svc.LoadPolicies(t.Context()); !errors.Is(err, ErrPolicyUnavailable) {
			t.Fatalf("the broken tool %s: %v", order, err)
		}
		if got := versions(); got != before {
			t.Errorf("the broken tool %s: %s, want %s", order, got, before)
		}
	}
}

// ---------------------------------------------------------------------------
// The round of new evaluations

// One tool whose fact provider hangs costs the others one round, not all of them.
func TestEveryToolGetsItsTurn(t *testing.T) {
	f := newFleet(t)
	names := []string{"run_change", "second", "third"}
	hanging, asked := "", map[string]int{}
	provider := func(name string) facts.Provider {
		return factFunc(func(_ context.Context, q facts.Query) (facts.Snapshot, error) {
			asked[name]++
			if name == hanging {
				f.now = f.now.Add(reevaluateBudget)
				return facts.Snapshot{}, errors.New("timeout")
			}
			return facts.Snapshot{TenantID: q.TenantID, Target: q.Target, Facts: map[string]any{"risky": false}, SourceVersion: "v1", ObservedAt: f.now}, nil
		})
	}
	r := f.add(newQueuedRig(t, &countingExec{}, provider("run_change")))
	for _, name := range names[1:] {
		r.tool(t, name, rigPolicy, provider(name))
	}
	for _, name := range names {
		req := rigRequest(name, "500")
		req.Action.Tool.Name = name
		if _, err := r.svc.Submit(t.Context(), req); err != nil {
			t.Fatal(err)
		}
	}
	r.usePolicy(t, largeAsksRisk, &countingExec{}, nil)
	for _, name := range names[1:] {
		r.tool(t, name, largeAsksRisk, provider(name))
	}
	r.load(t)
	hanging, asked = "run_change", map[string]int{}
	r.svc.Reevaluate(t.Context())
	if asked["run_change"] != 1 || len(asked) != 1 {
		t.Errorf("first round: %v", asked)
	}
	f.now = f.now.Add(2 * time.Minute) // it is due again, but not its turn
	r.svc.Reevaluate(t.Context())
	for _, name := range names[1:] {
		if it := r.intent(t, "act_"+name); it.ApprovalRound != 2 {
			t.Errorf("%s is in round %d after the second round", name, it.ApprovalRound)
		}
	}
	// Nobody looks after the waiting actions once the process stops.
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	hanging, asked = "", map[string]int{}
	f.now = f.now.Add(time.Minute)
	r.svc.Reevaluate(stopped)
	if len(asked) != 0 {
		t.Errorf("asked after the end: %v", asked)
	}
	r.svc.Reevaluate(t.Context())
	if it := r.intent(t, "act_run_change"); it.ApprovalRound != 2 {
		t.Errorf("round %d", it.ApprovalRound)
	}
}

func TestAPanicInANewEvaluation(t *testing.T) {
	f := newFleet(t)
	r := f.add(newQueuedRig(t, &countingExec{}, nil))
	r.submit(t, "db1", "500")
	r.activate(t, largeAsksRisk)
	r.store.hook = func(method string, _ int, _ bool) error {
		if method == "ReevaluateIntent" {
			panic("bug")
		}
		return nil
	}
	r.sweep(t)
	r.store.hook = nil
	f.now = f.now.Add(time.Minute)
	r.sweep(t)
	if it := r.intent(t, "act_db1"); it.ApprovalRound != 2 {
		t.Errorf("round %d", it.ApprovalRound)
	}
}

// Somebody approves in a process that has not polled since the activation. The decision
// is about what was shown, so it must not be refused (mutant M18).
func TestAnApprovalInAProcessThatHasNotPolled(t *testing.T) {
	f := newFleet(t)
	a := f.add(newQueuedRig(t, &countingExec{}, nil))
	b := f.add(a.another(t, rigPolicy, &countingExec{}))
	a.load(t)
	b.load(t)
	a.submit(t, "db1", "500")
	a.activate(t, largeAsksRisk)
	a.sweep(t)
	if b.reg().seq != 0 {
		t.Fatal("b has loaded the release")
	}
	if err := b.approve(t, "act_db1", "risk", "bob"); err != nil {
		t.Fatal(err)
	}
	if it := a.intent(t, "act_db1"); it.State != staging.Approved || b.reg().seq != 1 {
		t.Errorf("%s, b is at %d", it.State, b.reg().seq)
	}
}

// Whoever writes a policy learns at once that a channel does not exist (mutant M27).
func TestADraftNamesOnlyKnownChannels(t *testing.T) {
	r := newQueuedRig(t, &countingExec{}, nil)
	var bad *PolicyTextError
	_, err := r.svc.CreateRelease(t.Context(), "run_change", strings.Replace(rigPolicy, "approval_route: ops", "approval_route: ops\n    notify: [nobody]", 1), ann)
	if !errors.As(err, &bad) || !strings.Contains(err.Error(), "nobody") {
		t.Errorf("err = %v", err)
	}
}
