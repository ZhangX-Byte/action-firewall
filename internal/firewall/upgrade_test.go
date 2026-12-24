package firewall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// v04Store stores submissions as v0.4 did: with the v1 version of the policy.
type v04Store struct {
	Store
	v1 string
}

func (s *v04Store) StageIntent(ctx context.Context, in ports.StageInput) (ports.StageResult, error) {
	current, decide := in.Intent.PolicyVersion, in.Decide
	in.Intent.PolicyVersion = s.v1
	in.Decide = func(dc staging.DecisionContext) (staging.InitialDecision, error) {
		d, err := decide(dc)
		d.ResultPayload = bytes.ReplaceAll(d.ResultPayload, []byte(current), []byte(s.v1))
		return d, err
	}
	return s.Store.StageIntent(ctx, in)
}

func versionOfV04(t *testing.T, engine *policy.Engine, policyYAML string) string {
	t.Helper()
	def, err := json.Marshal(engine.Definition())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(append(append([]byte(policyYAML), 0), def...))
	return hex.EncodeToString(sum[:])
}

// An upgrade must not cost anybody an approval: with the same files, an action of
// v0.4 goes on, whatever it was waiting for (ADR 0001 section 10).
func TestActionsOfV04GoOnAfterTheUpgrade(t *testing.T) {
	approve := func(t *testing.T, r *rig) {
		if err := r.approve(t, "act_db1", "ops", "bob"); err != nil {
			t.Fatal(err)
		}
	}
	release := func(t *testing.T, r *rig) {
		if _, err := r.svc.ReleaseQuarantine(t.Context(), QuarantineReview{TenantID: "acme", ActionID: "act_db1", Mode: "recheck",
			ReviewedBy: "bob", Reason: "checked"}); err != nil {
			t.Fatal(err)
		}
	}
	unknown := execFunc(func(_ context.Context, r executor.Request) (json.RawMessage, error) { return timesOut(r) })
	for name, tc := range map[string]struct {
		amount string
		risky  bool
		exec   executor.Executor
		steps  []func(*testing.T, *rig)
		waits  staging.State // after the submission
		ends   staging.State
	}{
		"approved":                            {"5", false, &countingExec{}, nil, staging.Approved, staging.Succeeded},
		"approved, answer lost":               {"5", false, unknown, nil, staging.Approved, staging.Unknown},
		"waiting for approval":                {"500", false, &countingExec{}, []func(*testing.T, *rig){approve}, staging.PendingApproval, staging.Succeeded},
		"quarantined":                         {"5", true, &countingExec{}, []func(*testing.T, *rig){release}, staging.Quarantined, staging.Succeeded},
		"quarantined, then a second approval": {"500", true, &countingExec{}, []func(*testing.T, *rig){release, approve}, staging.Quarantined, staging.Succeeded},
	} {
		t.Run(name, func(t *testing.T) {
			r := newQueuedRig(t, tc.exec, rigFacts(func() bool { return tc.risky }))
			engine := r.reg().Engine
			v1 := versionOfV04(t, engine, rigPolicy)
			r.svc.store = &v04Store{Store: r.store, v1: v1}
			if sub := r.submit(t, "db1", tc.amount); sub.Intent.State != tc.waits || sub.Intent.PolicyVersion != v1 {
				t.Fatalf("submitted as %s with the version %s", sub.Intent.State, sub.Intent.PolicyVersion)
			}
			r.svc.store = r.store // the upgrade
			for _, step := range tc.steps {
				step(t, r)
				r.work(t)
			}
			r.work(t)
			it := r.intent(t, "act_db1")
			if it.State != tc.ends || it.PolicyVersion != v1 {
				t.Fatalf("%s %s with the version %s, want %s", it.State, it.FailureReason, it.PolicyVersion, tc.ends)
			}
			// Without a result the row keeps the evaluation. It must be recognized as one,
			// or a caller gets it as the answer of the downstream.
			if sub, err := r.svc.Status(t.Context(), rigRequest("db1", "").Binding, "act_db1"); err != nil ||
				tc.ends == staging.Unknown && (sub.ExecutionResult != nil || sub.Evaluation.Reason != "SMALL") {
				t.Errorf("status = %s %+v, %v", sub.ExecutionResult, sub.Evaluation, err)
			}
			// The events of one action name one version.
			for _, ev := range r.events("recheck.allowed") {
				if ev.PolicyVersion != v1 {
					t.Errorf("%s names the version %s", ev.EventType, ev.PolicyVersion)
				}
			}
		})
	}
}

// v05Store stores submissions as v0.5 did: nobody knew which secret made a slot.
type v05Store struct{ Store }

func (s v05Store) StageIntent(ctx context.Context, in ports.StageInput) (ports.StageResult, error) {
	in.KeyID, in.Previous = "", ports.SlotKey{}
	return s.Store.StageIntent(ctx, in)
}

// An upgrade from v0.5 changes nothing for waiting actions with the same files. With
// other ones they are evaluated again (ADR 0001 section 11). Their slots block as before,
// also when the secret is replaced afterwards.
func TestActionsOfV05GoOnAfterTheUpgrade(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprintf("changed=%v", changed), func(t *testing.T) {
			logBuffer(t)
			exec, risky := &countingExec{}, false
			facts := rigFacts(func() bool { return risky })
			old := newQueuedRig(t, exec, facts)
			old.svc.store = v05Store{old.store}
			old.submit(t, "db1", "5")
			old.submit(t, "db2", "500")
			risky = true
			old.submit(t, "db3", "5")
			risky = false
			version := old.intent(t, "act_db1").PolicyVersion

			r := newQueuedRig(t, exec, facts)
			r.store, r.svc.store = old.store, old.store
			if changed {
				r.usePolicy(t, largeAsksRisk, exec, nil)
			}
			if err := errors.Join(r.svc.CheckSlots(t.Context()), r.svc.LoadPolicies(t.Context())); err != nil {
				t.Fatal(err)
			}
			for target, amount := range map[string]string{"db1": "5", "db2": "500", "db3": "5"} {
				if sub := r.again(t, target, amount, "act_again"); !sub.Replayed || sub.ActionID != "act_"+target {
					t.Errorf("%s was accepted twice: %+v", target, sub)
				}
			}
			r.sweep(t)
			r.work(t)
			r.wantState(t, "act_db1", staging.Succeeded, "")
			round, route := uint32(1), "ops"
			if changed {
				round, route = 2, "risk"
			}
			if it := r.intent(t, "act_db2"); it.State != staging.PendingApproval || it.ApprovalRound != round || !slices.Equal(it.RequiredRoutes, []string{route}) {
				t.Errorf("%s in round %d for %v", it.State, it.ApprovalRound, it.RequiredRoutes)
			}
			if err := r.approve(t, "act_db2", route, "bob"); err != nil {
				t.Error(err)
			}
			if _, err := r.svc.ReleaseQuarantine(t.Context(), QuarantineReview{TenantID: "acme", ActionID: "act_db3", Mode: "recheck", ReviewedBy: "bob", Reason: "checked"}); err != nil {
				t.Error(err)
			}
			r.work(t)
			for _, id := range []string{"act_db1", "act_db2", "act_db3"} {
				if it := r.intent(t, id); it.State != staging.Succeeded || (it.PolicyVersion != version) != changed {
					t.Errorf("%s is %s %s under %s", id, it.State, it.FailureReason, it.PolicyVersion)
				}
			}

			both := r.withSecrets(t, secondSecret, firstSecret, exec)
			if report, err := both.svc.RekeySlots(t.Context(), nil); err != nil || !report.Complete() {
				t.Errorf("report = %+v, %v", report, err)
			}
			if sub := r.withSecrets(t, secondSecret, "", exec).again(t, "db1", "5", "act_late"); !sub.Replayed {
				t.Error("the slot was lost with the secret")
			}
		})
	}
}

// Other files do not keep the permit: the action is evaluated again under them (ADR 0001
// section 11).
func TestAV04PermitForOtherFilesIsEvaluatedAgain(t *testing.T) {
	exec := &countingExec{}
	r := newQueuedRig(t, exec, nil)
	engine := r.reg().Engine
	r.svc.store = &v04Store{Store: r.store, v1: versionOfV04(t, engine, "# another policy\n"+rigPolicy)}
	r.submit(t, "db1", "5")
	r.svc.store = r.store
	r.work(t)
	if it := r.intent(t, "act_db1"); it.State != staging.Succeeded || it.PolicyVersion != engine.Version() || exec.calls != 1 {
		t.Errorf("%s %s with the version %s after %d calls", it.State, it.FailureReason, it.PolicyVersion, exec.calls)
	}
	if ev := r.events("policy.reevaluated"); len(ev) != 1 {
		t.Errorf("events = %+v", ev)
	}
}
