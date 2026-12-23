package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// A page that was opened in the first round shows facts that no longer hold. A
// click on it must not count in the second round.
func TestAnApprovalCountsOnlyForTheRoundThatWasSeen(t *testing.T) {
	exec, risky := &countingExec{}, false
	r := newQueuedRig(t, exec, rigFacts(func() bool { return risky }))
	r.usePolicy(t, twoRoutePolicy, exec, nil)
	r.submit(t, "db1", "500")
	click := func(route string, seen uint32) error {
		t.Helper()
		token, err := r.svc.IssueApprovalToken(t.Context(), "acme", "act_db1", route)
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.svc.Approve(t.Context(), ApprovalCallback{TenantID: "acme", ActionID: "act_db1", ApprovedBy: "bob", Token: token, SeenRound: &seen})
		return err
	}
	for _, route := range []string{"ops", "risk"} {
		if err := click(route, 1); err != nil {
			t.Fatal(err)
		}
	}
	risky = true
	r.work(t)
	var conflict *ports.ConflictError
	if err := click("ops", 1); !errors.As(err, &conflict) || conflict.Current != staging.PendingApproval {
		t.Fatalf("an old page approved the second round: %v", err)
	}
	if grants, err := r.store.ListGrants(t.Context(), "acme", "act_db1"); err != nil || len(r.intent(t, "act_db1").CurrentGrants(grants)) != 0 {
		t.Fatalf("grants = %+v, %v", grants, err)
	}
	if err := click("ops", 2); err != nil {
		t.Fatal(err)
	}
}

// The same request arrives twice, and in between the action was quarantined for
// another reason, which nobody has looked at.
func TestAReleaseCountsOnlyForTheVersionThatWasSeen(t *testing.T) {
	exec, risky := &countingExec{}, false
	r := newQueuedRig(t, exec, rigFacts(func() bool { return risky }))
	r.usePolicy(t, twoQuarantines, exec, nil)
	r.submit(t, "db1", "500")
	seen := r.intent(t, "act_db1").Version
	risky = true
	review := func(mode string, seen uint64) error {
		_, err := r.svc.ReleaseQuarantine(t.Context(), QuarantineReview{TenantID: "acme", ActionID: "act_db1", Mode: mode,
			ReviewedBy: "bob", Reason: "checked", SeenVersion: &seen})
		r.work(t)
		return err
	}
	if err := review("recheck", seen); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"recheck", "reject"} {
		if err := review(mode, seen); !errors.Is(err, ports.ErrConflict) {
			t.Fatalf("%s: a repeated request decided about RISKY: %v", mode, err)
		}
	}
	if got := r.intent(t, "act_db1"); got.State != staging.Quarantined || got.FailureReason != "RISKY" || exec.calls != 0 {
		t.Fatalf("state=%s reason=%s calls=%d", got.State, got.FailureReason, exec.calls)
	}
	if err := review("recheck", r.intent(t, "act_db1").Version); err != nil || exec.calls != 1 {
		t.Fatalf("calls=%d err=%v", exec.calls, err)
	}
}

// Redaction turns the restriction of a route such as "secret_ops" into text. The
// rest of the evaluation still counts, and the words of a reviewer stay private.
func TestStatusOfARouteWithASensitiveName(t *testing.T) {
	exec := &countingExec{}
	r := newQueuedRig(t, exec, nil)
	r.usePolicy(t, `
tool: {name: run_change, version: "1"}
policies:
  - {id: large, condition: 'action.arguments["amount"] > 100', decision: approve, reason_code: LARGE, approval_route: secret_ops, disallow_self_approval: true}
`, exec, nil)
	r.submit(t, "db1", "500")
	status := func() Submission {
		t.Helper()
		sub, err := r.svc.Status(t.Context(), rigRequest("db1", "500").Binding, "act_db1")
		if err != nil {
			t.Fatal(err)
		}
		return sub
	}
	got := status()
	if st := got.Status(); st.Decision != policy.Approve || st.Reason != "LARGE" || !got.Evaluation.SelfApprovalDisallowed["secret_ops"] || !slices.Equal(got.Evaluation.Matched, []string{"large"}) {
		t.Fatalf("pending = %+v, evaluation = %+v", st, got.Evaluation)
	}
	if _, err := r.svc.Reject(t.Context(), "acme", "act_db1", "bob", "FraudSuspected"); err != nil {
		t.Fatal(err)
	}
	if st := status().Status(); st.Decision != policy.Approve || st.Reason != ports.ReasonApprovalRejected {
		t.Fatalf("rejected = %+v", st)
	}
}

// Ids are unique per type only.
func TestCallersOfAnotherTypeAreStrangers(t *testing.T) {
	r := newQueuedRig(t, &countingExec{}, nil)
	r.submit(t, "db1", "500")
	service := rigRequest("db1", "500").Binding
	service.Actor.Type = "service"
	if _, err := r.svc.Status(t.Context(), service, "act_db1"); !errors.Is(err, ports.ErrNotFound) {
		t.Errorf("service:alice sees the action of user:alice: %v", err)
	}
	if _, err := r.svc.Cancel(t.Context(), service, "act_db1"); !errors.Is(err, ports.ErrNotFound) || r.intent(t, "act_db1").State != staging.PendingApproval {
		t.Errorf("service:alice cancels the action of user:alice: %v", err)
	}
}

type panickingSink struct{ on string }

func (s panickingSink) Append(ev audit.Event) error {
	if ev.EventType == s.on {
		panic("boom")
	}
	return nil
}

// A worker that dies of a panic has no result to tell. The caller has to get what
// is stored.
func TestAPanicIsNoResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		exec := &countingExec{}
		r := newRig(t, exec, nil, func(c *Config) { c.Queued, c.Audit = true, panickingSink{"action.executed"} })
		go func() {
			defer func() {
				if recover() == nil {
					t.Error("nothing panicked")
				}
			}()
			time.Sleep(100 * time.Millisecond)
			r.work(t)
		}()
		sub, err := r.svc.Submit(t.Context(), rigRequest("db1", "10"))
		if err != nil || sub.ActionID != "act_db1" || sub.Intent.State != staging.Succeeded || !sub.Executed {
			t.Fatalf("submission = %+v, %v", sub, err)
		}
	})
}

// blinkingStore loses the connection for the first reads of each kind.
type blinkingStore struct {
	*strictStore
	blinks               int
	counts, slots, lists int
}

var errBlink = errors.New("invalid connection")

func (s *blinkingStore) CountIntents(ctx context.Context, specs []staging.CounterSpec, tenantID, actorID, subjectID, tool string, now time.Time, self string) (map[string]int64, error) {
	if s.counts++; s.counts <= s.blinks {
		return nil, errBlink
	}
	return s.strictStore.CountIntents(ctx, specs, tenantID, actorID, subjectID, tool, now, self)
}

func (s *blinkingStore) SlotHolder(ctx context.Context, tenantID, key, self string) (*staging.Intent, bool, error) {
	if s.slots++; s.slots <= s.blinks {
		return nil, false, errBlink
	}
	return s.strictStore.SlotHolder(ctx, tenantID, key, self)
}

func (s *blinkingStore) ListGrants(ctx context.Context, tenantID, actionID string) ([]staging.ApprovalGrant, error) {
	if s.lists++; s.lists <= s.blinks {
		return nil, errBlink
	}
	return s.strictStore.ListGrants(ctx, tenantID, actionID)
}

// A failover of the database must not send every action in recheck to a person.
func TestRecheckSurvivesAShortDatabaseFailure(t *testing.T) {
	for _, tc := range []struct {
		blinks int
		want   staging.State
	}{{2, staging.Succeeded}, {1000, staging.Quarantined}} {
		synctest.Test(t, func(t *testing.T) {
			logBuffer(t)
			exec := &countingExec{}
			r := newQueuedRig(t, exec, nil)
			r.submit(t, "db1", "10")
			r.svc.store = &blinkingStore{strictStore: r.store, blinks: tc.blinks}
			r.work(t)
			got := r.intent(t, "act_db1")
			if got.State != tc.want || (exec.calls == 1) != (tc.want == staging.Succeeded) {
				t.Errorf("%d failures: state=%s reason=%s calls=%d", tc.blinks, got.State, got.FailureReason, exec.calls)
			}
			if tc.want == staging.Quarantined && got.FailureReason != "RECHECK_IDEMPOTENCY_ERROR" {
				t.Errorf("reason = %s", got.FailureReason)
			}
		})
	}
}

// restartingStore rolls the first try of a submission back after it expired the
// overdue holder. Until the second try, somebody else has dealt with the holder.
type restartingStore struct {
	*strictStore
	holder staging.Intent
}

func (s *restartingStore) StageIntent(ctx context.Context, in ports.StageInput) (ports.StageResult, error) {
	gone := s.holder
	gone.State, gone.FailureReason = staging.Expired, ports.ReasonApprovalExpired
	if _, err := in.Effects(gone); err != nil {
		return ports.StageResult{}, err
	}
	return s.strictStore.StageIntent(ctx, in)
}

func TestARolledBackTryIsNotReported(t *testing.T) {
	r := newRig(t, &countingExec{}, nil, nil)
	r.submit(t, "db1", "500")
	r.svc.store = &restartingStore{strictStore: r.store, holder: r.intent(t, "act_db1")}
	if sub, err := r.svc.Submit(t.Context(), rigRequest("db2", "10")); err != nil || sub.Intent.State != staging.Succeeded {
		t.Fatalf("submission = %+v, %v", sub, err)
	}
	if lies := r.events("action.expired"); len(lies) != 0 {
		t.Fatalf("the copy of the audit log has %d events that never happened", len(lies))
	}
	if len(r.events("action.evaluated")) != 2 {
		t.Fatal("the submission itself is missing")
	}
}

// What did happen is still reported: the holder that a submission expired.
func TestAnExpiredHolderIsReported(t *testing.T) {
	r := newRig(t, &countingExec{}, nil, nil)
	r.submit(t, "db1", "500")
	r.svc.now = func() time.Time { return time.Now().Add(time.Hour) }
	again := rigRequest("db1", "500")
	again.ActionID = "act_again"
	if sub, err := r.svc.Submit(t.Context(), again); err != nil || sub.Replayed {
		t.Fatalf("submission = %+v, %v", sub, err)
	}
	if got := r.events("action.expired"); len(got) != 1 || got[0].ActionID != "act_db1" {
		t.Fatalf("events = %+v", got)
	}
}

func TestResolutionsKeepTheNotesOfThePerson(t *testing.T) {
	sub := Submission{Intent: staging.Intent{State: staging.Failed, FailureClass: staging.FailureManualReconciled,
		FailureReason: "alice is under investigation", ManualResolvedBy: "bob", ResultPayload: json.RawMessage(`null`)}}
	if raw, _ := json.Marshal(sub.Status()); strings.Contains(string(raw), "alice") || sub.PublicFailureReason() != "" {
		t.Fatalf("status = %s, reason = %q", raw, sub.PublicFailureReason())
	}
	sub.Intent.ManualResolvedBy, sub.Intent.FailureReason = "", "DOWNSTREAM_REJECTED"
	if sub.PublicFailureReason() != "DOWNSTREAM_REJECTED" {
		t.Fatalf("reason = %q", sub.PublicFailureReason())
	}
}
