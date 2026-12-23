package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Both transports answer with this body, so a caller sees the same whether it
// waited for the action or asked later.
func TestStatusOfACaller(t *testing.T) {
	exec := &countingExec{}
	r := newQueuedRig(t, exec, nil)
	alice := rigRequest("x", "1").Binding
	status := func(id string) ActionStatus {
		t.Helper()
		sub, err := r.svc.Status(t.Context(), alice, id)
		if err != nil {
			t.Fatal(err)
		}
		return sub.Status()
	}
	expect := func(got, want ActionStatus) {
		t.Helper()
		if got.CreatedAt.IsZero() || got.UpdatedAt.Before(got.CreatedAt) {
			t.Errorf("times: %v %v", got.CreatedAt, got.UpdatedAt)
		}
		got.CreatedAt, got.UpdatedAt = time.Time{}, time.Time{}
		a, _ := json.Marshal(got)
		b, _ := json.Marshal(want)
		if string(a) != string(b) {
			t.Errorf("status = %s\nwant     %s", a, b)
		}
	}

	r.submit(t, "db1", "10")
	deadline := r.intent(t, "act_db1").ExpiresAt
	expect(status("act_db1"), ActionStatus{ActionID: "act_db1", State: staging.Approved, Decision: policy.Allow, Reason: "SMALL", ExpiresAt: &deadline})
	live := r.work(t).Status()
	done := ActionStatus{ActionID: "act_db1", State: staging.Succeeded, Decision: policy.Allow, Terminal: true, Result: json.RawMessage(`{"applied":true}`)}
	expect(live, done)
	expect(status("act_db1"), done)

	r.submit(t, "db2", "500")
	deadline = r.intent(t, "act_db2").ExpiresAt
	waiting := status("act_db2")
	if waiting.State != staging.PendingApproval || waiting.Terminal || len(waiting.ApprovalRoutes) != 1 || !waiting.ExpiresAt.Equal(deadline) || waiting.Decision != policy.Approve {
		t.Errorf("waiting = %+v", waiting)
	}
	// The words of a reviewer are not a code.
	if _, err := r.svc.Reject(t.Context(), "acme", "act_db2", "bob", "call me, tel. 555"); err != nil {
		t.Fatal(err)
	}
	if got := status("act_db2"); got.State != staging.Rejected || !got.Terminal || got.Reason != ports.ReasonApprovalRejected || got.ExpiresAt != nil {
		t.Errorf("rejected = %+v", got)
	}
	r.submit(t, "db3", "500")
	if sub, err := r.svc.Cancel(t.Context(), alice, "act_db3"); err != nil || sub.Status().Reason != ports.ReasonCallerCancelled {
		t.Errorf("cancelled = %+v, %v", sub.Status(), err)
	}
}

func TestOnlyFinalStatesAreTerminal(t *testing.T) {
	for state, want := range map[staging.State]bool{
		staging.PendingApproval: false, staging.Approved: false, staging.Rechecking: false, staging.Executing: false,
		staging.Unknown: false, staging.Quarantined: false,
		staging.Succeeded: true, staging.Failed: true, staging.Rejected: true, staging.Expired: true,
	} {
		if got := (Submission{Intent: staging.Intent{State: state}}).Status().Terminal; got != want {
			t.Errorf("%s: terminal = %v", state, got)
		}
	}
}

func TestStatusOfAManualResolution(t *testing.T) {
	got := Submission{Intent: staging.Intent{State: staging.Failed, FailureClass: staging.FailureNotApplied, FailureReason: "NOT IN THE LEDGER", ManualResolvedBy: "bob"}}.Status()
	if got.Reason != "" || got.FailureClass != staging.FailureNotApplied {
		t.Fatalf("status = %+v", got)
	}
}

func TestTheStatusToolNameIsReserved(t *testing.T) {
	r := newRig(t, nil, nil, nil)
	def := r.reg().Engine.Definition()
	def.Tool.Name = StatusToolName
	engine, err := policy.Compile([]byte(strings.Replace(rigPolicy, "run_change", StatusToolName, 1)), def)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.svc.RegisterAction(ActionRegistration{Engine: engine, Facts: rigFacts(func() bool { return false })}); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("an action took the name of the status tool: %v", err)
	}
}

// A process without a worker finds the result by asking the store. It must ask
// soon at first and seldom later.
func TestWaitingAsksLessAndLessOften(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newQueuedRig(t, &countingExec{}, nil)
		wait := 30 * time.Second
		req := rigRequest("db1", "10")
		req.Wait = &wait
		began := time.Now()
		if sub, err := r.svc.Submit(t.Context(), req); err != nil || !sub.Running() {
			t.Fatalf("submission = %+v, %v", sub, err)
		}
		if waited, reads := time.Since(began), r.store.count("GetIntent"); waited != wait || reads < 5 || reads > 25 {
			t.Fatalf("waited %s with %d reads", waited, reads)
		}

		// Another process executes the action after a second.
		other, err := New(Config{Store: r.store, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"), Queued: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := other.RegisterAction(r.reg()); err != nil {
			t.Fatal(err)
		}
		req = rigRequest("db2", "10")
		req.Wait = &wait
		began = time.Now()
		go func() {
			time.Sleep(time.Second)
			claimed, err := other.Claim(context.Background(), 10)
			for _, it := range claimed {
				_, perr := other.Process(context.Background(), it)
				err = errors.Join(err, perr)
			}
			if err != nil {
				t.Error(err)
			}
		}()
		sub, err := r.svc.Submit(t.Context(), req)
		if err != nil || sub.Intent.State != staging.Succeeded || time.Since(began) > 2*time.Second {
			t.Fatalf("submission = %s after %s, %v", sub.Intent.State, time.Since(began), err)
		}
	})
}

func TestOpenReviews(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	r := newRig(t, nil, nil, func(c *Config) { c.Now = func() time.Time { return now } })
	pending := staging.Intent{State: staging.PendingApproval, ActorID: "alice", SubjectID: "customer_7", RequiredRoutes: []string{"finance", "ops"},
		ActionHash: "h", PolicyVersion: "p", ApprovalRound: 2, ExpiresAt: now.Add(time.Minute),
		ApprovalRules: json.RawMessage(`{"routes":{"finance":{"disallow_self_approval":true},"ops":{"disallow_self_approval":false}},"distinct_approvers":true}`)}
	with := func(edit func(*staging.Intent)) staging.Intent {
		it := pending
		edit(&it)
		return it
	}
	financeBy := func(who string, round uint32) []staging.ApprovalGrant {
		return []staging.ApprovalGrant{{RouteID: "finance", Round: round, ActionHash: "h", PolicyVersion: "p", ApprovedBy: who}}
	}
	quarantined := staging.Intent{State: staging.Quarantined, ActorID: "alice"}
	unknown := staging.Intent{State: staging.Unknown, ActorID: "alice", ExecutionAttemptID: "att_2", UpdatedAt: now}
	attempts := func(expired time.Duration) []ports.Attempt {
		return []ports.Attempt{{AttemptID: "att_1", CredentialExpiresAt: now.Add(-time.Hour)}, {AttemptID: "att_2", CredentialExpiresAt: now.Add(-expired)}}
	}
	for name, tc := range map[string]struct {
		it       staging.Intent
		grants   []staging.ApprovalGrant
		attempts []ports.Attempt
		person   string
		want     Reviews
	}{
		"another person":             {it: pending, person: "bob", want: Reviews{Approve: []string{"finance", "ops"}, Reject: true}},
		"requester":                  {it: pending, person: " Alice", want: Reviews{Approve: []string{"ops"}, Reject: true}},
		"subject":                    {it: pending, person: "customer_7", want: Reviews{Approve: []string{"ops"}, Reject: true}},
		"route is granted":           {it: pending, grants: financeBy("carol", 2), person: "bob", want: Reviews{Approve: []string{"ops"}, Reject: true}},
		"distinct approvers":         {it: pending, grants: financeBy("BOB", 2), person: "bob", want: Reviews{Reject: true}},
		"grant of an earlier round":  {it: pending, grants: financeBy("bob", 1), person: "bob", want: Reviews{Approve: []string{"finance", "ops"}, Reject: true}},
		"unreadable rules":           {it: with(func(it *staging.Intent) { it.ApprovalRules = json.RawMessage(`[]`) }), person: "bob", want: Reviews{Reject: true}},
		"overdue":                    {it: with(func(it *staging.Intent) { it.ExpiresAt = now }), person: "bob"},
		"permitted":                  {it: with(func(it *staging.Intent) { it.State = staging.Approved }), person: "bob"},
		"quarantined":                {it: quarantined, person: "bob", want: Reviews{Release: true, Close: true}},
		"own quarantined action":     {it: quarantined, person: "alice", want: Reviews{Close: true}},
		"unknown, credential dead":   {it: unknown, attempts: attempts(31 * time.Second), person: "bob", want: Reviews{Resolve: true, ResolveNotApplied: true}},
		"unknown, credential alive":  {it: unknown, attempts: attempts(30 * time.Second), person: "bob", want: Reviews{Resolve: true}},
		"unknown of v0.3, too early": {it: unknown, person: "bob", want: Reviews{Resolve: true}},
		"unknown of v0.3": {it: func() staging.Intent { it := unknown; it.UpdatedAt = now.Add(-91 * time.Second); return it }(), person: "bob",
			want: Reviews{Resolve: true, ResolveNotApplied: true}},
		"own unknown action": {it: unknown, attempts: attempts(time.Hour), person: "alice"},
		"finished":           {it: staging.Intent{State: staging.Succeeded}, person: "bob"},
	} {
		got, _ := json.Marshal(r.svc.OpenReviews(tc.it, tc.grants, tc.attempts, tc.person))
		want, _ := json.Marshal(tc.want)
		if string(got) != string(want) {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// What OpenReviews offers has to be what the store then accepts.
func TestOpenReviewsAgreeWithTheEngine(t *testing.T) {
	r := newQueuedRig(t, &countingExec{}, nil)
	r.usePolicy(t, `
tool: {name: run_change, version: "1"}
policies:
  - {id: a, condition: 'true', decision: approve, reason_code: A, approval_route: finance, disallow_self_approval: true}
  - {id: b, condition: 'true', decision: approve, reason_code: B, approval_route: ops}
`, &countingExec{}, func(reg *ActionRegistration) { reg.DistinctApprovers = true })
	r.submit(t, "db1", "10")
	for _, step := range []struct{ route, who string }{
		{"finance", "alice"}, {"finance", "bob"}, {"ops", "bob"}, {"ops", "alice"}, {"finance", "carol"},
	} {
		it := r.intent(t, "act_db1")
		grants, err := r.store.ListGrants(t.Context(), "acme", "act_db1")
		if err != nil {
			t.Fatal(err)
		}
		offered := false
		for _, route := range r.svc.OpenReviews(it, grants, nil, step.who).Approve {
			offered = offered || route == step.route
		}
		if err := r.approve(t, "act_db1", step.route, step.who); (err == nil) != offered {
			t.Errorf("%s by %s: offered %v, but the approval gave %v", step.route, step.who, offered, err)
		}
	}
	if got := r.intent(t, "act_db1").State; got != staging.Approved {
		t.Fatalf("state = %s", got)
	}
}

func TestCheckTiming(t *testing.T) {
	const s = time.Second
	for _, tc := range []struct {
		execution, credential, window, pickup time.Duration
		ok                                    bool
	}{
		{defaultExecutionTimeout, time.Minute, ports.DefaultExecutionWindow, 16 * s, true}, // the defaults
		{30 * s, 40 * s, 46 * s, 16 * s, true},
		{30 * s, 39 * s, 46 * s, 16 * s, false},
		{30 * s, 40 * s, 45 * s, 16 * s, false},
	} {
		if err := CheckTiming(tc.execution, tc.credential, tc.window, tc.pickup); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
