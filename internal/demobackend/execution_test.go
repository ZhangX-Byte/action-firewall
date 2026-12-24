package demobackend

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

var credSecret = []byte("01234567890123456789012345678901")

// rig talks to a backend over HTTP with the executor of the firewall.
type rig struct {
	*testing.T
	b   *Backend
	ex  executor.HTTPQueryExecutor
	url string
	now time.Time
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{T: t, b: New("synthetic-token", credSecret), now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	r.backendTime(r.now)
	srv := httptest.NewServer(r.b.Handler())
	t.Cleanup(srv.Close)
	r.url = srv.URL
	r.ex = executor.HTTPQueryExecutor{HTTPExecutor: executor.HTTPExecutor{Endpoint: srv.URL + "/execute"}, QueryEndpoint: srv.URL + "/query", VerifiesCredential: true}
	return r
}

func (r *rig) backendTime(now time.Time) { r.b.SetClock(func() time.Time { return now }) }

// action is one attempt to run a statement. Every effect adds 12 updated rows.
type action struct{ id, attempt, key, hash, version string }

func first() action { return action{"act_1", "att_1", "key_1", "hash_1", "db-meta-v1"} }

func (r *rig) scope(a action, purpose string) executor.CredentialScope {
	return executor.CredentialScope{TenantID: WorkspaceEngineering, ActionID: a.id, AttemptID: a.attempt, Tool: "execute_sql",
		Target: envelope.TargetRef{Type: "database", ID: "staging_orders_db"}, ActionHash: a.hash, ExpiresAt: r.now.Add(time.Minute), Purpose: purpose}
}

func (r *rig) issue(scope executor.CredentialScope) string {
	r.Helper()
	cred, err := executor.IssueCredential(credSecret, scope)
	if err != nil {
		r.Fatal(err)
	}
	return cred
}

func (r *rig) request(a action) executor.Request {
	scope := r.scope(a, executor.PurposeExecute)
	return executor.Request{
		Envelope: envelope.ActionEnvelope{ActionID: a.id, TrustedContext: envelope.TrustedContext{TenantID: scope.TenantID},
			Action: envelope.UntrustedAction{Tool: envelope.ToolRef{Name: scope.Tool, Version: "1"}, Target: scope.Target, Arguments: json.RawMessage(`{"sql":"UPDATE t SET a=1"}`)}},
		ActionHash: a.hash, IdempotencyKey: a.key, FactSourceVersion: a.version, AttemptID: a.attempt, Credential: r.issue(scope),
	}
}

func (r *rig) execute(a action) executor.Outcome {
	r.Helper()
	return executor.Run(context.Background(), r.ex, r.request(a))
}

func (r *rig) query(a action) executor.QueryResult {
	r.Helper()
	return executor.RunQuery(context.Background(), r.ex, executor.QueryRequest{TenantID: WorkspaceEngineering, ActionID: a.id, AttemptID: a.attempt,
		IdempotencyKey: a.key, ActionHash: a.hash, Credential: r.issue(r.scope(a, executor.PurposeQuery))})
}

func (r *rig) wantState(name string, out executor.Outcome, want staging.State) {
	r.Helper()
	if out.State != want {
		r.Errorf("%s: %s/%s, want %s", name, out.State, out.FailureReason, want)
	}
}

func (r *rig) wantQuery(name string, a action, want executor.QueryStatus) {
	r.Helper()
	if got := r.query(a); got.Status != want {
		r.Errorf("%s: query = %+v, want %s", name, got, want)
	}
}

func (r *rig) wantApplied(name string, attempts ...string) {
	r.Helper()
	var got []string
	for _, e := range r.b.Journal().Applied {
		got = append(got, e.AttemptID)
	}
	rows := r.b.SnapshotFor(WorkspaceEngineering).Databases[1].RowsUpdated
	if !slices.Equal(got, attempts) || rows != int64(12*len(attempts)) {
		r.Errorf("%s: applied %v, %d rows, want %v", name, got, rows, attempts)
	}
}

func TestExecuteIsIdempotentByKey(t *testing.T) {
	r := newRig(t)
	r.wantQuery("before", first(), executor.QueryNotApplied)
	out := r.execute(first())
	r.wantState("first", out, staging.Succeeded)
	r.wantQuery("after", first(), executor.QueryApplied)

	// The network delivered the request twice. Answering "refused" would tell the
	// firewall that nothing happened.
	again := r.execute(first())
	r.wantState("same attempt", again, staging.Succeeded)
	other := first()
	other.id, other.attempt, other.version = "act_2", "att_2", "db-meta-v2"
	second := r.execute(other)
	r.wantState("other attempt, same key", second, staging.Succeeded)
	if string(again.Result) != string(out.Result) || string(second.Result) != string(out.Result) {
		t.Errorf("receipts differ: %s, %s, %s", out.Result, again.Result, second.Result)
	}
	other.attempt, other.hash = "att_3", "hash_2"
	r.wantState("key of another action", r.execute(other), staging.Failed)
	r.wantApplied("in the end", "att_1")
	if n := len(r.b.Journal().Received); n != 4 {
		t.Errorf("%d requests received, want 4", n)
	}

	fresh := action{"act_5", "att_5", "key_5", "hash_5", "db-meta-v2"}
	r.wantState("next action", r.execute(fresh), staging.Succeeded)
	r.wantApplied("next action", "att_1", "att_5")
}

func TestQueryAnswers(t *testing.T) {
	r := newRig(t)
	stale := first()
	stale.version = "db-meta-v9"
	r.wantState("stale version", r.execute(stale), staging.Failed)
	r.wantQuery("refused", stale, executor.QueryRejected)
	// The firewall may send the action again under the same key after a refusal.
	next := first()
	next.id, next.attempt = "act_2", "att_2"
	r.wantState("second attempt", r.execute(next), staging.Succeeded)
	r.wantQuery("second attempt", next, executor.QueryApplied)
	r.wantQuery("first attempt is still refused", stale, executor.QueryRejected)
	unseen := first()
	unseen.attempt = "att_3"
	r.wantQuery("applied by somebody else", unseen, executor.QueryIndeterminate)
	changed := next
	changed.key = "key_9"
	r.wantQuery("attempt with another key", changed, executor.QueryIndeterminate)

	if err := r.control("/demo/simulate-timeout", `{"target_id":"staging_orders_db","enabled":true}`); err != nil {
		t.Fatal(err)
	}
	timeout := action{"act_4", "att_4", "key_4", "hash_4", "db-meta-v2"}
	r.wantState("gateway timeout", r.execute(timeout), staging.Unknown)
	r.wantQuery("gateway timeout", timeout, executor.QueryNotApplied)
	r.wantApplied("in the end", "att_2")
}

func TestConsoleSampleWaitsForReview(t *testing.T) {
	r := newRig(t)
	req, err := http.NewRequest(http.MethodPost, r.url+"/demo/samples", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer synthetic-token")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatal(res.Status)
	}
	a := first()
	scope := r.scope(a, executor.PurposeExecute)
	scope.TenantID, scope.Tool = WorkspaceCommerce, "refund_order"
	scope.Target = envelope.TargetRef{Type: "order", ID: "order_8452"}
	send := r.request(a)
	send.Envelope.TrustedContext.TenantID = scope.TenantID
	send.Envelope.Action = envelope.UntrustedAction{Tool: envelope.ToolRef{Name: scope.Tool, Version: "1"}, Target: scope.Target, Arguments: json.RawMessage(`{"amount":380,"currency":"CNY"}`)}
	send.Credential = r.issue(scope)
	r.wantState("accepted without receipt", executor.Run(t.Context(), r.ex, send), staging.Unknown)
	// The original credential has expired. A fresh query must still be
	// inconclusive and the downstream must not have applied a payment.
	r.backendTime(r.now.Add(2 * time.Minute))
	scope.Purpose, scope.ExpiresAt = executor.PurposeQuery, r.now.Add(3*time.Minute)
	answer := executor.RunQuery(t.Context(), r.ex, executor.QueryRequest{TenantID: scope.TenantID, ActionID: a.id, AttemptID: a.attempt, IdempotencyKey: a.key, ActionHash: a.hash, Credential: r.issue(scope)})
	if answer.Status != executor.QueryInProgress || len(r.b.Journal().Applied) != 0 {
		t.Fatalf("unexpected sample result %s", answer.Status)
	}
}

func TestQueryCredentialCannotExecute(t *testing.T) {
	r := newRig(t)
	req := r.request(first())
	req.Credential = r.issue(r.scope(first(), executor.PurposeQuery))
	r.wantState("query credential", executor.Run(context.Background(), r.ex, req), staging.Failed)
	r.wantApplied("query credential")

	q := executor.QueryRequest{TenantID: WorkspaceEngineering, ActionID: "act_1", AttemptID: "att_1", IdempotencyKey: "key_1", ActionHash: "hash_1"}
	foreign := first()
	foreign.id = "act_2"
	for name, cred := range map[string]string{
		"write credential":           r.issue(r.scope(first(), executor.PurposeExecute)),
		"credential of other action": r.issue(r.scope(foreign, executor.PurposeQuery)),
	} {
		q.Credential = cred
		if got := executor.RunQuery(context.Background(), r.ex, q); got.Status != executor.QueryIndeterminate || !strings.HasPrefix(got.Reason, "HTTP_40") {
			t.Errorf("%s: %+v", name, got)
		}
	}
	expired := r.request(first())
	r.backendTime(r.now.Add(time.Minute))
	r.wantState("expired credential", executor.Run(context.Background(), r.ex, expired), staging.Failed)
	r.wantApplied("expired credential")
}

func TestFaults(t *testing.T) {
	r := newRig(t)
	const target = "staging_orders_db"

	r.b.SetFault(target, Fault{DropRequest: true})
	r.wantState("request lost", r.execute(first()), staging.Unknown)
	r.wantQuery("request lost", first(), executor.QueryNotApplied)
	r.wantApplied("request lost")

	// The same request arrives after all, and only the answer is lost.
	r.b.SetFault(target, Fault{DropResponse: true})
	r.wantState("answer lost", r.execute(first()), staging.Unknown)
	r.wantQuery("answer lost", first(), executor.QueryApplied)
	r.wantApplied("answer lost", "att_1")

	r.b.SetFault(target, Fault{})
	r.wantState("healthy again", r.execute(first()), staging.Succeeded)
	r.wantApplied("healthy again", "att_1")
}

func TestHeldExecution(t *testing.T) {
	r := newRig(t)
	slow := func(a action, during func()) executor.Outcome {
		t.Helper()
		release := make(chan struct{})
		r.b.SetFault("staging_orders_db", Fault{Hold: release})
		defer r.b.SetFault("staging_orders_db", Fault{})
		var out executor.Outcome
		var wg sync.WaitGroup
		wg.Go(func() { out = r.execute(a) })
		for r.query(a).Status != executor.QueryInProgress {
			time.Sleep(time.Millisecond)
		}
		during()
		close(release)
		wg.Wait()
		return out
	}
	r.wantState("held", slow(first(), func() {
		r.wantApplied("while held")
		r.b.SetFault("staging_orders_db", Fault{})
		r.wantState("repeated while held", r.execute(first()), staging.Unknown)
	}), staging.Succeeded)
	r.wantApplied("held", "att_1")

	// The credential is checked when the action is applied, not when it arrives.
	// Otherwise "not applied" would not be final after the expiry.
	late := action{"act_2", "att_2", "key_2", "hash_2", "db-meta-v2"}
	r.wantState("expired while held", slow(late, func() {
		r.backendTime(r.now.Add(time.Hour))
	}), staging.Failed)
	r.backendTime(r.now)
	r.wantQuery("expired while held", late, executor.QueryRejected)
	r.wantApplied("expired while held", "att_1")

	// A reset must not let a held action change the new round.
	r.wantState("reset while held", slow(action{"act_3", "att_3", "key_3", "hash_3", "db-meta-v1"}, r.b.Reset), staging.Failed)
	r.wantApplied("reset while held")
}

func TestFaultControlEndpoint(t *testing.T) {
	r := newRig(t)
	if err := r.control("/demo/fault", `{"target_id":"staging_orders_db","drop_response":true,"delay_ms":1}`); err != nil {
		t.Fatal(err)
	}
	r.wantState("answer lost", r.execute(first()), staging.Unknown)
	r.wantApplied("answer lost", "att_1")
	for _, bad := range []string{`{}`, `{"target_id":"x","delay_ms":-1}`, `{"target_id":"x","delay_ms":60001}`, `{"target_id":"x","drop":true}`} {
		if err := r.control("/demo/fault", bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	res := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/demo/journal", nil)
	r.b.Handler().ServeHTTP(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Errorf("journal without a token: HTTP %d", res.Code)
	}
	req.Header.Set("Authorization", "Bearer synthetic-token")
	res = httptest.NewRecorder()
	r.b.Handler().ServeHTTP(res, req)
	var journal Journal
	if err := json.Unmarshal(res.Body.Bytes(), &journal); err != nil || len(journal.Received) != 1 || len(journal.Applied) != 1 ||
		journal.Applied[0].IdempotencyKey != "key_1" {
		t.Errorf("journal = %s, %v", res.Body, err)
	}
	r.b.Reset()
	if j := r.b.Journal(); len(j.Received)+len(j.Applied) != 0 {
		t.Errorf("journal after a reset = %+v", j)
	}
}

func (r *rig) control(path, body string) error {
	req, _ := http.NewRequest(http.MethodPost, r.url+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer synthetic-token")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return nil
}
