package firewall

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// After a restore the database does not know every execution. Only a clear "no" of the
// downstream lets an action go.
func TestAskFirstSendsOnlyAfterAClearNo(t *testing.T) {
	for _, tc := range []struct {
		status executor.QueryStatus
		err    error
		state  staging.State
		reason string
		sent   int
	}{
		{status: executor.QueryNotApplied, state: staging.Succeeded, sent: 1},
		{status: executor.QueryApplied, state: staging.Unknown, reason: "ASKED_FIRST_APPLIED"},
		{status: executor.QueryRejected, state: staging.Unknown, reason: "ASKED_FIRST_REJECTED"},
		{status: executor.QueryInProgress, state: staging.Unknown, reason: "ASKED_FIRST_IN_PROGRESS"},
		{status: executor.QueryIndeterminate, state: staging.Unknown, reason: "ASKED_FIRST_INDETERMINATE"},
		{status: "NEW", state: staging.Unknown, reason: "ASKED_FIRST_INDETERMINATE"},
		{status: executor.QueryNotApplied, err: errors.New("connection lost"), state: staging.Unknown, reason: "ASKED_FIRST_INDETERMINATE"},
	} {
		t.Run(string(tc.status), func(t *testing.T) {
			sent := 0
			exec := &scripted{
				execute: func(executor.Request) (json.RawMessage, error) {
					sent++
					return json.RawMessage(`{"applied":true}`), nil
				},
				query: func(executor.QueryRequest) (executor.QueryResult, error) {
					return executor.QueryResult{Status: tc.status}, tc.err
				},
			}
			r := newQueuedRig(t, exec, nil)
			r.svc.askFirst = true
			first := r.submit(t, "db1", "10")
			r.work(t)
			it := r.intent(t, "act_db1")
			if it.State != tc.state || it.FailureReason != tc.reason || sent != tc.sent || len(exec.asked) != 1 {
				t.Fatalf("%s %s, sent %d times, asked %d times", it.State, it.FailureReason, sent, len(exec.asked))
			}
			if q := exec.asked[0]; q.IdempotencyKey != first.IdempotencyKey || q.ActionHash != it.ActionHash {
				t.Errorf("asked about %+v", q)
			}
			if tc.state == staging.Unknown { // and it stays blocked
				again := rigRequest("db1", "10")
				again.ActionID = "act_again"
				if sub, err := r.svc.Submit(t.Context(), again); err != nil || !sub.Replayed || it.NextRunAt == nil {
					t.Errorf("submitted again: %+v, %v; next query %v", sub, err, it.NextRunAt)
				}
			}
		})
	}
}

func TestAskFirstNeedsAQueryEndpoint(t *testing.T) {
	r := newQueuedRig(t, &countingExec{}, nil)
	reg := r.reg()
	r.svc.askFirst = true
	if err := r.svc.RegisterAction(reg); err == nil {
		t.Error("a tool that nobody can ask about was accepted")
	}
}
