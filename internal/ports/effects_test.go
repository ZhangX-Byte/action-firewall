package ports

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func TestBuildEffects(t *testing.T) {
	after := staging.Intent{TenantID: "tenant_a", ActionID: "act_1", State: staging.Executing, ExecutionAttemptID: "att_1"}
	event := audit.Event{TenantID: "tenant_a", ActionID: "act_1", EventType: "action.x", State: "EXECUTING"}
	foreign, otherState := event, event
	foreign.TenantID, otherState.State = "tenant_b", "APPROVED"
	start := &AttemptChange{Start: &AttemptStart{WorkerID: "w1", CredentialExpiresAt: time.Unix(1, 0)}}
	finish := &AttemptChange{Finish: &AttemptFinish{}}
	query := &AttemptChange{Query: &AttemptQuery{Result: "APPLIED"}}

	for name, tc := range map[string]struct {
		fx   Effects
		rule AttemptRule
		ok   bool
	}{
		"event only":               {Effects{Audit: []audit.Event{event}}, NoAttemptChange, true},
		"extra event":              {Effects{Audit: []audit.Event{otherState, event}}, NoAttemptChange, true},
		"nothing":                  {Effects{}, NoAttemptChange, false},
		"event of another state":   {Effects{Audit: []audit.Event{otherState}}, NoAttemptChange, false},
		"event of another tenant":  {Effects{Audit: []audit.Event{event, foreign}}, NoAttemptChange, false},
		"message":                  {Effects{Audit: []audit.Event{event}, Outbox: []OutboxMessage{{Kind: "result", Payload: json.RawMessage(`{}`)}}}, NoAttemptChange, true},
		"message without kind":     {Effects{Audit: []audit.Event{event}, Outbox: []OutboxMessage{{Payload: json.RawMessage(`{}`)}}}, NoAttemptChange, false},
		"message without payload":  {Effects{Audit: []audit.Event{event}, Outbox: []OutboxMessage{{Kind: "result"}}}, NoAttemptChange, false},
		"start":                    {Effects{Audit: []audit.Event{event}, Attempt: start}, StartsAttempt, true},
		"start missing":            {Effects{Audit: []audit.Event{event}}, StartsAttempt, false},
		"start without expiry":     {Effects{Audit: []audit.Event{event}, Attempt: &AttemptChange{Start: &AttemptStart{WorkerID: "w1"}}}, StartsAttempt, false},
		"finish instead of start":  {Effects{Audit: []audit.Event{event}, Attempt: finish}, StartsAttempt, false},
		"start and finish at once": {Effects{Audit: []audit.Event{event}, Attempt: &AttemptChange{Start: start.Start, Finish: finish.Finish}}, StartsAttempt, false},
		"finish":                   {Effects{Audit: []audit.Event{event}, Attempt: finish}, FinishesAttempt, true},
		"finish missing":           {Effects{Audit: []audit.Event{event}}, FinishesAttempt, false},
		"query":                    {Effects{Audit: []audit.Event{event}, Attempt: query}, MayQueryAttempt, true},
		"query is optional":        {Effects{Audit: []audit.Event{event}}, MayQueryAttempt, true},
		"unexpected change":        {Effects{Audit: []audit.Event{event}, Attempt: query}, NoAttemptChange, false},
		"empty change":             {Effects{Audit: []audit.Event{event}, Attempt: &AttemptChange{}}, MayQueryAttempt, false},
	} {
		_, err := BuildEffects(func(staging.Intent) (Effects, error) { return tc.fx, nil }, after, tc.rule)
		if tc.ok && err != nil || !tc.ok && !errors.Is(err, ErrInvalidEffects) {
			t.Errorf("%s: got %v, valid: %v", name, err, tc.ok)
		}
	}

	// An execution of v0.3 may have no attempt to query, but cannot start or finish one.
	old := after
	old.ExecutionAttemptID = ""
	for rule, tc := range map[AttemptRule]struct {
		change *AttemptChange
		ok     bool
	}{MayQueryAttempt: {query, true}, StartsAttempt: {start, false}, FinishesAttempt: {finish, false}} {
		_, err := BuildEffects(func(staging.Intent) (Effects, error) {
			return Effects{Audit: []audit.Event{event}, Attempt: tc.change}, nil
		}, old, rule)
		if tc.ok != (err == nil) {
			t.Errorf("rule %d without an attempt = %v, valid: %v", rule, err, tc.ok)
		}
	}

	if _, err := BuildEffects(nil, after, NoAttemptChange); !errors.Is(err, ErrInvalidEffects) {
		t.Errorf("a missing callback must be refused, got %v", err)
	}
	boom := errors.New("boom")
	if _, err := BuildEffects(func(staging.Intent) (Effects, error) { return Effects{}, boom }, after, NoAttemptChange); !errors.Is(err, boom) {
		t.Errorf("the callback error must be returned, got %v", err)
	}
}

func TestOutcomeOf(t *testing.T) {
	for _, tc := range []struct {
		to    staging.State
		class string
		want  AttemptOutcome
	}{
		{staging.Succeeded, "", AttemptSucceeded},
		{staging.Failed, staging.FailureDownstreamRejected, AttemptRejected},
		{staging.Failed, staging.FailurePreExecution, AttemptNotSent},
		{staging.Unknown, staging.FailureDownstreamTimeout, AttemptUnknown},
		{staging.Unknown, staging.FailureDownstreamPending, AttemptUnknown},
		// A person or a query says these, never an execution.
		{staging.Failed, staging.FailureNotApplied, ""},
		{staging.Failed, staging.FailureManualReconciled, ""},
		{staging.Failed, "", ""},
		{staging.Unknown, "", ""},
		{staging.Succeeded, staging.FailurePreExecution, ""},
		{staging.Approved, "", ""},
	} {
		if got, ok := OutcomeOf(tc.to, tc.class); got != tc.want || ok != (tc.want != "") {
			t.Errorf("OutcomeOf(%s, %q) = %q, %v, want %q", tc.to, tc.class, got, ok, tc.want)
		}
	}
}
