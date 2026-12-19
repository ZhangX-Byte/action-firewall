package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"action-firewall/internal/envelope"
	"action-firewall/internal/staging"
)

type fakeExecutor struct {
	result json.RawMessage
	err    error
}

func (f fakeExecutor) Execute(context.Context, Request) (json.RawMessage, error) {
	return f.result, f.err
}

func TestTimeoutProducesUnknown(t *testing.T) {
	outcome := Run(context.Background(), fakeExecutor{err: context.DeadlineExceeded}, Request{})
	if outcome.State != staging.Unknown || outcome.FailureClass != staging.FailureDownstreamTimeout {
		t.Fatalf("timeout outcome = %#v", outcome)
	}
	if err := staging.ValidateTransition(outcome.State, staging.Executing); err != staging.ErrUnknownExecution {
		t.Fatalf("UNKNOWN was retryable: %v", err)
	}
}

func TestDefiniteRejectionProducesFailed(t *testing.T) {
	outcome := Run(context.Background(), fakeExecutor{err: fmt.Errorf("%w: bad status", ErrRejected)}, Request{})
	if outcome.State != staging.Failed || outcome.FailureClass != staging.FailureDownstreamRejected {
		t.Fatalf("failure outcome = %#v", outcome)
	}
}

func TestSuccessAndScopedCredential(t *testing.T) {
	outcome := Run(context.Background(), fakeExecutor{result: json.RawMessage(`{"status":"ok"}`)}, Request{})
	if outcome.State != staging.Succeeded || string(outcome.Result) != `{"status":"ok"}` {
		t.Fatalf("success outcome = %#v", outcome)
	}

	secret := []byte("01234567890123456789012345678901")
	now := time.Now().UTC()
	scope := CredentialScope{
		TenantID: "tenant_a", ActionID: "act_1", AttemptID: "att_1",
		Tool: "update_quota", Target: envelope.TargetRef{Type: "project", ID: "p1"},
		ActionHash: "hash_1", ExpiresAt: now.Add(time.Minute),
	}
	cred, err := IssueCredential(secret, scope)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyCredential(secret, "Bearer "+cred, now)
	if err != nil || verified != scope {
		t.Fatalf("verified = %+v, err = %v", verified, err)
	}
}
