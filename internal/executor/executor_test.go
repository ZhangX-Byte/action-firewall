package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

type fakeExecutor struct {
	result json.RawMessage
	err    error
}

func (f fakeExecutor) Execute(context.Context, Request) (json.RawMessage, error) {
	return f.result, f.err
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func makeHTTPResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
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
	outcome := Run(context.Background(), fakeExecutor{result: json.RawMessage(`{"status":"SUCCEEDED"}`)}, Request{})
	if outcome.State != staging.Succeeded || string(outcome.Result) != `{"status":"SUCCEEDED"}` {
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

func TestHTTPExecutorStructured2xxAnd202Classification(t *testing.T) {
	baseReq := Request{
		Envelope: envelope.ActionEnvelope{
			ActionID:       "act_1",
			TrustedContext: envelope.TrustedContext{TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "u1"}},
			Action: envelope.UntrustedAction{
				Tool:      envelope.ToolRef{Name: "settle_payee", Version: "1"},
				Target:    envelope.TargetRef{Type: "payee", ID: "p1"},
				Arguments: json.RawMessage(`{"amount_minor":100}`),
			},
		},
		ActionHash:        strings.Repeat("a", 64),
		IdempotencyKey:    strings.Repeat("b", 64),
		FactSourceVersion: "v1",
		AttemptID:         "att_1",
		Credential:        "cred_1",
	}

	cases := []struct {
		name        string
		statusCode  int
		body        string
		wantState   staging.State
		wantClass   string
		wantReason  string
		releaseSlot bool
	}{
		{
			name:        "200 explicit SUCCEEDED",
			statusCode:  http.StatusOK,
			body:        `{"status":"SUCCEEDED","receipt_id":"r_1","code":0,"ok":true}`,
			wantState:   staging.Succeeded,
			releaseSlot: false,
		},
		{
			name:        "201 explicit COMPLETED",
			statusCode:  http.StatusCreated,
			body:        `{"status":"COMPLETED","receipt_id":"r_2"}`,
			wantState:   staging.Succeeded,
			releaseSlot: false,
		},
		{
			name:        "200 business ok=false",
			statusCode:  http.StatusOK,
			body:        `{"ok":false,"message":"declined"}`,
			wantState:   staging.Failed,
			wantClass:   staging.FailureDownstreamRejected,
			wantReason:  "DOWNSTREAM_REJECTED",
			releaseSlot: true,
		},
		{
			name:        "200 business non-zero numeric code",
			statusCode:  http.StatusOK,
			body:        `{"code":5001,"message":"limit exceeded"}`,
			wantState:   staging.Failed,
			wantClass:   staging.FailureDownstreamRejected,
			wantReason:  "DOWNSTREAM_REJECTED",
			releaseSlot: true,
		},
		{
			name:        "200 business non-empty error_code",
			statusCode:  http.StatusOK,
			body:        `{"error_code":"ERR_BALANCE"}`,
			wantState:   staging.Failed,
			wantClass:   staging.FailureDownstreamRejected,
			wantReason:  "DOWNSTREAM_REJECTED",
			releaseSlot: true,
		},
		{
			name:       "contradiction: SUCCEEDED with the code 200",
			statusCode: http.StatusOK,
			body:       `{"status":"SUCCEEDED","code":200,"receipt_id":"r_1"}`,
			wantState:  staging.Unknown,
			wantClass:  staging.FailureDownstreamTimeout,
			wantReason: "DOWNSTREAM_AMBIGUOUS",
		},
		{
			name:       "contradiction: SUCCEEDED with ok=false",
			statusCode: http.StatusOK,
			body:       `{"status":"SUCCEEDED","ok":false}`,
			wantState:  staging.Unknown,
			wantClass:  staging.FailureDownstreamTimeout,
			wantReason: "DOWNSTREAM_AMBIGUOUS",
		},
		{
			name:       "contradiction: completed with an error_code",
			statusCode: http.StatusOK,
			body:       `{"status":" completed ","error_code":"W_LIMIT_NEAR"}`,
			wantState:  staging.Unknown,
			wantClass:  staging.FailureDownstreamTimeout,
			wantReason: "DOWNSTREAM_AMBIGUOUS",
		},
		{
			name:       "contradiction: PROCESSING with a code",
			statusCode: http.StatusOK,
			body:       `{"status":"PROCESSING","code":1001}`,
			wantState:  staging.Unknown,
			wantClass:  staging.FailureDownstreamTimeout,
			wantReason: "DOWNSTREAM_AMBIGUOUS",
		},
		{
			name:       "contradiction: ACCEPTED with an error",
			statusCode: http.StatusOK,
			body:       `{"status":"ACCEPTED","error":"slow"}`,
			wantState:  staging.Unknown,
			wantClass:  staging.FailureDownstreamTimeout,
			wantReason: "DOWNSTREAM_AMBIGUOUS",
		},
		{
			name:        "200 status=FAILED with a code",
			statusCode:  http.StatusOK,
			body:        `{"status":"FAILED","code":200}`,
			wantState:   staging.Failed,
			wantClass:   staging.FailureDownstreamRejected,
			wantReason:  "DOWNSTREAM_REJECTED",
			releaseSlot: true,
		},
		{
			name:        "200 explicit status=FAILED",
			statusCode:  http.StatusOK,
			body:        `{"status":"FAILED","error":"bank rejected"}`,
			wantState:   staging.Failed,
			wantClass:   staging.FailureDownstreamRejected,
			wantReason:  "DOWNSTREAM_REJECTED",
			releaseSlot: true,
		},
		{
			name:        "200 explicit status=REJECTED",
			statusCode:  http.StatusOK,
			body:        `{"status":"REJECTED"}`,
			wantState:   staging.Failed,
			wantClass:   staging.FailureDownstreamRejected,
			wantReason:  "DOWNSTREAM_REJECTED",
			releaseSlot: true,
		},
		{
			name:        "200 async status=PROCESSING",
			statusCode:  http.StatusOK,
			body:        `{"status":"PROCESSING","channel_ref":"ch_123"}`,
			wantState:   staging.Unknown,
			wantClass:   staging.FailureDownstreamPending,
			wantReason:  "DOWNSTREAM_PENDING",
			releaseSlot: false,
		},
		{
			name:        "200 async status=PENDING",
			statusCode:  http.StatusOK,
			body:        `{"status":"PENDING"}`,
			wantState:   staging.Unknown,
			wantClass:   staging.FailureDownstreamPending,
			wantReason:  "DOWNSTREAM_PENDING",
			releaseSlot: false,
		},
		{
			name:        "202 Accepted maps to UNKNOWN/DOWNSTREAM_PENDING",
			statusCode:  http.StatusAccepted,
			body:        `{"status":"ACCEPTED","approval_token":"af_syn_secret_202"}`,
			wantState:   staging.Unknown,
			wantClass:   staging.FailureDownstreamPending,
			wantReason:  "DOWNSTREAM_PENDING",
			releaseSlot: false,
		},
		{
			name:        "200 malformed non-JSON body maps conservatively to UNKNOWN",
			statusCode:  http.StatusOK,
			body:        `<html>ok</html>`,
			wantState:   staging.Unknown,
			wantClass:   staging.FailureDownstreamTimeout,
			wantReason:  "DOWNSTREAM_AMBIGUOUS",
			releaseSlot: false,
		},
		{
			name:        "200 JSON with trailing data maps conservatively to UNKNOWN",
			statusCode:  http.StatusOK,
			body:        `{"status":"SUCCEEDED"} trailing`,
			wantState:   staging.Unknown,
			wantClass:   staging.FailureDownstreamTimeout,
			wantReason:  "DOWNSTREAM_AMBIGUOUS",
			releaseSlot: false,
		},
		{
			name:        "200 missing status field maps conservatively to UNKNOWN",
			statusCode:  http.StatusOK,
			body:        `{"received":true}`,
			wantState:   staging.Unknown,
			wantClass:   staging.FailureDownstreamTimeout,
			wantReason:  "DOWNSTREAM_AMBIGUOUS",
			releaseSlot: false,
		},
		{
			name:        "409 Conflict maps to FAILED/DOWNSTREAM_VERSION_CONFLICT",
			statusCode:  http.StatusConflict,
			body:        `{"error":"version mismatch"}`,
			wantState:   staging.Failed,
			wantClass:   staging.FailureDownstreamRejected,
			wantReason:  "DOWNSTREAM_VERSION_CONFLICT",
			releaseSlot: true,
		},
		{
			name:        "504 Gateway Timeout maps to UNKNOWN/DOWNSTREAM_TIMEOUT",
			statusCode:  http.StatusGatewayTimeout,
			body:        `gateway timeout`,
			wantState:   staging.Unknown,
			wantClass:   staging.FailureDownstreamTimeout,
			wantReason:  "DOWNSTREAM_TIMEOUT",
			releaseSlot: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ex := HTTPExecutor{
				Endpoint: "https://downstream.invalid/execute",
				Client: &http.Client{
					Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
						return makeHTTPResponse(tc.statusCode, tc.body), nil
					}),
				},
			}
			out := Run(context.Background(), ex, baseReq)
			if out.State != tc.wantState || out.FailureClass != tc.wantClass || out.FailureReason != tc.wantReason {
				t.Fatalf("got state=%s class=%s reason=%s, want state=%s class=%s reason=%s",
					out.State, out.FailureClass, out.FailureReason, tc.wantState, tc.wantClass, tc.wantReason)
			}
			if gotRelease := staging.ReleasesIdempotencySlot(out.State, out.FailureClass); gotRelease != tc.releaseSlot {
				t.Fatalf("ReleasesIdempotencySlot(%s, %s) = %v, want %v", out.State, out.FailureClass, gotRelease, tc.releaseSlot)
			}
			if out.State == staging.Unknown {
				if err := staging.ValidateTransition(out.State, staging.Executing); err != staging.ErrUnknownExecution {
					t.Fatalf("UNKNOWN outcome must not be auto-retryable, got %v", err)
				}
			}
			if strings.Contains(string(out.Result), "af_syn_secret_202") {
				t.Fatalf("error response payload leaked synthetic secret: %s", string(out.Result))
			}
		})
	}
}
