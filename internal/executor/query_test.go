package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
)

var (
	quiet      = log.New(io.Discard, "", 0)
	credSecret = []byte("01234567890123456789012345678901")
)

func queryRequest() QueryRequest {
	return QueryRequest{TenantID: "t1", ActionID: "act_1", AttemptID: "att_1", IdempotencyKey: "key_1", ActionHash: "hash_1", Credential: "cred_q"}
}

func TestHTTPQuery(t *testing.T) {
	const wantBody = `{"protocol":"exec/v2","tenant_id":"t1","action_id":"act_1","attempt_id":"att_1","idempotency_key":"key_1","action_hash":"hash_1"}`
	reply := func(result string) string {
		return `{"protocol":"exec/v2","idempotency_key":"key_1","result":` + result + `,"detail":{"receipt_id":"r1","api_key":"abc"}}`
	}
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   QueryStatus
		reason string
	}{
		{"applied", 200, reply(`"APPLIED"`), QueryApplied, ""},
		{"not applied", 200, reply(`"NOT_APPLIED"`), QueryNotApplied, ""},
		{"rejected", 200, reply(`"REJECTED"`), QueryRejected, ""},
		{"in progress", 200, reply(`"IN_PROGRESS"`), QueryInProgress, ""},
		{"indeterminate", 200, reply(`"INDETERMINATE"`), QueryIndeterminate, ""},
		{"without a detail", 200, `{"protocol":"exec/v2","idempotency_key":"key_1","result":"APPLIED"}`, QueryApplied, ""},
		{"unknown value", 200, reply(`"DONE"`), QueryIndeterminate, "UNKNOWN_RESULT"},
		{"lower case", 200, reply(`"applied"`), QueryIndeterminate, "UNKNOWN_RESULT"},
		{"null", 200, reply(`null`), QueryIndeterminate, "UNKNOWN_RESULT"},
		{"number", 200, reply(`1`), QueryIndeterminate, "MALFORMED_ANSWER"},
		{"missing echo", 200, `{"protocol":"exec/v2","result":"NOT_APPLIED"}`, QueryIndeterminate, "ECHO_MISMATCH"},
		{"foreign echo", 200, `{"protocol":"exec/v2","idempotency_key":"key_2","result":"NOT_APPLIED"}`, QueryIndeterminate, "ECHO_MISMATCH"},
		{"missing protocol", 200, `{"idempotency_key":"key_1","result":"APPLIED"}`, QueryIndeterminate, "PROTOCOL_MISMATCH"},
		{"other protocol", 200, `{"protocol":"exec/v3","idempotency_key":"key_1","result":"APPLIED"}`, QueryIndeterminate, "PROTOCOL_MISMATCH"},
		{"unknown field", 200, `{"protocol":"exec/v2","idempotency_key":"key_1","result":"APPLIED","dry_run":true}`, QueryIndeterminate, "MALFORMED_ANSWER"},
		{"trailing data", 200, reply(`"APPLIED"`) + `}`, QueryIndeterminate, "MALFORMED_ANSWER"},
		{"empty", 200, ``, QueryIndeterminate, "MALFORMED_ANSWER"},
		{"html", 200, `<html>`, QueryIndeterminate, "MALFORMED_ANSWER"},
		{"too large", 200, `{"protocol":"exec/v2","idempotency_key":"key_1","result":"APPLIED","detail":"` + strings.Repeat("x", 64<<10) + `"}`, QueryIndeterminate, "ANSWER_TOO_LARGE"},
		// An absent endpoint says nothing about the action.
		{"not found", 404, reply(`"NOT_APPLIED"`), QueryIndeterminate, "HTTP_404"},
		{"created", 201, reply(`"APPLIED"`), QueryIndeterminate, "HTTP_201"},
		{"unavailable", 503, reply(`"APPLIED"`), QueryIndeterminate, "HTTP_503"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if r.Method != http.MethodPost || r.URL.Path != "/query" || string(body) != wantBody || r.Header.Get("Authorization") != "Bearer cred_q" ||
				r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("%s: %s %s %v\n%s", tc.name, r.Method, r.URL.Path, r.Header, body)
			}
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		q := HTTPQueryExecutor{HTTPExecutor: HTTPExecutor{Endpoint: srv.URL + "/execute"}, QueryEndpoint: srv.URL + "/query", VerifiesCredential: true}
		got := RunQuery(context.Background(), q, queryRequest())
		if got.Status != tc.want || got.Reason != tc.reason || !got.VerifiesCredential {
			t.Errorf("%s: %+v, want %s %s", tc.name, got, tc.want, tc.reason)
		}
		if tc.want != QueryIndeterminate && tc.name != "without a detail" && string(got.Detail) != `{"api_key":"[REDACTED]","receipt_id":"r1"}` {
			t.Errorf("%s: detail = %s", tc.name, got.Detail)
		}
		srv.Close()
	}
}

func TestHTTPQueryNeverFollowsRedirectsAndReportsFailures(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached.Add(1) }))
	defer other.Close()
	redirecting := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer redirecting.Close()
	q := HTTPQueryExecutor{QueryEndpoint: redirecting.URL}
	if got := RunQuery(context.Background(), q, queryRequest()); got.Status != QueryIndeterminate || got.Reason != "HTTP_307" || reached.Load() != 0 {
		t.Errorf("redirect: %+v, target reached %d times", got, reached.Load())
	}
	q.QueryEndpoint = "http://" + freePort(t)
	if got, err := q.Query(context.Background(), queryRequest()); got.Status != QueryIndeterminate || err == nil {
		t.Errorf("unreachable: %+v, %v", got, err)
	}
	q.QueryEndpoint = ""
	if got := RunQuery(context.Background(), q, queryRequest()); got.Status != QueryIndeterminate || got.Reason != "QUERY_FAILED" {
		t.Errorf("no endpoint: %+v", got)
	}
	// An empty key would match a missing echo.
	incomplete := queryRequest()
	incomplete.IdempotencyKey = ""
	q.QueryEndpoint = other.URL
	if got := RunQuery(context.Background(), q, incomplete); got.Status != QueryIndeterminate || got.Reason != "INCOMPLETE_QUERY" || reached.Load() != 0 {
		t.Errorf("incomplete: %+v, reached %d times", got, reached.Load())
	}
}

type querierFunc func() (QueryResult, error)

func (f querierFunc) Query(context.Context, QueryRequest) (QueryResult, error) { return f() }

func TestRunQueryTrustsOnlyClearAnswers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		q      Querier
		want   QueryStatus
		reason string
	}{
		{"nil", nil, QueryIndeterminate, "QUERY_UNSUPPORTED"},
		{"error next to a result", querierFunc(func() (QueryResult, error) { return QueryResult{Status: QueryNotApplied}, errors.New("x") }), QueryIndeterminate, "QUERY_FAILED"},
		{"panic", querierFunc(func() (QueryResult, error) { panic("boom") }), QueryIndeterminate, "QUERY_PANICKED"},
		{"zero value", querierFunc(func() (QueryResult, error) { return QueryResult{}, nil }), QueryIndeterminate, "UNKNOWN_RESULT"},
		{"clear", querierFunc(func() (QueryResult, error) { return QueryResult{Status: QueryApplied}, nil }), QueryApplied, ""},
	} {
		if got := RunQuery(context.Background(), tc.q, queryRequest()); got.Status != tc.want || got.Reason != tc.reason {
			t.Errorf("%s: %+v, want %s %s", tc.name, got, tc.want, tc.reason)
		}
	}
	// The type says whether an executor can be asked.
	if _, ok := Executor(HTTPExecutor{}).(Querier); ok {
		t.Error("exec/v1 has no query")
	}
	if _, ok := Executor(HTTPQueryExecutor{}).(Querier); !ok {
		t.Error("exec/v2 must have a query")
	}
}

func TestCredentialPurpose(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 4, 0, time.UTC)
	scope := CredentialScope{
		TenantID: "tenant_a", ActionID: "act_1", AttemptID: "att_1", Tool: "refund_order",
		Target: envelope.TargetRef{Type: "order", ID: "o1"}, ActionHash: "hash_1", ExpiresAt: now.Add(time.Second),
	}
	// Issued by v0.3.2. Downstreams with their own implementation depend on it.
	const v03 = "eyJ0ZW5hbnRfaWQiOiJ0ZW5hbnRfYSIsImFjdGlvbl9pZCI6ImFjdF8xIiwiYXR0ZW1wdF9pZCI6ImF0dF8xIiwidG9vbCI6InJlZnVuZF9vcmRlciIsInRhcmdldCI6" +
		"eyJ0eXBlIjoib3JkZXIiLCJpZCI6Im8xIn0sImFjdGlvbl9oYXNoIjoiaGFzaF8xIiwiZXhwIjoiMjAyNi0wMS0wMlQwMzowNDowNVoifQ" +
		".aoodkseeH_8xul7guk6CZFAgtd5MuMlBdfyW7k_vmt4"
	write, err := IssueCredential(credSecret, scope)
	if err != nil || write != v03 {
		t.Fatalf("write credential = %s, %v", write, err)
	}
	if got, err := VerifyCredential(credSecret, "Bearer "+v03, now); err != nil || got != scope {
		t.Fatalf("VerifyCredential = %+v, %v", got, err)
	}
	if _, err := VerifyQueryCredential(credSecret, write, now); !errors.Is(err, ErrInvalidCredential) {
		t.Errorf("a write credential answered a query: %v", err)
	}

	queryScope := scope
	queryScope.Purpose = PurposeQuery
	query, err := IssueCredential(credSecret, queryScope)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := VerifyQueryCredential(credSecret, "Bearer "+query, now); err != nil || got != queryScope {
		t.Fatalf("VerifyQueryCredential = %+v, %v", got, err)
	}
	if _, err := VerifyCredential(credSecret, query, now); !errors.Is(err, ErrInvalidCredential) {
		t.Errorf("a query credential authorized a write: %v", err)
	}
	if _, err := VerifyQueryCredential(credSecret, query, now.Add(time.Second)); !errors.Is(err, ErrInvalidCredential) {
		t.Errorf("an expired query credential was accepted: %v", err)
	}
	// A verifier that has never heard of a purpose checks only the plain HMAC of
	// the payload. It must refuse the query credential too.
	payload, signature, _ := strings.Cut(query, ".")
	if signature == credentialMAC(credSecret, PurposeExecute, payload) {
		t.Error("the signature of a query credential is that of a write credential")
	}
	// Signed like a write credential, but marked for queries.
	mixed := payload + "." + credentialMAC(credSecret, PurposeExecute, payload)
	if _, err := VerifyCredential(credSecret, mixed, now); !errors.Is(err, ErrInvalidCredential) {
		t.Errorf("a scope with a purpose authorized a write: %v", err)
	}
	queryScope.Purpose = "admin"
	if _, err := IssueCredential(credSecret, queryScope); err == nil {
		t.Error("an unknown purpose was signed")
	}
	if raw, _ := json.Marshal(scope); strings.Contains(string(raw), "purpose") {
		t.Errorf("write scope = %s", raw)
	}
}
