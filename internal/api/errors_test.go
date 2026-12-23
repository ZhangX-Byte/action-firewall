package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/firewall"
	"action-firewall/internal/identity"
	"action-firewall/internal/policy"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/memory"
	"action-firewall/internal/storage/mysql"
)

const (
	errCaller    = "caller-errors-token-01234567"
	errReviewer  = "approver-errors-tok-0123456"
	errRequester = "approver-alice-tok-01234567"
	rawLeak      = "dial tcp 10.0.0.5:3306: user af_app@secret-db.internal"
)

// faultStore fails the named calls and otherwise behaves like the real store.
type faultStore struct {
	*memory.Store
	create, get, transition, count error
}

func (f *faultStore) CreateIntent(ctx context.Context, in mysql.CreateIntentInput) (staging.Intent, staging.DecisionContext, error) {
	if f.create != nil {
		return staging.Intent{}, staging.DecisionContext{}, f.create
	}
	return f.Store.CreateIntent(ctx, in)
}

func (f *faultStore) GetIntent(ctx context.Context, tenantID, actionID string) (staging.Intent, error) {
	if f.get != nil {
		return staging.Intent{}, f.get
	}
	return f.Store.GetIntent(ctx, tenantID, actionID)
}

func (f *faultStore) Transition(ctx context.Context, in mysql.TransitionInput) (staging.Intent, error) {
	if f.transition != nil {
		return staging.Intent{}, f.transition
	}
	return f.Store.Transition(ctx, in)
}

func (f *faultStore) CountByState(ctx context.Context, tenantID string) (map[staging.State]int64, error) {
	if f.count != nil {
		return nil, f.count
	}
	return f.Store.CountByState(ctx, tenantID)
}

type errorRig struct {
	handler http.Handler
	store   *faultStore
	audit   *audit.Memory
	facts   *apiStaticFacts
	exec    *countingExec
}

func newErrorRig(t *testing.T, exec executor.Executor) *errorRig {
	t.Helper()
	def, err := envelope.LoadActionDefinition([]byte(`
tool: {name: update_limit, version: "1"}
target_type: acct
arguments:
  required: [limit]
  properties:
    limit: {type: integer, minimum: 1}
idempotency:
  key_arguments: [limit]
facts:
  requested: [owner_id, high_risk]
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(`
tool: {name: update_limit, version: "1"}
policies:
  - {id: risk, condition: 'facts["high_risk"] == true', decision: quarantine, reason_code: HIGH_RISK}
  - {id: large, condition: 'action.arguments["limit"] > 500', decision: approve, reason_code: LARGE, approval_route: finance}
  - {id: small, condition: 'action.arguments["limit"] > 0', decision: allow, reason_code: OK}
`), def)
	if err != nil {
		t.Fatal(err)
	}
	r := &errorRig{
		store: &faultStore{Store: memory.New()}, audit: &audit.Memory{},
		facts: &apiStaticFacts{owner: "alice"}, exec: &countingExec{},
	}
	if exec == nil {
		exec = r.exec
	}
	svc, err := firewall.New(firewall.Config{
		Store: r.store, Audit: r.audit, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{Engine: engine, Facts: r.facts, Executor: exec}); err != nil {
		t.Fatal(err)
	}
	callers, err := identity.NewStaticAPIKeys(map[string]identity.Binding{
		errCaller: {TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "alice"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approvers, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		errReviewer:  {ApproverID: "sec_1", TenantID: "t1", AllowedRoutes: []string{"*"}, CanManage: true},
		errRequester: {ApproverID: "Alice", TenantID: "t1", AllowedRoutes: []string{"*"}, CanManage: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		Service: svc, CallerAuth: callers, ApproverAuth: approvers,
		ReadAudit: func(audit.Query) ([]audit.Event, int, error) { return nil, 0, errors.New(rawLeak) },
	})
	if err != nil {
		t.Fatal(err)
	}
	r.handler = srv.Handler()
	return r
}

func (r *errorRig) do(method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)
	return rec
}

func submitBody(target, limit string) string {
	return `{"tool":{"name":"update_limit"},"target":{"type":"acct","id":"` + target + `"},"arguments":{"limit":` + limit + `}}`
}

func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

// assertUnavailable checks the 503 contract: fixed shape, nothing internal in
// the body, and exactly one log line that carries the same trace id.
func assertUnavailable(t *testing.T, rec *httptest.ResponseRecorder, logs *bytes.Buffer) {
	t.Helper()
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q: %v", rec.Body, err)
	}
	if rec.Code != http.StatusServiceUnavailable || body["error"] != "temporarily_unavailable" || body["trace_id"] == "" || len(body) != 2 {
		t.Fatalf("got %d %s, want 503 temporarily_unavailable with a trace_id", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "10.0.0.5") || strings.Contains(rec.Body.String(), "secret-db") {
		t.Fatalf("raw error leaked: %s", rec.Body)
	}
	if n := strings.Count(logs.String(), body["trace_id"]); n != 1 {
		t.Fatalf("trace id is on %d log lines, want 1:\n%s", n, logs)
	}
	if !strings.Contains(logs.String(), "10.0.0.5") {
		t.Fatalf("the log line does not explain the failure:\n%s", logs)
	}
}

func TestSubmitErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		name, token, body string
		create            error
		status            int
		code              string
	}{
		{name: "unauthenticated", token: "unknown-caller-token-0123", body: submitBody("a1", "10"), status: 401, code: "unauthorized"},
		{name: "unknown field", token: errCaller, body: `{"tool":{"name":"update_limit"},"actor":{"id":"root"}}`, status: 400, code: "invalid_action_body"},
		{name: "unknown tool", token: errCaller, body: `{"tool":{"name":"drop_everything"},"target":{"type":"acct","id":"a1"},"arguments":{}}`, status: 404, code: "unknown_tool"},
		{name: "tool version", token: errCaller, body: `{"tool":{"name":"update_limit","version":"9"},"target":{"type":"acct","id":"a1"},"arguments":{"limit":10}}`, status: 400, code: "tool_version_mismatch"},
		{name: "target type", token: errCaller, body: `{"tool":{"name":"update_limit"},"target":{"type":"db","id":"a1"},"arguments":{"limit":10}}`, status: 400, code: "invalid_target"},
		{name: "target id", token: errCaller, body: submitBody("a b", "10"), status: 400, code: "invalid_target"},
		{name: "argument type", token: errCaller, body: submitBody("a1", `"ten sk-leak"`), status: 400, code: "invalid_arguments"},
		{name: "argument range", token: errCaller, body: submitBody("a1", "0"), status: 400, code: "invalid_arguments"},
		{name: "evidence", token: errCaller, body: `{"tool":{"name":"update_limit"},"target":{"type":"acct","id":"a1"},"arguments":{"limit":10},"evidence_refs":["not valid"]}`, status: 400, code: "invalid_evidence_ref"},
		{name: "metadata", token: errCaller, body: `{"tool":{"name":"update_limit"},"target":{"type":"acct","id":"a1"},"arguments":{"limit":10},"intent_summary":"` + strings.Repeat("x", 600) + `"}`, status: 400, code: "action_metadata_too_large"},
		{name: "conflict", token: errCaller, body: submitBody("a1", "10"), create: &mysql.ConflictError{Current: staging.Executing}, status: 409, code: "conflict"},
		{name: "nonce replay", token: errCaller, body: submitBody("a1", "10"), create: mysql.ErrReplay, status: 409, code: "conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			r := newErrorRig(t, nil)
			r.store.create = tc.create
			rec := r.do("POST", "/v1/actions/submit", tc.token, tc.body)
			var body map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if rec.Code != tc.status || body["error"] != tc.code {
				t.Fatalf("got %d %s, want %d %s", rec.Code, rec.Body, tc.status, tc.code)
			}
			if strings.Contains(rec.Body.String(), "sk-leak") || strings.Contains(rec.Body.String(), "is not") {
				t.Fatalf("raw error text leaked: %s", rec.Body)
			}
			if logs.Len() != 0 {
				t.Fatalf("a caller mistake was logged as a failure: %s", logs)
			}
		})
	}
}

func TestInternalFailuresAreUnavailable(t *testing.T) {
	leak := errors.New(rawLeak)
	pending := func(t *testing.T, r *errorRig) string {
		rec := r.do("POST", "/v1/actions/submit", errCaller, submitBody("p1", "900"))
		var body struct {
			ActionID string `json:"action_id"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != http.StatusAccepted || body.ActionID == "" {
			t.Fatalf("submit: %d %s", rec.Code, rec.Body)
		}
		return body.ActionID
	}
	for _, tc := range []struct {
		name string
		call func(*testing.T, *errorRig) *httptest.ResponseRecorder
	}{
		{"submit store", func(_ *testing.T, r *errorRig) *httptest.ResponseRecorder {
			r.store.create = leak
			return r.do("POST", "/v1/actions/submit", errCaller, submitBody("a1", "10"))
		}},
		{"submit audit", func(_ *testing.T, r *errorRig) *httptest.ResponseRecorder {
			r.audit.Fail = leak
			return r.do("POST", "/v1/actions/submit", errCaller, submitBody("a1", "10"))
		}},
		{"get intent", func(_ *testing.T, r *errorRig) *httptest.ResponseRecorder {
			r.store.get = leak
			return r.do("GET", "/api/v1/intents/act_x", errReviewer, "")
		}},
		{"approve", func(t *testing.T, r *errorRig) *httptest.ResponseRecorder {
			id := pending(t, r)
			r.store.get = leak
			return r.do("POST", "/api/v1/intents/"+id+"/approve", errReviewer, `{"route_id":"finance"}`)
		}},
		{"stats", func(_ *testing.T, r *errorRig) *httptest.ResponseRecorder {
			r.store.count = leak
			return r.do("GET", "/api/v1/stats", errReviewer, "")
		}},
		{"audit search", func(_ *testing.T, r *errorRig) *httptest.ResponseRecorder {
			return r.do("GET", "/api/v1/audit", errReviewer, "")
		}},
		{"audit export", func(_ *testing.T, r *errorRig) *httptest.ResponseRecorder {
			return r.do("GET", "/api/v1/audit/export", errReviewer, "")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			assertUnavailable(t, tc.call(t, newErrorRig(t, nil)), logs)
		})
	}
}

// A result that was applied but could not be audited still answers 200; the
// reason must not expose where the audit file lives.
func TestAuditWarningIsACodeNotRawText(t *testing.T) {
	var r *errorRig
	r = newErrorRig(t, executorFunc(func(context.Context, executor.Request) (json.RawMessage, error) {
		r.audit.Fail = errors.New(rawLeak)
		return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
	}))
	rec := r.do("POST", "/v1/actions/submit", errCaller, submitBody("a1", "10"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"audit_error":"audit_append_failed"`) {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "10.0.0.5") {
		t.Fatalf("raw audit error leaked: %s", rec.Body)
	}
}

type executorFunc func(context.Context, executor.Request) (json.RawMessage, error)

func (f executorFunc) Execute(ctx context.Context, r executor.Request) (json.RawMessage, error) {
	return f(ctx, r)
}

func TestQuarantineReleaseByRequesterIsForbidden(t *testing.T) {
	r := newErrorRig(t, nil)
	r.facts.risk = true
	var sub restSubmitResponse
	_ = json.Unmarshal(r.do("POST", "/v1/actions/submit", errCaller, submitBody("q1", "10")).Body.Bytes(), &sub)
	path := "/api/v1/intents/" + sub.ActionID + "/release-quarantine"

	rec := r.do("POST", path, errRequester, `{"mode":"recheck","reason":"mine, trust me"}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"error":"SELF_REVIEW_FORBIDDEN"`) {
		t.Fatalf("got %d %s, want 403 SELF_REVIEW_FORBIDDEN", rec.Code, rec.Body)
	}
	if rec := r.do("POST", path, errReviewer, `{"mode":"approve","reason":"typo"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown mode: got %d %s, want 400", rec.Code, rec.Body)
	}
	if rec := r.do("POST", path, errRequester, `{"mode":"reject","reason":"withdrawn"}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"REJECTED"`) {
		t.Fatalf("requester could not reject: %d %s", rec.Code, rec.Body)
	}
	if r.exec.calls != 0 {
		t.Fatalf("executor ran %d times", r.exec.calls)
	}
}

func TestSanitizeDiagnosticKeepsWholeRunes(t *testing.T) {
	for pad := range 4 {
		got := sanitizeDiagnostic(errors.New(strings.Repeat("a", pad) + strings.Repeat("规则", 100)))
		if !utf8.ValidString(got) || len(got) > 256 || len(got) < 250 {
			t.Fatalf("pad %d: valid=%v len=%d", pad, utf8.ValidString(got), len(got))
		}
	}
}
