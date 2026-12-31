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

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
)

const (
	errCaller    = "caller-errors-token-01234567"
	errReviewer  = "approver-errors-tok-0123456"
	errRequester = "approver-alice-tok-01234567"
	errStranger  = "caller-mallory-token-012345"
	errFinance   = "approver-finance-tok-012345"
	errAdminAnn  = "approver-ann-token-01234567"
	errAdminBen  = "approver-ben-token-01234567"
	rawLeak      = "dial tcp 10.0.0.5:3306: user af_app@secret-db.internal"
)

// faultStore fails the named calls and otherwise behaves like the real store.
type faultStore struct {
	firewall.Store
	create, get, begin, count, search error
	exported                          int // events of an export before it fails with search
	chain                             func(afterSeq uint64) ([]audit.Record, error)
	policy                            error  // of every change of a release or activation
	replay                            func() // called when a validation reads actions
}

func (f *faultStore) ChangeRelease(ctx context.Context, in ports.ChangeReleaseInput) (release.Release, error) {
	if f.policy != nil {
		return release.Release{}, f.policy
	}
	return f.Store.ChangeRelease(ctx, in)
}

func (f *faultStore) ActivateRelease(ctx context.Context, in ports.ActivateInput) (ports.Activated, error) {
	if f.policy != nil {
		return ports.Activated{}, f.policy
	}
	return f.Store.ActivateRelease(ctx, in)
}

func (f *faultStore) GetIntents(ctx context.Context, ids []ports.IntentID) ([]staging.Intent, error) {
	if f.replay != nil {
		f.replay()
	}
	return f.Store.GetIntents(ctx, ids)
}

func (f *faultStore) StageIntent(ctx context.Context, in ports.StageInput) (ports.StageResult, error) {
	if f.create != nil {
		return ports.StageResult{}, f.create
	}
	return f.Store.StageIntent(ctx, in)
}

func (f *faultStore) GetIntent(ctx context.Context, tenantID, actionID string) (staging.Intent, error) {
	if f.get != nil {
		return staging.Intent{}, f.get
	}
	return f.Store.GetIntent(ctx, tenantID, actionID)
}

func (f *faultStore) BeginExecution(ctx context.Context, in ports.BeginInput) (staging.Intent, error) {
	if f.begin != nil {
		return staging.Intent{}, f.begin
	}
	return f.Store.BeginExecution(ctx, in)
}

func (f *faultStore) CountByState(ctx context.Context, tenantID string) (map[staging.State]int64, error) {
	if f.count != nil {
		return nil, f.count
	}
	return f.Store.CountByState(ctx, tenantID)
}

func (f *faultStore) SearchAudit(ctx context.Context, q audit.Query) ([]audit.Event, int, error) {
	if f.search != nil {
		return nil, 0, f.search
	}
	return f.Store.SearchAudit(ctx, q)
}

func (f *faultStore) ExportAudit(ctx context.Context, q audit.Query, each func(audit.Event) error) error {
	if f.search != nil && f.exported == 0 {
		return f.search
	}
	n := 0
	return f.Store.ExportAudit(ctx, q, func(ev audit.Event) error {
		if n++; f.search != nil && n > f.exported {
			return f.search
		}
		return each(ev)
	})
}

func (f *faultStore) AuditChain(ctx context.Context, tenantID, actionID string, afterSeq uint64, limit int) ([]audit.Record, error) {
	if f.chain != nil {
		return f.chain(afterSeq)
	}
	return f.Store.AuditChain(ctx, tenantID, actionID, afterSeq, limit)
}

type errorRig struct {
	handler http.Handler
	server  *Server
	svc     *firewall.Service
	store   *faultStore
	audit   *audit.Memory
	facts   *apiStaticFacts
	exec    *countingExec
}

func newErrorRig(t *testing.T, exec executor.Executor, edits ...func(*firewall.Config, *firewall.ActionRegistration)) *errorRig {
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
  - {id: huge, condition: 'action.arguments["limit"] > 5000', decision: approve, reason_code: HUGE, approval_route: security}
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
	cfg := firewall.Config{Store: r.store, Audit: r.audit, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef")}
	reg := firewall.ActionRegistration{Engine: engine, Facts: r.facts, Executor: exec}
	for _, edit := range edits {
		edit(&cfg, &reg)
	}
	svc, err := firewall.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(reg); err != nil {
		t.Fatal(err)
	}
	callers, err := identity.NewStaticAPIKeys(map[string]identity.Binding{
		errCaller:   {TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		errStranger: {TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "mallory"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approvers, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		errReviewer:  {ApproverID: "sec_1", TenantID: "t1", AllowedRoutes: []string{"*"}, CanManage: true},
		errRequester: {ApproverID: "Alice", TenantID: "t1", AllowedRoutes: []string{"*"}, CanManage: true},
		errFinance:   {ApproverID: "fin_1", TenantID: "t1", AllowedRoutes: []string{"finance"}},
		errAdminAnn:  {ApproverID: "ann", TenantID: "t1", PolicyAdmin: true},
		errAdminBen:  {ApproverID: "ben", TenantID: "t2", PolicyAdmin: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		Service: svc, CallerAuth: callers, ApproverAuth: approvers,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.handler, r.svc = srv.Handler(), svc
	r.server = srv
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

func TestConsoleBrowserHeaders(t *testing.T) {
	r := newErrorRig(t, nil)
	for _, path := range []string{"/", "/api/v1/meta", "/api/v1/demo/bootstrap"} {
		rec := r.do("GET", path, "", "")
		h := rec.Header()
		if h.Get("X-Frame-Options") != "DENY" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("%s: missing security headers", path)
		}
		for _, directive := range []string{"default-src 'self';", "script-src 'self';", "object-src 'none';", "frame-ancestors 'none';", "base-uri 'none';"} {
			if !strings.Contains(h.Get("Content-Security-Policy"), directive) {
				t.Errorf("%s: missing %s", path, directive)
			}
		}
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
		{name: "conflict", token: errCaller, body: submitBody("a1", "10"), create: &ports.ConflictError{Current: staging.Executing}, status: 409, code: "conflict"},
		{name: "nonce replay", token: errCaller, body: submitBody("a1", "10"), create: ports.ErrReplay, status: 409, code: "conflict"},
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
		{"submit execution", func(_ *testing.T, r *errorRig) *httptest.ResponseRecorder {
			r.store.begin = leak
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
			r.store.search = leak
			return r.do("GET", "/api/v1/audit", errReviewer, "")
		}},
		{"audit export", func(_ *testing.T, r *errorRig) *httptest.ResponseRecorder {
			r.store.search = leak
			return r.do("GET", "/api/v1/audit/export", errReviewer, "")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			assertUnavailable(t, tc.call(t, newErrorRig(t, nil)), logs)
		})
	}
}

// Losing the copy of the audit log does not fail the request; the warning must
// not expose where the file lives.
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
