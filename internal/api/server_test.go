package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/facts"
	"action-firewall/internal/firewall"
	"action-firewall/internal/identity"
	"action-firewall/internal/policy"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
	"action-firewall/internal/webui"
)

type apiMemStore struct {
	mu      sync.Mutex
	intents map[string]staging.Intent
	slots   map[string]string
	grants  map[string][]staging.ApprovalGrant
}

func newAPIMemStore() *apiMemStore {
	return &apiMemStore{
		intents: map[string]staging.Intent{},
		slots:   map[string]string{},
		grants:  map[string][]staging.ApprovalGrant{},
	}
}

func mk(t, a string) string { return t + "\x00" + a }

func (m *apiMemStore) CreateIntent(_ context.Context, in mysql.CreateIntentInput) (staging.Intent, staging.DecisionContext, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it := in.Intent
	sk := mk(it.TenantID, it.IdempotencyKey)
	var dc staging.DecisionContext
	if hid, ok := m.slots[sk]; ok {
		if h, ex := m.intents[mk(it.TenantID, hid)]; ex {
			dc.Holder = &h
			dc.KeySeen = !staging.ReleasesIdempotencySlot(h.State, h.FailureClass)
		}
	}
	dc.Counters = map[string]int64{}
	d, err := in.Decide(dc)
	if err != nil {
		return staging.Intent{}, dc, err
	}
	it.State = d.State
	it.FailureReason = d.FailureReason
	it.RequiredRoutes = append([]string(nil), d.RequiredRoutes...)
	it.ResultPayload = d.ResultPayload
	it.ExecutorID = d.ExecutorID
	it.ExecutionAttemptID = d.AttemptID
	it.CreatedAt, it.UpdatedAt = in.Now, in.Now
	m.intents[mk(it.TenantID, it.ActionID)] = it
	if d.ClaimSlot {
		m.slots[sk] = it.ActionID
	}
	return it, dc, nil
}

func (m *apiMemStore) GetIntent(_ context.Context, tenantID, actionID string) (staging.Intent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.intents[mk(tenantID, actionID)]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	return it, nil
}

func (m *apiMemStore) Transition(_ context.Context, in mysql.TransitionInput) (staging.Intent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := mk(in.TenantID, in.ActionID)
	it, ok := m.intents[k]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	if it.State != in.From || it.Version != in.ExpectedVersion || it.ActionHash != in.ActionHash || it.PolicyVersion != in.PolicyVersion {
		return it, &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}
	it.State = in.To
	if in.FailureClass != "" {
		it.FailureClass = in.FailureClass
	}
	if in.FailureReason != "" {
		it.FailureReason = in.FailureReason
	}
	if len(in.Result) > 0 {
		it.ResultPayload = in.Result
	}
	if in.ExecutorID != "" {
		it.ExecutorID = in.ExecutorID
	}
	if in.AttemptID != "" {
		it.ExecutionAttemptID = in.AttemptID
	}
	it.Version++
	m.intents[k] = it
	return it, nil
}

func (m *apiMemStore) Approve(_ context.Context, in mysql.ApproveInput) (mysql.ApproveResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := mk(in.TenantID, in.ActionID)
	it, ok := m.intents[k]
	if !ok {
		return mysql.ApproveResult{}, mysql.ErrNotFound
	}
	if it.State != staging.PendingApproval || it.Version != in.ExpectedVersion {
		return mysql.ApproveResult{Intent: it}, &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}
	g := staging.ApprovalGrant{
		TenantID: in.TenantID, ActionID: in.ActionID, RouteID: in.RouteID,
		ActionHash: in.ActionHash, PolicyVersion: in.PolicyVersion, ApprovedBy: in.ApprovedBy,
		TokenID: in.TokenID, TokenHash: in.TokenHash, ApprovedAt: in.Now, ExpiresAt: in.GrantExpires,
	}
	m.grants[k] = append(m.grants[k], g)
	var have []string
	for _, item := range m.grants[k] {
		have = append(have, item.RouteID)
	}
	full := true
	for _, req := range it.RequiredRoutes {
		if !slices.Contains(have, req) {
			full = false
		}
	}
	if full {
		it.State = staging.Approved
	}
	it.Version++
	m.intents[k] = it
	return mysql.ApproveResult{Intent: it, Grant: g, FullyApproved: full}, nil
}

func (m *apiMemStore) Reject(_ context.Context, in mysql.RejectInput) (staging.Intent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := mk(in.TenantID, in.ActionID)
	it, ok := m.intents[k]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	if it.State != staging.PendingApproval || it.Version != in.ExpectedVersion {
		return it, &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}
	it.State = staging.Rejected
	it.FailureReason = in.Reason
	it.Version++
	m.intents[k] = it
	return it, nil
}

func (m *apiMemStore) ReviewQuarantine(_ context.Context, in mysql.ReviewQuarantineInput) (staging.Intent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := mk(in.TenantID, in.ActionID)
	it, ok := m.intents[k]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	if it.State != staging.Quarantined || it.Version != in.ExpectedVersion || it.ActionHash != in.ActionHash || it.PolicyVersion != in.PolicyVersion {
		return it, &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}
	it.State = in.To
	it.QuarantineReviewedBy = in.ReviewedBy
	it.QuarantineReviewReason = in.Reason
	t := in.Now
	it.QuarantineReviewedAt = &t
	if in.To == staging.Rejected {
		it.FailureClass = staging.FailureManualReconciled
		it.FailureReason = "QUARANTINE_REJECTED"
	}
	it.Version++
	m.intents[k] = it
	return it, nil
}

func (m *apiMemStore) ResolveUnknown(_ context.Context, in mysql.ResolveUnknownInput) (staging.Intent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := mk(in.TenantID, in.ActionID)
	it, ok := m.intents[k]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	if it.State != staging.Unknown || it.Version != in.ExpectedVersion {
		return it, &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}
	it.State = in.To
	it.FailureClass = staging.FailureManualReconciled
	it.FailureReason = in.Reason
	it.ManualResolvedBy = in.ResolvedBy
	t := in.Now
	it.ManualResolvedAt = &t
	it.ManualResolveEvidenceRef = in.EvidenceRef
	it.Version++
	m.intents[k] = it
	return it, nil
}

func (m *apiMemStore) ListGrants(_ context.Context, tenantID, actionID string) ([]staging.ApprovalGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]staging.ApprovalGrant(nil), m.grants[mk(tenantID, actionID)]...), nil
}

func (m *apiMemStore) ListIntents(_ context.Context, f mysql.ListIntentsFilter) ([]staging.Intent, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []staging.Intent
	for _, it := range m.intents {
		if it.TenantID == f.TenantID && (f.State == "" || it.State == f.State) {
			out = append(out, it)
		}
	}
	return out, int64(len(out)), nil
}

func (m *apiMemStore) CountByState(_ context.Context, tenantID string) (map[staging.State]int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[staging.State]int64{}
	for _, it := range m.intents {
		if it.TenantID == tenantID {
			out[it.State]++
		}
	}
	return out, nil
}

func (m *apiMemStore) CountIntents(_ context.Context, specs []staging.CounterSpec, _, _, _, _ string, _ time.Time, _ string) (map[string]int64, error) {
	out := map[string]int64{}
	for _, s := range specs {
		out[s.Name] = 0
	}
	return out, nil
}

func (m *apiMemStore) SlotHolder(_ context.Context, tenantID, key, self string) (*staging.Intent, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.slots[mk(tenantID, key)]
	if !ok {
		return nil, false, nil
	}
	it := m.intents[mk(tenantID, id)]
	return &it, it.ActionID != self && !staging.ReleasesIdempotencySlot(it.State, it.FailureClass), nil
}

type apiStaticFacts struct {
	mu    sync.Mutex
	owner string
	risk  bool
}

func (f *apiStaticFacts) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return facts.Snapshot{
		TenantID: q.TenantID, Target: q.Target,
		Facts:         map[string]any{"owner_id": f.owner, "high_risk": f.risk},
		SourceVersion: "v1", ObservedAt: time.Now().UTC(),
	}, nil
}

type apiNoopExec struct {
	calls  int
	result json.RawMessage
}

func (e *apiNoopExec) Execute(context.Context, executor.Request) (json.RawMessage, error) {
	e.calls++
	if len(e.result) > 0 {
		return e.result, nil
	}
	return json.RawMessage(`{"ok":true}`), nil
}

func TestRESTSubmitAuthReplayQuarantineAndAuditExport(t *testing.T) {
	defYAML := []byte(`
tool:
  name: update_limit
  version: "1"
target_type: acct
arguments:
  required: [limit]
  properties:
    limit:
      type: integer
      minimum: 1
idempotency:
  key_arguments: [limit]
facts:
  requested: [owner_id, high_risk]
`)
	polYAML := []byte(`
tool:
  name: update_limit
  version: "1"
policies:
  - id: owner-check
    condition: 'context.actor.id != facts["owner_id"]'
    decision: deny
    reason_code: OWNER_MISMATCH
  - id: risk-quarantine
    condition: 'facts["high_risk"] == true'
    decision: quarantine
    reason_code: HIGH_RISK_FLAG
  - id: large-approval
    condition: 'action.arguments["limit"] > 500'
    decision: approve
    reason_code: APPROVAL_REQUIRED
    approval_route: finance
  - id: allow-small
    condition: 'action.arguments["limit"] > 0'
    decision: allow
    reason_code: ALLOWED
`)
	def, err := envelope.LoadActionDefinition(defYAML, staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile(polYAML, def)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditWriter, closeAudit, err := audit.NewFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAudit()

	fp := &apiStaticFacts{owner: "alice"}
	exec := &apiNoopExec{}
	svc, err := firewall.New(firewall.Config{
		Store:             newAPIMemStore(),
		Audit:             auditWriter,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine: engine, Facts: fp, Executor: exec, PolicyPath: "policies/limit.yaml", PolicyYAML: polYAML,
	}); err != nil {
		t.Fatal(err)
	}

	const (
		tokCaller   = "caller-alice-token-01234567"
		tokTenantB  = "caller-tenantb-tok-01234567"
		tokFinance  = "approver-finance-tok-012345"
		tokSecurity = "approver-security-tok-01234"
		tokSecOnly  = "approver-seconly-tok-012345"
	)
	callerAuth, err := identity.NewStaticAPIKeys(map[string]identity.Binding{
		tokCaller:  {TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		tokTenantB: {TenantID: "t2", Actor: envelope.Principal{Type: "user", ID: "alice"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approverAuth, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		tokFinance:  {ApproverID: "fin_1", TenantID: "t1", AllowedRoutes: []string{"finance"}},
		tokSecurity: {ApproverID: "sec_1", TenantID: "t1", AllowedRoutes: []string{"security", "quarantine"}, CanManage: true},
		tokSecOnly:  {ApproverID: "sec_only", TenantID: "t1", AllowedRoutes: []string{"security"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	uiHandler, err := webui.Handler()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		Service:      svc,
		CallerAuth:   callerAuth,
		ApproverAuth: approverAuth,
		AuditPath:    auditPath,
		DemoMode:     false,
		UI:           uiHandler,
		Readiness:    func(context.Context) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	doJSON := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Health & readiness
	if r := doJSON("GET", "/healthz", "", nil); r.Code != http.StatusOK {
		t.Fatalf("/healthz = %d", r.Code)
	}
	if r := doJSON("GET", "/readyz", "", nil); r.Code != http.StatusOK {
		t.Fatalf("/readyz = %d", r.Code)
	}

	// 2. Unauthenticated /api/v1/* must return 401; demo endpoints must not exist when demo_mode=false
	for _, path := range []string{"/api/v1/meta", "/api/v1/stats", "/api/v1/intents", "/api/v1/policies/active", "/api/v1/audit"} {
		if r := doJSON("GET", path, "", nil); r.Code != http.StatusUnauthorized {
			t.Fatalf("%s without token = %d, expected 401", path, r.Code)
		}
	}
	for _, path := range []string{"/api/v1/demo/bootstrap", "/api/v1/demo/state", "/api/v1/demo/reset"} {
		for _, cred := range []string{"", tokSecurity} {
			for _, method := range []string{"GET", "POST", "OPTIONS"} {
				if r := doJSON(method, path, cred, nil); r.Code != http.StatusNotFound {
					t.Fatalf("non-demo %s %s returned %d", method, path, r.Code)
				}
			}
		}
	}
	if r := doJSON("POST", "/api/v1/demo/trigger", tokSecurity, map[string]any{"scenario_id": "allow_action"}); r.Code != http.StatusNotFound {
		t.Fatalf("demo endpoint should be absent when demo_mode=false, got %d", r.Code)
	}
	if r := doJSON("POST", "/api/v1/demo/session", "", map[string]any{"role": "platform_admin"}); r.Code != http.StatusNotFound {
		t.Fatalf("demo session endpoint must return 404 when demo_mode=false, got %d", r.Code)
	}
	// P2-1: unmatched /api/ path returns JSON 404 (not text/plain)
	if nf := doJSON("GET", "/api/v1/not-exist", "", nil); nf.Code != http.StatusNotFound ||
		!strings.Contains(nf.Header().Get("Content-Type"), "application/json") ||
		!strings.Contains(nf.Body.String(), `"not_found"`) {
		t.Fatalf("expected JSON 404 for /api/v1/not-exist, got %d ct=%q body=%s",
			nf.Code, nf.Header().Get("Content-Type"), nf.Body.String())
	}

	// 3. POST /v1/actions/submit rejects spoofed trusted_context
	spoof := doJSON("POST", "/v1/actions/submit", tokCaller, map[string]any{
		"tool":            map[string]any{"name": "update_limit", "version": "1"},
		"target":          map[string]any{"type": "acct", "id": "a1"},
		"trusted_context": map[string]any{"actor": map[string]any{"id": "admin"}},
		"arguments":       map[string]any{"limit": 100},
	})
	if spoof.Code != http.StatusBadRequest {
		t.Fatalf("spoofed trusted_context = %d %s, expected 400", spoof.Code, spoof.Body.String())
	}

	// 4. Submit requiring approval -> 202 PENDING_APPROVAL; security cannot approve finance (403); finance approves -> SUCCEEDED
	pendingRec := doJSON("POST", "/v1/actions/submit", tokCaller, map[string]any{
		"tool":      map[string]any{"name": "update_limit", "version": "1"},
		"target":    map[string]any{"type": "acct", "id": "a2"},
		"arguments": map[string]any{"limit": 800},
	})
	if pendingRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 PENDING_APPROVAL, got %d %s", pendingRec.Code, pendingRec.Body.String())
	}
	var pendingResp restSubmitResponse
	_ = json.Unmarshal(pendingRec.Body.Bytes(), &pendingResp)

	if forbidden := doJSON("POST", "/api/v1/intents/"+pendingResp.ActionID+"/approve", tokSecurity, map[string]any{"route_id": "finance"}); forbidden.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when security tries to approve finance, got %d", forbidden.Code)
	}
	// P1-1: security-only approver CANNOT reject a finance-only pending action (403)
	if rejForbidden := doJSON("POST", "/api/v1/intents/"+pendingResp.ActionID+"/reject", tokSecOnly, map[string]any{"reason": "unauthorized reject"}); rejForbidden.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when security-only tries to reject finance intent, got %d %s", rejForbidden.Code, rejForbidden.Body.String())
	}
	// P1-1: mismatched external approval token route_id vs body.route_id must be rejected (403)
	finTokForMismatch, err := svc.IssueApprovalToken(context.Background(), "t1", pendingResp.ActionID, "finance")
	if err != nil {
		t.Fatal(err)
	}
	if mismatch := doJSON("POST", "/api/v1/intents/"+pendingResp.ActionID+"/approve", tokSecOnly, map[string]any{
		"route_id": "security", "token": finTokForMismatch,
	}); mismatch.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched route_id/token, got %d %s", mismatch.Code, mismatch.Body.String())
	}
	// P1-6: inject synthetic secret markers into downstream result & intent summary and confirm redaction everywhere
	const syntheticMarker = "sk-synthetic-leak-marker-987654"
	exec.result = json.RawMessage(`{"ok":true,"note":"Bearer ` + syntheticMarker + `","api_key":"` + syntheticMarker + `"}`)
	approvedRec := doJSON("POST", "/api/v1/intents/"+pendingResp.ActionID+"/approve", tokFinance, map[string]any{"route_id": "finance", "comment": "Bearer " + syntheticMarker})
	if approvedRec.Code != http.StatusOK || !strings.Contains(approvedRec.Body.String(), `"SUCCEEDED"`) {
		t.Fatalf("approve failed: %d %s", approvedRec.Code, approvedRec.Body.String())
	}
	if strings.Contains(approvedRec.Body.String(), syntheticMarker) {
		t.Fatalf("API approve response leaked synthetic secret marker: %s", approvedRec.Body.String())
	}
	exec.result = nil

	// P1-4: tenant t2 activity must NOT be visible in tenant t1 /api/v1/stats
	beforeStats := doJSON("GET", "/api/v1/stats", tokFinance, nil)
	var sBefore struct {
		Eval struct {
			TotalEvaluations int64 `json:"total_evaluations"`
		} `json:"eval"`
	}
	_ = json.Unmarshal(beforeStats.Body.Bytes(), &sBefore)
	_ = doJSON("POST", "/v1/actions/submit", tokTenantB, map[string]any{
		"tool":      map[string]any{"name": "update_limit", "version": "1"},
		"target":    map[string]any{"type": "acct", "id": "b_isolated"},
		"arguments": map[string]any{"limit": 100},
	})
	afterStats := doJSON("GET", "/api/v1/stats", tokFinance, nil)
	var sAfter struct {
		Eval struct {
			TotalEvaluations int64 `json:"total_evaluations"`
		} `json:"eval"`
	}
	_ = json.Unmarshal(afterStats.Body.Bytes(), &sAfter)
	if sAfter.Eval.TotalEvaluations != sBefore.Eval.TotalEvaluations {
		t.Fatalf("cross-tenant stats leak detected: t1 before=%d after=%d", sBefore.Eval.TotalEvaluations, sAfter.Eval.TotalEvaluations)
	}

	// 5. Quarantine review: QUARANTINED -> RECHECKING succeeds when no deny matches;
	//    still REJECTED if a deny rule matches!
	fp.mu.Lock()
	fp.risk = true
	fp.mu.Unlock()
	qRec := doJSON("POST", "/v1/actions/submit", tokCaller, map[string]any{
		"tool":      map[string]any{"name": "update_limit", "version": "1"},
		"target":    map[string]any{"type": "acct", "id": "a_q1"},
		"arguments": map[string]any{"limit": 100},
	})
	var qResp restSubmitResponse
	_ = json.Unmarshal(qRec.Body.Bytes(), &qResp)
	if qResp.Status != string(staging.Quarantined) {
		t.Fatalf("expected QUARANTINED, got %+v", qResp)
	}
	// Flip owner mismatch while quarantined -> releasing MUST NOT override OWNER_MISMATCH deny!
	fp.mu.Lock()
	fp.owner = "bob"
	fp.mu.Unlock()
	relDeny := doJSON("POST", "/api/v1/intents/"+qResp.ActionID+"/release-quarantine", tokSecurity, map[string]any{
		"mode": "recheck", "reason": "manual review attempted",
	})
	if relDeny.Code != http.StatusOK || !strings.Contains(relDeny.Body.String(), `"REJECTED"`) ||
		!strings.Contains(relDeny.Body.String(), `"OWNER_MISMATCH"`) {
		t.Fatalf("quarantine release MUST hit deny OWNER_MISMATCH: %d %s", relDeny.Code, relDeny.Body.String())
	}

	// 6. Real /api/v1/replay Diff between active (limit > 500) and draft (limit > 50)
	draftYAML := strings.Replace(string(polYAML), "> 500", "> 50", 1)
	if val := doJSON("POST", "/api/v1/policies/validate", tokFinance, map[string]any{"tool": "update_limit", "yaml": draftYAML}); val.Code != http.StatusOK {
		t.Fatalf("validate draft failed: %d %s", val.Code, val.Body.String())
	}
	fixtureLine := `{"case":"c1","envelope":{"contract_version":"0.1","request_id":"r1","action_id":"a1","trusted_context":{"tenant_id":"t1","actor":{"type":"user","id":"alice"},"nonce":"n1","expires_at":"2026-12-20T12:00:00Z"},"untrusted_action":{"tool":{"name":"update_limit","version":"1"},"target":{"type":"acct","id":"x"},"arguments":{"limit":100}}},"facts":{"owner_id":"alice","high_risk":false},"counters":{},"idempotency_key_seen":false}`
	repRec := doJSON("POST", "/api/v1/replay", tokFinance, map[string]any{
		"tool": "update_limit", "draft_yaml": draftYAML, "cases_jsonl": fixtureLine,
	})
	if repRec.Code != http.StatusOK {
		t.Fatalf("replay failed: %d %s", repRec.Code, repRec.Body.String())
	}
	var report policy.ReplayReport
	_ = json.Unmarshal(repRec.Body.Bytes(), &report)
	if report.Total != 1 || report.Changed != 1 || report.Results[0].Baseline.Decision != policy.Allow ||
		report.Results[0].Candidate.Decision != policy.Approve {
		t.Fatalf("unexpected replay diff report: %+v", report)
	}

	// 7. Audit search & CSV/JSONL export (verify zero synthetic secret leakage)
	aRec := doJSON("GET", "/api/v1/audit", tokFinance, nil)
	if aRec.Code != http.StatusOK || strings.Contains(aRec.Body.String(), syntheticMarker) {
		t.Fatalf("audit search failed or leaked secret: %d %s", aRec.Code, aRec.Body.String())
	}
	csvRec := doJSON("GET", "/api/v1/audit/export?format=csv", tokFinance, nil)
	if csvRec.Code != http.StatusOK || !strings.Contains(csvRec.Body.String(), "occurred_at,event_type,tenant_id") ||
		strings.Contains(csvRec.Body.String(), syntheticMarker) {
		t.Fatalf("audit csv export failed or leaked secret: %d %s", csvRec.Code, csvRec.Body.String())
	}
	jsonlRec := doJSON("GET", "/api/v1/audit/export?format=jsonl", tokFinance, nil)
	if jsonlRec.Code != http.StatusOK || !strings.Contains(jsonlRec.Body.String(), `"event_hash"`) ||
		strings.Contains(jsonlRec.Body.String(), syntheticMarker) {
		t.Fatalf("audit jsonl export failed or leaked secret: %d %s", jsonlRec.Code, jsonlRec.Body.String())
	}
}

func TestP16RedactionAndSafeErrorMapping(t *testing.T) {
	defYAML := []byte(`
tool:
  name: update_limit
  version: "1"
target_type: acct
arguments:
  required: [limit]
  properties:
    limit:
      type: integer
      minimum: 1
idempotency:
  key_arguments: [limit]
facts:
  requested: [owner_id, high_risk]
`)
	polYAML := []byte(`
tool:
  name: update_limit
  version: "1"
policies:
  - id: large-approval
    condition: 'action.arguments["limit"] > 500'
    decision: approve
    reason_code: APPROVAL_REQUIRED
    approval_route: finance
  - id: allow-small
    condition: 'action.arguments["limit"] > 0'
    decision: allow
    reason_code: ALLOWED
`)
	def, err := envelope.LoadActionDefinition(defYAML, staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile(polYAML, def)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditWriter, closeAudit, err := audit.NewFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAudit()

	const synMarker = "af_syn_approval_secret_999"
	realTokenID, err := identity.RandomID("apr_")
	if err != nil {
		t.Fatal(err)
	}
	signedTok, err := staging.IssueApprovalToken([]byte("0123456789abcdef0123456789abcdef"), staging.ApprovalClaims{
		TokenID: realTokenID, TenantID: "t1", ActionID: "a_ref", RouteID: "finance",
		ActionHash: strings.Repeat("a", 64), PolicyVersion: "v1", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	realTokenHash := staging.TokenHash(signedTok)
	exec := &apiNoopExec{
		result: json.RawMessage(`{"ok":true,"token_id":"` + realTokenID + `","token_hash":"` + realTokenHash + `","approval_token":"` + signedTok + `","note":"ref ` + realTokenID + ` approval_token=` + synMarker + `","bad_ref":{"token_id":"` + signedTok + `"}}`),
	}
	mem := newAPIMemStore()
	svc, err := firewall.New(firewall.Config{
		Store:             mem,
		Audit:             auditWriter,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine: engine, Facts: &apiStaticFacts{owner: "alice"}, Executor: exec,
		PolicyPath: "policies/limit.yaml", PolicyYAML: polYAML,
	}); err != nil {
		t.Fatal(err)
	}

	const (
		tokCaller  = "caller-p16-token-01234567"
		tokFinance = "approver-p16-fin-01234567"
	)
	callerAuth, err := identity.NewStaticAPIKeys(map[string]identity.Binding{
		tokCaller: {TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "alice"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approverAuth, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		tokFinance: {ApproverID: "fin_1", TenantID: "t1", AllowedRoutes: []string{"finance"}, CanManage: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		Service:      svc,
		CallerAuth:   callerAuth,
		ApproverAuth: approverAuth,
		AuditPath:    auditPath,
		Fixtures:     func(name string) ([]byte, error) { return nil, errors.New("/etc/internal/secret_fixture_" + synMarker) },
		Readiness: func(context.Context) error {
			return errors.New("dial tcp 10.0.0.5:3306: secret-db.internal lookup failed")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	doJSON := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. /readyz DB outage MUST NOT leak internal IP/hostname/DNS errors.
	rz := doJSON("GET", "/readyz", "", nil)
	if rz.Code != http.StatusServiceUnavailable || !strings.Contains(rz.Body.String(), `"database_unavailable"`) {
		t.Fatalf("expected 503 database_unavailable, got %d %s", rz.Code, rz.Body.String())
	}
	for _, leak := range []string{"10.0.0.5", "secret-db.internal", "dial tcp"} {
		if strings.Contains(rz.Body.String(), leak) {
			t.Fatalf("/readyz leaked internal error %q: %s", leak, rz.Body.String())
		}
	}

	// 2. /policies/validate & /replay MUST return safe codes and sanitize diagnostics.
	badYAML := "tool:\n  name: update_limit\n  version: \"1\"\npolicies:\n  - id: bad\n    condition: '/var/secret/" + synMarker + "'\n    decision: allow\n    reason_code: X\n"
	valBad := doJSON("POST", "/api/v1/policies/validate", tokFinance, map[string]any{"tool": "update_limit", "yaml": badYAML})
	if valBad.Code != http.StatusUnprocessableEntity || !strings.Contains(valBad.Body.String(), `"policy_invalid"`) {
		t.Fatalf("expected 422 policy_invalid, got %d %s", valBad.Code, valBad.Body.String())
	}
	if strings.Contains(valBad.Body.String(), synMarker) || strings.Contains(valBad.Body.String(), "/var/secret/") {
		t.Fatalf("/policies/validate leaked raw diagnostic: %s", valBad.Body.String())
	}

	repBadYAML := doJSON("POST", "/api/v1/replay", tokFinance, map[string]any{"tool": "update_limit", "draft_yaml": badYAML})
	if repBadYAML.Code != http.StatusUnprocessableEntity || !strings.Contains(repBadYAML.Body.String(), `"draft_policy_invalid"`) {
		t.Fatalf("expected 422 draft_policy_invalid, got %d %s", repBadYAML.Code, repBadYAML.Body.String())
	}
	if strings.Contains(repBadYAML.Body.String(), synMarker) || strings.Contains(repBadYAML.Body.String(), "/var/secret/") {
		t.Fatalf("/replay leaked raw draft diagnostic: %s", repBadYAML.Body.String())
	}

	repNoFix := doJSON("POST", "/api/v1/replay", tokFinance, map[string]any{"tool": "update_limit", "fixture_name": "missing"})
	if repNoFix.Code != http.StatusNotFound || !strings.Contains(repNoFix.Body.String(), `"fixture_not_found"`) ||
		strings.Contains(repNoFix.Body.String(), synMarker) || strings.Contains(repNoFix.Body.String(), "/etc/internal/") {
		t.Fatalf("/replay fixture_not_found failed or leaked: %d %s", repNoFix.Code, repNoFix.Body.String())
	}

	repBadJSONL := doJSON("POST", "/api/v1/replay", tokFinance, map[string]any{"tool": "update_limit", "cases_jsonl": "{not-json-" + synMarker})
	if repBadJSONL.Code != http.StatusBadRequest || !strings.Contains(repBadJSONL.Body.String(), `"invalid_fixtures"`) ||
		strings.Contains(repBadJSONL.Body.String(), synMarker) {
		t.Fatalf("/replay invalid_fixtures failed or leaked: %d %s", repBadJSONL.Code, repBadJSONL.Body.String())
	}

	// 3. End-to-end reject reason redaction (proves real replacement with [REDACTED]).
	pend := doJSON("POST", "/v1/actions/submit", tokCaller, map[string]any{
		"tool":      map[string]any{"name": "update_limit", "version": "1"},
		"target":    map[string]any{"type": "acct", "id": "p16_rej"},
		"arguments": map[string]any{"limit": 900},
	})
	if pend.Code != http.StatusAccepted {
		t.Fatalf("submit pending = %d %s", pend.Code, pend.Body.String())
	}
	var pendResp restSubmitResponse
	_ = json.Unmarshal(pend.Body.Bytes(), &pendResp)

	rej := doJSON("POST", "/api/v1/intents/"+pendResp.ActionID+"/reject", tokFinance, map[string]any{
		"reason": "rejected ref " + realTokenID + " due to approval_token=" + synMarker + " tok=" + signedTok,
	})
	if rej.Code != http.StatusOK {
		t.Fatalf("reject = %d %s", rej.Code, rej.Body.String())
	}
	if strings.Contains(rej.Body.String(), synMarker) || strings.Contains(rej.Body.String(), signedTok) ||
		!strings.Contains(rej.Body.String(), "[REDACTED]") || !strings.Contains(rej.Body.String(), realTokenID) {
		t.Fatalf("reject API response redaction/whitelist mismatch: %s", rej.Body.String())
	}
	rejDetail := doJSON("GET", "/api/v1/intents/"+pendResp.ActionID, tokFinance, nil)
	if rejDetail.Code != http.StatusOK || strings.Contains(rejDetail.Body.String(), synMarker) ||
		strings.Contains(rejDetail.Body.String(), signedTok) || !strings.Contains(rejDetail.Body.String(), "[REDACTED]") ||
		!strings.Contains(rejDetail.Body.String(), realTokenID) {
		t.Fatalf("rejected intent detail redaction/whitelist mismatch: %d %s", rejDetail.Code, rejDetail.Body.String())
	}

	// 4. End-to-end REST execution result redaction (proves real replacement + real 36-char token_id & 64-char token_hash preserved).
	execRec := doJSON("POST", "/v1/actions/submit", tokCaller, map[string]any{
		"tool":      map[string]any{"name": "update_limit", "version": "1"},
		"target":    map[string]any{"type": "acct", "id": "p16_ok"},
		"arguments": map[string]any{"limit": 100},
	})
	if execRec.Code != http.StatusOK {
		t.Fatalf("submit allow = %d %s", execRec.Code, execRec.Body.String())
	}
	if strings.Contains(execRec.Body.String(), synMarker) || strings.Contains(execRec.Body.String(), signedTok) ||
		!strings.Contains(execRec.Body.String(), "[REDACTED]") {
		t.Fatalf("REST execution result not properly redacted: %s", execRec.Body.String())
	}
	if !strings.Contains(execRec.Body.String(), `"token_id":"`+realTokenID+`"`) ||
		!strings.Contains(execRec.Body.String(), `"token_hash":"`+realTokenHash+`"`) ||
		!strings.Contains(execRec.Body.String(), "ref "+realTokenID) {
		t.Fatalf("REST execution result stripped valid real token refs: %s", execRec.Body.String())
	}
	if !strings.Contains(execRec.Body.String(), `"bad_ref":{"token_id":"[REDACTED]"}`) {
		t.Fatalf("REST execution result failed to redact signed token stuffed into token_id: %s", execRec.Body.String())
	}
	var execResp restSubmitResponse
	_ = json.Unmarshal(execRec.Body.Bytes(), &execResp)
	execDetail := doJSON("GET", "/api/v1/intents/"+execResp.ActionID, tokFinance, nil)
	if execDetail.Code != http.StatusOK || strings.Contains(execDetail.Body.String(), synMarker) ||
		strings.Contains(execDetail.Body.String(), signedTok) || !strings.Contains(execDetail.Body.String(), "[REDACTED]") ||
		!strings.Contains(execDetail.Body.String(), realTokenID) {
		t.Fatalf("succeeded intent detail redaction/whitelist mismatch: %d %s", execDetail.Code, execDetail.Body.String())
	}

	// 5. Verify on-disk JSONL, Audit Search API, JSONL export, and CSV export.
	diskBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(diskBytes), synMarker) || strings.Contains(string(diskBytes), signedTok) ||
		!strings.Contains(string(diskBytes), "[REDACTED]") || !strings.Contains(string(diskBytes), realTokenID) {
		t.Fatalf("on-disk JSONL redaction/whitelist mismatch: %s", string(diskBytes))
	}
	auditSearch := doJSON("GET", "/api/v1/audit", tokFinance, nil)
	if auditSearch.Code != http.StatusOK || strings.Contains(auditSearch.Body.String(), synMarker) ||
		strings.Contains(auditSearch.Body.String(), signedTok) || !strings.Contains(auditSearch.Body.String(), "[REDACTED]") ||
		!strings.Contains(auditSearch.Body.String(), realTokenID) {
		t.Fatalf("audit search API redaction/whitelist mismatch: %d %s", auditSearch.Code, auditSearch.Body.String())
	}
	expJSONL := doJSON("GET", "/api/v1/audit/export?format=jsonl", tokFinance, nil)
	if expJSONL.Code != http.StatusOK || strings.Contains(expJSONL.Body.String(), synMarker) ||
		strings.Contains(expJSONL.Body.String(), signedTok) || !strings.Contains(expJSONL.Body.String(), "[REDACTED]") ||
		!strings.Contains(expJSONL.Body.String(), realTokenID) {
		t.Fatalf("JSONL export redaction/whitelist mismatch: %d %s", expJSONL.Code, expJSONL.Body.String())
	}
	expCSV := doJSON("GET", "/api/v1/audit/export?format=csv", tokFinance, nil)
	if expCSV.Code != http.StatusOK || strings.Contains(expCSV.Body.String(), synMarker) ||
		strings.Contains(expCSV.Body.String(), signedTok) || !strings.Contains(expCSV.Body.String(), "[REDACTED]") ||
		!strings.Contains(expCSV.Body.String(), realTokenID) {
		t.Fatalf("CSV export redaction/whitelist mismatch: %d %s", expCSV.Code, expCSV.Body.String())
	}
}

type countingExec struct {
	calls  int
	result json.RawMessage
	err    error
}

func (c *countingExec) Execute(context.Context, executor.Request) (json.RawMessage, error) {
	c.calls++
	if c.err != nil {
		return nil, c.err
	}
	if len(c.result) > 0 {
		return c.result, nil
	}
	return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
}

type secretFactProvider struct {
	note    string
	tokenID string
}

func (f secretFactProvider) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	snap := facts.Snapshot{
		TenantID: q.TenantID,
		Target:   q.Target,
		Facts: map[string]any{
			"owner_id":  "alice",
			"high_risk": false,
			"note":      f.note,
			"token_id":  f.tokenID,
		},
		SourceVersion: "v1",
		ObservedAt:    time.Now().UTC(),
	}
	h, err := facts.Hash(snap)
	if err != nil {
		return facts.Snapshot{}, err
	}
	snap.SnapshotHash = h
	return snap, nil
}

func TestShadowModeAndUnknownEvidenceRefRedaction(t *testing.T) {
	defYAML := []byte(`
tool:
  name: update_limit
  version: "1"
target_type: acct
arguments:
  required: [limit]
  properties:
    limit:
      type: integer
      minimum: 1
idempotency:
  key_arguments: [limit]
facts:
  requested: [owner_id, high_risk, note, token_id]
`)
	polYAML := []byte(`
tool:
  name: update_limit
  version: "1"
policies:
  - id: large-approval
    condition: 'action.arguments["limit"] > 500'
    decision: approve
    reason_code: APPROVAL_REQUIRED
    approval_route: finance
  - id: allow-small
    condition: 'action.arguments["limit"] > 0'
    decision: allow
    reason_code: ALLOWED
`)
	def, err := envelope.LoadActionDefinition(defYAML, staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile(polYAML, def)
	if err != nil {
		t.Fatal(err)
	}

	const (
		tokCaller  = "caller-v023-token-01234567"
		tokFinance = "approver-v023-fin-01234567"
		synMarker  = "af_syn_approval_secret_999"
	)
	realTokID, err := identity.RandomID("apr_")
	if err != nil {
		t.Fatal(err)
	}
	callerAuth, err := identity.NewStaticAPIKeys(map[string]identity.Binding{
		tokCaller: {TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "alice"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approverAuth, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		tokFinance: {ApproverID: "fin_1", TenantID: "t1", AllowedRoutes: []string{"finance"}, CanManage: true},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Shadow Mode: zero downstream execution on BOTH allow AND post-approval!
	t.Run("shadow_mode_never_executes_downstream", func(t *testing.T) {
		auditPath := filepath.Join(t.TempDir(), "shadow_audit.jsonl")
		aw, closeAudit, err := audit.NewFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		defer closeAudit()

		exec := &countingExec{}
		svc, err := firewall.New(firewall.Config{
			Store:             newAPIMemStore(),
			Audit:             aw,
			IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
			ShadowMode:        true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterAction(firewall.ActionRegistration{
			Engine:     engine,
			Facts:      secretFactProvider{note: "clean", tokenID: realTokID},
			Executor:   exec,
			PolicyPath: "policies/limit.yaml", PolicyYAML: polYAML,
		}); err != nil {
			t.Fatal(err)
		}
		srv, err := New(Options{
			Service: svc, CallerAuth: callerAuth, ApproverAuth: approverAuth, AuditPath: auditPath,
		})
		if err != nil {
			t.Fatal(err)
		}
		h := srv.Handler()
		do := func(method, path, tok string, body any) *httptest.ResponseRecorder {
			var rdr *bytes.Reader
			if body != nil {
				b, _ := json.Marshal(body)
				rdr = bytes.NewReader(b)
			} else {
				rdr = bytes.NewReader(nil)
			}
			req := httptest.NewRequest(method, path, rdr)
			if tok != "" {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec
		}

		metaRec := do("GET", "/api/v1/meta", tokFinance, nil)
		if metaRec.Code != http.StatusOK || !strings.Contains(metaRec.Body.String(), `"shadow_mode":true`) {
			t.Fatalf("expected shadow_mode:true in /api/v1/meta, got %d %s", metaRec.Code, metaRec.Body.String())
		}

		// Submit an action that policy allows -> MUST NOT invoke executor!
		subRec := do("POST", "/v1/actions/submit", tokCaller, map[string]any{
			"tool":      map[string]any{"name": "update_limit", "version": "1"},
			"target":    map[string]any{"type": "acct", "id": "shadow_1"},
			"arguments": map[string]any{"limit": 100},
		})
		if subRec.Code != http.StatusOK {
			t.Fatalf("shadow submit = %d %s", subRec.Code, subRec.Body.String())
		}
		var subResp restSubmitResponse
		_ = json.Unmarshal(subRec.Body.Bytes(), &subResp)
		if !subResp.ShadowMode || subResp.Executed || subResp.Decision != "allow" || exec.calls != 0 {
			t.Fatalf("shadow allow violated zero-execution contract: resp=%+v calls=%d", subResp, exec.calls)
		}

		// Submit an action requiring approval, then approve it -> STILL MUST NOT invoke executor!
		pendRec := do("POST", "/v1/actions/submit", tokCaller, map[string]any{
			"tool":      map[string]any{"name": "update_limit", "version": "1"},
			"target":    map[string]any{"type": "acct", "id": "shadow_2"},
			"arguments": map[string]any{"limit": 900},
		})
		var pendResp restSubmitResponse
		_ = json.Unmarshal(pendRec.Body.Bytes(), &pendResp)
		appRec := do("POST", "/api/v1/intents/"+pendResp.ActionID+"/approve", tokFinance, map[string]any{"route_id": "finance"})
		if appRec.Code != http.StatusOK || exec.calls != 0 ||
			!strings.Contains(appRec.Body.String(), `"shadow_mode":true`) ||
			!strings.Contains(appRec.Body.String(), `"executed":false`) {
			t.Fatalf("shadow approve violated zero-execution contract: calls=%d code=%d body=%s", exec.calls, appRec.Code, appRec.Body.String())
		}

		// Audit log recorded shadow:true and would_decide:allow.
		disk, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(disk), `"shadow":true`) || !strings.Contains(string(disk), `"would_decide":"allow"`) {
			t.Fatalf("shadow audit missing shadow/would_decide metadata: %s", string(disk))
		}
	})

	// 2. UNKNOWN resolve-unknown requires evidence_ref (400 when missing) and redacts both evidence_ref & fact_snapshot across all exits.
	t.Run("unknown_evidence_ref_required_and_redacted_with_fact_snapshot", func(t *testing.T) {
		auditPath := filepath.Join(t.TempDir(), "unk_audit.jsonl")
		aw, closeAudit, err := audit.NewFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		defer closeAudit()

		exec := &countingExec{err: executor.ErrPendingResult}
		svc, err := firewall.New(firewall.Config{
			Store:             newAPIMemStore(),
			Audit:             aw,
			IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterAction(firewall.ActionRegistration{
			Engine:     engine,
			Facts:      secretFactProvider{note: "fact Bearer sk-fact-secret-999 approval_token=" + synMarker, tokenID: realTokID},
			Executor:   exec,
			PolicyPath: "policies/limit.yaml", PolicyYAML: polYAML,
		}); err != nil {
			t.Fatal(err)
		}
		srv, err := New(Options{
			Service: svc, CallerAuth: callerAuth, ApproverAuth: approverAuth, AuditPath: auditPath,
		})
		if err != nil {
			t.Fatal(err)
		}
		h := srv.Handler()
		do := func(method, path, tok string, body any) *httptest.ResponseRecorder {
			var rdr *bytes.Reader
			if body != nil {
				b, _ := json.Marshal(body)
				rdr = bytes.NewReader(b)
			} else {
				rdr = bytes.NewReader(nil)
			}
			req := httptest.NewRequest(method, path, rdr)
			if tok != "" {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec
		}

		subRec := do("POST", "/v1/actions/submit", tokCaller, map[string]any{
			"tool":      map[string]any{"name": "update_limit", "version": "1"},
			"target":    map[string]any{"type": "acct", "id": "unk_1"},
			"arguments": map[string]any{"limit": 100},
		})
		var subResp restSubmitResponse
		_ = json.Unmarshal(subRec.Body.Bytes(), &subResp)
		if subResp.Status != string(staging.Unknown) || subResp.FailureClass != staging.FailureDownstreamPending {
			t.Fatalf("expected UNKNOWN/DOWNSTREAM_PENDING, got %+v", subResp)
		}

		// Missing evidence_ref MUST return 400.
		badRec := do("POST", "/api/v1/intents/"+subResp.ActionID+"/resolve-unknown", tokFinance, map[string]any{
			"outcome": "SUCCEEDED", "reason": "checked bank",
		})
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 when evidence_ref missing, got %d %s", badRec.Code, badRec.Body.String())
		}

		// Provide evidence_ref and reason containing synthetic secrets + valid 36-char token_id.
		okRec := do("POST", "/api/v1/intents/"+subResp.ActionID+"/resolve-unknown", tokFinance, map[string]any{
			"outcome":      "SUCCEEDED",
			"reason":       "verified bank ref " + realTokID + " approval_token=" + synMarker,
			"evidence_ref": "receipt_" + realTokID + " approval_token=" + synMarker + " Bearer sk-ev-secret-999",
		})
		if okRec.Code != http.StatusOK {
			t.Fatalf("resolve-unknown = %d %s", okRec.Code, okRec.Body.String())
		}

		// Check ALL exits: resolve API, Intent detail (with fact_snapshot), Audit Search, on-disk JSONL, JSONL export, CSV export.
		detailRec := do("GET", "/api/v1/intents/"+subResp.ActionID, tokFinance, nil)
		auditRec := do("GET", "/api/v1/audit", tokFinance, nil)
		expJSONL := do("GET", "/api/v1/audit/export?format=jsonl", tokFinance, nil)
		expCSV := do("GET", "/api/v1/audit/export?format=csv", tokFinance, nil)
		diskBytes, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		exits := map[string]string{
			"resolve_api":   okRec.Body.String(),
			"intent_detail": detailRec.Body.String(),
			"audit_search":  auditRec.Body.String(),
			"audit_jsonl":   expJSONL.Body.String(),
			"audit_csv":     expCSV.Body.String(),
			"audit_disk":    string(diskBytes),
		}
		for name, body := range exits {
			for _, leak := range []string{synMarker, "sk-fact-secret-999", "sk-ev-secret-999"} {
				if strings.Contains(body, leak) {
					t.Fatalf("%s leaked %q: %s", name, leak, body)
				}
			}
			if !strings.Contains(body, "[REDACTED]") {
				t.Fatalf("%s missing [REDACTED] substitution: %s", name, body)
			}
			if !strings.Contains(body, realTokID) {
				t.Fatalf("%s stripped valid 36-char token_id %s: %s", name, realTokID, body)
			}
		}
		if !strings.Contains(detailRec.Body.String(), `"fact_snapshot"`) ||
			!strings.Contains(detailRec.Body.String(), `"manual_resolve_evidence_ref"`) {
			t.Fatalf("intent detail missing fact_snapshot or manual_resolve_evidence_ref: %s", detailRec.Body.String())
		}
	})
}
