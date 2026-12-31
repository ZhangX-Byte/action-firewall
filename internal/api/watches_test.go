package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/api"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
)

type alertReadOutage struct{ *memory.Store }

func (s alertReadOutage) AlertsForAction(context.Context, string, string, string) ([]ports.ActionAlert, error) {
	return nil, errors.New("private alert storage diagnostic")
}

type apiTestFacts struct{}

func (apiTestFacts) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	env := "staging"
	if strings.Contains(q.Target.ID, "prod") {
		env = "prod"
	}
	return facts.Snapshot{
		TenantID:      q.TenantID,
		Target:        q.Target,
		Facts:         map[string]any{"environment": env},
		SourceVersion: "v1",
		ObservedAt:    time.Now().UTC(),
	}, nil
}

type apiTestExec struct{}

func (apiTestExec) Execute(_ context.Context, _ executor.Request) (json.RawMessage, error) {
	return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
}

// TestWatchAPIRBACMultiTenantMandatoryAndApprovalGrantInvariance covers A03, A08, A10, A15, A18, A24, A25.
func TestWatchAPIRBACMultiTenantMandatoryAndApprovalGrantInvariance(t *testing.T) {
	const defYAML = `tool:
  name: execute_sql
  version: "1"
target_type: database
arguments:
  required: [sql]
  properties:
    sql: { type: string, max_length: 8192 }
idempotency:
  key_arguments: [sql]
  scope: target
facts:
  requested: [environment]
`
	const polYAML = `tool:
  name: execute_sql
  version: "1"
policies:
  - id: approve-prod
    condition: 'facts["environment"] == "prod"'
    decision: approve
    reason_code: PROD_APPROVAL
    approval_route: tech_lead
  - id: allow-stg
    condition: 'facts["environment"] == "staging"'
    decision: allow
    reason_code: STAGING_ALLOW
`
	const fileWatchesYAML = `apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: platform-mandatory-delete
    name: Platform Mandatory DELETE Watch
    severity: critical
    mandatory: true
    fields: [action.arguments.sql]
    keywords: [secret_platform_delete_kw]
  - id: default-update-watch
    name: Default Update Watch
    severity: warning
    fields: [action.arguments.sql]
    keywords: [secret_default_update_kw]
`
	def, err := envelope.LoadActionDefinition([]byte(defYAML), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Compile([]byte(polYAML), def)
	if err != nil {
		t.Fatal(err)
	}
	wEng, err := watch.Compile([]byte(fileWatchesYAML), def)
	if err != nil {
		t.Fatal(err)
	}

	tTrue, tFalse := true, false
	disp, err := notify.NewPreviewDispatcherWithConfig(map[string]notify.ChannelConfig{
		"shared-alerts":   {Type: "generic", Tenants: []string{"tenant_a", "private_peer_tenant"}},
		"tenant-a-alerts": {Type: "slack", Tenants: []string{"tenant_a"}, AllowSummary: &tTrue},
		"tenant-b-alerts": {Type: "slack", Tenants: []string{"tenant_b"}, AllowSummary: &tFalse},
	})
	if err != nil {
		t.Fatal(err)
	}

	store := alertReadOutage{memory.New()}
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		ChannelNotifier:   disp,
		DemoMode:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine:      pol,
		Watches:     wEng,
		PolicyYAML:  []byte(polYAML),
		WatchesYAML: []byte(fileWatchesYAML),
		Facts:       apiTestFacts{},
		Executor:    apiTestExec{},
	}); err != nil {
		t.Fatal(err)
	}

	const (
		tokCallerA       = "caller-tenant-a-token-01234"
		tokCallerB       = "caller-tenant-b-token-01234"
		tokPolicyManageA = "approver-policy-manage-a-01" // policy_admin + can_manage + *, NO watch_admin!
		tokWatchOnlyA    = "approver-watch-only-a-01234" // watch_admin ONLY (no routes, no policy_admin)!
		tokRegularA      = "approver-regular-a-01234567"
		tokWatchAdminB   = "approver-watch-admin-b-0123"
	)

	callerAuth, err := identity.NewStaticAPIKeys(map[string]identity.Binding{
		tokCallerA: {TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		tokCallerB: {TenantID: "tenant_b", Actor: envelope.Principal{Type: "user", ID: "eve"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approverAuth, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		tokPolicyManageA: {ApproverID: "pol_mgr_a", TenantID: "tenant_a", AllowedRoutes: []string{"*"}, CanManage: true, PolicyAdmin: true, WatchAdmin: false},
		tokWatchOnlyA:    {ApproverID: "watch_sec_a", TenantID: "tenant_a", AllowedRoutes: []string{}, CanManage: false, PolicyAdmin: false, WatchAdmin: true},
		tokRegularA:      {ApproverID: "bob_a", TenantID: "tenant_a", AllowedRoutes: []string{"tech_lead"}},
		tokWatchAdminB:   {ApproverID: "watch_sec_b", TenantID: "tenant_b", AllowedRoutes: []string{}, WatchAdmin: true},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := api.New(api.Options{
		Service:      svc,
		CallerAuth:   callerAuth,
		ApproverAuth: approverAuth,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	do := func(method, path, tok string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var rdr *bytes.Reader
		if body == nil {
			rdr = bytes.NewReader(nil)
		} else if s, ok := body.(string); ok {
			rdr = bytes.NewReader([]byte(s))
		} else {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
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

	// 1. RBAC Separation (Decision 2 Option A): policy_admin + can_manage + * STILL gets 403 on /api/v1/watches*!
	for _, ep := range [][2]string{
		{"GET", "/api/v1/watches"},
		{"GET", "/api/v1/watches/execute_sql"},
		{"POST", "/api/v1/watches/execute_sql/validate"},
		{"POST", "/api/v1/watches/execute_sql/replay"},
		{"POST", "/api/v1/watches/execute_sql/publish"},
		{"POST", "/api/v1/watches/execute_sql/use-file"},
	} {
		if rec := do(ep[0], ep[1], tokPolicyManageA, `{}`); rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s with policy_admin (no watch_admin) = %d %s, want 403", ep[0], ep[1], rec.Code, rec.Body.String())
		}
	}

	view := do("GET", "/api/v1/watches/execute_sql", tokWatchOnlyA, nil)
	if view.Code != http.StatusOK || !strings.Contains(view.Body.String(), "shared-alerts") ||
		strings.Contains(view.Body.String(), "private_peer_tenant") || strings.Contains(view.Body.String(), "target_fingerprint") {
		t.Fatalf("unexpected shared channel projection: %d %s", view.Code, view.Body.String())
	}

	// 2. Public /api/v1/actions/execute_sql for regular approver shows PublicRuleSummary ONLY (zero secret keywords!).
	actRec := do("GET", "/api/v1/actions/execute_sql", tokRegularA, nil)
	if actRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/actions/execute_sql = %d %s", actRec.Code, actRec.Body.String())
	}
	if strings.Contains(actRec.Body.String(), "secret_platform_delete_kw") || strings.Contains(actRec.Body.String(), "secret_default_update_kw") {
		t.Fatalf("public action detail leaked secret Watch keywords to regular approver: %s", actRec.Body.String())
	}

	// 3. Stage a PENDING_APPROVAL action in tenant_a BEFORE Watch hot-publish, and verify caller response hides watches.
	subRec := do("POST", "/v1/actions/submit", tokCallerA, map[string]any{
		"tool":           map[string]string{"name": "execute_sql", "version": "1"},
		"target":         map[string]string{"type": "database", "id": "prod_db"},
		"arguments":      map[string]string{"sql": "UPDATE orders SET x = 'secret_default_update_kw' WHERE id = 1"},
		"intent_summary": "Prod update summary",
	})
	if subRec.Code != http.StatusAccepted {
		t.Fatalf("submit pending = %d %s", subRec.Code, subRec.Body.String())
	}
	if strings.Contains(subRec.Body.String(), "watch") || strings.Contains(subRec.Body.String(), "default-update-watch") {
		t.Fatalf("caller submit response leaked Watch metadata: %s", subRec.Body.String())
	}
	var subBody struct {
		ActionID      string `json:"action_id"`
		PolicyVersion string `json:"policy_version"`
	}
	_ = json.Unmarshal(subRec.Body.Bytes(), &subBody)
	var baseline struct {
		Version string `json:"watch_version"`
		Policy  string `json:"policy_version"`
	}
	if err := json.Unmarshal(view.Body.Bytes(), &baseline); err != nil {
		t.Fatal(err)
	}
	change := map[string]any{"id": "notify-new", "kind": "watch", "source": "all", "name": "Every call", "channel": "tenant-a-alerts", "watch_version": baseline.Version, "watch_seq": 0}
	req := map[string]any{"tool": "execute_sql", "policy_version": baseline.Policy, "policy_seq": 0, "action_id": subBody.ActionID, "change": change}
	if rec := do("POST", "/api/v1/policies/impact", tokRegularA, req); rec.Code != 403 {
		t.Fatal(rec.Code, rec.Body)
	}
	if rec := do("POST", "/api/v1/policies/impact", tokWatchOnlyA, req); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"business_decisions_changed":0`) || !strings.Contains(rec.Body.String(), `"alerts_added":1`) {
		t.Fatal(rec.Code, rec.Body)
	}
	detail := do("GET", "/api/v1/intents/"+subBody.ActionID, tokRegularA, nil)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), `"alerts_unavailable":true`) || strings.Contains(detail.Body.String(), "private alert storage diagnostic") {
		t.Fatalf("optional alerts must not break approval detail or leak internal errors, status=%d", detail.Code)
	}

	// Watch-only admin CANNOT approve intents (403) and CANNOT create global policy releases (403).
	if rec := do("POST", "/api/v1/intents/"+subBody.ActionID+"/approve", tokWatchOnlyA, map[string]any{"route_id": "tech_lead"}); rec.Code != http.StatusForbidden {
		t.Fatalf("watch_only admin approving intent = %d, want 403", rec.Code)
	}
	if rec := do("POST", "/api/v1/policies/releases", tokWatchOnlyA, map[string]any{"tool": "execute_sql", "yaml": polYAML}); rec.Code != http.StatusForbidden {
		t.Fatalf("watch_only admin creating policy release = %d, want 403", rec.Code)
	}

	// 4. Tenant A watch_only admin CANNOT reference tenant_b's channel, and CANNOT set mandatory: true.
	crossChanYAML := `apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: steal-chan
    name: Cross Tenant Channel
    severity: high
    fields: [action.arguments.sql]
    keywords: [update]
    notify: [tenant-b-alerts]
`
	if rec := do("POST", "/api/v1/watches/execute_sql/validate", tokWatchOnlyA, map[string]string{"watches_yaml": crossChanYAML}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("cross-tenant channel validation = %d %s, want 422", rec.Code, rec.Body.String())
	}

	// 5. Tenant A watch_only admin publishes a new online Watch release (even trying to clear rules except 1 custom watch):
	//    - Must run Replay first;
	//    - Must acknowledge NEW_EXTERNAL_NOTIFY + SUMMARY_EXPOSED findings;
	//    - Platform mandatory rule `platform-mandatory-delete` MUST remain active!
	newWatchYAML := `apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: custom-tenant-a-watch
    name: Tenant A Custom Watch
    severity: high
    fields: [action.arguments.sql]
    keywords: [archive_tenant_a]
    notify:
      - { channel: tenant-a-alerts, include_summary: true }
`
	repRec := do("POST", "/api/v1/watches/execute_sql/replay", tokWatchOnlyA, map[string]any{
		"watches_yaml": newWatchYAML,
		"source":       "history",
	})
	if repRec.Code != http.StatusOK {
		t.Fatalf("replay watch = %d %s", repRec.Code, repRec.Body.String())
	}
	var repOut struct {
		BusinessDecisionsChanged int      `json:"business_decisions_changed"`
		ReplayedSamples          int      `json:"replayed_samples"`
		Findings                 []string `json:"findings"`
		ReportHash               string   `json:"report_hash"`
		ReportSignature          string   `json:"report_signature"`
	}
	_ = json.Unmarshal(repRec.Body.Bytes(), &repOut)
	if repOut.BusinessDecisionsChanged != 0 || repOut.ReplayedSamples != 1 || repOut.ReportHash == "" {
		t.Fatalf("unexpected replay report: %+v (%s)", repOut, repRec.Body.String())
	}

	// Unacknowledged findings must be rejected with 409!
	if rec := do("POST", "/api/v1/watches/execute_sql/publish", tokWatchOnlyA, map[string]any{
		"watches_yaml":             newWatchYAML,
		"expected_seq":             0,
		"acknowledged_report_hash": repOut.ReportHash,
		"reason":                   "add tenant A archive watch",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("publish without acknowledging findings = %d %s, want 409", rec.Code, rec.Body.String())
	}

	// Tampered YAML with old report_hash must be rejected with 409!
	if rec := do("POST", "/api/v1/watches/execute_sql/publish", tokWatchOnlyA, map[string]any{
		"watches_yaml":             newWatchYAML + "\n# changed\n",
		"expected_seq":             0,
		"acknowledged_report_hash": repOut.ReportHash,
		"acknowledged_findings":    repOut.Findings,
		"reason":                   "add tenant A archive watch",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("publish with mismatched YAML = %d %s, want 409", rec.Code, rec.Body.String())
	}

	// Proper bound publish succeeds!
	pubRec := do("POST", "/api/v1/watches/execute_sql/publish", tokWatchOnlyA, map[string]any{
		"watches_yaml":             newWatchYAML,
		"expected_seq":             0,
		"acknowledged_report_hash": repOut.ReportHash,
		"acknowledged_findings":    repOut.Findings,
		"reason":                   "add tenant A archive watch",
	})
	if pubRec.Code != http.StatusOK {
		t.Fatalf("publish watch = %d %s", pubRec.Code, pubRec.Body.String())
	}

	// 6. CRITICAL A10/A25: The in-flight PENDING_APPROVAL action staged BEFORE Watch hot-publish
	//    still has the exact same policy_version and approves + executes to SUCCEEDED!
	appRec := do("POST", "/api/v1/intents/"+subBody.ActionID+"/approve", tokRegularA, map[string]any{
		"route_id": "tech_lead",
	})
	if appRec.Code != http.StatusOK {
		t.Fatalf("in-flight approval after Watch hot-publish failed: %d %s", appRec.Code, appRec.Body.String())
	}
	var appOut struct {
		Intent struct {
			State         staging.State `json:"state"`
			PolicyVersion string        `json:"policy_version"`
		} `json:"intent"`
	}
	_ = json.Unmarshal(appRec.Body.Bytes(), &appOut)
	if appOut.Intent.State != staging.Succeeded || appOut.Intent.PolicyVersion != subBody.PolicyVersion {
		t.Fatalf("intent after Watch hot-publish = %+v, want SUCCEEDED with unchanged policy_version %s", appOut.Intent, subBody.PolicyVersion)
	}

	// 7. Verify platform mandatory rule survived in Tenant A, AND Tenant B was NOT affected by Tenant A's publish!
	do("POST", "/v1/actions/submit", tokCallerA, map[string]any{
		"tool":      map[string]string{"name": "execute_sql", "version": "1"},
		"target":    map[string]string{"type": "database", "id": "stg_db"},
		"arguments": map[string]string{"sql": "UPDATE orders SET x = 'secret_platform_delete_kw archive_tenant_a' WHERE id = 2"},
	})
	alertsARec := do("GET", "/api/v1/alerts", tokRegularA, nil)
	if !strings.Contains(alertsARec.Body.String(), "platform-mandatory-delete") || !strings.Contains(alertsARec.Body.String(), "custom-tenant-a-watch") {
		t.Fatalf("tenant_a alerts missing mandatory or new custom watch: %s", alertsARec.Body.String())
	}

	// Tenant B watch view is still on source="file", seq=0, and sees ZERO of Tenant A's alerts!
	watchBRec := do("GET", "/api/v1/watches/execute_sql", tokWatchAdminB, nil)
	if !strings.Contains(watchBRec.Body.String(), `"source":"file"`) || strings.Contains(watchBRec.Body.String(), "custom-tenant-a-watch") {
		t.Fatalf("tenant_b watch configuration contaminated by tenant_a: %s", watchBRec.Body.String())
	}
	alertsBRec := do("GET", "/api/v1/alerts", tokWatchAdminB, nil)
	if !strings.Contains(alertsBRec.Body.String(), `"total":0`) {
		t.Fatalf("tenant_b saw tenant_a alerts: %s", alertsBRec.Body.String())
	}
}
