package main

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/api"
	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
)

func TestDemoShowcaseDualTenantFourEyesAndNotificationPreview(t *testing.T) {
	rt, err := buildDemoRuntime("")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()

	// 1. Mismatched {tenant_id, role} session requests MUST be rejected (404).
	if rec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/session", "", map[string]any{
		"tenant_id": demobackend.WorkspaceEngineering,
		"role":      "finance_reviewer",
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant role mismatch must return 404, got %d %s", rec.Code, rec.Body.String())
	}

	issueSession := func(tenantID, role string) string {
		t.Helper()
		rec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/session", "", map[string]any{
			"tenant_id": tenantID,
			"role":      role,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("issue session (%s/%s) = %d %s", tenantID, role, rec.Code, rec.Body.String())
		}
		var out struct {
			TenantID string `json:"tenant_id"`
			Token    string `json:"token"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Token == "" || out.TenantID != tenantID {
			t.Fatalf("unexpected session payload: %s", rec.Body.String())
		}
		return out.Token
	}

	tokAlice := issueSession(demobackend.WorkspaceEngineering, "user_alice")
	tokBob := issueSession(demobackend.WorkspaceEngineering, "user_bob")
	tokFinance := issueSession(demobackend.WorkspaceCommerce, "finance_reviewer")

	// 2. Demo state is strictly scoped to each workspace.
	engStateRec := demoDoJSON(rt.handler, http.MethodGet, "/api/v1/demo/state", tokAlice, nil)
	var engLedger demobackend.Ledger
	if engStateRec.Code != http.StatusOK || json.Unmarshal(engStateRec.Body.Bytes(), &engLedger) != nil {
		t.Fatalf("eng state failed: %d %s", engStateRec.Code, engStateRec.Body.String())
	}
	if engLedger.Workspace != demobackend.WorkspaceEngineering || len(engLedger.Databases) != 2 || len(engLedger.PullRequests) != 1 || len(engLedger.Orders) != 0 || len(engLedger.Payees) != 0 {
		t.Fatalf("eng ledger leaked commerce resources or missing targets: %+v", engLedger)
	}

	comStateRec := demoDoJSON(rt.handler, http.MethodGet, "/api/v1/demo/state", tokFinance, nil)
	var comLedger demobackend.Ledger
	if comStateRec.Code != http.StatusOK || json.Unmarshal(comStateRec.Body.Bytes(), &comLedger) != nil {
		t.Fatalf("com state failed: %d %s", comStateRec.Code, comStateRec.Body.String())
	}
	if comLedger.Workspace != demobackend.WorkspaceCommerce || len(comLedger.Orders) == 0 || len(comLedger.Payees) == 0 || len(comLedger.Databases) != 0 || len(comLedger.PullRequests) != 0 {
		t.Fatalf("com ledger leaked engineering resources or missing targets: %+v", comLedger)
	}

	// 3. Staging SQL update executes, updates rows_updated 0 -> 12, and includes 5-platform redacted notification previews.
	sqlAllowRec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/trigger", tokAlice, map[string]string{"scenario_id": "sql_staging_allow"})
	if sqlAllowRec.Code != http.StatusOK {
		t.Fatalf("sql_staging_allow = %d %s", sqlAllowRec.Code, sqlAllowRec.Body.String())
	}
	var sqlAllow struct {
		After demobackend.Ledger `json:"after"`
		Steps []struct {
			Response struct {
				Status string `json:"status"`
			} `json:"response"`
			Notifications []struct {
				ChannelID string `json:"channel_id"`
				Previews  []struct {
					Platform string          `json:"platform"`
					Title    string          `json:"title"`
					Payload  json.RawMessage `json:"payload"`
				} `json:"previews"`
			} `json:"notifications"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(sqlAllowRec.Body.Bytes(), &sqlAllow); err != nil {
		t.Fatal(err)
	}
	if len(sqlAllow.Steps) != 1 || sqlAllow.Steps[0].Response.Status != "SUCCEEDED" {
		t.Fatalf("expected SUCCEEDED staging SQL, got %s", sqlAllowRec.Body.String())
	}
	if len(sqlAllow.Steps[0].Notifications) != 1 || sqlAllow.Steps[0].Notifications[0].ChannelID != "team-db-alerts" || len(sqlAllow.Steps[0].Notifications[0].Previews) != 5 {
		t.Fatalf("expected 5-platform notification previews for team-db-alerts, got %+v", sqlAllow.Steps[0].Notifications)
	}
	// Preview output MUST NEVER contain plaintext approval tokens, secrets, or real webhook URLs.
	rawPreview := sqlAllowRec.Body.String()
	for _, forbidden := range []string{"approval_token", "demo-eng-", "demo-approver-", "demo-caller-", "preview.invalid", "hooks.slack.com"} {
		if strings.Contains(rawPreview, forbidden) {
			t.Fatalf("notification preview leaked forbidden marker %q", forbidden)
		}
	}
	foundStagingUpdated := false
	for _, db := range sqlAllow.After.Databases {
		if db.ID == "staging_orders_db" && db.RowsUpdated == 12 && db.Version == 2 {
			foundStagingUpdated = true
		}
	}
	if !foundStagingUpdated {
		t.Fatalf("expected staging_orders_db rows_updated=12 version=2, got %+v", sqlAllow.After.Databases)
	}

	// 4. Dangerous SQL bypasses (subquery WHERE, writable CTE, SELECT FOR UPDATE) are all blocked with 0 rows changed.
	for _, sc := range []string{"sql_bypass_subquery_deny", "sql_bypass_cte_deny", "sql_bypass_for_update_deny"} {
		rec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/trigger", tokAlice, map[string]string{"scenario_id": sc})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"REJECTED"`) {
			t.Fatalf("scenario %s expected REJECTED, got %d %s", sc, rec.Code, rec.Body.String())
		}
	}

	// 5. CI Gate + Four-Eyes PR #412: Alice submits -> PENDING_APPROVAL; Alice self-approves -> 403 SELF_APPROVAL_FORBIDDEN;
	//    Commerce tenant trying to view/approve PR #412 -> 404; Bob approves -> SUCCEEDED & PR #412 merged (CI exit 0).
	prRec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/trigger", tokAlice, map[string]string{"scenario_id": "ci_merge_pr_412"})
	if prRec.Code != http.StatusOK {
		t.Fatalf("ci_merge_pr_412 = %d %s", prRec.Code, prRec.Body.String())
	}
	var prRun struct {
		Response struct {
			ActionID string `json:"action_id"`
			Status   string `json:"status"`
		} `json:"response"`
		Steps []struct {
			Notifications []struct {
				ChannelID string `json:"channel_id"`
			} `json:"notifications"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(prRec.Body.Bytes(), &prRun); err != nil || prRun.Response.Status != "PENDING_APPROVAL" || prRun.Response.ActionID == "" {
		t.Fatalf("expected PENDING_APPROVAL for PR #412, got %s", prRec.Body.String())
	}
	if len(prRun.Steps) != 1 || len(prRun.Steps[0].Notifications) == 0 || prRun.Steps[0].Notifications[0].ChannelID != "team-ci-alerts" {
		t.Fatalf("expected team-ci-alerts notification preview on PR #412")
	}
	prActionID := prRun.Response.ActionID

	// Cross-tenant isolation: tenant_commerce cannot read or approve tenant_engineering's PR #412 (strict 404).
	if rec := demoDoJSON(rt.handler, http.MethodGet, "/api/v1/intents/"+prActionID, tokFinance, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant GET intent expected 404, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/intents/"+prActionID+"/approve", tokFinance, map[string]string{"route_id": "finance"}); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant approve expected 404, got %d %s", rec.Code, rec.Body.String())
	}

	// Built-in cross_tenant_probe scenario also returns genuine HTTP 404.
	probeRec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/trigger", tokAlice, map[string]string{"scenario_id": "cross_tenant_probe"})
	if probeRec.Code != http.StatusOK || !strings.Contains(probeRec.Body.String(), `"http_status":404`) {
		t.Fatalf("cross_tenant_probe expected HTTP 404 step, got %d %s", probeRec.Code, probeRec.Body.String())
	}

	// Alice (who HAS tech_lead & code_owner route permissions!) tries to self-approve PR #412 -> 403 SELF_APPROVAL_FORBIDDEN.
	aliceApprove := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/intents/"+prActionID+"/approve", tokAlice, map[string]string{"route_id": "tech_lead"})
	if aliceApprove.Code != http.StatusForbidden || !strings.Contains(aliceApprove.Body.String(), "SELF_APPROVAL_FORBIDDEN") {
		t.Fatalf("Alice self-approval must hit 403 SELF_APPROVAL_FORBIDDEN, got %d %s", aliceApprove.Code, aliceApprove.Body.String())
	}

	// Bob (+1) approves both required routes (code_owner & tech_lead) -> PR #412 merges cleanly.
	bob1 := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/intents/"+prActionID+"/approve", tokBob, map[string]string{"route_id": "code_owner"})
	if bob1.Code != http.StatusOK {
		t.Fatalf("Bob code_owner approval failed: %d %s", bob1.Code, bob1.Body.String())
	}
	bob2 := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/intents/"+prActionID+"/approve", tokBob, map[string]string{"route_id": "tech_lead"})
	if bob2.Code != http.StatusOK || !strings.Contains(bob2.Body.String(), `"SUCCEEDED"`) {
		t.Fatalf("Bob tech_lead approval expected SUCCEEDED, got %d %s", bob2.Code, bob2.Body.String())
	}

	// Verify live state reflects merged PR #412 (status=merged, ci_exit_code=0, version=2).
	afterState := demoDoJSON(rt.handler, http.MethodGet, "/api/v1/demo/state", tokBob, nil)
	var afterEng demobackend.Ledger
	if afterState.Code != http.StatusOK || json.Unmarshal(afterState.Body.Bytes(), &afterEng) != nil {
		t.Fatalf("after state failed: %d %s", afterState.Code, afterState.Body.String())
	}
	if len(afterEng.PullRequests) != 1 || afterEng.PullRequests[0].Status != "merged" || afterEng.PullRequests[0].CIExitCode != 0 || afterEng.PullRequests[0].Version != 2 {
		t.Fatalf("expected PR #412 merged (exit 0, v2), got %+v", afterEng.PullRequests)
	}
}

func TestNonDemoModeReturns404ForAllDemoEndpoints(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	sink, closeAudit, err := audit.NewFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAudit()

	svc, err := firewall.New(firewall.Config{
		Store:             memory.New(),
		Audit:             sink,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef-non-demo-404-test"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := registerEmbeddedRefund(svc, "http://127.0.0.1:1/facts", "non-demo-fact-token-12345", "http://127.0.0.1:1/execute"); err != nil {
		t.Fatal(err)
	}
	callerAuth, err := identity.NewStaticAPIKeys(map[string]identity.Binding{
		"prod-caller-token-12345678": {TenantID: "prod", Actor: envelope.Principal{Type: "user", ID: "svc_a"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approverAuth, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		"prod-approver-token-123456": {ApproverID: "lead_1", TenantID: "prod", AllowedRoutes: []string{"*"}, CanManage: true},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := api.New(api.Options{
		Service:      svc,
		CallerAuth:   callerAuth,
		ApproverAuth: approverAuth,
		DemoMode:     false,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	checks := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/demo/bootstrap", nil},
		{http.MethodGet, "/api/v1/demo/state", nil},
		{http.MethodPost, "/api/v1/demo/session", map[string]string{"tenant_id": "tenant_engineering", "role": "user_alice"}},
		{http.MethodPost, "/api/v1/demo/trigger", map[string]string{"scenario_id": "ci_merge_pr_412"}},
		{http.MethodPost, "/api/v1/demo/reset", map[string]any{}},
	}
	for _, c := range checks {
		rec := demoDoJSON(h, c.method, c.path, "prod-approver-token-123456", c.body)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("non-demo %s %s expected 404, got %d %s", c.method, c.path, rec.Code, rec.Body.String())
		}
	}
}
