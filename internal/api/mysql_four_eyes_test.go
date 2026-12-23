package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"action-firewall/internal/api"
	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/facts"
	"action-firewall/internal/firewall"
	"action-firewall/internal/identity"
	"action-firewall/internal/policy"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
)

type mysqlFourEyesFacts struct{}

func (mysqlFourEyesFacts) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	return facts.Snapshot{
		TenantID:      q.TenantID,
		Target:        q.Target,
		Facts:         map[string]any{"environment": "prod"},
		SourceVersion: "v1",
		ObservedAt:    time.Now().UTC(),
	}, nil
}

type mysqlFourEyesExec struct {
	calls atomic.Int32
}

func (e *mysqlFourEyesExec) Execute(_ context.Context, _ executor.Request) (json.RawMessage, error) {
	e.calls.Add(1)
	return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
}

// TestMySQLFourEyesSelfApprovalRestartAndDualRoute exercises real MySQL 8.4
// persistence across service reconstruction (simulated restart):
//  1. Self-approval on route 1 returns 403 SELF_APPROVAL_FORBIDDEN after restart
//     and does NOT consume the signed single-use token.
//  2. Teammate 1 succeeds using the exact same token (intent stays PENDING_APPROVAL).
//  3. Self-approval on route 2 still returns 403 SELF_APPROVAL_FORBIDDEN after
//     partial approval & another restart, without consuming route 2's token.
//  4. Teammate 2 succeeds using the exact same route 2 token -> SUCCEEDED (exec once).
func TestMySQLFourEyesSelfApprovalRestartAndDualRoute(t *testing.T) {
	if os.Getenv("ACTION_FIREWALL_MYSQL_DSN") == "" {
		if os.Getenv("REQUIRE_MYSQL_TESTS") == "1" {
			t.Fatal("REQUIRE_MYSQL_TESTS=1 but ACTION_FIREWALL_MYSQL_DSN is not set")
		}
		t.Skip("ACTION_FIREWALL_MYSQL_DSN is not set; skipping MySQL 8.4 Four-Eyes integration test")
	}

	ctx := context.Background()
	db, err := mysql.OpenFromEnv(ctx)
	if err != nil {
		t.Fatalf("connect MySQL 8.4: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	tenantID, err := identity.RandomID("tenant_fe_")
	if err != nil {
		t.Fatal(err)
	}
	// Register tenant cleanup AFTER db.Close cleanup so LIFO order cleans rows BEFORE closing db.
	t.Cleanup(func() {
		for _, q := range []string{
			"DELETE FROM approval_grants WHERE tenant_id = ?",
			"DELETE FROM idempotency_slots WHERE tenant_id = ?",
			"DELETE FROM execution_attempts WHERE tenant_id = ?",
			"DELETE FROM audit_events WHERE tenant_id = ?",
			"DELETE FROM outbox_events WHERE tenant_id = ?",
			"DELETE FROM action_intents WHERE tenant_id = ?",
		} {
			if _, err := db.ExecContext(context.Background(), q, tenantID); err != nil {
				t.Errorf("cleanup %q failed: %v", q, err)
			}
		}
	})

	defYAML := `tool:
  name: prod_change
  version: "1"
target_type: database
arguments:
  required: [change_id]
  properties:
    change_id: {type: string, max_length: 64}
idempotency:
  key_arguments: [change_id]
  scope: target
facts:
  requested: [environment]
counters: [actor_tool_10m]
approval_ttl: 30m
`
	polYAML := `tool:
  name: prod_change
  version: "1"
disallow_self_approval: true
policies:
  - id: approve-lead
    condition: 'facts["environment"] == "prod"'
    decision: approve
    reason_code: LEAD_REQUIRED
    approval_route: tech_lead
  - id: approve-security
    condition: 'facts["environment"] == "prod"'
    decision: approve
    reason_code: SECURITY_REQUIRED
    approval_route: security
`
	def, err := envelope.LoadActionDefinition([]byte(defYAML), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(polYAML), def)
	if err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	sink, closeAudit, err := audit.NewFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closeAudit() })

	idemSecret := []byte("0123456789abcdef0123456789abcdef-mysql-fe-idem")
	apprSecret := []byte("fedcba9876543210fedcba9876543210-mysql-fe-appr")
	credSecret := []byte("11223344556677889900aabbccddeeff-mysql-fe-cred")

	const (
		tokCallerAlice   = "caller-alice-mysql-fe-12345"
		tokApproverAlice = "approver-alice-mysql-fe-123"
		tokApproverBob   = "approver-bob-mysql-fe-12345"
		tokApproverCarol = "approver-carol-mysql-fe-123"
	)

	callerAuth, err := identity.NewStaticAPIKeys(map[string]identity.Binding{
		tokCallerAlice: {TenantID: tenantID, Actor: envelope.Principal{Type: "user", ID: "alice_dev"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approverAuth, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		tokApproverAlice: {ApproverID: "Alice_Dev", TenantID: tenantID, AllowedRoutes: []string{"tech_lead", "security"}},
		tokApproverBob:   {ApproverID: "bob_lead", TenantID: tenantID, AllowedRoutes: []string{"tech_lead"}},
		tokApproverCarol: {ApproverID: "carol_sec", TenantID: tenantID, AllowedRoutes: []string{"security"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	store := mysql.New(db)
	exec := &mysqlFourEyesExec{}
	var dispatchedTokens map[string]string

	buildServer := func() http.Handler {
		svc, err := firewall.New(firewall.Config{
			Store:             store,
			Audit:             sink,
			IdempotencySecret: idemSecret,
			ApprovalSecret:    apprSecret,
			CredentialSecret:  credSecret,
			ApprovalHook: func(_ context.Context, d firewall.ApprovalDispatch) error {
				dispatchedTokens = d.Tokens
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterAction(firewall.ActionRegistration{
			Engine:     engine,
			PolicyYAML: []byte(polYAML),
			Facts:      mysqlFourEyesFacts{},
			Executor:   exec,
		}); err != nil {
			t.Fatal(err)
		}
		srv, err := api.New(api.Options{
			Service:      svc,
			CallerAuth:   callerAuth,
			ApproverAuth: approverAuth,
			StorageMode:  "mysql",
		})
		if err != nil {
			t.Fatal(err)
		}
		return srv.Handler()
	}

	// Instance 1: Submit action as alice_dev -> PENDING_APPROVAL in real MySQL 8.4.
	h1 := buildServer()
	submitReq := httptest.NewRequest(http.MethodPost, "/v1/actions/submit",
		strings.NewReader(`{"tool":{"name":"prod_change","version":"1"},"target":{"type":"database","id":"prod_main"},"arguments":{"change_id":"chg_mysql_001"}}`))
	submitReq.Header.Set("Authorization", "Bearer "+tokCallerAlice)
	rec := httptest.NewRecorder()
	h1.ServeHTTP(rec, submitReq)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("submit expected 202 PENDING_APPROVAL, got %d: %s", rec.Code, rec.Body.String())
	}
	var subResp struct {
		ActionID string `json:"action_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &subResp); err != nil {
		t.Fatal(err)
	}
	leadTok := dispatchedTokens["tech_lead"]
	secTok := dispatchedTokens["security"]
	if leadTok == "" || secTok == "" {
		t.Fatalf("expected both route tokens dispatched, got %#v", dispatchedTokens)
	}

	// Instance 2 (simulated restart): Self-approval on route 1 -> 403 SELF_APPROVAL_FORBIDDEN.
	h2 := buildServer()
	approveReq := func(handler http.Handler, bearer, routeID, tok string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]string{"route_id": routeID, "token": tok})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/intents/"+subResp.ActionID+"/approve", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	r1 := approveReq(h2, tokApproverAlice, "tech_lead", leadTok)
	if r1.Code != http.StatusForbidden || !strings.Contains(r1.Body.String(), "SELF_APPROVAL_FORBIDDEN") {
		t.Fatalf("route 1 self-approval after restart expected 403 SELF_APPROVAL_FORBIDDEN, got %d: %s", r1.Code, r1.Body.String())
	}
	grants, err := store.ListGrants(ctx, tenantID, subResp.ActionID)
	if err != nil || len(grants) != 0 {
		t.Fatalf("expected 0 grants in MySQL after blocked self-approval, got %d (err=%v)", len(grants), err)
	}

	// Bob approves route 1 with the EXACT SAME leadTok -> 200, still PENDING_APPROVAL.
	r2 := approveReq(h2, tokApproverBob, "tech_lead", leadTok)
	if r2.Code != http.StatusOK || !strings.Contains(r2.Body.String(), `"PENDING_APPROVAL"`) {
		t.Fatalf("bob route 1 approval expected 200 PENDING_APPROVAL, got %d: %s", r2.Code, r2.Body.String())
	}

	// Instance 3 (another simulated restart after partial approval):
	// Alice tries to self-approve route 2 -> MUST still return 403 SELF_APPROVAL_FORBIDDEN without consuming secTok!
	h3 := buildServer()
	r3 := approveReq(h3, tokApproverAlice, "security", secTok)
	if r3.Code != http.StatusForbidden || !strings.Contains(r3.Body.String(), "SELF_APPROVAL_FORBIDDEN") {
		t.Fatalf("route 2 self-approval after partial approval & restart expected 403 SELF_APPROVAL_FORBIDDEN, got %d: %s", r3.Code, r3.Body.String())
	}

	// Carol approves route 2 with the EXACT SAME secTok -> 200 SUCCEEDED, executed once!
	r4 := approveReq(h3, tokApproverCarol, "security", secTok)
	if r4.Code != http.StatusOK || !strings.Contains(r4.Body.String(), `"SUCCEEDED"`) {
		t.Fatalf("carol route 2 approval expected 200 SUCCEEDED, got %d: %s", r4.Code, r4.Body.String())
	}
	if exec.calls.Load() != 1 {
		t.Fatalf("expected executor called once, got %d", exec.calls.Load())
	}
	finalIntent, err := store.GetIntent(ctx, tenantID, subResp.ActionID)
	if err != nil || finalIntent.State != staging.Succeeded {
		t.Fatalf("expected MySQL intent SUCCEEDED, got state=%s err=%v", finalIntent.State, err)
	}
}
