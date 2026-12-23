package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/api"
	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
)

type v030Facts struct{}

func (v030Facts) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	return facts.Snapshot{
		TenantID:      q.TenantID,
		Target:        q.Target,
		Facts:         map[string]any{"environment": "prod"},
		SourceVersion: "v1",
		ObservedAt:    time.Now().UTC(),
	}, nil
}

type v030Exec struct{}

func (v030Exec) Execute(_ context.Context, _ executor.Request) (json.RawMessage, error) {
	return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
}

func TestAPISelfApprovalForbidden403AndUnknownNotifyChannel422(t *testing.T) {
	defYAML := `tool:
  name: run_change
  version: "1"
target_type: database
arguments:
  required: [amount]
  properties:
    amount: {type: integer, minimum: 1}
idempotency:
  key_arguments: [amount]
  scope: target
facts:
  requested: [environment]
counters: [actor_tool_10m]
approval_ttl: 30m
`
	polYAML := `tool:
  name: run_change
  version: "1"
policies:
  - id: approve-prod
    condition: 'facts["environment"] == "prod"'
    decision: approve
    reason_code: PROD_APPROVAL
    approval_route: tech_lead
    disallow_self_approval: true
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
	defer closeAudit()

	var issuedToken string
	svc, err := firewall.New(firewall.Config{
		Store:             memory.New(),
		Audit:             sink,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef-api-v030-secret"),
		ApprovalHook: func(_ context.Context, d firewall.ApprovalDispatch) error {
			issuedToken = d.Tokens["tech_lead"]
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine:     engine,
		PolicyYAML: []byte(polYAML),
		Facts:      v030Facts{},
		Executor:   v030Exec{},
	}); err != nil {
		t.Fatal(err)
	}

	callerAuth, err := identity.NewStaticAPIKeys(map[string]identity.Binding{
		"caller-alice-token-12345": {TenantID: "acme", Actor: envelope.Principal{Type: "user", ID: "alice_dev"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approverAuth, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		"approver-alice-token-12345": {ApproverID: "Alice_Dev", TenantID: "acme", AllowedRoutes: []string{"tech_lead"}},
		"approver-bob-token-1234567": {ApproverID: "bob_lead", TenantID: "acme", AllowedRoutes: []string{"tech_lead"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := api.New(api.Options{
		Service:      svc,
		CallerAuth:   callerAuth,
		ApproverAuth: approverAuth,
		StorageMode:  "memory",
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.Handler()

	// 1. Submit action as alice_dev -> PENDING_APPROVAL.
	req := httptest.NewRequest(http.MethodPost, "/v1/actions/submit",
		strings.NewReader(`{"tool":{"name":"run_change","version":"1"},"target":{"type":"database","id":"db1"},"arguments":{"amount":10}}`))
	req.Header.Set("Authorization", "Bearer caller-alice-token-12345")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 PENDING_APPROVAL, got %d: %s", rec.Code, rec.Body.String())
	}
	var subResp struct {
		ActionID string `json:"action_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &subResp); err != nil {
		t.Fatal(err)
	}

	// 2. Alice attempts to self-approve with the issued token -> 403 SELF_APPROVAL_FORBIDDEN.
	body, _ := json.Marshal(map[string]string{"route_id": "tech_lead", "token": issuedToken})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/intents/"+subResp.ActionID+"/approve", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer approver-alice-token-12345")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "SELF_APPROVAL_FORBIDDEN") {
		t.Fatalf("expected 403 SELF_APPROVAL_FORBIDDEN, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Bob approves with the EXACT SAME token (proving Alice's failed self-approval didn't burn it) -> 200 SUCCEEDED.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/intents/"+subResp.ActionID+"/approve", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer approver-bob-token-1234567")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"SUCCEEDED"`) {
		t.Fatalf("expected 200 SUCCEEDED for teammate with same token, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Draft policy validation with unregistered notify channel -> 422 unknown_notify_channel.
	draftBody, _ := json.Marshal(map[string]string{
		"tool": "run_change",
		"yaml": "tool:\n  name: run_change\n  version: \"1\"\npolicies:\n  - id: r1\n    condition: 'facts[\"environment\"] == \"prod\"'\n    decision: allow\n    reason_code: OK\n    notify: [unregistered-channel]\n",
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/policies/validate", bytes.NewReader(draftBody))
	req.Header.Set("Authorization", "Bearer approver-bob-token-1234567")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "unknown_notify_channel") {
		t.Fatalf("expected 422 unknown_notify_channel, got %d: %s", rec.Code, rec.Body.String())
	}
}
