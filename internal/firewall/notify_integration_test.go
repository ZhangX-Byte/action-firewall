package firewall_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
)

func TestNotifyIntegrationFailFastNonBlockingAndTokenIsolation(t *testing.T) {
	defYAML := `tool:
  name: execute_sql
  version: "1"
target_type: database
arguments:
  required: [sql, estimated_rows]
  properties:
    sql: {type: string}
    estimated_rows: {type: integer, minimum: 0}
idempotency:
  key_arguments: [sql]
  scope: target
facts:
  requested: [environment, database_write_allowed]
counters: [actor_tool_10m]
approval_ttl: 30m
`
	polYAML := `tool:
  name: execute_sql
  version: "1"
policies:
  - id: approve-prod
    condition: 'sql_op(action.arguments["sql"]) != "SELECT" && facts["environment"] == "prod"'
    decision: approve
    reason_code: PROD_WRITE
    approval_route: tech_lead
    disallow_self_approval: true
    notify: [team-db-alerts]
  - id: allow-staging
    condition: 'sql_op(action.arguments["sql"]) != "SELECT" && facts["environment"] == "staging"'
    decision: allow
    reason_code: STAGING_WRITE
    notify: [team-db-alerts]
`
	def, err := envelope.LoadActionDefinition([]byte(defYAML), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(polYAML), def)
	if err != nil {
		t.Fatal(err)
	}

	secret := []byte("0123456789abcdef0123456789abcdef-notify-integration")

	// 1. Fail-fast when policy references an unregistered notify channel.
	{
		store := memory.New()
		sink, closeAudit, err := audit.NewFile(filepath.Join(t.TempDir(), "audit.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		defer closeAudit()
		svc, err := firewall.New(firewall.Config{Store: store, Audit: sink, IdempotencySecret: secret})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterAction(firewall.ActionRegistration{
			Engine:   engine,
			Facts:    staticFactProvider{facts: map[string]any{"environment": "prod", "database_write_allowed": true}},
			Executor: &noopExecutor{},
		}); err == nil {
			t.Fatal("expected RegisterAction to fail-fast for unregistered notify channel")
		}
	}

	// 2. ApprovalHook gets token; notify webhook NEVER gets token; webhook failure never blocks or retries execution.
	var mu sync.Mutex
	var bodies []string
	var failMode atomic.Bool
	secretWebhookPath := "/secret-webhook-endpoint-777"
	webhookSecret := "syn_hmac_secret_777"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		if failMode.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	sink, closeAudit, err := audit.NewFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAudit()

	reg, err := notify.NewRegistry(map[string]notify.ChannelConfig{
		"team-db-alerts": {Type: "generic", URL: srv.URL + secretWebhookPath, Secret: webhookSecret},
	})
	if err != nil {
		t.Fatal(err)
	}
	dispatcher := notify.NewDispatcher(notify.DispatcherConfig{
		Registry:    reg,
		Audit:       sink,
		ConsoleBase: "https://console.example.test",
	})

	store := memory.New()
	exec := &noopExecutor{}
	var hookTokens map[string]string
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		Audit:             sink,
		IdempotencySecret: secret,
		ChannelNotifier:   dispatcher,
		ApprovalHook: func(_ context.Context, d firewall.ApprovalDispatch) error {
			hookTokens = d.Tokens
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine:   engine,
		Facts:    staticFactProvider{facts: map[string]any{"environment": "prod", "database_write_allowed": true}},
		Executor: exec,
	}); err != nil {
		t.Fatal(err)
	}

	// Submit prod write -> PENDING_APPROVAL.
	sub1, err := svc.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "acme", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool:          envelope.ToolRef{Name: "execute_sql", Version: "1"},
			Target:        envelope.TargetRef{Type: "database", ID: "prod_db"},
			Arguments:     json.RawMessage(`{"sql":"UPDATE items SET a=1 WHERE id=1","estimated_rows":1}`),
			IntentSummary: "Prod fix approval_token=af_syn_should_redact",
		},
	})
	if err != nil || sub1.Intent.State != staging.PendingApproval {
		t.Fatalf("expected PENDING_APPROVAL, got state=%s err=%v", sub1.Intent.State, err)
	}
	realToken := hookTokens["tech_lead"]
	if realToken == "" {
		t.Fatal("expected ApprovalHook to receive real approval token")
	}

	// Switch webhook to fail (HTTP 500) and register staging write -> MUST STILL SUCCEED with 1 exec call!
	failMode.Store(true)
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine:   engine,
		Facts:    staticFactProvider{facts: map[string]any{"environment": "staging", "database_write_allowed": true}},
		Executor: exec,
	}); err != nil {
		t.Fatal(err)
	}
	sub2, err := svc.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "acme", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool:      envelope.ToolRef{Name: "execute_sql", Version: "1"},
			Target:    envelope.TargetRef{Type: "database", ID: "staging_db"},
			Arguments: json.RawMessage(`{"sql":"UPDATE items SET a=2 WHERE id=2","estimated_rows":1}`),
		},
	})
	if err != nil {
		t.Fatalf("webhook failure must not fail main submission: %v", err)
	}
	if sub2.Intent.State != staging.Succeeded || exec.calls != 1 {
		t.Fatalf("expected SUCCEEDED with 1 exec call despite webhook 500, got state=%s calls=%d", sub2.Intent.State, exec.calls)
	}

	if err := dispatcher.Close(t.Context()); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	gotBodies := append([]string(nil), bodies...)
	mu.Unlock()
	if len(gotBodies) != 2 {
		t.Fatalf("expected 2 webhook deliveries, got %d", len(gotBodies))
	}
	for _, b := range gotBodies {
		if strings.Contains(b, realToken) || strings.Contains(b, "af_syn_should_redact") {
			t.Fatalf("webhook payload leaked approval token or secret: %s", b)
		}
	}
	if !strings.Contains(gotBodies[0], "https://console.example.test/inbox?action_id="+sub1.ActionID) {
		t.Fatalf("expected console deep link in pending approval notification, got: %s", gotBodies[0])
	}

	// Audit log must record notification.failed for sub2 without leaking webhook URL or HMAC secret.
	events := auditFile(t, auditPath, sub2.ActionID)
	foundFailed := false
	for _, ev := range events {
		raw, _ := json.Marshal(ev)
		if strings.Contains(string(raw), secretWebhookPath) || strings.Contains(string(raw), webhookSecret) {
			t.Fatalf("audit leaked webhook URL or secret: %s", string(raw))
		}
		if ev.EventType == "notification.failed" && ev.Details["channel_id"] == "team-db-alerts" {
			foundFailed = true
		}
	}
	if !foundFailed {
		t.Fatalf("expected notification.failed audit event for sub2")
	}
}

// auditFile reads the events of one action from an audit file, oldest first.
func auditFile(t *testing.T, path, actionID string) (events []audit.Event) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for line := range bytes.Lines(raw) {
		var ev audit.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.ActionID == actionID {
			events = append(events, ev)
		}
	}
	return events
}
