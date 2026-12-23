package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/firewall"
	"action-firewall/internal/identity"
	"action-firewall/internal/policy"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

type failingStore struct {
	miniStore
	err error
}

func (s *failingStore) CreateIntent(ctx context.Context, in mysql.CreateIntentInput) (staging.Intent, staging.DecisionContext, error) {
	if s.err != nil {
		return staging.Intent{}, staging.DecisionContext{}, s.err
	}
	return s.miniStore.CreateIntent(ctx, in)
}

func TestToolErrorsUseTheRESTCodes(t *testing.T) {
	const rawLeak = "dial tcp 10.0.0.5:3306: secret-db.internal"
	def, err := envelope.LoadActionDefinition([]byte(`
tool: {name: rotate_key, version: "1"}
target_type: service_account
arguments:
  required: [reason]
  properties:
    reason: {type: string, max_length: 64}
idempotency:
  key_arguments: [reason]
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(`
tool: {name: rotate_key, version: "1"}
policies:
  - {id: ok, condition: 'action.arguments["reason"] != ""', decision: allow, reason_code: OK}
`), def)
	if err != nil {
		t.Fatal(err)
	}
	valid := &identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "ops"}}

	for _, tc := range []struct {
		name     string
		binding  *identity.Binding
		targetID string
		store    error
		code     string
	}{
		{name: "unauthenticated", targetID: "sa_1", code: "unauthorized"},
		{name: "invalid target", binding: valid, targetID: "not valid", code: "invalid_target"},
		{name: "conflict", binding: valid, targetID: "sa_1", store: mysql.ErrConflict, code: "conflict"},
		{name: "store down", binding: valid, targetID: "sa_1", store: errors.New(rawLeak), code: "temporarily_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			defer slog.SetDefault(previous)

			svc, err := firewall.New(firewall.Config{
				Store: &failingStore{err: tc.store}, Audit: &audit.Memory{},
				IdempotencySecret: []byte("01234567890123456789012345678901"),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.RegisterAction(firewall.ActionRegistration{Engine: engine, Executor: noopExec{}}); err != nil {
				t.Fatal(err)
			}
			server, err := NewServer(Options{Service: svc, DefaultBinding: tc.binding})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			st, ct := sdkmcp.NewInMemoryTransports()
			ss, err := server.Connect(ctx, st, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer ss.Close()
			cs, err := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "t", Version: "1"}, nil).Connect(ctx, ct, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer cs.Close()

			res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "rotate_key", Arguments: map[string]any{
				"target_id": tc.targetID, "arguments": map[string]any{"reason": "x"},
			}})
			if err != nil || !res.IsError || len(res.Content) != 1 {
				t.Fatalf("res=%+v err=%v, want a tool error", res, err)
			}
			text := res.Content[0].(*sdkmcp.TextContent).Text
			var body map[string]string
			if err := json.Unmarshal([]byte(text), &body); err != nil || body["error"] != tc.code {
				t.Fatalf("tool error = %q, want code %s", text, tc.code)
			}
			if tc.code != "temporarily_unavailable" {
				if len(body) != 1 || logs.Len() != 0 {
					t.Fatalf("caller mistake: body=%v logs=%s", body, &logs)
				}
				return
			}
			if strings.Contains(text, "10.0.0.5") {
				t.Fatalf("raw error leaked: %s", text)
			}
			if body["trace_id"] == "" || strings.Count(logs.String(), body["trace_id"]) != 1 || !strings.Contains(logs.String(), "10.0.0.5") {
				t.Fatalf("trace id %q not logged exactly once with the cause:\n%s", body["trace_id"], &logs)
			}
		})
	}
}
