package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

type bigExec struct{}

func (bigExec) Execute(context.Context, executor.Request) (json.RawMessage, error) {
	return json.RawMessage(`{"receipt":9007199254740993}`), nil
}

func TestActionStatusTool(t *testing.T) {
	svc, err := firewall.New(firewall.Config{Store: memory.New(), IdempotencySecret: []byte("01234567890123456789012345678901")})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{Engine: rotateEngine(t), Executor: bigExec{}}); err != nil {
		t.Fatal(err)
	}
	as := func(actor string) *sdkmcp.ClientSession {
		server, err := NewServer(Options{Service: svc, DefaultBinding: &identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: actor}}})
		if err != nil {
			t.Fatal(err)
		}
		return connect(t, server)
	}
	ops, stranger := as("ops"), as("mallory")
	call := func(cs *sdkmcp.ClientSession, tool string, args map[string]any) (string, bool) {
		t.Helper()
		res, err := cs.CallTool(t.Context(), &sdkmcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return res.Content[0].(*sdkmcp.TextContent).Text, res.IsError
	}
	text, failed := call(ops, "rotate_key", map[string]any{"target_id": "sa_1", "arguments": map[string]any{"reason": "x"}})
	var submitted ToolOutput
	if err := json.Unmarshal([]byte(text), &submitted); err != nil || failed {
		t.Fatalf("submission = %s", text)
	}

	args := map[string]any{"action_id": submitted.ActionID}
	text, failed = call(ops, "get_action_status", args)
	var got firewall.ActionStatus
	if err := json.Unmarshal([]byte(text), &got); err != nil || failed {
		t.Fatalf("status = %s", text)
	}
	if got.ActionID != submitted.ActionID || got.State != "SUCCEEDED" || !got.Terminal || got.CreatedAt.IsZero() || !strings.Contains(text, "9007199254740993") {
		t.Fatalf("status = %s", text)
	}
	for name, id := range map[string]string{"somebody else's action": submitted.ActionID, "no action": "act_none"} {
		if text, failed := call(stranger, "get_action_status", map[string]any{"action_id": id}); !failed || text != `{"error":"not_found"}` {
			t.Errorf("%s: %s", name, text)
		}
	}
	if text, failed := call(ops, "get_action_status", map[string]any{"action_id": submitted.ActionID, "tenant_id": "tenant_b"}); !failed {
		t.Errorf("an unknown argument was accepted: %s", text)
	}

	// It is not one of the policy-controlled actions, and it changes nothing.
	tools, err := ops.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if tool.Name == "get_action_status" {
			if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
				t.Error("the tool does not say that it only reads")
			}
			schema, _ := json.Marshal(tool.OutputSchema)
			var output struct {
				Properties map[string]map[string]any `json:"properties"`
			}
			if err := json.Unmarshal(schema, &output); err != nil || output.Properties["result"] == nil {
				t.Fatalf("MCP clients need an object schema for result: %s", schema)
			}
			return
		}
	}
	t.Fatal("the tool is not listed")
}
