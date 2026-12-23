package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Each caller sees and calls the tools they may use, over every transport. A tool of
// somebody else is answered exactly like one that does not exist (ADR 0001 section 10).
func TestToolsFollowTheAccessOfTheCaller(t *testing.T) {
	log := &audit.Memory{}
	exec := &countExec{}
	svc, err := firewall.New(firewall.Config{Store: memory.New(), Audit: log, IdempotencySecret: []byte("01234567890123456789012345678901")})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{Engine: rotateEngine(t), Executor: exec}); err != nil {
		t.Fatal(err)
	}
	def, err := envelope.LoadActionDefinition([]byte(`
tool: {name: pay_out, version: "1"}
target_type: account
arguments: {required: [amount], properties: {amount: {type: integer, minimum: 1}}}
idempotency: {key_arguments: [amount]}
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte("tool: {name: pay_out, version: \"1\"}\npolicies: [{id: all, condition: 'true', decision: allow, reason_code: OK}]"), def)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterBundle(bundle.Bundle{Engine: engine, Access: bundle.Access{Tenants: []string{"acme"}, Callers: []string{"cashier"}}}, nil, exec, nil); err != nil {
		t.Fatal(err)
	}

	cashier := identity.Binding{TenantID: "acme", Actor: envelope.Principal{Type: "user", ID: "alice"}, Agent: &envelope.Principal{Type: "agent", ID: "cashier"}}
	alice := identity.Binding{TenantID: "acme", Actor: envelope.Principal{Type: "user", ID: "alice"}}
	elsewhere := cashier.Clone()
	elsewhere.TenantID = "other"
	tokens := map[string]identity.Binding{"tok_cashier_0123456789ab": cashier, "tok_alice_0123456789abcd": alice, "tok_other_0123456789abcd": elsewhere}
	auth, err := identity.NewStaticAPIKeys(tokens)
	if err != nil {
		t.Fatal(err)
	}

	overHTTP := func(token string, stateless bool) *sdkmcp.ClientSession {
		t.Helper()
		handler, err := NewStreamableHTTPHandler(HTTPOptions{Service: svc, Authenticator: auth, Streamable: &sdkmcp.StreamableHTTPOptions{Stateless: stateless}})
		if err != nil {
			t.Fatal(err)
		}
		cs, err := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "t", Version: "1"}, nil).Connect(t.Context(), &sdkmcp.StreamableClientTransport{
			Endpoint: "https://firewall.internal/mcp", HTTPClient: bearerClient(handler, token), DisableStandaloneSSE: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cs.Close() })
		return cs
	}
	inProcess := func(b *identity.Binding) *sdkmcp.ClientSession {
		t.Helper()
		server, err := NewServer(Options{Service: svc, DefaultBinding: b})
		if err != nil {
			t.Fatal(err)
		}
		return connect(t, server)
	}

	everybody, restricted := []string{"get_action_status", "rotate_key"}, []string{"get_action_status", "pay_out", "rotate_key"}
	for _, tc := range []struct {
		name    string
		session *sdkmcp.ClientSession
		tools   []string
		noted   bool
	}{
		{"cashier in process", inProcess(&cashier), restricted, false},
		{"alice in process", inProcess(&alice), everybody, true},
		{"nobody in process", inProcess(nil), everybody, false},
		{"cashier over HTTP", overHTTP("tok_cashier_0123456789ab", true), restricted, false},
		{"alice over HTTP", overHTTP("tok_alice_0123456789abcd", true), everybody, true},
		{"cashier in a session", overHTTP("tok_cashier_0123456789ab", false), restricted, false},
		{"another tenant in a session", overHTTP("tok_other_0123456789abcd", false), everybody, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			list, err := tc.session.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, tool := range list.Tools {
				names = append(names, tool.Name)
			}
			slices.Sort(names)
			if !slices.Equal(names, tc.tools) {
				t.Errorf("tools = %v, want %v", names, tc.tools)
			}

			before, calls := len(denials(log)), exec.calls
			call := func(tool string, args any) (*sdkmcp.CallToolResult, *jsonrpc.Error) {
				t.Helper()
				res, err := tc.session.CallTool(t.Context(), &sdkmcp.CallToolParams{Name: tool, Arguments: args})
				var wire *jsonrpc.Error
				if err != nil && !errors.As(err, &wire) {
					t.Fatalf("%s: %v", tool, err)
				}
				return res, wire
			}
			args := map[string]any{"target_id": strings.ReplaceAll(tc.name, " ", "-"), "arguments": map[string]any{"amount": 1}}
			res, refused := call("pay_out", args)
			if slices.Contains(tc.tools, "pay_out") {
				if refused != nil || res.IsError || exec.calls != calls+1 {
					t.Errorf("%+v, %v, %d executions", res, refused, exec.calls-calls)
				}
			} else {
				// Neither the arguments nor the schema of the tool make a difference.
				for _, a := range []any{args, map[string]any{"x": 1}, nil} {
					_, refused := call("pay_out", a)
					_, unknown := call("pay_off", a)
					if refused == nil || unknown == nil || refused.Code != unknown.Code || string(refused.Data) != string(unknown.Data) ||
						strings.ReplaceAll(refused.Message, "pay_out", "pay_off") != unknown.Message {
						t.Errorf("forbidden: %+v, unknown: %+v", refused, unknown)
					}
				}
				if exec.calls != calls {
					t.Error("a forbidden tool was executed")
				}
			}
			if got := len(denials(log)) - before; (got > 0) != tc.noted {
				t.Errorf("%d denials in the audit log", got)
			}
			if res, wire := call(firewall.StatusToolName, map[string]any{"action_id": "act_none"}); wire != nil || !res.IsError {
				t.Errorf("status tool: %+v, %v", res, wire)
			}
		})
	}
	for _, ev := range denials(log) {
		if ev.Tool != "pay_out" || ev.ActorID != "alice" || ev.TraceID == "" || ev.ActionID == "" {
			t.Errorf("event = %+v", ev)
		}
	}
}

// The SDK's own answer to an unknown tool is the model for restrictTools.
func TestUnknownToolsAreAnsweredAsBefore(t *testing.T) {
	server := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "plain", Version: "1"}, nil)
	sdkmcp.AddTool(server, &sdkmcp.Tool{Name: "other"}, func(context.Context, *sdkmcp.CallToolRequest, struct{}) (*sdkmcp.CallToolResult, any, error) {
		return nil, nil, nil
	})
	svc, err := firewall.New(firewall.Config{Store: memory.New(), IdempotencySecret: []byte("01234567890123456789012345678901")})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{Engine: rotateEngine(t), Executor: &countExec{}}); err != nil {
		t.Fatal(err)
	}
	binding := identity.Binding{TenantID: "acme", Actor: envelope.Principal{Type: "user", ID: "alice"}}
	ours, err := NewServer(Options{Service: svc, DefaultBinding: &binding})
	if err != nil {
		t.Fatal(err)
	}
	var answers []string
	for _, s := range []*sdkmcp.Server{server, ours} {
		_, err := connect(t, s).CallTool(t.Context(), &sdkmcp.CallToolParams{Name: "nothing \"here\""})
		var wire *jsonrpc.Error
		if !errors.As(err, &wire) {
			t.Fatalf("err = %v", err)
		}
		raw, _ := json.Marshal(wire)
		answers = append(answers, string(raw))
	}
	if answers[0] != answers[1] {
		t.Errorf("the SDK says %s, we say %s", answers[0], answers[1])
	}
}

func denials(log *audit.Memory) (out []audit.Event) {
	for _, ev := range log.Events() {
		if ev.EventType == "action.access_denied" {
			out = append(out, ev)
		}
	}
	return out
}
