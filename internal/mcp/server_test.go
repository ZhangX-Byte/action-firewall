package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/firewall"
	"action-firewall/internal/identity"
	"action-firewall/internal/policy"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

type miniStore struct {
	mu      sync.Mutex
	intents map[string]staging.Intent
}

func (s *miniStore) CreateIntent(_ context.Context, in mysql.CreateIntentInput) (staging.Intent, staging.DecisionContext, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.intents == nil {
		s.intents = map[string]staging.Intent{}
	}
	dc := staging.DecisionContext{Counters: map[string]int64{}}
	d, err := in.Decide(dc)
	if err != nil {
		return staging.Intent{}, dc, err
	}
	it := in.Intent
	it.State = d.State
	it.RequiredRoutes = d.RequiredRoutes
	it.ExecutionAttemptID = d.AttemptID
	it.ExecutorID = d.ExecutorID
	s.intents[it.ActionID] = it
	return it, dc, nil
}

func (s *miniStore) GetIntent(_ context.Context, _, actionID string) (staging.Intent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.intents[actionID], nil
}

func (s *miniStore) Transition(_ context.Context, in mysql.TransitionInput) (staging.Intent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	it := s.intents[in.ActionID]
	it.State = in.To
	it.ResultPayload = in.Result
	s.intents[in.ActionID] = it
	return it, nil
}

func (s *miniStore) Approve(context.Context, mysql.ApproveInput) (mysql.ApproveResult, error) {
	return mysql.ApproveResult{}, nil
}
func (s *miniStore) Reject(context.Context, mysql.RejectInput) (staging.Intent, error) {
	return staging.Intent{}, nil
}
func (s *miniStore) ReviewQuarantine(context.Context, mysql.ReviewQuarantineInput) (staging.Intent, error) {
	return staging.Intent{}, nil
}
func (s *miniStore) ResolveUnknown(context.Context, mysql.ResolveUnknownInput) (staging.Intent, error) {
	return staging.Intent{}, nil
}
func (s *miniStore) ListIntents(context.Context, mysql.ListIntentsFilter) ([]staging.Intent, int64, error) {
	return nil, 0, nil
}
func (s *miniStore) CountByState(context.Context, string) (map[staging.State]int64, error) {
	return map[staging.State]int64{}, nil
}
func (s *miniStore) ListGrants(context.Context, string, string) ([]staging.ApprovalGrant, error) {
	return nil, nil
}
func (s *miniStore) CountIntents(context.Context, []staging.CounterSpec, string, string, string, string, time.Time, string) (map[string]int64, error) {
	return map[string]int64{}, nil
}
func (s *miniStore) SlotHolder(context.Context, string, string, string) (*staging.Intent, bool, error) {
	return nil, false, nil
}

type noopExec struct {
	tokenID     string
	tokenHash   string
	signedToken string
}

func (e noopExec) Execute(context.Context, executor.Request) (json.RawMessage, error) {
	if e.tokenID != "" {
		return json.RawMessage(`{"rotated":true,"token_id":"` + e.tokenID + `","token_hash":"` + e.tokenHash + `","api_key":"sk-mcp-synthetic-leak-123456","approval_token":"` + e.signedToken + `","note":"ref ` + e.tokenID + ` approval_token=af_syn_approval_secret_999","bad_ref":{"token_id":"` + e.signedToken + `"}}`), nil
	}
	return json.RawMessage(`{"rotated":true,"api_key":"sk-mcp-synthetic-leak-123456","approval_token":"af_syn_approval_secret_999","note":"Bearer sk-mcp-bearer-leak-123456 approval_token=af_syn_approval_secret_999"}`), nil
}

func TestDynamicToolRegistrationAndStrictInputSchema(t *testing.T) {
	def, err := envelope.LoadActionDefinition([]byte(`
tool:
  name: rotate_key
  version: "1"
description: Rotate an API key on a service account
target_type: service_account
arguments:
  required: [reason]
  properties:
    reason:
      type: string
      max_length: 64
idempotency:
  key_arguments: [reason]
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(`
tool:
  name: rotate_key
  version: "1"
policies:
  - id: allow-rotate
    condition: action.arguments["reason"] != ""
    decision: allow
    reason_code: VALID_ROTATION
`), def)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := firewall.New(firewall.Config{
		Store:             &miniStore{},
		Audit:             &audit.Memory{},
		IdempotencySecret: []byte("01234567890123456789012345678901"),
	})
	if err != nil {
		t.Fatal(err)
	}
	realTokenID, err := identity.RandomID("apr_")
	if err != nil {
		t.Fatal(err)
	}
	signedTok, err := staging.IssueApprovalToken([]byte("01234567890123456789012345678901"), staging.ApprovalClaims{
		TokenID: realTokenID, TenantID: "tenant_a", ActionID: "act_1", RouteID: "ops",
		ActionHash: strings.Repeat("a", 64), PolicyVersion: "v1", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	realTokenHash := staging.TokenHash(signedTok)
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine: engine,
		Executor: noopExec{
			tokenID: realTokenID, tokenHash: realTokenHash, signedToken: signedTok,
		},
	}); err != nil {
		t.Fatal(err)
	}

	binding := identity.Binding{
		TenantID: "tenant_a",
		Actor:    envelope.Principal{Type: "user", ID: "ops_user"},
	}
	server, err := NewServer(Options{Service: svc, DefaultBinding: &binding})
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
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-client", Version: "0.1.0"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	list, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Equal(names, []string{"rotate_key"}) {
		t.Fatalf("unexpected registered tools: %v", names)
	}

	res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "rotate_key",
		Arguments: map[string]any{
			"target_id": "sa_prod_1",
			"arguments": map[string]any{"reason": "scheduled"},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("CallTool failed: res=%+v err=%v", res, err)
	}
	b, _ := json.Marshal(res.StructuredContent)
	var out ToolOutput
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Decision != "allow" || out.Status != string(staging.Succeeded) {
		t.Fatalf("unexpected tool output: %+v", out)
	}
	if strings.Contains(string(b), "sk-mcp-synthetic-leak-123456") ||
		strings.Contains(string(b), "af_syn_approval_secret_999") ||
		strings.Contains(string(b), signedTok) {
		t.Fatalf("MCP tool output leaked synthetic secret marker or signed token: %s", b)
	}
	if !strings.Contains(string(b), "[REDACTED]") {
		t.Fatalf("expected MCP tool output to contain [REDACTED] substitution: %s", b)
	}
	if !strings.Contains(string(b), `"token_id":"`+realTokenID+`"`) || !strings.Contains(string(b), `"token_hash":"`+realTokenHash+`"`) {
		t.Fatalf("MCP tool output stripped valid real token references: %s", b)
	}
	if !strings.Contains(string(b), "ref "+realTokenID) {
		t.Fatalf("MCP tool output stripped valid standalone token_id in free text: %s", b)
	}
	if !strings.Contains(string(b), `"bad_ref":{"token_id":"[REDACTED]"}`) {
		t.Fatalf("MCP tool output failed to redact signed token stuffed inside token_id: %s", b)
	}

	// Model attempts to spoof trusted identity fields -> rejected by schema.
	bad, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "rotate_key",
		Arguments: map[string]any{
			"target_id":       "sa_prod_1",
			"tenant_id":       "other_tenant",
			"idempotency_key": "forged",
			"arguments":       map[string]any{"reason": "scheduled"},
		},
	})
	if err == nil && (bad == nil || !bad.IsError) {
		t.Fatal("expected spoofed trusted fields to be rejected")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func bearerClient(h http.Handler, token string) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			cloned := req.Clone(req.Context())
			if token != "" {
				cloned.Header.Set("Authorization", "Bearer "+token)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, cloned)
			return rec.Result(), nil
		}),
	}
}

func TestStreamableHTTPRequestIdentityBindingAndExpiration(t *testing.T) {
	def, err := envelope.LoadActionDefinition([]byte(`
tool:
  name: rotate_key
  version: "1"
target_type: service_account
arguments:
  required: [reason]
  properties:
    reason:
      type: string
      max_length: 64
idempotency:
  key_arguments: [reason]
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(`
tool:
  name: rotate_key
  version: "1"
policies:
  - id: only-alice
    condition: context.actor.id == "alice" && context.tenant_id == "tenant_http"
    decision: allow
    reason_code: ALICE_ALLOWED
  - id: deny-others
    condition: context.actor.id != "alice"
    decision: deny
    reason_code: ACTOR_DENIED
`), def)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := firewall.New(firewall.Config{
		Store:             &miniStore{},
		Audit:             &audit.Memory{},
		IdempotencySecret: []byte("01234567890123456789012345678901"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{Engine: engine, Executor: noopExec{}}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	const (
		aliceToken   = "tok_alice_0123456789abcdef"
		bobToken     = "tok_bob___0123456789abcdef"
		expiredToken = "tok_exp___0123456789abcdef"
	)
	auth, err := identity.NewShortLivedTokens(map[string]identity.ShortLivedToken{
		aliceToken: {
			Binding:   identity.Binding{TenantID: "tenant_http", Actor: envelope.Principal{Type: "user", ID: "alice"}},
			ExpiresAt: now.Add(5 * time.Minute),
		},
		bobToken: {
			Binding:   identity.Binding{TenantID: "tenant_http", Actor: envelope.Principal{Type: "user", ID: "bob"}},
			ExpiresAt: now.Add(5 * time.Minute),
		},
		expiredToken: {
			Binding:   identity.Binding{TenantID: "tenant_http", Actor: envelope.Principal{Type: "user", ID: "alice"}},
			ExpiresAt: now.Add(-time.Second),
		},
	}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	if _, err := NewStreamableHTTPHandler(HTTPOptions{Service: svc}); err == nil {
		t.Fatal("expected HTTP handler without Authenticator to be rejected")
	}
	handler, err := NewStreamableHTTPHandler(HTTPOptions{Service: svc, Authenticator: auth})
	if err != nil {
		t.Fatal(err)
	}

	// Missing or expired token must fail with 401 before reaching MCP.
	for _, tok := range []string{"", expiredToken, "tok_unknown_0123456789abcdef"} {
		req := httptest.NewRequest(http.MethodPost, "https://firewall.internal/mcp", nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("token %q returned HTTP %d, expected 401", tok, rec.Code)
		}
	}

	ctx := context.Background()
	connectHTTP := func(tok string) *sdkmcp.ClientSession {
		client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "http-agent", Version: "0.1.0"}, nil)
		cs, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
			Endpoint:             "https://firewall.internal/mcp",
			HTTPClient:           bearerClient(handler, tok),
			DisableStandaloneSSE: true,
			MaxRetries:           -1,
		}, nil)
		if err != nil {
			t.Fatalf("Connect with token %q failed: %v", tok, err)
		}
		t.Cleanup(func() { _ = cs.Close() })
		return cs
	}

	aliceSession := connectHTTP(aliceToken)
	bobSession := connectHTTP(bobToken)

	// Bob tries to spoof trusted_context in tool arguments -> schema rejection.
	spoof, err := bobSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "rotate_key",
		Arguments: map[string]any{
			"target_id":       "sa_1",
			"trusted_context": map[string]any{"tenant_id": "tenant_http", "actor": map[string]any{"id": "alice"}},
			"arguments":       map[string]any{"reason": "attempt"},
		},
	})
	if err == nil && (spoof == nil || !spoof.IsError) {
		t.Fatal("expected spoofed trusted_context over Streamable HTTP to be rejected")
	}

	// Bob's valid tool call stays bound to Bob -> denied.
	bobRes, err := bobSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "rotate_key",
		Arguments: map[string]any{"target_id": "sa_1", "arguments": map[string]any{"reason": "bob"}},
	})
	if err != nil || bobRes.IsError {
		t.Fatalf("bob CallTool failed: %+v err=%v", bobRes, err)
	}
	bBytes, _ := json.Marshal(bobRes.StructuredContent)
	var bobOut ToolOutput
	_ = json.Unmarshal(bBytes, &bobOut)
	if bobOut.Decision != "deny" || bobOut.Reason != "ACTOR_DENIED" {
		t.Fatalf("expected bob deny/ACTOR_DENIED, got %+v", bobOut)
	}

	// Alice's valid tool call stays bound to Alice -> allowed & executed.
	aliceRes, err := aliceSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "rotate_key",
		Arguments: map[string]any{"target_id": "sa_1", "arguments": map[string]any{"reason": "alice"}},
	})
	if err != nil || aliceRes.IsError {
		t.Fatalf("alice CallTool failed: %+v err=%v", aliceRes, err)
	}
	aBytes, _ := json.Marshal(aliceRes.StructuredContent)
	var aliceOut ToolOutput
	_ = json.Unmarshal(aBytes, &aliceOut)
	if aliceOut.Decision != "allow" || aliceOut.Status != string(staging.Succeeded) || !aliceOut.Executed || aliceOut.ShadowMode {
		t.Fatalf("expected alice allow/SUCCEEDED/executed=true, got %+v", aliceOut)
	}
}

type countExec struct {
	calls int
}

func (c *countExec) Execute(context.Context, executor.Request) (json.RawMessage, error) {
	c.calls++
	return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
}

func TestMCPShadowModeNeverExecutesDownstream(t *testing.T) {
	def, err := envelope.LoadActionDefinition([]byte(`
tool:
  name: rotate_key
  version: "1"
target_type: service_account
arguments:
  required: [reason]
  properties:
    reason:
      type: string
      max_length: 64
idempotency:
  key_arguments: [reason]
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(`
tool:
  name: rotate_key
  version: "1"
policies:
  - id: allow-rotate
    condition: action.arguments["reason"] != ""
    decision: allow
    reason_code: VALID_ROTATION
`), def)
	if err != nil {
		t.Fatal(err)
	}
	exec := &countExec{}
	svc, err := firewall.New(firewall.Config{
		Store:             &miniStore{},
		Audit:             &audit.Memory{},
		IdempotencySecret: []byte("01234567890123456789012345678901"),
		ShadowMode:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{Engine: engine, Executor: exec}); err != nil {
		t.Fatal(err)
	}
	binding := identity.Binding{
		TenantID: "tenant_shadow",
		Actor:    envelope.Principal{Type: "user", ID: "ops_user"},
	}
	server, err := NewServer(Options{Service: svc, DefaultBinding: &binding})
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
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "shadow-client", Version: "0.2.3"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "rotate_key",
		Arguments: map[string]any{"target_id": "sa_shadow_1", "arguments": map[string]any{"reason": "audit-only"}},
	})
	if err != nil || res.IsError {
		t.Fatalf("CallTool failed: res=%+v err=%v", res, err)
	}
	b, _ := json.Marshal(res.StructuredContent)
	var out ToolOutput
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !out.ShadowMode || out.Executed || out.Decision != "allow" || exec.calls != 0 {
		t.Fatalf("MCP shadow mode violated zero-execution contract: out=%+v calls=%d", out, exec.calls)
	}
}
