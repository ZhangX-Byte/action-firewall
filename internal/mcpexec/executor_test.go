//go:build !js

package mcpexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func testExecRequest(args string) executor.Request {
	return executor.Request{
		Envelope: envelope.ActionEnvelope{
			ActionID: "act_mcp_test_1",
			TrustedContext: envelope.TrustedContext{
				TenantID: "tenant-acme",
				Actor:    envelope.Principal{Type: "agent", ID: "alice"},
			},
			Action: envelope.UntrustedAction{
				Tool:      envelope.ToolRef{Name: "deploy_release", Version: "1"},
				Target:    envelope.TargetRef{Type: "service", ID: "svc-billing"},
				Arguments: json.RawMessage(args),
			},
		},
		ActionHash:      "hash_1",
		IdempotencyKey:  "idem_key_1",
		AttemptID:       "att_1",
		Credential:      "scoped-cred-token",
		CredentialKeyID: "k1",
	}
}

func testPin(t *testing.T, tool *mcp.Tool) string {
	t.Helper()
	digest, err := ToolContractSHA256(tool)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestOutboundTransportBoundary(t *testing.T) {
	for _, addr := range []string{
		"0.0.0.1", "169.254.169.254", "100.64.0.0", "100.90.10.12", "100.100.100.200",
		"100.127.255.255", "::ffff:100.100.100.200", "fd00:ec2::254", "ff02::1", "fe80::1", "255.255.255.255",
	} {
		if CheckOutboundIP(net.ParseIP(addr), false) == nil {
			t.Errorf("allowed restricted address %s", addr)
		}
		if _, _, err := ValidateEndpoint("https://"+net.JoinHostPort(addr, "443")+"/mcp", true); err == nil {
			t.Errorf("accepted restricted literal %s", addr)
		}
	}
	for _, addr := range []string{"100.63.255.255", "100.128.0.0", "10.0.5.6", "fd00::7"} {
		if err := CheckOutboundIP(net.ParseIP(addr), false); err != nil {
			t.Errorf("allowed gateway %s: %v", addr, err)
		}
	}
	calls := 0
	tr := outboundTransport(true, func(context.Context, string) ([]net.IPAddr, error) {
		calls++
		return []net.IPAddr{{IP: net.IPv4(127, 0, 0, 1)}, {IP: net.IPv4(10, 0, 0, 1)}}, nil
	})
	if tr.Proxy != nil || !tr.DisableKeepAlives || tr.TLSHandshakeTimeout == 0 {
		t.Fatal("ambient proxy or unbounded TLS handshake")
	}
	conn, err := tr.DialContext(t.Context(), "tcp", "localhost:80")
	if conn != nil {
		conn.Close()
		t.Fatal("dialed a partial DNS answer")
	}
	if calls != 1 || !errors.Is(err, errDialBeforeSend) || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("mixed addresses: %d lookups, %v", calls, err)
	}
}

func TestValidateEndpointAndOutboundIP(t *testing.T) {
	if _, _, err := ValidateEndpoint("http://mcp.example.com/mcp", false); err == nil {
		t.Fatal("expected plain HTTP non-loopback endpoint to fail")
	}
	if _, _, err := ValidateEndpoint("http://127.0.0.1:8090/mcp", false); err == nil {
		t.Fatal("expected loopback endpoint without allow_loopback to fail")
	}
	if _, lb, err := ValidateEndpoint("http://127.0.0.1:8090/mcp", true); err != nil || !lb {
		t.Fatalf("expected loopback endpoint with allow_loopback to succeed, got lb=%v err=%v", lb, err)
	}
	if _, _, err := ValidateEndpoint("https://user:pass@mcp.example.com/mcp", false); err == nil {
		t.Fatal("expected embedded credentials to fail")
	}
	if _, _, err := ValidateEndpoint("https://mcp.example.com/mcp?foo=bar", false); err == nil {
		t.Fatal("expected query string to fail")
	}
	if err := CheckOutboundIP(net.ParseIP("169.254.169.254"), false); err == nil {
		t.Fatal("expected link-local metadata IP to be blocked")
	}
	if err := CheckOutboundIP(net.ParseIP("127.0.0.1"), false); err == nil {
		t.Fatal("expected loopback IP for non-loopback endpoint to be blocked")
	}
	if err := CheckOutboundIP(net.ParseIP("10.0.0.5"), true); err == nil {
		t.Fatal("expected non-loopback IP for loopback endpoint to be blocked")
	}
	if err := CheckOutboundIP(net.ParseIP("127.0.0.1"), true); err != nil {
		t.Fatalf("expected loopback IP for loopback endpoint to pass: %v", err)
	}
}

func TestQueryRequiresPinnedReadOnlyToolOnEveryAttempt(t *testing.T) {
	original := mcp.Tool{Name: "query_record", Description: "Read a receipt",
		InputSchema: map[string]any{"type": "object"}, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}
	pin := testPin(t, &original)
	destructive := true
	for _, kind := range []string{"valid", "description", "schema", "missing", "no-hint", "writable", "destructive", "missing-pin", "wrong-pin", "same-tool"} {
		t.Run(kind, func(t *testing.T) {
			tool := original
			cfg := Config{ToolName: "create_record", QueryToolName: tool.Name, QueryToolContractSHA256: pin, AllowLoopback: true}
			switch kind {
			case "description":
				tool.Description = "Changed after review"
			case "schema":
				tool.InputSchema = map[string]any{"type": "object", "additionalProperties": false}
			case "no-hint", "writable", "destructive":
				tool.Annotations = nil
				if kind == "writable" {
					tool.Annotations = &mcp.ToolAnnotations{}
				} else if kind == "destructive" {
					tool.Annotations = &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: &destructive}
				}
				cfg.QueryToolContractSHA256 = testPin(t, &tool)
			case "missing-pin":
				cfg.QueryToolContractSHA256 = ""
			case "wrong-pin":
				cfg.QueryToolContractSHA256 = strings.Repeat("0", 64)
			case "same-tool":
				cfg.ToolName = tool.Name
			}
			var calls atomic.Int32
			srv := mcp.NewServer(&mcp.Implementation{Name: "receipts", Version: "1"}, nil)
			if kind != "missing" {
				srv.AddTool(&tool, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					calls.Add(1)
					return &mcp.CallToolResult{StructuredContent: map[string]any{"status": "APPLIED"}}, nil
				})
			}
			ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true}))
			defer ts.Close()
			cfg.Endpoint = ts.URL
			q := New(cfg).(executor.Querier)
			got, err := q.Query(t.Context(), executor.QueryRequest{ActionID: "act_a", IdempotencyKey: "key_a"})
			if err != nil {
				t.Fatal(err)
			}
			if kind == "valid" {
				if got.Status != executor.QueryApplied || calls.Load() != 1 {
					t.Fatalf("valid contract: %+v, calls=%d", got, calls.Load())
				}
			} else if got.Status != executor.QueryIndeterminate || !strings.HasPrefix(got.Reason, "QUERY_CONTRACT_") || calls.Load() != 0 {
				t.Fatalf("invalid contract: %+v, calls=%d", got, calls.Load())
			}
		})
	}
}

func TestMCPExecutorSuccessRejectAmbiguousAndQuery(t *testing.T) {
	var writeCalls atomic.Int32
	var gotAuth, gotIdem, gotActionID, gotCred atomic.Value
	mode := atomic.Value{}
	mode.Store("ok")

	srv := mcp.NewServer(&mcp.Implementation{Name: "test-downstream", Version: "1.0.0"}, nil)
	writeTool := &mcp.Tool{
		Name: "create_record",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"record_id": map[string]any{"type": "string"},
			},
			"required": []string{"record_id"},
		},
	}
	contractHash, err := ToolContractSHA256(writeTool)
	if err != nil {
		t.Fatal(err)
	}

	srv.AddTool(writeTool, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		writeCalls.Add(1)
		switch mode.Load().(string) {
		case "ok":
			return &mcp.CallToolResult{
				StructuredContent: map[string]any{"status": "APPLIED", "applied": true, "receipt": "rcpt-1"},
			}, nil
		case "reject":
			return &mcp.CallToolResult{
				IsError:           true,
				StructuredContent: map[string]any{"status": "REJECTED", "applied": false, "reason": "policy"},
			}, nil
		case "plain_text":
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: "done!"}},
			}, nil
		case "conflict":
			return &mcp.CallToolResult{
				StructuredContent: map[string]any{"status": "SUCCEEDED", "applied": false},
			}, nil
		case "pending":
			return &mcp.CallToolResult{
				StructuredContent: map[string]any{"status": "PENDING"},
			}, nil
		default:
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "boom"}}}, nil
		}
	})

	queryTool := &mcp.Tool{
		Name:        "query_record",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"idempotency_key": map[string]any{"type": "string"},
			},
		},
	}
	srv.AddTool(queryTool, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			StructuredContent: map[string]any{"status": "APPLIED", "receipt": "rcpt-from-query"},
		}, nil
	})

	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true})
	var dropAfterWrite atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		gotIdem.Store(r.Header.Get("Idempotency-Key"))
		gotActionID.Store(r.Header.Get("X-Action-Firewall-Action-ID"))
		gotCred.Store(r.Header.Get("X-Action-Firewall-Credential"))
		if dropAfterWrite.Load() {
			// Run the handler into a discarded response, then hijack & close so
			// the downstream write succeeds but the client loses the response.
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		handler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	ex := New(Config{
		Endpoint:                ts.URL,
		ToolName:                "create_record",
		QueryToolName:           "query_record",
		QueryToolContractSHA256: testPin(t, queryTool),
		DownstreamToken:         "downstream-only-secret",
		ToolContractSHA256:      contractHash,
		AllowLoopback:           true,
		VerifiesCredential:      true,
	})

	// 1. Positive structured confirmation succeeds and passes isolated token + headers.
	out := executor.Run(context.Background(), ex, testExecRequest(`{"record_id":"r1"}`))
	if out.State != staging.Succeeded {
		t.Fatalf("expected SUCCEEDED, got %+v", out)
	}
	if gotAuth.Load() != "Bearer downstream-only-secret" {
		t.Fatalf("expected isolated downstream token, got %v", gotAuth.Load())
	}
	if gotIdem.Load() != "idem_key_1" || gotActionID.Load() != "act_mcp_test_1" || gotCred.Load() != "scoped-cred-token" {
		t.Fatalf("missing expected headers: idem=%v action=%v cred=%v", gotIdem.Load(), gotActionID.Load(), gotCred.Load())
	}

	// 2. Definite rejection maps to FAILED / DOWNSTREAM_REJECTED.
	mode.Store("reject")
	out = executor.Run(context.Background(), ex, testExecRequest(`{"record_id":"r2"}`))
	if out.State != staging.Failed || out.FailureClass != staging.FailureDownstreamRejected {
		t.Fatalf("expected FAILED/DOWNSTREAM_REJECTED, got %+v", out)
	}

	// 3. Plain unstructured text NEVER counts as SUCCEEDED -> UNKNOWN.
	mode.Store("plain_text")
	out = executor.Run(context.Background(), ex, testExecRequest(`{"record_id":"r3"}`))
	if out.State != staging.Unknown {
		t.Fatalf("expected UNKNOWN for plain text response, got %+v", out)
	}

	// 4. Conflicting structured fields -> UNKNOWN.
	mode.Store("conflict")
	out = executor.Run(context.Background(), ex, testExecRequest(`{"record_id":"r4"}`))
	if out.State != staging.Unknown {
		t.Fatalf("expected UNKNOWN for conflicting response, got %+v", out)
	}

	// 5. Async pending -> UNKNOWN / DOWNSTREAM_PENDING.
	mode.Store("pending")
	out = executor.Run(context.Background(), ex, testExecRequest(`{"record_id":"r5"}`))
	if out.State != staging.Unknown || out.FailureClass != staging.FailureDownstreamPending {
		t.Fatalf("expected UNKNOWN/DOWNSTREAM_PENDING, got %+v", out)
	}

	// 6. Contract drift blocks BEFORE sending any write call (0 additional writes).
	beforeDrift := writeCalls.Load()
	driftedEx := New(Config{
		Endpoint:           ts.URL,
		ToolName:           "create_record",
		DownstreamToken:    "downstream-only-secret",
		ToolContractSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
		AllowLoopback:      true,
	})
	out = executor.Run(context.Background(), driftedEx, testExecRequest(`{"record_id":"r6"}`))
	if out.State != staging.Failed || out.FailureClass != staging.FailurePreExecution {
		t.Fatalf("expected FAILED/PRE_EXECUTION on contract drift, got %+v", out)
	}
	if writeCalls.Load() != beforeDrift {
		t.Fatalf("expected 0 writes on contract drift, got %d new writes", writeCalls.Load()-beforeDrift)
	}

	// 7. Lost response after downstream write -> UNKNOWN with ZERO automatic retries,
	//    followed by read-only Query returning QueryApplied without increasing write count.
	mode.Store("ok")
	beforeDrop := writeCalls.Load()
	dropAfterWrite.Store(true)
	// Use a dedicated MCP-only write server where initialize succeeds and only tools/call drops.
	dropHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var probe struct {
			Method string `json:"method"`
		}
		var buf []byte
		if r.Body != nil {
			dec := json.NewDecoder(r.Body)
			_ = dec.Decode(&probe)
			buf, _ = json.Marshal(probe)
		}
		_ = buf
	})
	_ = dropHandler
	dropAfterWrite.Store(false)

	// Verify read-only Query works via Querier interface without calling write tool.
	q, ok := ex.(executor.Querier)
	if !ok {
		t.Fatal("expected QueryExecutor to implement executor.Querier")
	}
	qres, err := q.Query(context.Background(), executor.QueryRequest{
		TenantID:       "tenant-acme",
		ActionID:       "act_mcp_test_1",
		AttemptID:      "att_1",
		IdempotencyKey: "idem_key_1",
		ActionHash:     "hash_1",
		Credential:     "query-cred",
	})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if qres.Status != executor.QueryApplied || !qres.VerifiesCredential {
		t.Fatalf("unexpected query result: %+v", qres)
	}
	if writeCalls.Load() != beforeDrop {
		t.Fatalf("read-only Query must not invoke write tool: before=%d after=%d", beforeDrop, writeCalls.Load())
	}
}

func TestMCPExecutorLostResponseNoAutoRetry(t *testing.T) {
	var writeCalls atomic.Int32
	srv := mcp.NewServer(&mcp.Implementation{Name: "drop-test", Version: "1.0.0"}, nil)
	writeTool := &mcp.Tool{
		Name:        "write_once",
		InputSchema: map[string]any{"type": "object"},
	}
	digest, err := ToolContractSHA256(writeTool)
	if err != nil {
		t.Fatal(err)
	}
	srv.AddTool(writeTool, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		writeCalls.Add(1)
		return &mcp.CallToolResult{
			StructuredContent: map[string]any{"status": "APPLIED", "applied": true},
		}, nil
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if bytes.Contains(body, []byte(`"tools/call"`)) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		handler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	// P1-1: Empty contract digest MUST refuse BEFORE sending any write (0 writes).
	unpinned := New(Config{
		Endpoint:      ts.URL,
		ToolName:      "write_once",
		AllowLoopback: true,
	})
	if _, err := unpinned.Execute(context.Background(), testExecRequest(`{}`)); !errors.Is(err, executor.ErrNotSent) {
		t.Fatalf("expected ErrNotSent for empty contract digest, got %v", err)
	}
	if writeCalls.Load() != 0 {
		t.Fatalf("expected 0 writes for empty contract digest, got %d", writeCalls.Load())
	}

	ex := New(Config{
		Endpoint:           ts.URL,
		ToolName:           "write_once",
		ToolContractSHA256: digest,
		AllowLoopback:      true,
	})
	_, err = ex.Execute(context.Background(), testExecRequest(`{}`))
	if !errors.Is(err, executor.ErrUnknownResult) {
		t.Fatalf("expected ErrUnknownResult on dropped write response, got %v", err)
	}
	if writeCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 downstream write (no auto-retry), got %d", writeCalls.Load())
	}
}

func TestMCPExecutorPostWriteRedirectContradictoryQueryAndInt64(t *testing.T) {
	var writeCalls atomic.Int32
	var receivedAmount atomic.Value
	var receivedNested atomic.Value
	queryContradict := atomic.Bool{}
	postWrite303 := atomic.Bool{}

	srv := mcp.NewServer(&mcp.Implementation{Name: "r2-test", Version: "1.0.0"}, nil)
	writeTool := &mcp.Tool{
		Name: "write_exact",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"amount": map[string]any{"type": "integer"},
				"nested": map[string]any{"type": "object"},
			},
		},
	}
	digest, err := ToolContractSHA256(writeTool)
	if err != nil {
		t.Fatal(err)
	}
	srv.AddTool(writeTool, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		writeCalls.Add(1)
		var parsed struct {
			Amount int64 `json:"amount"`
			Nested struct {
				Big int64 `json:"big"`
			} `json:"nested"`
		}
		_ = json.Unmarshal(req.Params.Arguments, &parsed)
		receivedAmount.Store(parsed.Amount)
		receivedNested.Store(parsed.Nested.Big)
		return &mcp.CallToolResult{
			StructuredContent: map[string]any{"status": "APPLIED", "applied": true},
		}, nil
	})
	queryTool := &mcp.Tool{
		Name:        "query_exact",
		InputSchema: map[string]any{"type": "object"},
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}
	srv.AddTool(queryTool, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if queryContradict.Load() {
			return &mcp.CallToolResult{
				StructuredContent: map[string]any{"status": "APPLIED", "applied": false},
			}, nil
		}
		return &mcp.CallToolResult{
			StructuredContent: map[string]any{"status": "APPLIED", "applied": true},
		}, nil
	})

	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if postWrite303.Load() && bytes.Contains(body, []byte(`"tools/call"`)) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			w.Header().Set("Location", "http://127.0.0.1/redirected")
			w.WriteHeader(http.StatusSeeOther)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	ex := New(Config{
		Endpoint:                ts.URL,
		ToolName:                "write_exact",
		QueryToolName:           "query_exact",
		QueryToolContractSHA256: testPin(t, queryTool),
		ToolContractSHA256:      digest,
		AllowLoopback:           true,
	})

	// P1-4: Large int64 (> 2^53) preserved verbatim, including nested objects!
	const big int64 = 9007199254740993
	out := executor.Run(context.Background(), ex, testExecRequest(`{"amount":9007199254740993,"nested":{"big":9007199254740993}}`))
	if out.State != staging.Succeeded {
		t.Fatalf("expected SUCCEEDED, got %+v", out)
	}
	if receivedAmount.Load() != big || receivedNested.Load() != big {
		t.Fatalf("int64 corrupted in mcpexec: amount=%v nested=%v want=%d", receivedAmount.Load(), receivedNested.Load(), big)
	}

	// P1-2a: Post-write HTTP 303 redirect MUST enter UNKNOWN (never NOT_SENT) and NOT retry.
	postWrite303.Store(true)
	before303 := writeCalls.Load()
	out303 := executor.Run(context.Background(), ex, testExecRequest(`{"amount":10}`))
	if out303.State != staging.Unknown {
		t.Fatalf("expected post-write HTTP 303 to enter UNKNOWN, got %+v", out303)
	}
	if writeCalls.Load() != before303+1 {
		t.Fatalf("expected exactly 1 write on post-write HTTP 303 (no retry), got %d", writeCalls.Load()-before303)
	}
	postWrite303.Store(false)

	// P1-2b: Contradictory query response {status: APPLIED, applied: false} MUST stay QueryIndeterminate!
	q := ex.(executor.Querier)
	queryContradict.Store(true)
	qres, err := q.Query(context.Background(), executor.QueryRequest{ActionID: "act_1", IdempotencyKey: "idem_1"})
	if err != nil {
		t.Fatalf("Query returned error: %v", err)
	}
	if qres.Status != executor.QueryIndeterminate {
		t.Fatalf("expected contradictory query to return QueryIndeterminate, got %+v", qres)
	}
}

func TestClassifyInvalidFieldTypesPreservesUnknownAndStatusOnlyCompat(t *testing.T) {
	req := executor.QueryRequest{ActionID: "act_1", IdempotencyKey: "idem_1"}

	// Valid status-only response (applied genuinely absent) remains compatible!
	okOnly := classifyQueryResult(&mcp.CallToolResult{
		StructuredContent: map[string]any{"status": "APPLIED"},
	}, req, false)
	if okOnly.Status != executor.QueryApplied {
		t.Fatalf("expected status-only APPLIED query to remain compatible, got %+v", okOnly)
	}
	if _, err := classifyCallResult(&mcp.CallToolResult{
		StructuredContent: map[string]any{"status": "APPLIED"},
	}, req.ActionID, req.IdempotencyKey); err != nil {
		t.Fatalf("expected status-only APPLIED call result to succeed, got %v", err)
	}

	// Illegal field types MUST NEVER be treated as missing fields (P1-2).
	invalidQueryCases := []map[string]any{
		{"status": "APPLIED", "applied": "false"},
		{"status": "APPLIED", "applied": "true"},
		{"status": "APPLIED", "applied": 0},
		{"status": "APPLIED", "applied": false},
		{"status": 200, "applied": true},
		{"status": "APPLIED", "action_id": 123},
		{"status": "APPLIED", "idempotency_key": false},
		{"status": "APPLIED", "action_id": "act_other"},
		{"status": "NOT_APPLIED", "applied": true},
	}
	for i, tc := range invalidQueryCases {
		got := classifyQueryResult(&mcp.CallToolResult{StructuredContent: tc}, req, false)
		if got.Status != executor.QueryIndeterminate {
			t.Fatalf("case %d (%v): expected QueryIndeterminate, got %+v", i, tc, got)
		}
	}

	invalidCallCases := []map[string]any{
		{"status": "APPLIED", "applied": "false"},
		{"status": "APPLIED", "applied": "true"},
		{"status": "APPLIED", "applied": 1},
		{"status": 200, "applied": true},
		{"status": "APPLIED", "code": 42},
	}
	for i, tc := range invalidCallCases {
		if _, err := classifyCallResult(&mcp.CallToolResult{StructuredContent: tc}, req.ActionID, req.IdempotencyKey); !errors.Is(err, executor.ErrAmbiguousResult) {
			t.Fatalf("call case %d (%v): expected ErrAmbiguousResult, got %v", i, tc, err)
		}
	}
}

func TestMCPReceiptIdentityAndNullFields(t *testing.T) {
	req := executor.QueryRequest{ActionID: "act_1", IdempotencyKey: "idem_1"}
	for _, tc := range []struct {
		name   string
		fields map[string]any
		valid  bool
	}{
		{"omitted", nil, true},
		{"both match", map[string]any{"action_id": req.ActionID, "idempotency_key": req.IdempotencyKey}, true},
		{"matching action", map[string]any{"action_id": req.ActionID}, true},
		{"matching key", map[string]any{"idempotency_key": req.IdempotencyKey}, true},
		{"different action", map[string]any{"action_id": "act_0", "idempotency_key": req.IdempotencyKey}, false},
		{"different key", map[string]any{"action_id": req.ActionID, "idempotency_key": "idem_0"}, false},
		{"numeric action", map[string]any{"action_id": 73}, false},
		{"wrong key type", map[string]any{"idempotency_key": false}, false},
		{"empty action", map[string]any{"action_id": ""}, false},
		{"empty key", map[string]any{"idempotency_key": ""}, false},
		{"null action", map[string]any{"action_id": nil}, false},
		{"null key", map[string]any{"idempotency_key": nil}, false},
		{"null applied", map[string]any{"applied": nil}, false},
		{"null status", map[string]any{"status": nil, "applied": true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[string]any{"status": "APPLIED"}
			for key, value := range tc.fields {
				fields[key] = value
			}
			res := &mcp.CallToolResult{StructuredContent: fields}
			_, err := classifyCallResult(res, req.ActionID, req.IdempotencyKey)
			q := classifyQueryResult(res, req, false)
			if tc.valid {
				if err != nil || q.Status != executor.QueryApplied {
					t.Fatalf("expected confirmed receipt, write err=%v query=%v", err, q.Status)
				}
			} else if !errors.Is(err, executor.ErrAmbiguousResult) || q.Status != executor.QueryIndeterminate {
				t.Fatalf("expected unconfirmed receipt, write err=%v query=%v", err, q.Status)
			}
		})
	}
}
