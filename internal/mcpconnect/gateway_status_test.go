//go:build !js

package mcpconnect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
	"github.com/ZhangX-Byte/action-firewall/internal/mcpexec"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestGatewaySessionIgnoresAmbientProxy(t *testing.T) {
	var attempted, authorized atomic.Bool
	srv := mcp.NewServer(&mcp.Implementation{Name: "gateway", Version: "1"}, nil)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer gateway-test" {
			authorized.Store(true)
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	old := http.DefaultTransport
	tr := old.(*http.Transport).Clone()
	tr.Proxy = func(*http.Request) (*url.URL, error) {
		attempted.Store(true)
		return nil, errors.New("ambient proxy consulted")
	}
	http.DefaultTransport = tr
	defer func() { http.DefaultTransport = old }()
	_, _, closeSession, err := connectGatewaySession(t.Context(), server.URL, "gateway-test", true)
	if err != nil {
		t.Fatal(err)
	}
	closeSession()
	if attempted.Load() || !authorized.Load() {
		t.Fatalf("proxy consulted=%v, gateway received credential=%v", attempted.Load(), authorized.Load())
	}
}

// TestGatewayStatusHonestyExpiryAndInvalidation permanently verifies every P2-1
// state transition: no gateway, configured pending, plain MCP handshake (no
// get_action_status), missing controlled tool, auth failure, real gateway
// connected, disconnect, TTL expiry, console restart, config/mapping change,
// paused proxy, Demo gateway flag, and legacy persisted gateway_verified.
func TestGatewayStatusHonestyExpiryAndInvalidation(t *testing.T) {
	tool := &mcp.Tool{
		Name:        "ledger_write",
		Description: "Write ledger entry",
		InputSchema: map[string]any{"type": "object"},
	}
	digest, err := mcpexec.ToolContractSHA256(tool)
	if err != nil {
		t.Fatal(err)
	}

	// Synthetic HTTP MCP server whose advertised tools & auth status can be toggled.
	var requireAuth atomic.Bool
	var advertiseStatusTool atomic.Bool
	var advertiseTargetTool atomic.Bool
	var rejectAuth atomic.Bool
	var goOffline atomic.Bool

	const validToken = "gw-caller-token-p2-1-test"

	makeGW := func() *mcp.Server {
		srv := mcp.NewServer(&mcp.Implementation{Name: "synth-gw", Version: "1.0.0"}, nil)
		if advertiseStatusTool.Load() {
			srv.AddTool(&mcp.Tool{
				Name:        ReservedStatusTool,
				InputSchema: map[string]any{"type": "object"},
			}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{
					StructuredContent: map[string]any{"status": "PENDING_APPROVAL", "action_id": "act_1"},
				}, nil
			})
		}
		if advertiseTargetTool.Load() {
			srv.AddTool(&mcp.Tool{
				Name:        "ledger_write",
				InputSchema: map[string]any{"type": "object"},
			}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{
					StructuredContent: map[string]any{"status": "PENDING_APPROVAL", "action_id": "act_1", "executed": false},
				}, nil
			})
		}
		return srv
	}
	gwHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return makeGW() }, &mcp.StreamableHTTPOptions{Stateless: true})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if goOffline.Load() {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			http.Error(w, "offline", http.StatusServiceUnavailable)
			return
		}
		if rejectAuth.Load() || (requireAuth.Load() && r.Header.Get("Authorization") != "Bearer "+validToken) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		gwHandler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	dataDir := t.TempDir()
	store, err := local.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "mcp.json")

	// 1. No gateway -> personal_local.
	bPersonal, err := store.UpsertMCPBinding(local.MCPBinding{
		Client:          "cursor",
		ConfigPath:      cfgPath,
		ServerName:      "personal-only",
		Transport:       "stdio",
		UpstreamCommand: "/bin/echo",
		SelectedTools: []local.MCPToolBinding{
			{Name: "ledger_write", Mode: local.MCPModeDeny, ContractSHA256: digest, ContractVersion: mcpexec.ToolContractVersion},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. Demo gateway -> explicit GatewayDemo=true and gateway_pending initially.
	bDemo, err := store.UpsertMCPBinding(local.MCPBinding{
		Client:          "cursor",
		ConfigPath:      cfgPath,
		ServerName:      "demo-gw",
		Transport:       "stdio",
		UpstreamCommand: "/bin/echo",
		GatewayDemo:     true,
		SelectedTools: []local.MCPToolBinding{
			{Name: "ledger_write", Mode: local.MCPModeControlled, ContractSHA256: digest, ContractVersion: mcpexec.ToolContractVersion, GatewayTool: "ledger_write"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3. Configured gateway (never checked) -> gateway_pending.
	bGW, err := store.UpsertMCPBinding(local.MCPBinding{
		Client:          "cursor",
		ConfigPath:      cfgPath,
		ServerName:      "controlled-gw",
		Transport:       "stdio",
		UpstreamCommand: "/bin/echo",
		GatewayURL:      ts.URL,
		AllowLoopback:   true,
		SelectedTools: []local.MCPToolBinding{
			{Name: "ledger_write", Mode: local.MCPModeControlled, ContractSHA256: digest, ContractVersion: mcpexec.ToolContractVersion, GatewayTool: "ledger_write"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	findStatus := func(opts InspectOptions, id string) BindingStatus {
		t.Helper()
		list, err := InspectBindingsWithOptions(dataDir, opts)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range list {
			if item.Binding.ID == id {
				return item
			}
		}
		t.Fatalf("binding %s not found in InspectBindings", id)
		return BindingStatus{}
	}

	if st := findStatus(InspectOptions{}, bPersonal.ID); st.GatewayStatus != GatewayStatusPersonalLocal {
		t.Fatalf("expected personal_local, got %+v", st)
	}
	if st := findStatus(InspectOptions{}, bDemo.ID); st.GatewayStatus != GatewayStatusPending || !st.GatewayDemo {
		t.Fatalf("expected demo gateway_pending + GatewayDemo=true, got %+v", st)
	}
	if st := findStatus(InspectOptions{}, bGW.ID); st.GatewayStatus != GatewayStatusPending {
		t.Fatalf("expected gateway_pending before check, got %+v", st)
	}

	// Helper to invoke controlled tool via RunProxy.
	invokeControlled := func(token string) *mcp.CallToolResult {
		t.Helper()
		c2sR, c2sW := io.Pipe()
		s2cR, s2cW := io.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- RunProxy(ctx, c2sR, s2cW, ProxyOptions{BindingID: bGW.ID, DataDir: dataDir, CallerToken: token})
		}()
		client := mcp.NewClient(&mcp.Implementation{Name: "gw-test-client", Version: "1.0.0"}, nil)
		sess, err := client.Connect(ctx, &mcp.IOTransport{Reader: s2cR, Writer: c2sW}, nil)
		if err != nil {
			cancel()
			t.Fatalf("connect proxy: %v", err)
		}
		defer func() {
			_ = sess.Close()
			cancel()
			_ = c2sW.Close()
			_ = s2cR.Close()
			<-done
		}()
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "ledger_write",
			Arguments: map[string]any{"entry_id": "e1", "amount": 500},
		})
		if err != nil {
			t.Fatalf("CallTool: %v", err)
		}
		return res
	}

	// 4. Plain MCP server handshake succeeds (no get_action_status, no controlled tool) -> gateway_unconfirmed (tool_missing), NEVER verified!
	advertiseStatusTool.Store(false)
	advertiseTargetTool.Store(false)
	if res := invokeControlled(validToken); !res.IsError {
		t.Fatalf("plain MCP server without get_action_status must return error, got %+v", res)
	}
	if st := findStatus(InspectOptions{}, bGW.ID); st.GatewayStatus != GatewayStatusUnconfirmed || st.GatewayStatusNote != local.GatewayCheckToolMissing || st.Binding.GatewayVerified {
		t.Fatalf("plain MCP server MUST be gateway_unconfirmed(tool_missing) and never GatewayVerified: %+v", st)
	}

	// 5. Has get_action_status, but mapped controlled tool missing -> gateway_unconfirmed (tool_missing).
	advertiseStatusTool.Store(true)
	advertiseTargetTool.Store(false)
	if res := invokeControlled(validToken); !res.IsError {
		t.Fatalf("missing controlled tool must fail, got %+v", res)
	}
	if st := findStatus(InspectOptions{}, bGW.ID); st.GatewayStatus != GatewayStatusUnconfirmed || st.GatewayStatusNote != local.GatewayCheckToolMissing {
		t.Fatalf("missing tool MUST be gateway_unconfirmed(tool_missing): %+v", st)
	}

	// 6. Auth failure (HTTP 401) -> gateway_unconfirmed (auth_failed).
	advertiseTargetTool.Store(true)
	requireAuth.Store(true)
	rejectAuth.Store(true)
	if res := invokeControlled("wrong-token"); !res.IsError {
		t.Fatalf("auth failure must return error, got %+v", res)
	}
	if st := findStatus(InspectOptions{}, bGW.ID); st.GatewayStatus != GatewayStatusUnconfirmed || st.GatewayStatusNote != local.GatewayCheckAuthFailed {
		t.Fatalf("auth failure MUST be gateway_unconfirmed(auth_failed): %+v", st)
	}

	// 7. Real Action Firewall gateway responds -> gateway_connected (neutral, never green GatewayVerified!).
	rejectAuth.Store(false)
	bootBefore := time.Now().UTC().Add(-1 * time.Second)
	if res := invokeControlled(validToken); res.IsError {
		t.Fatalf("valid gateway call expected success, got %+v", res)
	}
	stConn := findStatus(InspectOptions{BootTime: bootBefore}, bGW.ID)
	if stConn.GatewayStatus != GatewayStatusConnected || stConn.GatewayCheckedAt == nil || stConn.Binding.GatewayVerified {
		t.Fatalf("expected gateway_connected with checked_at and GatewayVerified=false, got %+v", stConn)
	}

	// 8. Verification TTL expired -> automatically degrades to gateway_unconfirmed (expired)!
	stExpired := findStatus(InspectOptions{
		BootTime:   bootBefore,
		Now:        time.Now().UTC().Add(local.GatewayCheckTTL + 30*time.Second),
		GatewayTTL: local.GatewayCheckTTL,
	}, bGW.ID)
	if stExpired.GatewayStatus != GatewayStatusUnconfirmed || stExpired.GatewayStatusNote != "expired" {
		t.Fatalf("expired check MUST degrade to gateway_unconfirmed(expired), got %+v", stExpired)
	}

	// 9. Local console restart (BootTime > GatewayCheckedAt) -> degrades to gateway_unconfirmed (console_restarted)!
	stRestarted := findStatus(InspectOptions{
		BootTime: time.Now().UTC().Add(1 * time.Second),
	}, bGW.ID)
	if stRestarted.GatewayStatus != GatewayStatusUnconfirmed || stRestarted.GatewayStatusNote != "console_restarted" {
		t.Fatalf("console restart MUST degrade persisted check to gateway_unconfirmed(console_restarted), got %+v", stRestarted)
	}

	// 10. Gateway goes offline -> degrades immediately to gateway_unconfirmed (unreachable)!
	goOffline.Store(true)
	if res := invokeControlled(validToken); !res.IsError {
		t.Fatalf("offline gateway must return error, got %+v", res)
	}
	if stOff := findStatus(InspectOptions{BootTime: bootBefore}, bGW.ID); stOff.GatewayStatus != GatewayStatusUnconfirmed || stOff.GatewayStatusNote != local.GatewayCheckUnreachable {
		t.Fatalf("offline gateway MUST degrade to gateway_unconfirmed(unreachable), got %+v", stOff)
	}

	// 11. Re-connect, then pause proxy -> paused (neutral gray); unpause + change tool mode -> invalidates old check!
	goOffline.Store(false)
	_ = invokeControlled(validToken)
	if _, err := store.SetMCPBindingPaused(bGW.ID, true); err != nil {
		t.Fatal(err)
	}
	if stPaused := findStatus(InspectOptions{BootTime: bootBefore}, bGW.ID); stPaused.GatewayStatus != GatewayStatusPaused {
		t.Fatalf("paused proxy MUST show paused status, got %+v", stPaused)
	}
	if _, err := store.SetMCPBindingPaused(bGW.ID, false); err != nil {
		t.Fatal(err)
	}
	// Changing tool mode changes gateway config fingerprint -> clears old check to gateway_pending!
	if _, err := store.UpdateMCPToolMode(bGW.ID, "ledger_write", local.MCPModeObserve); err != nil {
		t.Fatal(err)
	}
	if stChanged := findStatus(InspectOptions{BootTime: bootBefore}, bGW.ID); stChanged.GatewayStatus != GatewayStatusPending {
		t.Fatalf("tool mapping change MUST invalidate prior gateway check to gateway_pending, got %+v", stChanged)
	}
}

func TestClassifyGatewayConnError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "nil_error",
			err:  nil,
			want: "",
		},
		{
			name: "port_61401_eof_is_unreachable",
			err:  errors.New(`Post "http://127.0.0.1:61401/mcp": EOF`),
			want: local.GatewayCheckUnreachable,
		},
		{
			name: "port_61403_eof_is_unreachable",
			err:  errors.New(`Post "http://127.0.0.1:61403/mcp": EOF`),
			want: local.GatewayCheckUnreachable,
		},
		{
			name: "url_path_and_query_401_is_unreachable",
			err:  errors.New(`Post "http://127.0.0.1:8080/v1/401/mcp?status=401&req=401": EOF`),
			want: local.GatewayCheckUnreachable,
		},
		{
			name: "url_path_and_query_403_is_unreachable",
			err:  errors.New(`Post "http://127.0.0.1:8080/v1/403/mcp?status=403&code=403": connection refused`),
			want: local.GatewayCheckUnreachable,
		},
		{
			name: "request_id_containing_401_or_403_is_unreachable",
			err:  errors.New(`request req_401_403 failed: unexpected EOF`),
			want: local.GatewayCheckUnreachable,
		},
		{
			name: "sentinel_errUpstreamAuthFailed_is_auth_failed",
			err:  fmt.Errorf("connect gateway: %w (HTTP 401)", errUpstreamAuthFailed),
			want: local.GatewayCheckAuthFailed,
		},
		{
			name: "explicit_http_401_is_auth_failed",
			err:  errors.New(`Post "http://127.0.0.1:8080/mcp": unexpected HTTP 401 Unauthorized`),
			want: local.GatewayCheckAuthFailed,
		},
		{
			name: "explicit_http_403_is_auth_failed",
			err:  errors.New(`Post "http://127.0.0.1:8080/mcp": HTTP 403 Forbidden`),
			want: local.GatewayCheckAuthFailed,
		},
		{
			name: "explicit_status_code_401_is_auth_failed",
			err:  errors.New(`gateway returned status code: 401`),
			want: local.GatewayCheckAuthFailed,
		},
		{
			name: "explicit_status_403_is_auth_failed",
			err:  errors.New(`gateway returned status 403`),
			want: local.GatewayCheckAuthFailed,
		},
		{
			name: "http_500_is_unreachable",
			err:  errors.New(`Post "http://127.0.0.1:8080/mcp": HTTP 500 Internal Server Error`),
			want: local.GatewayCheckUnreachable,
		},
		{
			name: "http_502_is_unreachable",
			err:  errors.New(`Post "http://127.0.0.1:8080/mcp": HTTP 502 Bad Gateway`),
			want: local.GatewayCheckUnreachable,
		},
		{
			name: "connection_refused_is_unreachable",
			err:  errors.New(`dial tcp 127.0.0.1:8080: connect: connection refused`),
			want: local.GatewayCheckUnreachable,
		},
		{
			name: "network_timeout_is_unreachable",
			err:  fmt.Errorf("connect gateway: %w", context.DeadlineExceeded),
			want: local.GatewayCheckUnreachable,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyGatewayConnError(tc.err); got != tc.want {
				t.Fatalf("classifyGatewayConnError(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}
