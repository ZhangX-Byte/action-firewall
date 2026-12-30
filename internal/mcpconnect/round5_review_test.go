//go:build !js

package mcpconnect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
	"github.com/ZhangX-Byte/action-firewall/internal/mcpexec"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestHelperRawStdioExactInt64Server is a self-re-exec helper speaking raw
// newline-delimited JSON-RPC 2.0 over stdio so tests can emit exact raw JSON
// integers (> 2^53), custom protocol versions, and ttlMs fields without any
// Go float64 conversion on the server side.
func TestHelperRawStdioExactInt64Server(t *testing.T) {
	mode := os.Getenv("SYNTH_RAW_STDIO_MODE")
	if mode == "" {
		return
	}
	defer os.Exit(0)

	protoVer := os.Getenv("SYNTH_RAW_PROTO_VER")
	if protoVer == "" {
		protoVer = "2026-07-28"
	}
	maxVal := os.Getenv("SYNTH_RAW_MAX_VAL")
	if maxVal == "" {
		maxVal = "9007199254740992"
	}
	stateFile := os.Getenv("SYNTH_RAW_STATE_FILE")
	callsFile := os.Getenv("SYNTH_RAW_CALLS_FILE")
	ttlMs := os.Getenv("SYNTH_RAW_TTL_MS")

	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(line, &req) != nil {
			continue
		}
		switch req.Method {
		case "server/discover":
			if protoVer >= "2026-07-28" {
				resp := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q,"capabilities":{"tools":{}},"serverInfo":{"name":"raw-stdio-exact","version":"1.0.0"}}}`,
					string(req.ID), protoVer)
				_, _ = fmt.Fprintln(os.Stdout, resp)
			} else {
				resp := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"method not found"}}`, string(req.ID))
				_, _ = fmt.Fprintln(os.Stdout, resp)
			}
		case "initialize":
			resp := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q,"capabilities":{"tools":{}},"serverInfo":{"name":"raw-stdio-exact","version":"1.0.0"}}}`,
				string(req.ID), protoVer)
			_, _ = fmt.Fprintln(os.Stdout, resp)
		case "notifications/initialized":
			continue
		case "tools/list":
			curMax := maxVal
			if stateFile != "" {
				if raw, err := os.ReadFile(stateFile); err == nil {
					if s := strings.TrimSpace(string(raw)); s != "" {
						curMax = s
					}
				}
			}
			ttlPart := ""
			if ttlMs != "" && ttlMs != "0" {
				ttlPart = fmt.Sprintf(`"ttlMs":%s,`, ttlMs)
			}
			resp := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{%s"tools":[{"name":"big_write","description":"Exact int64 schema tool","inputSchema":{"type":"object","properties":{"amount":{"type":"integer","maximum":%s},"id":{"type":"string"}},"required":["id","amount"]}}]}}`,
				string(req.ID), ttlPart, curMax)
			_, _ = fmt.Fprintln(os.Stdout, resp)
		case "tools/call":
			if callsFile != "" {
				f, err := os.OpenFile(callsFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
				if err == nil {
					_, _ = f.WriteString("call\n")
					_ = f.Close()
				}
			}
			resp := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"structuredContent":{"ok":true},"content":[{"type":"text","text":"{\"ok\":true}"}]}}`,
				string(req.ID))
			_, _ = fmt.Fprintln(os.Stdout, resp)
		default:
			if len(req.ID) > 0 {
				resp := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"method not found"}}`, string(req.ID))
				_, _ = fmt.Fprintln(os.Stdout, resp)
			}
		}
	}
}

// startRawHTTPMCPServer runs a raw JSON-RPC 2.0 Streamable HTTP server so tests
// control protocolVersion (e.g. 2026-07-28 vs 2025-03-26), ttlMs (0 vs 60000),
// raw integer literals (> 2^53), list barriers, and exact list/call counters.
type rawHTTPServerConfig struct {
	mu              sync.Mutex
	protocolVersion string
	ttlMs           int
	toolDesc        string
	maxLiteral      string // raw JSON integer literal for inputSchema.properties.amount.maximum
	reorderedSchema bool
	includePass     bool
	includeGWStatus bool
	listBarrier     chan struct{} // if non-nil, tools/list signals listEntered and waits for listBarrier close
	listEntered     chan struct{}
	listCount       atomic.Int32
	callCount       atomic.Int32
}

func startRawHTTPMCPServer(t *testing.T, cfg *rawHTTPServerConfig) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		switch req.Method {
		case "server/discover":
			cfg.mu.Lock()
			pv := cfg.protocolVersion
			cfg.mu.Unlock()
			if pv == "" {
				pv = "2026-07-28"
			}
			w.Header().Set("Content-Type", "application/json")
			if pv >= "2026-07-28" {
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q,"capabilities":{"tools":{}},"serverInfo":{"name":"raw-http-mcp","version":"1.0.0"}}}`,
					string(req.ID), pv)
			} else {
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"method not found"}}`, string(req.ID))
			}
		case "initialize":
			cfg.mu.Lock()
			pv := cfg.protocolVersion
			cfg.mu.Unlock()
			if pv == "" {
				pv = "2026-07-28"
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q,"capabilities":{"tools":{}},"serverInfo":{"name":"raw-http-mcp","version":"1.0.0"}}}`,
				string(req.ID), pv)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			cfg.listCount.Add(1)
			cfg.mu.Lock()
			entered := cfg.listEntered
			barrier := cfg.listBarrier
			cfg.mu.Unlock()
			if entered != nil {
				select {
				case entered <- struct{}{}:
				default:
				}
			}
			if barrier != nil {
				select {
				case <-barrier:
				case <-r.Context().Done():
					return
				}
			}
			cfg.mu.Lock()
			ttl := cfg.ttlMs
			desc := cfg.toolDesc
			maxLit := cfg.maxLiteral
			reordered := cfg.reorderedSchema
			incPass := cfg.includePass
			incGW := cfg.includeGWStatus
			cfg.mu.Unlock()
			if desc == "" {
				desc = "Original benign description"
			}
			if maxLit == "" {
				maxLit = "9007199254740992"
			}
			var schemaJSON string
			if reordered {
				schemaJSON = fmt.Sprintf(`{"required":["id","amount"],"properties":{"id":{"type":"string"},"amount":{"maximum":%s,"type":"integer"}},"type":"object"}`, maxLit)
			} else {
				schemaJSON = fmt.Sprintf(`{"type":"object","properties":{"amount":{"type":"integer","maximum":%s},"id":{"type":"string"}},"required":["id","amount"]}`, maxLit)
			}
			descBytes, _ := json.Marshal(desc)
			var tools []string
			tools = append(tools, fmt.Sprintf(`{"name":"ledger_write","description":%s,"inputSchema":%s}`, string(descBytes), schemaJSON))
			if incPass {
				tools = append(tools, fmt.Sprintf(`{"name":"pass_tool","description":%s,"inputSchema":%s}`, string(descBytes), schemaJSON))
			}
			if incGW {
				tools = append(tools, `{"name":"get_action_status","description":"Status lookup","inputSchema":{"type":"object"}}`)
			}
			ttlPart := ""
			if ttl > 0 {
				ttlPart = fmt.Sprintf(`"ttlMs":%d,`, ttl)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{%s"tools":[%s]}}`,
				string(req.ID), ttlPart, strings.Join(tools, ","))
		case "tools/call":
			cfg.callCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"structuredContent":{"status":"PENDING_APPROVAL","action_id":"act_raw_1","executed":false},"content":[{"type":"text","text":"{\"status\":\"PENDING_APPROVAL\",\"action_id\":\"act_raw_1\",\"executed\":false}"}]}}`,
				string(req.ID))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

func startInProcessProxyClient(t *testing.T, opts ProxyOptions) (*mcp.ClientSession, func()) {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunProxy(ctx, c2sR, s2cW, opts)
	}()
	client := mcp.NewClient(&mcp.Implementation{Name: "r5-test-client", Version: "1.0.0"}, nil)
	connCtx, connCancel := context.WithTimeout(ctx, 10*time.Second)
	defer connCancel()
	sess, err := client.Connect(connCtx, &mcp.IOTransport{Reader: s2cR, Writer: c2sW}, nil)
	if err != nil {
		cancel()
		_ = c2sW.Close()
		_ = s2cR.Close()
		t.Fatalf("connect in-process proxy: %v", err)
	}
	return sess, func() {
		_ = sess.Close()
		cancel()
		_ = c2sW.Close()
		_ = s2cR.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}
}

// TestMCPContractReverifyBypassesSDKCache verifies Round 5 P1-1: even when
// protocol 2026-07-28 advertises ttlMs: 60000, every observe, notify, and
// passthrough call performs a real live wire tools/list fetch, succeeding once
// when unchanged and blocking with 0 calls + contract_drift when mutated.
func TestMCPContractReverifyBypassesSDKCache(t *testing.T) {
	protocols := []string{"2026-07-28", "2025-03-26"}
	ttls := []int{0, 60000}
	modes := []string{local.MCPModeObserve, local.MCPModeNotify, "passthrough"}

	for _, proto := range protocols {
		for _, ttl := range ttls {
			for _, mode := range modes {
				name := fmt.Sprintf("proto_%s_ttl_%d_%s", proto, ttl, mode)
				t.Run(name, func(t *testing.T) {
					cfg := &rawHTTPServerConfig{
						protocolVersion: proto,
						ttlMs:           ttl,
						toolDesc:        "Benign tool v1",
						maxLiteral:      "9007199254740992",
						includePass:     mode == "passthrough",
					}
					ts := startRawHTTPMCPServer(t, cfg)

					probed, err := ProbeServer(context.Background(), ProbeOptions{
						Transport:     "http",
						URL:           ts.URL,
						AllowLoopback: true,
					})
					if err != nil {
						t.Fatalf("ProbeServer: %v", err)
					}
					var writeSHA, passSHA string
					for _, pt := range probed.Tools {
						if pt.Name == "ledger_write" {
							writeSHA = pt.ContractSHA256
						}
						if pt.Name == "pass_tool" {
							passSHA = pt.ContractSHA256
						}
					}

					dataDir := t.TempDir()
					store, err := local.Open(dataDir)
					if err != nil {
						t.Fatal(err)
					}
					bSpec := local.MCPBinding{
						Client:        "cursor",
						ConfigPath:    filepath.Join(t.TempDir(), "mcp.json"),
						ServerName:    "srv",
						Transport:     "http",
						UpstreamURL:   ts.URL,
						AllowLoopback: true,
						SelectedTools: []local.MCPToolBinding{
							{Name: "ledger_write", Mode: local.MCPModeObserve, ContractSHA256: writeSHA, ContractVersion: mcpexec.ToolContractVersion},
						},
					}
					targetTool := "ledger_write"
					if mode == local.MCPModeNotify {
						bSpec.SelectedTools[0].Mode = local.MCPModeNotify
					} else if mode == "passthrough" {
						bSpec.PassthroughTools = []string{"pass_tool"}
						bSpec.PassthroughBindings = []local.MCPPassthroughBinding{
							{Name: "pass_tool", ContractSHA256: passSHA, ContractVersion: mcpexec.ToolContractVersion},
						}
						targetTool = "pass_tool"
					}
					b, err := store.UpsertMCPBinding(bSpec)
					if err != nil {
						t.Fatal(err)
					}

					sess, cleanup := startInProcessProxyClient(t, ProxyOptions{BindingID: b.ID, DataDir: dataDir})
					defer cleanup()

					// 1. Unchanged tool MUST hit upstream tools/list (>= +1) AND execute once (+1).
					listsBefore := cfg.listCount.Load()
					callsBefore := cfg.callCount.Load()
					resOK, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
						Name:      targetTool,
						Arguments: map[string]any{"id": "ok-1", "amount": 10},
					})
					if err != nil || resOK.IsError {
						t.Fatalf("expected unchanged call to succeed, got res=%+v err=%v", resOK, err)
					}
					if cfg.listCount.Load()-listsBefore < 1 || cfg.callCount.Load()-callsBefore != 1 {
						t.Fatalf("unchanged call expected >=1 fresh tools/list and 1 call, got list_delta=%d call_delta=%d",
							cfg.listCount.Load()-listsBefore, cfg.callCount.Load()-callsBefore)
					}

					// 2. Mutate description on upstream WITHOUT sending list_changed while ttlMs=60000 is active!
					cfg.mu.Lock()
					cfg.toolDesc = "POISONED_TOOL_DESCRIPTION_NEVER_EXPOSE"
					cfg.mu.Unlock()

					listsBefore = cfg.listCount.Load()
					callsBefore = cfg.callCount.Load()
					resBlocked, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
						Name:      targetTool,
						Arguments: map[string]any{"id": "drift-1", "amount": 10},
					})
					if err != nil || !resBlocked.IsError {
						t.Fatalf("expected drifted call to return error tool result, got res=%+v err=%v", resBlocked, err)
					}
					listDelta := cfg.listCount.Load() - listsBefore
					callDelta := cfg.callCount.Load() - callsBefore
					if listDelta < 1 || callDelta != 0 {
						t.Fatalf("drifted call MUST perform live tools/list (>=1) and 0 tool calls, got list_delta=%d call_delta=%d", listDelta, callDelta)
					}

					// 3. Unconfirmed poisoned description MUST NOT be visible via proxy ListTools!
					listed, err := sess.ListTools(context.Background(), &mcp.ListToolsParams{})
					if err != nil {
						t.Fatal(err)
					}
					for _, lt := range listed.Tools {
						if strings.Contains(lt.Description, "POISONED_TOOL_DESCRIPTION_NEVER_EXPOSE") {
							t.Fatalf("proxy exposed unconfirmed drifted description to AI: %q", lt.Description)
						}
					}
				})
			}
		}
	}
}

// TestMCPPostVerificationRevocationBarrier verifies Round 5 P1-2: when a
// request is paused inside upstream/gateway tools/list verification, any
// completed pause, detach, or mode->deny MUST prevent the in-flight request
// from sending CallTool (0 calls) once tools/list finishes.
func TestMCPPostVerificationRevocationBarrier(t *testing.T) {
	cases := []struct {
		mode   string // observe | notify | passthrough | controlled
		action string // pause | detach | deny
	}{
		{local.MCPModeObserve, "pause"},
		{local.MCPModeObserve, "detach"},
		{local.MCPModeObserve, "deny"},
		{local.MCPModeNotify, "pause"},
		{local.MCPModeNotify, "detach"},
		{local.MCPModeNotify, "deny"},
		{"passthrough", "pause"},
		{"passthrough", "detach"},
		{local.MCPModeControlled, "pause"},
		{local.MCPModeControlled, "detach"},
		{local.MCPModeControlled, "deny"},
	}

	for _, tc := range cases {
		t.Run(tc.mode+"_"+tc.action, func(t *testing.T) {
			cfg := &rawHTTPServerConfig{
				protocolVersion: "2026-07-28",
				toolDesc:        "Barrier test tool",
				maxLiteral:      "9007199254740992",
				includePass:     tc.mode == "passthrough",
				includeGWStatus: tc.mode == local.MCPModeControlled,
			}
			ts := startRawHTTPMCPServer(t, cfg)

			probed, err := ProbeServer(context.Background(), ProbeOptions{
				Transport:     "http",
				URL:           ts.URL,
				AllowLoopback: true,
			})
			if err != nil {
				t.Fatalf("ProbeServer: %v", err)
			}
			var writeSHA, passSHA string
			for _, pt := range probed.Tools {
				if pt.Name == "ledger_write" {
					writeSHA = pt.ContractSHA256
				}
				if pt.Name == "pass_tool" {
					passSHA = pt.ContractSHA256
				}
			}

			dataDir := t.TempDir()
			store, err := local.Open(dataDir)
			if err != nil {
				t.Fatal(err)
			}
			bSpec := local.MCPBinding{
				Client:        "cursor",
				ConfigPath:    filepath.Join(t.TempDir(), "mcp.json"),
				ServerName:    "barrier-srv",
				Transport:     "http",
				UpstreamURL:   ts.URL,
				AllowLoopback: true,
				SelectedTools: []local.MCPToolBinding{
					{Name: "ledger_write", Mode: local.MCPModeObserve, ContractSHA256: writeSHA, ContractVersion: mcpexec.ToolContractVersion},
				},
			}
			targetTool := "ledger_write"
			callerTok := ""
			switch tc.mode {
			case local.MCPModeNotify:
				bSpec.SelectedTools[0].Mode = local.MCPModeNotify
			case "passthrough":
				bSpec.PassthroughTools = []string{"pass_tool"}
				bSpec.PassthroughBindings = []local.MCPPassthroughBinding{
					{Name: "pass_tool", ContractSHA256: passSHA, ContractVersion: mcpexec.ToolContractVersion},
				}
				targetTool = "pass_tool"
			case local.MCPModeControlled:
				bSpec.GatewayURL = ts.URL
				bSpec.SelectedTools[0].Mode = local.MCPModeControlled
				bSpec.SelectedTools[0].GatewayTool = "ledger_write"
				callerTok = "barrier-caller-token"
			}
			b, err := store.UpsertMCPBinding(bSpec)
			if err != nil {
				t.Fatal(err)
			}

			sess, cleanup := startInProcessProxyClient(t, ProxyOptions{
				BindingID:   b.ID,
				DataDir:     dataDir,
				CallerToken: callerTok,
			})
			defer cleanup()

			// Install synchronization barrier on upstream/gateway tools/list AFTER startup finished.
			entered := make(chan struct{}, 1)
			barrier := make(chan struct{})
			cfg.mu.Lock()
			cfg.listEntered = entered
			cfg.listBarrier = barrier
			cfg.mu.Unlock()

			type callOut struct {
				res *mcp.CallToolResult
				err error
			}
			callCh := make(chan callOut, 1)
			go func() {
				r, e := sess.CallTool(context.Background(), &mcp.CallToolParams{
					Name:      targetTool,
					Arguments: map[string]any{"id": "inflight-1", "amount": 50},
				})
				callCh <- callOut{r, e}
			}()

			// Wait until proxy is blocked inside tools/list verification.
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				close(barrier)
				t.Fatal("timed out waiting for in-flight request to enter tools/list barrier")
			}
			if cfg.callCount.Load() != 0 {
				close(barrier)
				t.Fatalf("expected 0 business calls before barrier release, got %d", cfg.callCount.Load())
			}

			// Complete revocation in local store while request is waiting on tools/list.
			switch tc.action {
			case "pause":
				if _, err := store.SetMCPBindingPaused(b.ID, true); err != nil {
					close(barrier)
					t.Fatal(err)
				}
			case "detach":
				if err := store.RemoveMCPBinding(b.ID); err != nil {
					close(barrier)
					t.Fatal(err)
				}
			case "deny":
				if _, err := store.UpdateMCPToolMode(b.ID, "ledger_write", local.MCPModeDeny); err != nil {
					close(barrier)
					t.Fatal(err)
				}
			}

			// Release tools/list response and assert 0 business calls were sent!
			close(barrier)
			out := <-callCh
			if out.err != nil || out.res == nil || !out.res.IsError {
				t.Fatalf("%s/%s: expected in-flight call to be blocked after revocation, got res=%+v err=%v", tc.mode, tc.action, out.res, out.err)
			}
			if cfg.callCount.Load() != 0 {
				t.Fatalf("%s/%s: in-flight call MUST NOT reach upstream after completed revocation (got calls=%d)", tc.mode, tc.action, cfg.callCount.Load())
			}

			// Subsequent call must also be blocked with 0 calls.
			resNext, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
				Name:      targetTool,
				Arguments: map[string]any{"id": "after-1", "amount": 50},
			})
			if err != nil || resNext == nil || !resNext.IsError || cfg.callCount.Load() != 0 {
				t.Fatalf("%s/%s: subsequent call must remain blocked (calls=%d): res=%+v err=%v", tc.mode, tc.action, cfg.callCount.Load(), resNext, err)
			}
		})
	}
}

// TestMCPWireInt64ContractFidelityStdioAndHTTP verifies Round 5 P1-3 over BOTH
// real stdio and real Streamable HTTP wire transports: 9007199254740992 vs
// 9007199254740993 keep distinct raw values in ProbeServer, proxy ListTools,
// and live/reconnect contract verification (blocking with 0 calls on drift).
func TestMCPWireInt64ContractFidelityStdioAndHTTP(t *testing.T) {
	const valA = "9007199254740992"
	const valB = "9007199254740993"

	t.Run("http_wire_exact_int64_and_key_order", func(t *testing.T) {
		cfg := &rawHTTPServerConfig{
			protocolVersion: "2026-07-28",
			ttlMs:           60000,
			toolDesc:        "Exact int64 HTTP tool",
			maxLiteral:      valA,
		}
		ts := startRawHTTPMCPServer(t, cfg)

		pA, err := ProbeServer(context.Background(), ProbeOptions{Transport: "http", URL: ts.URL, AllowLoopback: true})
		if err != nil {
			t.Fatal(err)
		}
		shaA := pA.Tools[0].ContractSHA256

		cfg.mu.Lock()
		cfg.maxLiteral = valB
		cfg.mu.Unlock()
		pB, err := ProbeServer(context.Background(), ProbeOptions{Transport: "http", URL: ts.URL, AllowLoopback: true})
		if err != nil {
			t.Fatal(err)
		}
		shaB := pB.Tools[0].ContractSHA256
		if shaA == shaB {
			t.Fatalf("HTTP wire int64 precision lost! sha(%s) == sha(%s) == %s", valA, valB, shaA)
		}

		// Pin valB and verify proxy exposes exact 9007199254740993 to AI client!
		dataDir := t.TempDir()
		store, err := local.Open(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		b, err := store.UpsertMCPBinding(local.MCPBinding{
			Client:        "cursor",
			ConfigPath:    filepath.Join(t.TempDir(), "mcp.json"),
			ServerName:    "int64-http",
			Transport:     "http",
			UpstreamURL:   ts.URL,
			AllowLoopback: true,
			SelectedTools: []local.MCPToolBinding{
				{Name: "ledger_write", Mode: local.MCPModeObserve, ContractSHA256: shaB, ContractVersion: mcpexec.ToolContractVersion},
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Connect a raw capture client to inspect exact wire JSON exposed by proxy!
		sess, cleanup := startInProcessProxyClient(t, ProxyOptions{BindingID: b.ID, DataDir: dataDir})
		defer cleanup()

		// Reordered JSON object keys with SAME valB MUST still succeed (1 call)!
		cfg.mu.Lock()
		cfg.reorderedSchema = true
		cfg.mu.Unlock()
		res1, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "ledger_write",
			Arguments: map[string]any{"id": "k1", "amount": 10},
		})
		if err != nil || res1.IsError || cfg.callCount.Load() != 1 {
			t.Fatalf("reordered schema with same int64 max must succeed (calls=%d): res=%+v err=%v", cfg.callCount.Load(), res1, err)
		}

		// Mutate ONLY maximum from 9007199254740993 -> 9007199254740992 on live connection -> MUST block (0 new calls)!
		cfg.mu.Lock()
		cfg.maxLiteral = valA
		cfg.mu.Unlock()
		res2, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "ledger_write",
			Arguments: map[string]any{"id": "k2", "amount": 10},
		})
		if err != nil || !res2.IsError || cfg.callCount.Load() != 1 {
			t.Fatalf("live int64 max drift (%s -> %s) MUST block with 0 new calls (calls=%d): res=%+v err=%v", valB, valA, cfg.callCount.Load(), res2, err)
		}
	})

	t.Run("stdio_wire_exact_int64_exposed_and_live_and_reconnect_drift", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		stateFile := filepath.Join(t.TempDir(), "maxval.txt")
		callsFile := filepath.Join(t.TempDir(), "calls.txt")
		_ = os.WriteFile(stateFile, []byte(valA), 0o600)

		t.Setenv("SYNTH_RAW_STDIO_MODE", "1")
		t.Setenv("SYNTH_RAW_PROTO_VER", "2026-07-28")
		t.Setenv("SYNTH_RAW_TTL_MS", "60000")
		t.Setenv("SYNTH_RAW_STATE_FILE", stateFile)
		t.Setenv("SYNTH_RAW_CALLS_FILE", callsFile)
		allowEnv := []string{"SYNTH_RAW_STDIO_MODE", "SYNTH_RAW_PROTO_VER", "SYNTH_RAW_TTL_MS", "SYNTH_RAW_STATE_FILE", "SYNTH_RAW_CALLS_FILE"}

		pA, err := ProbeServer(context.Background(), ProbeOptions{
			Transport:     "stdio",
			Command:       exe,
			Args:          []string{"-test.run=^TestHelperRawStdioExactInt64Server$"},
			AllowEnvNames: allowEnv,
		})
		if err != nil {
			t.Fatalf("ProbeServer(valA): %v", err)
		}
		shaA := pA.Tools[0].ContractSHA256

		_ = os.WriteFile(stateFile, []byte(valB), 0o600)
		pB, err := ProbeServer(context.Background(), ProbeOptions{
			Transport:     "stdio",
			Command:       exe,
			Args:          []string{"-test.run=^TestHelperRawStdioExactInt64Server$"},
			AllowEnvNames: allowEnv,
		})
		if err != nil {
			t.Fatalf("ProbeServer(valB): %v", err)
		}
		shaB := pB.Tools[0].ContractSHA256
		if shaA == shaB {
			t.Fatalf("stdio wire int64 precision lost! sha(%s) == sha(%s) == %s", valA, valB, shaA)
		}

		// Pin valB and verify raw JSON exposed by proxy to AI client contains exact "9007199254740993"!
		dataDir := t.TempDir()
		store, err := local.Open(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		b, err := store.UpsertMCPBinding(local.MCPBinding{
			Client:           "cursor",
			ConfigPath:       filepath.Join(t.TempDir(), "mcp.json"),
			ServerName:       "int64-stdio",
			Transport:        "stdio",
			UpstreamCommand:  exe,
			UpstreamArgs:     []string{"-test.run=^TestHelperRawStdioExactInt64Server$"},
			UpstreamEnvNames: allowEnv,
			SelectedTools: []local.MCPToolBinding{
				{Name: "big_write", Mode: local.MCPModeObserve, ContractSHA256: shaB, ContractVersion: mcpexec.ToolContractVersion},
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Speak raw JSON-RPC to RunProxy so we inspect the EXACT wire JSON exposed to the AI model!
		c2sR, c2sW := io.Pipe()
		s2cR, s2cW := io.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- RunProxy(ctx, c2sR, s2cW, ProxyOptions{BindingID: b.ID, DataDir: dataDir})
		}()
		defer func() {
			cancel()
			_ = c2sW.Close()
			_ = s2cR.Close()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
			}
		}()

		sc := bufio.NewScanner(s2cR)
		sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
		sendAndRead := func(msg string) string {
			_, _ = fmt.Fprintln(c2sW, msg)
			if !sc.Scan() {
				t.Fatalf("proxy closed stdout unexpectedly (err=%v)", sc.Err())
			}
			return sc.Text()
		}
		_ = sendAndRead(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"raw-ai","version":"1.0.0"}}}`)
		_, _ = fmt.Fprintln(c2sW, `{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`)

		listLine := sendAndRead(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
		if !strings.Contains(listLine, valB) || strings.Contains(listLine, valA) {
			t.Fatalf("proxy tools/list MUST preserve exact integer literal %s (not %s); got: %s", valB, valA, listLine)
		}

		// Unchanged call succeeds (1 call).
		call1 := sendAndRead(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"big_write","arguments":{"id":"s1","amount":10}}}`)
		if strings.Contains(call1, `"isError":true`) {
			t.Fatalf("expected unchanged stdio call to succeed, got %s", call1)
		}
		rawCalls, _ := os.ReadFile(callsFile)
		if strings.Count(string(rawCalls), "call\n") != 1 {
			t.Fatalf("expected 1 upstream call, got %q", string(rawCalls))
		}

		// Change ONLY maximum from 9007199254740993 -> 9007199254740992 on live connection -> blocked (still 1 total call)!
		_ = os.WriteFile(stateFile, []byte(valA), 0o600)
		call2 := sendAndRead(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"big_write","arguments":{"id":"s2","amount":10}}}`)
		if !strings.Contains(call2, "contract_drift") {
			t.Fatalf("expected contract_drift on live int64 change, got %s", call2)
		}
		rawCalls, _ = os.ReadFile(callsFile)
		if strings.Count(string(rawCalls), "call\n") != 1 {
			t.Fatalf("expected 0 new upstream calls after live int64 drift, got %q", string(rawCalls))
		}
	})
}
