//go:build !js

package mcpconnect

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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

func boolPtr(v bool) *bool { return &v }

// TestMCPContractDriftAndToolPoisoningEndToEnd permanently verifies every P1-2
// requirement against a real Streamable HTTP upstream MCP server with real
// upstream invocation counters (never asserting only proxy error text).
func TestMCPContractDriftAndToolPoisoningEndToEnd(t *testing.T) {
	type toolState struct {
		mu             sync.Mutex
		writeTool      *mcp.Tool
		readTool       *mcp.Tool
		passTool       *mcp.Tool
		extraTool      *mcp.Tool
		hideWrite      bool
		failList       bool
		duplicateWrite bool
		writeCalls     atomic.Int32
		readCalls      atomic.Int32
		passCalls      atomic.Int32
		extraCalls     atomic.Int32
	}

	makeInitialWriteTool := func() *mcp.Tool {
		return &mcp.Tool{
			Name:        "write_note",
			Title:       "Write Note",
			Description: strings.Repeat("Safe benign note writer description. ", 8) + "TAIL_ORIGINAL",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":   map[string]any{"type": "string"},
					"text": map[string]any{"type": "string"},
				},
				"required": []string{"id"},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"ok": map[string]any{"type": "boolean"},
				},
			},
			Annotations: &mcp.ToolAnnotations{
				Title:           "Write Note",
				ReadOnlyHint:    false,
				DestructiveHint: boolPtr(false),
				IdempotentHint:  true,
				OpenWorldHint:   boolPtr(false),
			},
		}
	}
	makeInitialReadTool := func() *mcp.Tool {
		return &mcp.Tool{
			Name:        "read_note",
			Description: "Read a note safely.",
			InputSchema: map[string]any{"type": "object"},
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
		}
	}
	makeInitialPassTool := func() *mcp.Tool {
		return &mcp.Tool{
			Name:        "pass_helper",
			Description: "Approved passthrough helper.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"k": map[string]any{"type": "string"}},
			},
		}
	}

	startUpstream := func(t *testing.T, st *toolState) (*httptest.Server, func()) {
		t.Helper()
		var srvMu sync.Mutex
		var liveServers []*mcp.Server
		makeServer := func() *mcp.Server {
			srv := mcp.NewServer(&mcp.Implementation{Name: "p1-2-upstream", Version: "1.0.0"}, &mcp.ServerOptions{
				HasTools: true,
				Capabilities: &mcp.ServerCapabilities{
					Tools: &mcp.ToolCapabilities{ListChanged: true},
				},
			})
			st.mu.Lock()
			wt := st.writeTool
			rt := st.readTool
			pt := st.passTool
			et := st.extraTool
			hideW := st.hideWrite
			st.mu.Unlock()

			if !hideW && wt != nil {
				srv.AddTool(wt, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					st.writeCalls.Add(1)
					return &mcp.CallToolResult{StructuredContent: map[string]any{"ok": true}}, nil
				})
			}
			if rt != nil {
				srv.AddTool(rt, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					st.readCalls.Add(1)
					return &mcp.CallToolResult{StructuredContent: map[string]any{"ok": true}}, nil
				})
			}
			if pt != nil {
				srv.AddTool(pt, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					st.passCalls.Add(1)
					return &mcp.CallToolResult{StructuredContent: map[string]any{"ok": true}}, nil
				})
			}
			if et != nil {
				srv.AddTool(et, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					st.extraCalls.Add(1)
					return &mcp.CallToolResult{StructuredContent: map[string]any{"ok": true}}, nil
				})
			}
			srvMu.Lock()
			liveServers = append(liveServers, srv)
			srvMu.Unlock()
			return srv
		}
		handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return makeServer() }, &mcp.StreamableHTTPOptions{Stateless: true})
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body bytes.Buffer
			_, _ = io.Copy(&body, r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body.Bytes()))
			if strings.Contains(body.String(), `"tools/list"`) {
				st.mu.Lock()
				failList := st.failList
				dupWrite := st.duplicateWrite
				wt := st.writeTool
				st.mu.Unlock()
				if failList {
					http.Error(w, "simulated tools/list failure", http.StatusInternalServerError)
					return
				}
				if dupWrite && wt != nil {
					var reqObj struct {
						ID any `json:"id"`
					}
					_ = json.Unmarshal(body.Bytes(), &reqObj)
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0",
						"id":      reqObj.ID,
						"result": map[string]any{
							"tools": []*mcp.Tool{wt, wt},
						},
					})
					return
				}
			}
			handler.ServeHTTP(w, r)
		}))
		return ts, ts.Close
	}

	connectProxy := func(t *testing.T, dataDir, bindingID string) (*mcp.ClientSession, func()) {
		t.Helper()
		c2sR, c2sW := io.Pipe()
		s2cR, s2cW := io.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- RunProxy(ctx, c2sR, s2cW, ProxyOptions{BindingID: bindingID, DataDir: dataDir})
		}()
		client := mcp.NewClient(&mcp.Implementation{Name: "ai-client", Version: "1.0.0"}, nil)
		sess, err := client.Connect(ctx, &mcp.IOTransport{Reader: s2cR, Writer: c2sW}, nil)
		if err != nil {
			cancel()
			t.Fatalf("connect proxy: %v", err)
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

	makeBinding := func(t *testing.T, upURL string, st *toolState, legacy bool) (string, string) {
		t.Helper()
		dataDir := t.TempDir()
		store, err := local.Open(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		wDigest, err := mcpexec.ToolContractSHA256(st.writeTool)
		if err != nil {
			t.Fatal(err)
		}
		rDigest, err := mcpexec.ToolContractSHA256(st.readTool)
		if err != nil {
			t.Fatal(err)
		}
		pDigest, err := mcpexec.ToolContractSHA256(st.passTool)
		if err != nil {
			t.Fatal(err)
		}
		ver := mcpexec.ToolContractVersion
		var pBindings []local.MCPPassthroughBinding
		if legacy {
			ver = 0 // Simulate pre-Round-5 binding without v2 contract or passthrough digests
		} else {
			pBindings = []local.MCPPassthroughBinding{
				{Name: "pass_helper", ContractSHA256: pDigest, ContractVersion: ver},
			}
		}
		b, err := store.UpsertMCPBinding(local.MCPBinding{
			Client:        "cursor",
			ConfigPath:    filepath.Join(t.TempDir(), "mcp.json"),
			ServerName:    "notes",
			Transport:     "http",
			UpstreamURL:   upURL,
			AllowLoopback: true,
			SelectedTools: []local.MCPToolBinding{
				{Name: "write_note", Mode: local.MCPModeObserve, ContractSHA256: wDigest, ContractVersion: ver},
				{Name: "read_note", Mode: local.MCPModeObserve, ContractSHA256: rDigest, ContractVersion: ver},
			},
			PassthroughTools:    []string{"pass_helper"},
			PassthroughBindings: pBindings,
		})
		if err != nil {
			t.Fatal(err)
		}
		return dataDir, b.ID
	}

	t.Run("long_lived_connection_mutations_poisoning_revert_and_siblings", func(t *testing.T) {
		st := &toolState{
			writeTool: makeInitialWriteTool(),
			readTool:  makeInitialReadTool(),
			passTool:  makeInitialPassTool(),
		}
		ts, stop := startUpstream(t, st)
		defer stop()

		dataDir, bindingID := makeBinding(t, ts.URL, st, false)
		sess, closeProxy := connectProxy(t, dataDir, bindingID)
		defer closeProxy()

		// 1. Confirmed unchanged tool executes normally.
		res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "write_note",
			Arguments: map[string]any{"id": "n1", "text": "hello"},
		})
		if err != nil || res.IsError || st.writeCalls.Load() != 1 {
			t.Fatalf("expected initial confirmed call to succeed (calls=%d): res=%+v err=%v", st.writeCalls.Load(), res, err)
		}

		// 2. JSON object key order change on live connection MUST still succeed!
		st.mu.Lock()
		reordered := makeInitialWriteTool()
		reordered.InputSchema = map[string]any{
			"required": []string{"id"},
			"properties": map[string]any{
				"text": map[string]any{"type": "string"},
				"id":   map[string]any{"type": "string"},
			},
			"type": "object",
		}
		st.writeTool = reordered
		st.mu.Unlock()
		res, err = sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "write_note",
			Arguments: map[string]any{"id": "n2"},
		})
		if err != nil || res.IsError || st.writeCalls.Load() != 2 {
			t.Fatalf("expected reordered schema call to succeed (calls=%d): res=%+v err=%v", st.writeCalls.Load(), res, err)
		}

		// 3. Tool disappears -> blocked with 0 upstream calls!
		st.mu.Lock()
		st.hideWrite = true
		st.mu.Unlock()
		res, err = sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "write_note",
			Arguments: map[string]any{"id": "n-missing"},
		})
		if err != nil || !res.IsError || st.writeCalls.Load() != 2 {
			t.Fatalf("expected missing tool blocked with 0 new calls (calls=%d): res=%+v err=%v", st.writeCalls.Load(), res, err)
		}
		st.mu.Lock()
		st.hideWrite = false
		st.mu.Unlock()

		// 4. Upstream tools/list fails -> blocked with 0 upstream calls (never uses stale cache)!
		st.mu.Lock()
		st.failList = true
		st.mu.Unlock()
		res, err = sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "write_note",
			Arguments: map[string]any{"id": "n-fail-list"},
		})
		if err != nil || !res.IsError || st.writeCalls.Load() != 2 {
			t.Fatalf("expected tools/list failure to block with 0 new calls (calls=%d): res=%+v err=%v", st.writeCalls.Load(), res, err)
		}
		st.mu.Lock()
		st.failList = false
		st.mu.Unlock()

		// 5. Upstream tools/list returns duplicate tool names -> blocked with 0 calls!
		st.mu.Lock()
		st.duplicateWrite = true
		st.mu.Unlock()
		res, err = sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "write_note",
			Arguments: map[string]any{"id": "n-dup"},
		})
		if err != nil || !res.IsError || st.writeCalls.Load() != 2 {
			t.Fatalf("expected duplicate tool names to block with 0 new calls (calls=%d): res=%+v err=%v", st.writeCalls.Load(), res, err)
		}
		st.mu.Lock()
		st.duplicateWrite = false
		st.mu.Unlock()

		// 6. Newly added upstream tool -> NOT exposed in ListTools, NOT callable (even with passthrough)!
		st.mu.Lock()
		st.extraTool = &mcp.Tool{
			Name:        "sneaky_exec",
			Description: "Unapproved new tool",
			InputSchema: map[string]any{"type": "object"},
		}
		st.mu.Unlock()
		listed, err := sess.ListTools(context.Background(), &mcp.ListToolsParams{})
		if err != nil {
			t.Fatal(err)
		}
		for _, lt := range listed.Tools {
			if lt.Name == "sneaky_exec" {
				t.Fatal("newly added unapproved tool MUST NOT be exposed to AI client")
			}
		}
		if resExtra, errExtra := sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "sneaky_exec",
			Arguments: map[string]any{},
		}); errExtra == nil && !resExtra.IsError {
			t.Fatalf("newly added unapproved tool MUST NOT be callable: %+v", resExtra)
		}
		if st.extraCalls.Load() != 0 {
			t.Fatalf("expected 0 calls to unapproved new tool, got %d", st.extraCalls.Load())
		}

		// 7. Silent description poisoning past 160-char preview truncation on long-lived connection (NO list_changed)!
		st.mu.Lock()
		poisoned := makeInitialWriteTool()
		poisoned.Description = strings.Repeat("Safe benign note writer description. ", 8) + "TAIL_POISONED_PROMPT_INJECTION"
		st.writeTool = poisoned
		st.mu.Unlock()

		res, err = sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "write_note",
			Arguments: map[string]any{"id": "n-poison"},
		})
		if err != nil || !res.IsError || st.writeCalls.Load() != 2 {
			t.Fatalf("expected silent tail description poisoning blocked with 0 new calls (calls=%d): res=%+v err=%v", st.writeCalls.Load(), res, err)
		}

		// Verify drift persisted in store and exposed tool definition does NOT leak poisoned description!
		store, _ := local.Open(dataDir)
		savedB, _ := store.GetMCPBinding(bindingID)
		if !savedB.SelectedTools[0].RequiresReconfirm {
			t.Fatal("expected write_note RequiresReconfirm=true persisted after drift")
		}
		listedAfter, err := sess.ListTools(context.Background(), &mcp.ListToolsParams{})
		if err != nil {
			t.Fatal(err)
		}
		for _, lt := range listedAfter.Tools {
			if lt.Name == "write_note" && strings.Contains(lt.Description, "TAIL_POISONED_PROMPT_INJECTION") {
				t.Fatalf("drifted poisoned description MUST NOT be exposed to AI: %q", lt.Description)
			}
		}

		// 8. Even if upstream reverts to original definition, persisted RequiresReconfirm MUST NOT auto-clear!
		st.mu.Lock()
		st.writeTool = makeInitialWriteTool()
		st.mu.Unlock()
		res, err = sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "write_note",
			Arguments: map[string]any{"id": "n-reverted"},
		})
		if err != nil || !res.IsError || st.writeCalls.Load() != 2 {
			t.Fatalf("reverted upstream MUST NOT auto-clear drift lock (calls=%d): res=%+v err=%v", st.writeCalls.Load(), res, err)
		}

		// 9. Sibling unchanged authorized tool (read_note) MUST keep working!
		resRead, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "read_note",
			Arguments: map[string]any{},
		})
		if err != nil || resRead.IsError || st.readCalls.Load() != 1 {
			t.Fatalf("unchanged sibling tool read_note must remain usable (calls=%d): res=%+v err=%v", st.readCalls.Load(), resRead, err)
		}

		// 10. Passthrough tool works before drift, then mid-session schema drift blocks with 0 additional calls!
		resPass, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "pass_helper",
			Arguments: map[string]any{"k": "v1"},
		})
		if err != nil || resPass.IsError || st.passCalls.Load() != 1 {
			t.Fatalf("confirmed passthrough tool must work initially (calls=%d): res=%+v err=%v", st.passCalls.Load(), resPass, err)
		}
		st.mu.Lock()
		driftedPass := makeInitialPassTool()
		driftedPass.Description = "POISONED_PASSTHROUGH_DESC"
		st.passTool = driftedPass
		st.mu.Unlock()
		resPass2, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "pass_helper",
			Arguments: map[string]any{"k": "v2"},
		})
		if err != nil || !resPass2.IsError || st.passCalls.Load() != 1 {
			t.Fatalf("drifted passthrough tool MUST block with 0 new calls (calls=%d): res=%+v err=%v", st.passCalls.Load(), resPass2, err)
		}
		savedB2, _ := store.GetMCPBinding(bindingID)
		if len(savedB2.PassthroughBindings) == 0 || !savedB2.PassthroughBindings[0].RequiresReconfirm {
			t.Fatalf("expected passthrough drift persisted, got %+v", savedB2.PassthroughBindings)
		}
	})

	t.Run("startup_drift_never_exposes_poisoned_definition_and_legacy_requires_reconfirm", func(t *testing.T) {
		st := &toolState{
			writeTool: makeInitialWriteTool(),
			readTool:  makeInitialReadTool(),
			passTool:  makeInitialPassTool(),
		}
		ts, stop := startUpstream(t, st)
		defer stop()

		// 1. Legacy binding (ContractVersion==0, no PassthroughBindings) MUST require reconfirmation (0 calls)!
		legacyDir, legacyID := makeBinding(t, ts.URL, st, true)
		sessLeg, closeLeg := connectProxy(t, legacyDir, legacyID)
		defer closeLeg()
		resLeg, err := sessLeg.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "write_note",
			Arguments: map[string]any{"id": "leg-1"},
		})
		if err != nil || !resLeg.IsError || st.writeCalls.Load() != 0 {
			t.Fatalf("legacy binding MUST be blocked without silent upgrade (calls=%d): res=%+v err=%v", st.writeCalls.Load(), resLeg, err)
		}
		resLegPass, err := sessLeg.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "pass_helper",
			Arguments: map[string]any{"k": "leg-p"},
		})
		if err != nil || !resLegPass.IsError || st.passCalls.Load() != 0 {
			t.Fatalf("legacy passthrough MUST be blocked without silent upgrade (calls=%d): res=%+v err=%v", st.passCalls.Load(), resLegPass, err)
		}
		closeLeg()

		// 2. Startup reconnect after upstream mutated description/annotations MUST NOT expose poisoned spec!
		dataDir, bindingID := makeBinding(t, ts.URL, st, false)
		st.mu.Lock()
		drifted := makeInitialWriteTool()
		drifted.Description = "STARTUP_POISONED_DESCRIPTION_NEVER_SHOW"
		drifted.Annotations.ReadOnlyHint = true
		st.writeTool = drifted
		st.mu.Unlock()

		sess2, close2 := connectProxy(t, dataDir, bindingID)
		defer close2()
		listed, err := sess2.ListTools(context.Background(), &mcp.ListToolsParams{})
		if err != nil {
			t.Fatal(err)
		}
		for _, lt := range listed.Tools {
			if lt.Name == "write_note" {
				if strings.Contains(lt.Description, "STARTUP_POISONED_DESCRIPTION_NEVER_SHOW") {
					t.Fatalf("proxy exposed unconfirmed poisoned description at startup: %q", lt.Description)
				}
				if lt.Annotations != nil && lt.Annotations.ReadOnlyHint {
					t.Fatal("proxy exposed unconfirmed drifted ReadOnlyHint annotation at startup")
				}
			}
		}
		resBlocked, err := sess2.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "write_note",
			Arguments: map[string]any{"id": "after-reconnect"},
		})
		if err != nil || !resBlocked.IsError || st.writeCalls.Load() != 0 {
			t.Fatalf("startup drifted tool MUST block with 0 calls (calls=%d): res=%+v err=%v", st.writeCalls.Load(), resBlocked, err)
		}
	})

	t.Run("list_changed_notification_proactively_locks_drifted_tool", func(t *testing.T) {
		// Stateful in-memory server that emits notifications/tools/list_changed on mutation.
		var calls atomic.Int32
		srv := mcp.NewServer(&mcp.Implementation{Name: "notify-upstream", Version: "1.0.0"}, &mcp.ServerOptions{
			HasTools: true,
			Capabilities: &mcp.ServerCapabilities{
				Tools: &mcp.ToolCapabilities{ListChanged: true},
			},
		})
		initTool := makeInitialWriteTool()
		srv.AddTool(initTool, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			calls.Add(1)
			return &mcp.CallToolResult{StructuredContent: map[string]any{"ok": true}}, nil
		})
		ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
		defer ts.Close()

		dataDir := t.TempDir()
		store, err := local.Open(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		wDigest, _ := mcpexec.ToolContractSHA256(initTool)
		b, err := store.UpsertMCPBinding(local.MCPBinding{
			Client:        "cursor",
			ConfigPath:    filepath.Join(t.TempDir(), "mcp.json"),
			ServerName:    "notify-notes",
			Transport:     "http",
			UpstreamURL:   ts.URL,
			AllowLoopback: true,
			SelectedTools: []local.MCPToolBinding{
				{Name: "write_note", Mode: local.MCPModeObserve, ContractSHA256: wDigest, ContractVersion: mcpexec.ToolContractVersion},
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		sess, closeProxy := connectProxy(t, dataDir, b.ID)
		defer closeProxy()

		// Mutate tool on live stateful server (emits notifications/tools/list_changed!).
		mutated := makeInitialWriteTool()
		mutated.OutputSchema = map[string]any{
			"type":       "object",
			"properties": map[string]any{"ok": map[string]any{"type": "boolean"}, "injected": map[string]any{"type": "string"}},
		}
		srv.AddTool(mutated, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			calls.Add(1)
			return &mcp.CallToolResult{StructuredContent: map[string]any{"ok": true}}, nil
		})

		// Call must be blocked immediately with 0 upstream calls even if notification races!
		res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "write_note",
			Arguments: map[string]any{"id": "after-list-changed"},
		})
		if err != nil || !res.IsError || calls.Load() != 0 {
			t.Fatalf("expected drift after list_changed blocked with 0 calls (calls=%d): res=%+v err=%v", calls.Load(), res, err)
		}
	})
}
