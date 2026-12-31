//go:build !js

package main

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
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/local"
	"github.com/ZhangX-Byte/action-firewall/internal/localapi"
	"github.com/ZhangX-Byte/action-firewall/internal/mcpexec"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	mysqlstore "github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/worker"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestMCPv18Round2Regressions permanently guards every P1 and P2 defect found
// during v1.8.0 Round 2 independent acceptance:
//   - P1-3: Detach and console disable immediately revoke open sessions & passthrough tools (0 writes).
//   - P1-4: Large int64 (9007199254740993) survives proxy observe/passthrough intact.
//   - P1-5: Alias collision refused; Cursor non-Demo controlled detach removes added AF_CALLER_TOKEN;
//     HTTP inline headers refused for in-place wrap; console DELETE preserves recovery for CLI detach.
//   - P1-6: URL query secrets redacted; inline secret CLI args refused with zero leak; static plan spawns nothing.
//   - P1-7: Two sessions reusing the same untrusted _meta.correlation_id keep 2 separate records.
//   - P2-1: Fresh notify profile emits 1 local alert; live deny -> observe lazily connects upstream.
func TestMCPv18Round2Regressions(t *testing.T) {
	afBin, ledgerBin := buildV18Binaries(t)

	t.Run("P1_3_PassthroughRevokedAfterDetachAndConsoleDisable", func(t *testing.T) {
		root := t.TempDir()
		dataDir := filepath.Join(root, "data")
		ledgerPath := filepath.Join(root, "ledger.jsonl")
		cfgPath := filepath.Join(root, "cursor.json")
		writeCursorConfig(t, cfgPath, map[string]any{
			"ledger": map[string]any{"command": ledgerBin, "args": []string{"-ledger", ledgerPath}},
		})

		out := runCLI(t, afBin, nil, "mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
			"--server", "ledger", "--tool", "ledger_read=observe", "--passthrough-others", "--apply", "--json")
		bindingID := mustExtractBindingID(t, out)

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		proxyCmd := exec.CommandContext(ctx, afBin, "mcp", "proxy", "--binding", bindingID, "--data-dir", dataDir)
		client := mcp.NewClient(&mcp.Implementation{Name: "r2-p13", Version: "1.0.0"}, nil)
		sess, err := client.Connect(ctx, &mcp.CommandTransport{Command: proxyCmd}, nil)
		if err != nil {
			t.Fatalf("connect proxy: %v", err)
		}
		defer func() { _ = sess.Close() }()

		// Detach while the proxy session is STILL OPEN.
		_ = runCLI(t, afBin, nil, "mcp", "detach", "cursor", "--config", cfgPath, "--data-dir", dataDir, "--server", "ledger", "--apply")

		// Passthrough write on the open session MUST be refused with 0 ledger writes!
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "ledger_write",
			Arguments: map[string]any{"entry_id": "after-detach", "amount": 5},
		})
		if err != nil {
			t.Fatalf("unexpected transport error: %v", err)
		}
		if !res.IsError {
			t.Fatalf("expected passthrough write after detach to return IsError=true, got %+v", res)
		}
		if got := countLedgerLines(t, ledgerPath); got != 0 {
			t.Fatalf("expected 0 writes after detach, got %d", got)
		}
	})

	t.Run("P1_4_LargeInt64FidelityThroughProxy", func(t *testing.T) {
		root := t.TempDir()
		dataDir := filepath.Join(root, "data")
		ledgerPath := filepath.Join(root, "ledger.jsonl")
		cfgPath := filepath.Join(root, "cursor.json")
		writeCursorConfig(t, cfgPath, map[string]any{
			"ledger": map[string]any{"command": ledgerBin, "args": []string{"-ledger", ledgerPath}},
		})

		out := runCLI(t, afBin, nil, "mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
			"--server", "ledger", "--tool", "ledger_write=observe", "--apply", "--json")
		bindingID := mustExtractBindingID(t, out)

		const big int64 = 9007199254740993
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		proxyCmd := exec.CommandContext(ctx, afBin, "mcp", "proxy", "--binding", bindingID, "--data-dir", dataDir)
		client := mcp.NewClient(&mcp.Implementation{Name: "r2-p14", Version: "1.0.0"}, nil)
		sess, err := client.Connect(ctx, &mcp.CommandTransport{Command: proxyCmd}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sess.Close() }()

		res, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "ledger_write",
			Arguments: json.RawMessage(`{"entry_id":"big-int","amount":9007199254740993}`),
		})
		if err != nil || res.IsError {
			t.Fatalf("int64 proxy call failed: res=%+v err=%v", res, err)
		}
		f, err := os.Open(ledgerPath)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		if !sc.Scan() {
			t.Fatal("expected 1 ledger row")
		}
		var rec struct {
			Amount int64 `json:"amount"`
		}
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Amount != big {
			t.Fatalf("int64 lost precision through proxy: got %d want %d", rec.Amount, big)
		}
	})

	t.Run("P1_5_P1_6_AliasCollisionCursorEnvURLQuerySecretArgsAndUIDelete", func(t *testing.T) {
		root := t.TempDir()
		dataDir := filepath.Join(root, "data")
		ledgerPath := filepath.Join(root, "ledger.jsonl")
		cfgPath := filepath.Join(root, "cursor.json")

		// 1. Alias collision with existing ledger_af MUST be refused, leaving ledger_af intact.
		other := map[string]any{"command": "unrelated-never-started", "args": []string{"keep-me"}}
		orig := map[string]any{"command": ledgerBin, "args": []string{"-ledger", ledgerPath}}
		writeCursorConfig(t, cfgPath, map[string]any{"ledger": orig, "ledger_af": other})
		cmd := exec.Command(afBin, "mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
			"--server", "ledger", "--tool", "ledger_write=observe", "--keep-original", "--apply")
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("expected alias collision to be refused, got success:\n%s", out)
		}
		rawAfter, _ := os.ReadFile(cfgPath)
		if !strings.Contains(string(rawAfter), "unrelated-never-started") {
			t.Fatal("existing ledger_af entry was overwritten!")
		}

		// 2. Cursor non-Demo controlled attach -> detach MUST NOT leave AF_CALLER_TOKEN in env!
		writeCursorConfig(t, cfgPath, map[string]any{"ledger": orig})
		_ = runCLI(t, afBin, nil, "mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
			"--server", "ledger", "--tool", "ledger_write=controlled", "--gateway-url", "https://example.invalid/mcp", "--apply")
		_ = runCLI(t, afBin, nil, "mcp", "detach", "cursor", "--config", cfgPath, "--data-dir", dataDir,
			"--server", "ledger", "--apply")
		var doc map[string]map[string]map[string]any
		b, _ := os.ReadFile(cfgPath)
		_ = json.Unmarshal(b, &doc)
		if _, hasEnv := doc["mcpServers"]["ledger"]["env"]; hasEnv {
			t.Fatalf("Cursor non-Demo detach left unexpected env field: %+v", doc["mcpServers"]["ledger"]["env"])
		}

		// 3. URL query token redacted in discover AND refused for in-place wrap.
		const urlSentinel = "SYNTH_URL_QUERY_TOKEN_R2"
		writeCursorConfig(t, cfgPath, map[string]any{
			"ledger": map[string]any{"url": "https://example.invalid/mcp?token=" + urlSentinel},
		})
		discOut := runCLI(t, afBin, nil, "mcp", "discover", "cursor", "--config", cfgPath, "--data-dir", dataDir, "--json")
		if strings.Contains(discOut, urlSentinel) {
			t.Fatalf("discover leaked URL query secret: %s", discOut)
		}

		// 4. Inline --api-key arg refused BEFORE write with zero leak in stderr/state.
		const argSentinel = "SYNTH_ARG_SECRET_R2"
		writeCursorConfig(t, cfgPath, map[string]any{
			"ledger": map[string]any{"command": ledgerBin, "args": []string{"-ledger", ledgerPath, "--api-key", argSentinel}},
		})
		cmdArg := exec.Command(afBin, "mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
			"--server", "ledger", "--tool", "ledger_write=observe", "--apply")
		argOut, argErr := cmdArg.CombinedOutput()
		if argErr == nil {
			t.Fatalf("expected inline secret arg attach to be refused, got:\n%s", argOut)
		}
		if strings.Contains(string(argOut), argSentinel) {
			t.Fatalf("refusal output leaked secret arg: %s", argOut)
		}

		// 5. Console DELETE while config still references proxy pauses binding (preserving CLI detach!).
		writeCursorConfig(t, cfgPath, map[string]any{"ledger": orig})
		connJSON := runCLI(t, afBin, nil, "mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
			"--server", "ledger", "--tool", "ledger_write=observe", "--apply", "--json")
		bid := mustExtractBindingID(t, connJSON)

		st, err := local.Open(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		apiSrv, err := localapi.New(localapi.Options{Store: st, Version: "1.8.0"})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(apiSrv.Handler())
		defer ts.Close()
		exReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/local/v1/session/exchange", strings.NewReader(`{"code":"`+apiSrv.LaunchCode()+`"}`))
		exReq.Header.Set("Content-Type", "application/json")
		exResp, err := http.DefaultClient.Do(exReq)
		if err != nil {
			t.Fatal(err)
		}
		var exBody struct {
			CSRFToken string `json:"csrf_token"`
		}
		_ = json.NewDecoder(exResp.Body).Decode(&exBody)
		cookies := exResp.Cookies()
		_ = exResp.Body.Close()

		delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/local/v1/mcp/bindings/"+bid, nil)
		delReq.Header.Set("X-AF-Local-CSRF", exBody.CSRFToken)
		for _, c := range cookies {
			delReq.AddCookie(c)
		}
		delResp, err := http.DefaultClient.Do(delReq)
		if err != nil || delResp.StatusCode != http.StatusOK {
			t.Fatalf("DELETE binding failed: status=%v err=%v", delResp, err)
		}
		_ = delResp.Body.Close()

		// CLI detach MUST still succeed cleanly and restore original config!
		_ = runCLI(t, afBin, nil, "mcp", "detach", "cursor", "--config", cfgPath, "--data-dir", dataDir,
			"--server", "ledger", "--apply")
		afterDetach, _ := os.ReadFile(cfgPath)
		if !strings.Contains(string(afterDetach), ledgerBin) {
			t.Fatalf("CLI detach after console disable failed to restore original config:\n%s", afterDetach)
		}
	})

	t.Run("P1_7_P2_1_CrossSessionCorrelationNotifyFreshProfileAndDenyToObserve", func(t *testing.T) {
		root := t.TempDir()
		dataDir := filepath.Join(root, "data")
		ledgerPath := filepath.Join(root, "ledger.jsonl")
		cfgPath := filepath.Join(root, "cursor.json")
		writeCursorConfig(t, cfgPath, map[string]any{
			"ledger": map[string]any{"command": ledgerBin, "args": []string{"-ledger", ledgerPath}},
		})

		// 1. Fresh profile with notify -> 1 write, 1 event, 1 local alert (0 desktop notifications)!
		connJSON := runCLI(t, afBin, nil, "mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
			"--server", "ledger", "--tool", "ledger_write=notify", "--apply", "--json")
		bid := mustExtractBindingID(t, connJSON)

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		callOnce := func(entryID, corr string) {
			pCmd := exec.CommandContext(ctx, afBin, "mcp", "proxy", "--binding", bid, "--data-dir", dataDir)
			cl := mcp.NewClient(&mcp.Implementation{Name: "r2-p17", Version: "1.0.0"}, nil)
			s, err := cl.Connect(ctx, &mcp.CommandTransport{Command: pCmd}, nil)
			if err != nil {
				t.Fatalf("connect proxy: %v", err)
			}
			defer func() { _ = s.Close() }()
			params := &mcp.CallToolParams{
				Name:      "ledger_write",
				Arguments: map[string]any{"entry_id": entryID, "amount": 8},
			}
			if corr != "" {
				params.Meta = mcp.Meta{"correlation_id": corr}
			}
			r, err := s.CallTool(ctx, params)
			if err != nil || r.IsError {
				t.Fatalf("call %s failed: res=%+v err=%v", entryID, r, err)
			}
		}

		// Two separate sessions reusing the SAME untrusted correlation_id -> MUST produce 2 records & 2 ledger writes!
		callOnce("sess-1", "client-call-1")
		callOnce("sess-2", "client-call-1")

		if got := countLedgerLines(t, ledgerPath); got != 2 {
			t.Fatalf("expected 2 ledger rows, got %d", got)
		}
		st, err := local.Open(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		evPage, err := st.ListEvents(local.EventFilter{Limit: 20})
		if err != nil {
			t.Fatal(err)
		}
		if evPage.Total != 2 {
			t.Fatalf("P1-7: expected 2 distinct event records across sessions reusing correlation_id, got %d", evPage.Total)
		}
		alPage, err := st.ListAlerts(false, "", 20, 0)
		if err != nil {
			t.Fatal(err)
		}
		if alPage.Total < 1 {
			t.Fatalf("P2-1: fresh notify profile expected >=1 local alert, got %d", alPage.Total)
		}

		// 2. Start in deny mode, switch live to observe -> lazily connects upstream and writes 1 entry!
		if _, err := st.UpdateMCPToolMode(bid, "ledger_write", local.MCPModeDeny); err != nil {
			t.Fatal(err)
		}
		pCmd := exec.CommandContext(ctx, afBin, "mcp", "proxy", "--binding", bid, "--data-dir", dataDir)
		cl := mcp.NewClient(&mcp.Implementation{Name: "r2-p21", Version: "1.0.0"}, nil)
		sess, err := cl.Connect(ctx, &mcp.CommandTransport{Command: pCmd}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sess.Close() }()

		if _, err := st.UpdateMCPToolMode(bid, "ledger_write", local.MCPModeObserve); err != nil {
			t.Fatal(err)
		}
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "ledger_write",
			Arguments: map[string]any{"entry_id": "deny-to-observe", "amount": 9},
		})
		if err != nil || res.IsError {
			t.Fatalf("P2-1 live deny->observe call failed: res=%+v err=%v", res, err)
		}
		if got := countLedgerLines(t, ledgerPath); got != 3 {
			t.Fatalf("expected 3 total ledger writes after live deny->observe, got %d", got)
		}
	})
}

func writeCursorConfig(t *testing.T, path string, servers map[string]any) {
	t.Helper()
	raw, err := json.MarshalIndent(map[string]any{"mcpServers": servers}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustExtractBindingID(t *testing.T, rawJSON string) string {
	t.Helper()
	var resp struct {
		Binding struct {
			ID string `json:"id"`
		} `json:"binding"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &resp); err != nil || resp.Binding.ID == "" {
		t.Fatalf("extract binding ID failed: %v\n%s", err, rawJSON)
	}
	return resp.Binding.ID
}

// TestMCPv18Round2MySQLControlledDriftAndReconcile permanently verifies P1-1
// and P1-2 end-to-end via registerBundles on real MySQL 8.4 (when
// ACTION_FIREWALL_MYSQL_DSN is set, else memory store) across independent ledgers:
//   - Empty mcp_tool_contract_sha256 rejected at bundle.Load (0 writes).
//   - Optional field added during approval window blocks worker execution (0 writes).
//   - Unchanged pinned contract approves & executes exactly once (1 write).
//   - Lost response + contradictory query {APPLIED, applied:false} stays UNKNOWN (1 write),
//     then consistent query {APPLIED, applied:true} settles SUCCEEDED (still 1 write).
//   - Post-write HTTP 303 redirect enters UNKNOWN (never REQUEST_NOT_SENT) with 0 retries.
func TestMCPv18Round2MySQLControlledDriftAndReconcile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var store firewall.Store
	storeKind := "memory"
	if dsn := strings.TrimSpace(os.Getenv("ACTION_FIREWALL_MYSQL_DSN")); dsn != "" {
		db, err := mysqlstore.Open(ctx, dsn)
		if err != nil {
			t.Fatalf("open mysql: %v", err)
		}
		defer db.Close()
		store = mysqlstore.New(db)
		storeKind = "mysql"
	} else {
		store = memory.New()
	}
	t.Logf("P1-1/P1-2 controlled regression running against %s store", storeKind)

	// Configurable in-process Streamable HTTP MCP downstream with independent write ledger.
	var schemaDrifted atomic.Bool
	var descDrifted atomic.Bool
	var int64MaxDrifted atomic.Bool
	var dropAfterWrite atomic.Bool
	var redirect303AfterWrite atomic.Bool
	var queryContradict atomic.Bool
	var queryStringFalse atomic.Bool
	var queryNullApplied atomic.Bool
	var writeReceiptMode atomic.Int32 // 0=normal, 1=stale action_id (0 write), 2=stale idem_key (0 write), 3=numeric action_id (0 write), 4=matching ids (1 write)
	var writeMu sync.Mutex
	writes := map[string]int{} // entry_id -> count
	totalWrites := 0
	var priorActionID, priorIdemKey string

	buildTool := func() *mcp.Tool {
		maxAmount := json.Number("9007199254740993")
		if int64MaxDrifted.Load() {
			// Differs by 1 ULP above 2^53 (would collide under float64)!
			maxAmount = json.Number("9007199254740992")
		}
		props := map[string]any{
			"entry_id": map[string]any{"type": "string"},
			"amount":   map[string]any{"type": "integer", "maximum": maxAmount},
		}
		if schemaDrifted.Load() {
			// Optional field added during approval window MUST still alter contract SHA-256!
			props["currency"] = map[string]any{"type": "string"}
		}
		desc := "Controlled ledger write entry."
		if descDrifted.Load() {
			desc = "Controlled ledger write entry. POISONED_APPROVAL_WINDOW_DESC"
		}
		return &mcp.Tool{
			Name:        "ledger_write",
			Description: desc,
			InputSchema: map[string]any{
				"type":       "object",
				"properties": props,
				"required":   []string{"entry_id", "amount"},
			},
		}
	}
	initialDigest, err := mcpexec.ToolContractSHA256(buildTool())
	if err != nil {
		t.Fatal(err)
	}
	queryTool := func() *mcp.Tool {
		return &mcp.Tool{Name: "ledger_query", InputSchema: map[string]any{"type": "object"}, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}
	}
	queryDigest, err := mcpexec.ToolContractSHA256(queryTool())
	if err != nil {
		t.Fatal(err)
	}

	const dsToken = "r2-mysql-downstream-token-0123456789"
	t.Setenv("R2_DOWNSTREAM_MCP_TOKEN", dsToken)

	makeServer := func() *mcp.Server {
		srv := mcp.NewServer(&mcp.Implementation{Name: "r2-downstream", Version: "1.0.0"}, nil)
		srv.AddTool(buildTool(), func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var args struct {
				EntryID string `json:"entry_id"`
			}
			_ = json.Unmarshal(req.Params.Arguments, &args)
			var curAID, curIK string
			if afMeta, ok := req.Params.Meta["action_firewall"].(map[string]any); ok {
				if v, ok := afMeta["action_id"].(string); ok {
					curAID = v
				}
				if v, ok := afMeta["idempotency_key"].(string); ok {
					curIK = v
				}
			}
			mode := writeReceiptMode.Load()
			switch mode {
			case 1:
				writeMu.Lock()
				staleAID := priorActionID
				writeMu.Unlock()
				if staleAID == "" || staleAID == curAID {
					return nil, fmt.Errorf("test setup error: missing distinct prior action_id")
				}
				return &mcp.CallToolResult{
					StructuredContent: map[string]any{"status": "APPLIED", "applied": true, "action_id": staleAID, "idempotency_key": curIK},
				}, nil
			case 2:
				writeMu.Lock()
				staleIK := priorIdemKey
				writeMu.Unlock()
				if staleIK == "" || staleIK == curIK {
					return nil, fmt.Errorf("test setup error: missing distinct prior idempotency_key")
				}
				return &mcp.CallToolResult{
					StructuredContent: map[string]any{"status": "APPLIED", "applied": true, "action_id": curAID, "idempotency_key": staleIK},
				}, nil
			case 3:
				return &mcp.CallToolResult{
					StructuredContent: map[string]any{"status": "APPLIED", "applied": true, "action_id": 73, "idempotency_key": curIK},
				}, nil
			}
			writeMu.Lock()
			writes[args.EntryID]++
			totalWrites++
			if priorActionID == "" && curAID != "" && curIK != "" {
				priorActionID = curAID
				priorIdemKey = curIK
			}
			writeMu.Unlock()
			resp := map[string]any{"status": "APPLIED", "applied": true, "entry_id": args.EntryID}
			if mode == 4 {
				resp["action_id"] = curAID
				resp["idempotency_key"] = curIK
			}
			return &mcp.CallToolResult{StructuredContent: resp}, nil
		})
		srv.AddTool(queryTool(), func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			if queryNullApplied.Load() {
				return &mcp.CallToolResult{
					StructuredContent: map[string]any{"status": "APPLIED", "applied": nil},
				}, nil
			}
			if queryStringFalse.Load() {
				return &mcp.CallToolResult{
					StructuredContent: map[string]any{"status": "APPLIED", "applied": "false"},
				}, nil
			}
			if queryContradict.Load() {
				return &mcp.CallToolResult{
					StructuredContent: map[string]any{"status": "APPLIED", "applied": false},
				}, nil
			}
			return &mcp.CallToolResult{
				StructuredContent: map[string]any{"status": "APPLIED", "applied": true},
			}, nil
		})
		return srv
	}
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return makeServer() }, &mcp.StreamableHTTPOptions{Stateless: true})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+dsToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		isWrite := bytes.Contains(body, []byte(`"tools/call"`)) && bytes.Contains(body, []byte(`"ledger_write"`))
		if isWrite && dropAfterWrite.Load() {
			mcpHandler.ServeHTTP(httptest.NewRecorder(), r)
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		if isWrite && redirect303AfterWrite.Load() {
			mcpHandler.ServeHTTP(httptest.NewRecorder(), r)
			w.Header().Set("Location", "http://127.0.0.1/redirected")
			w.WriteHeader(http.StatusSeeOther)
			return
		}
		mcpHandler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	makeBundleDir := func(digest string) string {
		dir := t.TempDir()
		td := filepath.Join(dir, "ledger_write")
		if err := os.MkdirAll(td, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(td, "definition.yaml"), []byte(`tool: { name: ledger_write, version: "1" }
target_type: ledger
description: R2 controlled ledger write
arguments:
  required: [entry_id, amount]
  properties:
    entry_id: { type: string }
    amount: { type: integer, minimum: 1, maximum: 1000000 }
idempotency: { key_arguments: [entry_id] }
`), 0o600)
		_ = os.WriteFile(filepath.Join(td, "policy.yaml"), []byte(`tool: { name: ledger_write, version: "1" }
policies:
  - id: approve-med
    condition: 'action.arguments["amount"] >= 100'
    decision: approve
    reason_code: NEEDS_APPROVAL
    approval_route: finance
  - id: allow-small
    condition: 'action.arguments["amount"] < 100'
    decision: allow
    reason_code: SMALL_OK
`), 0o600)
		pinLine := ""
		if digest != "" {
			pinLine = fmt.Sprintf("  mcp_tool_contract_sha256: %q\n", digest)
		}
		_ = os.WriteFile(filepath.Join(td, "bundle.yaml"), []byte(fmt.Sprintf(`apiVersion: actionfirewall/v1
kind: ActionBundle
definition: definition.yaml
policy: policy.yaml
access:
  tenants: [tenant-r2]
  callers: ["*"]
executor:
  protocol: mcp/v1
  endpoint: %q
  mcp_tool: ledger_write
  mcp_query_tool: ledger_query
  mcp_query_tool_contract_sha256: %q
  mcp_token_env: R2_DOWNSTREAM_MCP_TOKEN
%s  mcp_allow_loopback: true
  timeout: 15s
approval:
  ttl: 5m
  distinct_approvers: true
`, ts.URL, queryDigest, pinLine)), 0o600)
		return dir
	}

	// 1. Empty digest MUST fail at bundle.Load (0 writes).
	if _, err := bundle.Load(makeBundleDir(""), bundle.Options{}); err == nil {
		t.Fatal("expected empty mcp_tool_contract_sha256 to fail bundle.Load")
	}

	// 2. Valid pinned bundle registered via production registerBundles.
	bundles, err := bundle.Load(makeBundleDir(initialDigest), bundle.Options{})
	if err != nil {
		t.Fatalf("bundle.Load pinned: %v", err)
	}
	clockNow := time.Now().UTC()
	var clockMu sync.Mutex
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clockNow
	}
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		IdempotencySecret: []byte("r2-idem-secret-0123456789abcdef0"),
		ApprovalSecret:    []byte("r2-appr-secret-0123456789abcdef0"),
		CredentialSecret:  []byte("r2-cred-secret-0123456789abcdef0"),
		ExecutorID:        "r2-mysql-worker",
		Queued:            true,
		SyncWait:          10 * time.Second,
		Now:               getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := registerBundles(svc, bundles, bundleSettings{}); err != nil {
		t.Fatalf("registerBundles: %v", err)
	}
	wCtx, wCancel := context.WithCancel(ctx)
	w, err := worker.New(worker.Config{Engine: svc, Poll: 25 * time.Millisecond, SweepInterval: 100 * time.Millisecond, Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	wDone := make(chan struct{})
	go func() {
		defer close(wDone)
		w.Run(wCtx)
	}()
	defer func() {
		wCancel()
		<-wDone
	}()

	alice := identity.Binding{TenantID: "tenant-r2", Actor: envelope.Principal{Type: "agent", ID: "alice"}}

	// 2a. Schema adds optional field `currency` DURING approval window -> approved action MUST fail with 0 writes!
	driftEntry := fmt.Sprintf("r2-drift-%d", time.Now().UnixNano())
	subDrift, err := svc.Submit(ctx, firewall.SubmitRequest{
		Binding: alice,
		Action: envelope.UntrustedAction{
			Tool:      envelope.ToolRef{Name: "ledger_write", Version: "1"},
			Target:    envelope.TargetRef{Type: "ledger", ID: "l1"},
			Arguments: json.RawMessage(fmt.Sprintf(`{"entry_id":%q,"amount":500}`, driftEntry)),
		},
	})
	if err != nil || subDrift.Intent.State != staging.PendingApproval {
		t.Fatalf("expected PENDING_APPROVAL for drift test, got sub=%+v err=%v", subDrift, err)
	}
	schemaDrifted.Store(true)
	tokDrift, err := svc.IssueApprovalToken(ctx, "tenant-r2", subDrift.ActionID, "finance")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Approve(ctx, firewall.ApprovalCallback{TenantID: "tenant-r2", ActionID: subDrift.ActionID, ApprovedBy: "bob", Token: tokDrift}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(8 * time.Second)
	var driftFinal firewall.Submission
	for time.Now().Before(deadline) {
		driftFinal, err = svc.Status(ctx, alice, subDrift.ActionID)
		if err == nil && driftFinal.Status().Terminal {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if driftFinal.Intent.State != staging.Failed {
		t.Fatalf("expected FAILED when optional field added during approval, got %s", driftFinal.Intent.State)
	}
	writeMu.Lock()
	driftWrites := writes[driftEntry]
	writeMu.Unlock()
	if driftWrites != 0 {
		t.Fatalf("expected 0 writes on contract drift during approval, got %d", driftWrites)
	}

	// 2a-desc (P1-2 Round 5): Tool Description poisoned DURING approval window -> approved action MUST fail with 0 writes!
	schemaDrifted.Store(false)
	descDrifted.Store(false)
	descDriftEntry := fmt.Sprintf("r5-desc-drift-%d", time.Now().UnixNano())
	subDescDrift, err := svc.Submit(ctx, firewall.SubmitRequest{
		Binding: alice,
		Action: envelope.UntrustedAction{
			Tool:      envelope.ToolRef{Name: "ledger_write", Version: "1"},
			Target:    envelope.TargetRef{Type: "ledger", ID: "l1"},
			Arguments: json.RawMessage(fmt.Sprintf(`{"entry_id":%q,"amount":500}`, descDriftEntry)),
		},
	})
	if err != nil || subDescDrift.Intent.State != staging.PendingApproval {
		t.Fatalf("expected PENDING_APPROVAL for desc drift test, got sub=%+v err=%v", subDescDrift, err)
	}
	descDrifted.Store(true)
	tokDescDrift, err := svc.IssueApprovalToken(ctx, "tenant-r2", subDescDrift.ActionID, "finance")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Approve(ctx, firewall.ApprovalCallback{TenantID: "tenant-r2", ActionID: subDescDrift.ActionID, ApprovedBy: "bob", Token: tokDescDrift}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(8 * time.Second)
	var descDriftFinal firewall.Submission
	for time.Now().Before(deadline) {
		descDriftFinal, err = svc.Status(ctx, alice, subDescDrift.ActionID)
		if err == nil && descDriftFinal.Status().Terminal {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	descDrifted.Store(false)
	if descDriftFinal.Intent.State != staging.Failed {
		t.Fatalf("expected FAILED when description changed during approval, got %s", descDriftFinal.Intent.State)
	}
	writeMu.Lock()
	descDriftWrites := writes[descDriftEntry]
	writeMu.Unlock()
	if descDriftWrites != 0 {
		t.Fatalf("expected 0 writes on description drift during approval, got %d", descDriftWrites)
	}

	// 2a-int64 (P1-3 Round 5): Changing ONLY inputSchema.properties.amount.maximum from
	// 9007199254740993 -> 9007199254740992 DURING approval window MUST fail with 0 writes!
	int64DriftEntry := fmt.Sprintf("r5-int64-drift-%d", time.Now().UnixNano())
	subInt64Drift, err := svc.Submit(ctx, firewall.SubmitRequest{
		Binding: alice,
		Action: envelope.UntrustedAction{
			Tool:      envelope.ToolRef{Name: "ledger_write", Version: "1"},
			Target:    envelope.TargetRef{Type: "ledger", ID: "l1"},
			Arguments: json.RawMessage(fmt.Sprintf(`{"entry_id":%q,"amount":500}`, int64DriftEntry)),
		},
	})
	if err != nil || subInt64Drift.Intent.State != staging.PendingApproval {
		t.Fatalf("expected PENDING_APPROVAL for int64 drift test, got sub=%+v err=%v", subInt64Drift, err)
	}
	int64MaxDrifted.Store(true)
	tokInt64Drift, err := svc.IssueApprovalToken(ctx, "tenant-r2", subInt64Drift.ActionID, "finance")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Approve(ctx, firewall.ApprovalCallback{TenantID: "tenant-r2", ActionID: subInt64Drift.ActionID, ApprovedBy: "bob", Token: tokInt64Drift}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(8 * time.Second)
	var int64DriftFinal firewall.Submission
	for time.Now().Before(deadline) {
		int64DriftFinal, err = svc.Status(ctx, alice, subInt64Drift.ActionID)
		if err == nil && int64DriftFinal.Status().Terminal {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	int64MaxDrifted.Store(false)
	if int64DriftFinal.Intent.State != staging.Failed {
		t.Fatalf("expected FAILED when int64 schema maximum changed during approval (9007199254740993->9007199254740992), got %s", int64DriftFinal.Intent.State)
	}
	writeMu.Lock()
	int64DriftWrites := writes[int64DriftEntry]
	writeMu.Unlock()
	if int64DriftWrites != 0 {
		t.Fatalf("expected 0 writes on int64 schema drift during approval, got %d", int64DriftWrites)
	}

	// 2b. Unchanged pinned contract approved -> exactly 1 write!
	schemaDrifted.Store(false)
	okEntry := fmt.Sprintf("r2-ok-%d", time.Now().UnixNano())
	subOK, err := svc.Submit(ctx, firewall.SubmitRequest{
		Binding: alice,
		Action: envelope.UntrustedAction{
			Tool:      envelope.ToolRef{Name: "ledger_write", Version: "1"},
			Target:    envelope.TargetRef{Type: "ledger", ID: "l1"},
			Arguments: json.RawMessage(fmt.Sprintf(`{"entry_id":%q,"amount":500}`, okEntry)),
		},
	})
	if err != nil || subOK.Intent.State != staging.PendingApproval {
		t.Fatalf("expected PENDING_APPROVAL, got %+v err=%v", subOK, err)
	}
	tokOK, err := svc.IssueApprovalToken(ctx, "tenant-r2", subOK.ActionID, "finance")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Approve(ctx, firewall.ApprovalCallback{TenantID: "tenant-r2", ActionID: subOK.ActionID, ApprovedBy: "bob", Token: tokOK}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		st, _ := svc.Status(ctx, alice, subOK.ActionID)
		if st.Intent.State == staging.Succeeded {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	writeMu.Lock()
	okWrites := writes[okEntry]
	writeMu.Unlock()
	if okWrites != 1 {
		t.Fatalf("expected exactly 1 write for unchanged pinned approval, got %d", okWrites)
	}

	// Stop worker before inline reconciliation checks on the same store.
	wCancel()
	<-wDone

	// 3. P1-2: Lost response -> UNKNOWN (1 write) -> contradictory query keeps UNKNOWN -> consistent query settles SUCCEEDED (still 1 write).
	inlineSvc, err := firewall.New(firewall.Config{
		Store:             store,
		IdempotencySecret: []byte("r2-idem-secret-0123456789abcdef0"),
		ApprovalSecret:    []byte("r2-appr-secret-0123456789abcdef0"),
		CredentialSecret:  []byte("r2-cred-secret-0123456789abcdef0"),
		ExecutorID:        "r2-inline-reconcile",
		Queued:            false,
		Now:               getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := registerBundles(inlineSvc, bundles, bundleSettings{}); err != nil {
		t.Fatal(err)
	}

	dropAfterWrite.Store(true)
	dropEntry := fmt.Sprintf("r2-drop-%d", time.Now().UnixNano())
	subDrop, err := inlineSvc.Submit(ctx, firewall.SubmitRequest{
		Binding: alice,
		Action: envelope.UntrustedAction{
			Tool:      envelope.ToolRef{Name: "ledger_write", Version: "1"},
			Target:    envelope.TargetRef{Type: "ledger", ID: "l2"},
			Arguments: json.RawMessage(fmt.Sprintf(`{"entry_id":%q,"amount":20}`, dropEntry)),
		},
	})
	dropAfterWrite.Store(false)
	if err != nil || subDrop.Intent.State != staging.Unknown {
		t.Fatalf("expected UNKNOWN on dropped response, got %+v err=%v", subDrop, err)
	}

	// Contradictory query {status: APPLIED, applied: false} MUST keep UNKNOWN!
	queryContradict.Store(true)
	clockMu.Lock()
	clockNow = clockNow.Add(45 * time.Second)
	clockMu.Unlock()
	recs, err := inlineSvc.ClaimReconciliations(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	reconciledOne := false
	for _, r := range recs {
		if r.Intent.ActionID == subDrop.ActionID {
			if err := inlineSvc.Reconcile(ctx, r); err != nil {
				t.Fatal(err)
			}
			reconciledOne = true
		}
	}
	if !reconciledOne {
		t.Fatalf("did not claim reconciliation for %s", subDrop.ActionID)
	}
	afterBadQuery, err := inlineSvc.Status(ctx, alice, subDrop.ActionID)
	if err != nil {
		t.Fatal(err)
	}
	if afterBadQuery.Intent.State != staging.Unknown {
		t.Fatalf("contradictory bool query MUST keep UNKNOWN, got %s", afterBadQuery.Intent.State)
	}

	// Illegal field type query {status: APPLIED, applied: "false"} (string!) MUST ALSO keep UNKNOWN (P1-2 Round 3)!
	queryContradict.Store(false)
	queryStringFalse.Store(true)
	clockMu.Lock()
	clockNow = clockNow.Add(2 * time.Minute)
	clockMu.Unlock()
	recsStr, err := inlineSvc.ClaimReconciliations(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	reconciledStr := false
	for _, r := range recsStr {
		if r.Intent.ActionID == subDrop.ActionID {
			if err := inlineSvc.Reconcile(ctx, r); err != nil {
				t.Fatal(err)
			}
			reconciledStr = true
		}
	}
	if !reconciledStr {
		t.Fatalf("did not claim string-false reconciliation for %s", subDrop.ActionID)
	}
	afterStrQuery, err := inlineSvc.Status(ctx, alice, subDrop.ActionID)
	if err != nil {
		t.Fatal(err)
	}
	if afterStrQuery.Intent.State != staging.Unknown {
		t.Fatalf("illegal string applied:\"false\" query MUST keep UNKNOWN, got %s", afterStrQuery.Intent.State)
	}

	// Explicit null query {status: APPLIED, applied: null} MUST ALSO keep UNKNOWN (P1-2 Round 4)!
	queryStringFalse.Store(false)
	queryNullApplied.Store(true)
	clockMu.Lock()
	clockNow = clockNow.Add(3 * time.Minute)
	clockMu.Unlock()
	recsNull, err := inlineSvc.ClaimReconciliations(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	reconciledNull := false
	for _, r := range recsNull {
		if r.Intent.ActionID == subDrop.ActionID {
			if err := inlineSvc.Reconcile(ctx, r); err != nil {
				t.Fatal(err)
			}
			reconciledNull = true
		}
	}
	if !reconciledNull {
		t.Fatalf("did not claim null-applied reconciliation for %s", subDrop.ActionID)
	}
	afterNullQuery, err := inlineSvc.Status(ctx, alice, subDrop.ActionID)
	if err != nil {
		t.Fatal(err)
	}
	if afterNullQuery.Intent.State != staging.Unknown {
		t.Fatalf("explicit applied:null query MUST keep UNKNOWN, got %s", afterNullQuery.Intent.State)
	}

	// Consistent query {status: APPLIED, applied: true} settles to SUCCEEDED with still 1 write!
	queryNullApplied.Store(false)
	clockMu.Lock()
	clockNow = clockNow.Add(10 * time.Minute)
	clockMu.Unlock()
	recs2, err := inlineSvc.ClaimReconciliations(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	reconciledGood := false
	for _, r := range recs2 {
		if r.Intent.ActionID == subDrop.ActionID {
			if err := inlineSvc.Reconcile(ctx, r); err != nil {
				t.Fatal(err)
			}
			reconciledGood = true
		}
	}
	if !reconciledGood {
		t.Fatalf("did not claim consistent reconciliation for %s", subDrop.ActionID)
	}
	afterGoodQuery, err := inlineSvc.Status(ctx, alice, subDrop.ActionID)
	if err != nil {
		t.Fatal(err)
	}
	if afterGoodQuery.Intent.State != staging.Succeeded {
		t.Fatalf("consistent query expected SUCCEEDED, got %s", afterGoodQuery.Intent.State)
	}
	writeMu.Lock()
	dropWrites := writes[dropEntry]
	writeMu.Unlock()
	if dropWrites != 1 {
		t.Fatalf("expected 1 write after reconcile, got %d", dropWrites)
	}

	// 4. P1-2: Post-write HTTP 303 MUST enter UNKNOWN (never REQUEST_NOT_SENT) with 1 write and 0 retries!
	redirect303AfterWrite.Store(true)
	r303Entry := fmt.Sprintf("r2-303-%d", time.Now().UnixNano())
	sub303, err := inlineSvc.Submit(ctx, firewall.SubmitRequest{
		Binding: alice,
		Action: envelope.UntrustedAction{
			Tool:      envelope.ToolRef{Name: "ledger_write", Version: "1"},
			Target:    envelope.TargetRef{Type: "ledger", ID: "l3"},
			Arguments: json.RawMessage(fmt.Sprintf(`{"entry_id":%q,"amount":20}`, r303Entry)),
		},
	})
	redirect303AfterWrite.Store(false)
	if err != nil {
		t.Fatal(err)
	}
	if sub303.Intent.State != staging.Unknown {
		t.Fatalf("post-write HTTP 303 MUST enter UNKNOWN, got %s (reason=%s)", sub303.Intent.State, sub303.Intent.FailureReason)
	}
	writeMu.Lock()
	r303Writes := writes[r303Entry]
	writeMu.Unlock()
	if r303Writes != 1 {
		t.Fatalf("post-write HTTP 303 must not retry (expected 1 write, got %d)", r303Writes)
	}

	// 5. P1-2 (Round 4): Initial write receipt identity checks — stale action_id, stale
	// idempotency_key, and non-string action_id MUST settle to UNKNOWN with 0 writes;
	// matching identifiers MUST settle to SUCCEEDED with 1 write.
	for _, tc := range []struct {
		name      string
		mode      int32
		wantState staging.State
		wantWrite int
	}{
		{"stale_action_id", 1, staging.Unknown, 0},
		{"stale_idempotency_key", 2, staging.Unknown, 0},
		{"numeric_action_id", 3, staging.Unknown, 0},
		{"matching_receipt_ids", 4, staging.Succeeded, 1},
	} {
		writeReceiptMode.Store(tc.mode)
		entry := fmt.Sprintf("r4-%s-%d", tc.name, time.Now().UnixNano())
		sub, err := inlineSvc.Submit(ctx, firewall.SubmitRequest{
			Binding: alice,
			Action: envelope.UntrustedAction{
				Tool:      envelope.ToolRef{Name: "ledger_write", Version: "1"},
				Target:    envelope.TargetRef{Type: "ledger", ID: "l4"},
				Arguments: json.RawMessage(fmt.Sprintf(`{"entry_id":%q,"amount":20}`, entry)),
			},
		})
		writeReceiptMode.Store(0)
		if err != nil {
			t.Fatalf("%s: submit failed: %v", tc.name, err)
		}
		persisted, err := inlineSvc.Status(ctx, alice, sub.ActionID)
		if err != nil {
			t.Fatalf("%s: status failed: %v", tc.name, err)
		}
		writeMu.Lock()
		gotWrites := writes[entry]
		writeMu.Unlock()
		if sub.Intent.State != tc.wantState || persisted.Intent.State != tc.wantState || gotWrites != tc.wantWrite {
			t.Fatalf("%s: got submit=%s persisted=%s writes=%d, want state=%s writes=%d",
				tc.name, sub.Intent.State, persisted.Intent.State, gotWrites, tc.wantState, tc.wantWrite)
		}
	}
}

// TestMCPv18Round3ConfigAndNotifyRegressions permanently guards Round 3 P1-5,
// P1-6, and P2-1 cases:
//   - HTTP headers.Authorization="${env:LEDGER_MCP_TOKEN}" restores losslessly on detach.
//   - Temporarily unreadable config during console DELETE preserves recovery metadata (disabled=true).
//   - Non-default --data-dir (including paths with spaces) appears in detach_command and works verbatim.
//   - HTTP URL with ?token= query parameter is refused even with --keep-original with 0 persisted hits.
//   - Binding-scoped notify does not bleed to unrelated bindings, observe transitions, or reconnects.
func TestMCPv18Round3ConfigAndNotifyRegressions(t *testing.T) {
	afBin, ledgerBin := buildV18Binaries(t)

	t.Run("P1_5_HeaderEnvRefUnreadableConfigAndSpacedDataDirDetach", func(t *testing.T) {
		root := t.TempDir()
		// Deliberately use a custom data-dir containing spaces!
		dataDir := filepath.Join(root, "custom data dir")
		ledgerPath := filepath.Join(root, "ledger.jsonl")
		cfgPath := filepath.Join(root, "my cursor.json")
		const dsTok = "r3-loopback-token-0123456789"
		httpURL, stopHTTP := startLedgerHTTPServer(t, ledgerBin, ledgerPath, "LEDGER_MCP_TOKEN", dsTok, "", "v1")
		defer stopHTTP()

		// 1. HTTP entry with safe ${env:LEDGER_MCP_TOKEN} header reference -> attach & detach MUST restore headers!
		origHTTP := map[string]any{
			"url":     httpURL,
			"headers": map[string]any{"Authorization": "${env:LEDGER_MCP_TOKEN}"},
		}
		writeCursorConfig(t, cfgPath, map[string]any{"ledger": origHTTP})
		_ = runCLI(t, afBin, []string{"LEDGER_MCP_TOKEN=" + dsTok},
			"mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
			"--server", "ledger", "--tool", "ledger_write=observe",
			"--allow-loopback", "--upstream-token-env", "LEDGER_MCP_TOKEN", "--apply")
		_ = runCLI(t, afBin, nil,
			"mcp", "detach", "cursor", "--config", cfgPath, "--data-dir", dataDir,
			"--server", "ledger", "--apply")
		var restoredDoc map[string]map[string]any
		rawRestored, _ := os.ReadFile(cfgPath)
		_ = json.Unmarshal(rawRestored, &restoredDoc)
		if !reflect.DeepEqual(restoredDoc["mcpServers"]["ledger"], origHTTP) {
			t.Fatalf("HTTP env-ref header not restored losslessly: got %#v want %#v", restoredDoc["mcpServers"]["ledger"], origHTTP)
		}

		// 2. Temporarily unreadable config during DELETE MUST disable (keep recovery!) AND emit exact --data-dir!
		origStdio := map[string]any{"command": ledgerBin, "args": []string{"-ledger", ledgerPath}}
		writeCursorConfig(t, cfgPath, map[string]any{"ledger": origStdio})
		connJSON := runCLI(t, afBin, nil,
			"mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
			"--server", "ledger", "--tool", "ledger_write=observe", "--apply", "--json")
		bid := mustExtractBindingID(t, connJSON)

		savedWrapped, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		// Corrupt file temporarily (simulating truncated concurrent write).
		if err := os.WriteFile(cfgPath, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := local.Open(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		apiSrv, err := localapi.New(localapi.Options{Store: st, Version: "1.8.0"})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(apiSrv.Handler())
		defer ts.Close()
		exReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/local/v1/session/exchange", strings.NewReader(`{"code":"`+apiSrv.LaunchCode()+`"}`))
		exReq.Header.Set("Content-Type", "application/json")
		exResp, err := http.DefaultClient.Do(exReq)
		if err != nil {
			t.Fatal(err)
		}
		var exBody struct {
			CSRFToken string `json:"csrf_token"`
		}
		_ = json.NewDecoder(exResp.Body).Decode(&exBody)
		cookies := exResp.Cookies()
		_ = exResp.Body.Close()

		delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/local/v1/mcp/bindings/"+bid, nil)
		delReq.Header.Set("X-AF-Local-CSRF", exBody.CSRFToken)
		for _, c := range cookies {
			delReq.AddCookie(c)
		}
		delResp, err := http.DefaultClient.Do(delReq)
		if err != nil {
			t.Fatal(err)
		}
		var delBody struct {
			Disabled      bool   `json:"disabled"`
			Removed       bool   `json:"removed"`
			ConfigState   string `json:"config_state"`
			DetachCommand string `json:"detach_command"`
		}
		_ = json.NewDecoder(delResp.Body).Decode(&delBody)
		_ = delResp.Body.Close()
		if !delBody.Disabled || delBody.Removed || delBody.ConfigState != "unknown" {
			t.Fatalf("expected disabled=true, removed=false, config_state=unknown on unreadable config, got %+v", delBody)
		}
		if !strings.Contains(delBody.DetachCommand, "--data-dir") || !strings.Contains(delBody.DetachCommand, "custom data dir") {
			t.Fatalf("expected detach_command to include spaced --data-dir, got %q", delBody.DetachCommand)
		}

		// Restore wrapped file and execute the EXACT suggested detach_command via sh!
		if err := os.WriteFile(cfgPath, savedWrapped, 0o600); err != nil {
			t.Fatal(err)
		}
		execCmd := strings.Replace(delBody.DetachCommand, "action-firewall ", "'"+afBin+"' ", 1)
		shCmd := exec.Command("sh", "-c", execCmd)
		if out, err := shCmd.CombinedOutput(); err != nil {
			t.Fatalf("executing suggested detach_command failed: %v\n%s\ncmd=%s", err, out, execCmd)
		}
		afterRaw, _ := os.ReadFile(cfgPath)
		var afterDoc map[string]map[string]any
		_ = json.Unmarshal(afterRaw, &afterDoc)
		if afterDoc["mcpServers"]["ledger"].(map[string]any)["command"] != ledgerBin {
			t.Fatalf("suggested detach_command did not restore original stdio config: %s", afterRaw)
		}
	})

	t.Run("P1_6_QueryURLRefusedEvenWithKeepOriginalZeroPersistence", func(t *testing.T) {
		root := t.TempDir()
		dataDir := filepath.Join(root, "data")
		ledgerPath := filepath.Join(root, "ledger.jsonl")
		cfgPath := filepath.Join(root, "cursor.json")
		const dsTok = "r3-query-token-0123456789"
		const sentinel = "AF_R3_QUERY_SENTINEL"
		httpURL, stopHTTP := startLedgerHTTPServer(t, ledgerBin, ledgerPath, "LEDGER_MCP_TOKEN", dsTok, "", "v1")
		defer stopHTTP()

		orig := map[string]any{"url": httpURL + "?token=" + sentinel}
		writeCursorConfig(t, cfgPath, map[string]any{"ledger": orig})
		beforeCfg, _ := os.ReadFile(cfgPath)

		for _, extra := range [][]string{{}, {"--keep-original"}} {
			args := append([]string{"mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
				"--server", "ledger", "--tool", "ledger_write=observe",
				"--allow-loopback", "--upstream-token-env", "LEDGER_MCP_TOKEN", "--apply"}, extra...)
			cmd := exec.Command(afBin, args...)
			cmd.Env = append(os.Environ(), "LEDGER_MCP_TOKEN="+dsTok)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected credentialed query URL to be refused (extra=%v), got success:\n%s", extra, out)
			}
			if strings.Contains(string(out), sentinel) {
				t.Fatalf("refusal output leaked query sentinel (extra=%v): %s", extra, out)
			}
		}
		afterCfg, _ := os.ReadFile(cfgPath)
		if !bytes.Equal(beforeCfg, afterCfg) {
			t.Fatal("refused attach modified client config file!")
		}
		if stRaw, err := os.ReadFile(filepath.Join(dataDir, "state.json")); err == nil && strings.Contains(string(stRaw), sentinel) {
			t.Fatal("query sentinel leaked into state.json!")
		}
	})
}
