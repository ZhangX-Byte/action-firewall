package main

import (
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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearerRT struct {
	base  http.RoundTripper
	token string
}

func (b bearerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(clone)
}

func waitForPersistedAlert(t *testing.T, baseURL, approverToken, actionID, wantWatchID string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for {
		req, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/alerts?action_id="+actionID, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+approverToken)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode == http.StatusOK {
			var doc struct {
				Items []map[string]any `json:"items"`
			}
			if err := json.Unmarshal(raw, &doc); err == nil {
				for _, item := range doc.Items {
					if item["action_id"] == actionID && (wantWatchID == "" || item["watch_id"] == wantWatchID) {
						return item
					}
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for persisted alert action_id=%s watch_id=%s (last %d: %s)", actionID, wantWatchID, res.StatusCode, raw)
		}
		time.Sleep(40 * time.Millisecond)
	}
}

// TestA14AllEntryPointsTriggerPersistedWatchAlerts verifies A14 across all
// server & CLI entry points:
//  1. REST v1 (/v1/actions/submit)
//  2. REST v2 (/v2/actions)
//  3. MCP Streamable HTTP (initialize -> tools/list -> tools/call -> persisted alert)
//  4. MCP stdio (action-firewall mcp stdio -> initialize -> tools/list -> tools/call -> persisted alert)
//  5. Single-tool serve -watches (MySQL 8.4)
//  6. Action Bundle auto-discovered watches.yaml (examples/actions/run_sql, MySQL 8.4)
func TestA14AllEntryPointsTriggerPersistedWatchAlerts(t *testing.T) {
	bin := filepath.Join(t.TempDir(), exeName("action-firewall"))
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build action-firewall: %v\n%s", err, out)
	}

	t.Run("demo_rest_v1_v2_mcp_http_and_mcp_stdio", func(t *testing.T) {
		rt, err := buildDemoRuntime("")
		if err != nil {
			t.Fatal(err)
		}
		defer rt.close()
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		if err := rt.console.start(ctx); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(rt.handler)
		defer srv.Close()

		// Acquire Bob's demo session token for querying /api/v1/alerts in the company.
		sessReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/demo/session", strings.NewReader(`{"tenant_id":"tenant_company","role":"user_bob"}`))
		sessReq.Header.Set("Content-Type", "application/json")
		sessRes, err := http.DefaultClient.Do(sessReq)
		if err != nil || sessRes.StatusCode != http.StatusOK {
			t.Fatalf("demo session: status=%v err=%v", sessRes, err)
		}
		var sessDoc struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(sessRes.Body).Decode(&sessDoc)
		_ = sessRes.Body.Close()
		if sessDoc.Token == "" {
			t.Fatal("empty demo session token")
		}

		// 1. REST v1 (/v1/actions/submit)
		v1Req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/actions/submit", strings.NewReader(`{
			"tool":{"name":"execute_sql","version":"1"},
			"target":{"type":"database","id":"staging_orders_db"},
			"arguments":{"sql":"UPDATE orders SET status = 'archived' WHERE id = 101"},
			"intent_summary":"A14 REST v1 batch archive test"
		}`))
		v1Req.Header.Set("Authorization", "Bearer "+companyToken(demoTokEngCallerAlice))
		v1Req.Header.Set("Content-Type", "application/json")
		v1Res, err := http.DefaultClient.Do(v1Req)
		if err != nil || v1Res.StatusCode != http.StatusOK {
			t.Fatalf("REST v1 submit: res=%v err=%v", v1Res, err)
		}
		var v1Doc map[string]any
		_ = json.NewDecoder(v1Res.Body).Decode(&v1Doc)
		_ = v1Res.Body.Close()
		v1ID, _ := v1Doc["action_id"].(string)
		if v1ID == "" {
			t.Fatalf("REST v1 missing action_id: %v", v1Doc)
		}
		waitForPersistedAlert(t, srv.URL, sessDoc.Token, v1ID, "")

		// 2. REST v2 (/v2/actions)
		v2Req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v2/actions", strings.NewReader(`{
			"tool":{"name":"execute_sql","version":"1"},
			"target":{"type":"database","id":"staging_orders_db"},
			"arguments":{"sql":"UPDATE orders SET status = 'archived' WHERE id = 102"},
			"intent_summary":"A14 REST v2 batch archive test"
		}`))
		v2Req.Header.Set("Authorization", "Bearer "+companyToken(demoTokEngCallerAlice))
		v2Req.Header.Set("Content-Type", "application/json")
		v2Res, err := http.DefaultClient.Do(v2Req)
		if err != nil || v2Res.StatusCode >= 300 {
			t.Fatalf("REST v2 submit: res=%v err=%v", v2Res, err)
		}
		var v2Doc map[string]any
		_ = json.NewDecoder(v2Res.Body).Decode(&v2Doc)
		_ = v2Res.Body.Close()
		v2ID, _ := v2Doc["action_id"].(string)
		if v2ID == "" {
			t.Fatalf("REST v2 missing action_id: %v", v2Doc)
		}
		waitForPersistedAlert(t, srv.URL, sessDoc.Token, v2ID, "")

		// 3. MCP Streamable HTTP (initialize -> tools/list -> tools/call -> persisted alert)
		httpClient := &http.Client{Transport: bearerRT{base: http.DefaultTransport, token: companyToken(demoTokEngCallerAlice)}}
		mcpHTTPSess, err := mcp.NewClient(&mcp.Implementation{Name: "a14-http", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint:             srv.URL + "/mcp",
			HTTPClient:           httpClient,
			DisableStandaloneSSE: true,
		}, nil)
		if err != nil {
			t.Fatalf("MCP HTTP connect: %v", err)
		}
		defer mcpHTTPSess.Close()
		httpTools, err := mcpHTTPSess.ListTools(ctx, nil)
		if err != nil || !slices.ContainsFunc(httpTools.Tools, func(tool *mcp.Tool) bool { return tool.Name == "execute_sql" }) {
			t.Fatalf("MCP HTTP tools/list: %v %v", httpTools, err)
		}
		httpCallRes, err := mcpHTTPSess.CallTool(ctx, &mcp.CallToolParams{
			Name: "execute_sql",
			Arguments: map[string]any{
				"target_id":      "prod_orders_db",
				"arguments":      map[string]any{"sql": "UPDATE orders SET status = 'mcp_http_a14' WHERE id = 103"},
				"intent_summary": "A14 MCP Streamable HTTP test",
			},
		})
		if err != nil || httpCallRes.IsError {
			t.Fatalf("MCP HTTP tools/call: %v %+v", err, httpCallRes)
		}
		httpOut := httpCallRes.StructuredContent.(map[string]any)
		if httpOut["status"] != "PENDING_APPROVAL" {
			t.Fatalf("MCP HTTP status = %v, want PENDING_APPROVAL", httpOut["status"])
		}
		mcpHTTPID := httpOut["action_id"].(string)
		waitForPersistedAlert(t, srv.URL, sessDoc.Token, mcpHTTPID, "")

		// 4. MCP stdio (action-firewall mcp stdio --demo --url ... -> initialize -> tools/list -> tools/call -> persisted alert)
		stdioCmd := exec.CommandContext(ctx, bin, "mcp", "stdio", "--demo", "--url", srv.URL+"/mcp")
		stdioSess, err := mcp.NewClient(&mcp.Implementation{Name: "a14-stdio", Version: "1"}, nil).Connect(ctx, &mcp.CommandTransport{Command: stdioCmd}, nil)
		if err != nil {
			t.Fatalf("MCP stdio connect: %v", err)
		}
		defer stdioSess.Close()
		stdioTools, err := stdioSess.ListTools(ctx, nil)
		if err != nil || !slices.ContainsFunc(stdioTools.Tools, func(tool *mcp.Tool) bool { return tool.Name == "execute_sql" }) {
			t.Fatalf("MCP stdio tools/list: %v %v", stdioTools, err)
		}
		stdioCallRes, err := stdioSess.CallTool(ctx, &mcp.CallToolParams{
			Name: "execute_sql",
			Arguments: map[string]any{
				"target_id":      "prod_orders_db",
				"arguments":      map[string]any{"sql": "UPDATE orders SET status = 'mcp_stdio_a14' WHERE id = 104"},
				"intent_summary": "A14 MCP stdio test",
			},
		})
		if err != nil || stdioCallRes.IsError {
			t.Fatalf("MCP stdio tools/call: %v %+v", err, stdioCallRes)
		}
		stdioOut := stdioCallRes.StructuredContent.(map[string]any)
		if stdioOut["status"] != "PENDING_APPROVAL" {
			t.Fatalf("MCP stdio status = %v, want PENDING_APPROVAL", stdioOut["status"])
		}
		mcpStdioID := stdioOut["action_id"].(string)
		waitForPersistedAlert(t, srv.URL, sessDoc.Token, mcpStdioID, "")
	})

	t.Run("single_tool_serve_with_watches_flag", func(t *testing.T) {
		dsn := mysqltest.Empty(t)
		clearSettings(t)
		factTok, credSec := randomSecret(t, 16), randomSecret(t, 24)
		backend := httptest.NewServer(demobackend.New(factTok, []byte(credSec)).Handler())
		defer backend.Close()
		const callerTok, adminTok = "a14-single-caller-0123456789", "a14-single-admin-0123456789"
		watchFile := filepath.Join(t.TempDir(), "refund-watches.yaml")
		if err := os.WriteFile(watchFile, []byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: refund_order, version: "1" }
watches:
  - id: w-single-refund
    name: Single-tool refund watch
    severity: warning
    condition: 'action.arguments["amount"] >= 100'
`), 0o600); err != nil {
			t.Fatal(err)
		}
		setenv(t, map[string]string{
			"ACTION_FIREWALL_MYSQL_DSN":          dsn,
			"ACTION_FIREWALL_FACT_TOKEN":         factTok,
			"ACTION_FIREWALL_CREDENTIAL_SECRET":  credSec,
			"ACTION_FIREWALL_IDEMPOTENCY_SECRET": randomSecret(t, 24),
			"ACTION_FIREWALL_APPROVAL_SECRET":    randomSecret(t, 24),
			"ACTION_FIREWALL_FACT_ENDPOINT":      backend.URL + "/facts",
			"ACTION_FIREWALL_EXEC_ENDPOINT":      backend.URL + "/execute",
			"ACTION_FIREWALL_QUERY_ENDPOINT":     backend.URL + "/query",
			"ACTION_FIREWALL_CALLER_TOKENS":      `{"` + callerTok + `":{"tenant_id":"tenant_commerce","actor":{"type":"user","id":"user_alice"}}}`,
			"ACTION_FIREWALL_APPROVER_TOKENS":    `{"` + adminTok + `":{"approver_id":"ops_bob","tenant_id":"tenant_commerce","allowed_routes":["*"],"can_manage":true,"watch_admin":true}}`,
		})
		if out, err := exec.Command(bin, "migrate", "-migrations", "../../migrations").CombinedOutput(); err != nil {
			t.Fatalf("migrate: %v\n%s", err, out)
		}
		base, stop := startGateway(t, bin,
			"-definition", "../../examples/refund-demo/action-definition.yaml",
			"-policy", "../../policies/refund.yaml",
			"-watches", watchFile,
		)
		defer stop()
		req, _ := http.NewRequest(http.MethodPost, base+"/v2/actions", strings.NewReader(`{
			"tool":{"name":"refund_order","version":"1"},
			"target":{"type":"order","id":"order_ok"},
			"arguments":{"amount":150,"currency":"CNY"}
		}`))
		req.Header.Set("Authorization", "Bearer "+callerTok)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Prefer", "wait=5")
		res, err := http.DefaultClient.Do(req)
		if err != nil || res.StatusCode >= 300 {
			t.Fatalf("single-tool submit: res=%v err=%v", res, err)
		}
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		_ = res.Body.Close()
		actionID := out["action_id"].(string)
		if out["state"] != "SUCCEEDED" {
			t.Fatalf("single-tool state = %v, want SUCCEEDED (out=%+v)", out["state"], out)
		}
		alert := waitForPersistedAlert(t, base, adminTok, actionID, "w-single-refund")
		if alert["severity"] != "warning" {
			t.Fatalf("single-tool alert severity = %v, want warning", alert["severity"])
		}
	})

	t.Run("action_bundle_auto_discovered_watches_yaml", func(t *testing.T) {
		dsn := mysqltest.Empty(t)
		clearSettings(t)
		factTok, credSec := randomSecret(t, 16), randomSecret(t, 24)
		mux := http.NewServeMux()
		mux.Handle("/facts", facts.Handler(factTok, func(_ context.Context, q facts.Query) (facts.Snapshot, error) {
			return facts.Snapshot{
				TenantID:      q.TenantID,
				Target:        q.Target,
				SourceVersion: "v1",
				ObservedAt:    time.Now().UTC(),
				Facts: map[string]any{
					"database_write_allowed": true,
					"row_estimate_available": true,
					"estimated_rows":         120,
				},
			}, nil
		}))
		mux.HandleFunc("/execute", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":"SUCCEEDED","rows_affected":120}`)
		})
		mux.HandleFunc("/query", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":"SUCCEEDED","rows_affected":120}`)
		})
		mock := httptest.NewServer(mux)
		defer mock.Close()

		// Copy examples/actions/run_sql unmodified (except pointing endpoints to local mock)
		// to verify auto-discovery of watches.yaml without touching bundle.yaml schema.
		actionsDir := t.TempDir()
		bundleDst := filepath.Join(actionsDir, "run_sql")
		if err := os.MkdirAll(bundleDst, 0o755); err != nil {
			t.Fatal(err)
		}
		srcDir := "../../examples/actions/run_sql"
		entries, err := os.ReadDir(srcDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(srcDir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if e.Name() == "bundle.yaml" {
				raw = bytes.ReplaceAll(raw, []byte("http://127.0.0.1:8090"), []byte(mock.URL))
				raw = bytes.ReplaceAll(raw, []byte("http://demo-backend:8090"), []byte(mock.URL))
			}
			if err := os.WriteFile(filepath.Join(bundleDst, e.Name()), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		const callerTok, adminTok = "a14-bundle-caller-0123456789", "a14-bundle-admin-0123456789"
		setenv(t, map[string]string{
			"ACTION_FIREWALL_MYSQL_DSN":          dsn,
			"ACTION_FIREWALL_FACT_TOKEN":         factTok,
			"ACTION_FIREWALL_CREDENTIAL_SECRET":  credSec,
			"ACTION_FIREWALL_IDEMPOTENCY_SECRET": randomSecret(t, 24),
			"ACTION_FIREWALL_APPROVAL_SECRET":    randomSecret(t, 24),
			"ACTION_FIREWALL_CALLER_TOKENS":      `{"` + callerTok + `":{"tenant_id":"tenant_engineering","actor":{"type":"user","id":"user_alice"},"agent":{"type":"agent","id":"coding-agent"}}}`,
			"ACTION_FIREWALL_APPROVER_TOKENS":    `{"` + adminTok + `":{"approver_id":"ops_bob","tenant_id":"tenant_engineering","allowed_routes":["*"],"can_manage":true,"watch_admin":true}}`,
		})
		if out, err := exec.Command(bin, "migrate", "-migrations", "../../migrations").CombinedOutput(); err != nil {
			t.Fatalf("migrate: %v\n%s", err, out)
		}
		base, stop := startGateway(t, bin, "-actions-dir", actionsDir)
		defer stop()

		req, _ := http.NewRequest(http.MethodPost, base+"/v2/actions", strings.NewReader(fmt.Sprintf(`{
			"tool":{"name":"run_sql","version":"1"},
			"target":{"type":"database","id":"staging_orders_db"},
			"arguments":{"sql":"DELETE FROM orders WHERE id = 999"}
		}`)))
		req.Header.Set("Authorization", "Bearer "+callerTok)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Prefer", "wait=5")
		res, err := http.DefaultClient.Do(req)
		if err != nil || res.StatusCode >= 300 {
			raw, _ := io.ReadAll(res.Body)
			t.Fatalf("bundle submit: status=%d err=%v body=%s", res.StatusCode, err, raw)
		}
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		_ = res.Body.Close()
		actionID := out["action_id"].(string)
		if out["state"] != "PENDING_APPROVAL" {
			t.Fatalf("bundle state = %v, want PENDING_APPROVAL (out=%+v)", out["state"], out)
		}
		// examples/actions/run_sql/watches.yaml has watch-delete-statement (critical) and watch-bulk-write-estimate (info).
		alert := waitForPersistedAlert(t, base, adminTok, actionID, "watch-delete-statement")
		if alert["severity"] != "critical" {
			t.Fatalf("bundle alert severity = %v, want critical", alert["severity"])
		}
		waitForPersistedAlert(t, base, adminTok, actionID, "watch-bulk-write-estimate")
	})
}
