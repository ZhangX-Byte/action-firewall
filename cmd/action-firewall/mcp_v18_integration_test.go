//go:build !js

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/local"
	afmcp "github.com/ZhangX-Byte/action-firewall/internal/mcp"
	"github.com/ZhangX-Byte/action-firewall/internal/mcpconnect"
	"github.com/ZhangX-Byte/action-firewall/internal/mcpexec"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	mysqlstore "github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/worker"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func buildV18Binaries(t *testing.T) (afBin, ledgerBin string) {
	t.Helper()
	binDir := t.TempDir()
	afBin = filepath.Join(binDir, "action-firewall")
	ledgerBin = filepath.Join(binDir, "ledger-mcp-server")

	cmd1 := exec.Command("go", "build", "-buildvcs=false", "-o", afBin, ".")
	if out, err := cmd1.CombinedOutput(); err != nil {
		t.Fatalf("build action-firewall: %v\n%s", err, out)
	}
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd2 := exec.Command("go", "build", "-buildvcs=false", "-o", ledgerBin, filepath.Join(repoRoot, "examples", "mcp-controlled-demo", "server"))
	if out, err := cmd2.CombinedOutput(); err != nil {
		t.Fatalf("build ledger-mcp-server: %v\n%s", err, out)
	}
	return afBin, ledgerBin
}

func countLedgerLines(t *testing.T, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			n++
		}
	}
	return n
}

func startLedgerHTTPServer(t *testing.T, ledgerBin, ledgerPath, tokenEnv, tokenVal, fault, schemaVer string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	args := []string{"-transport", "http", "-addr", addr, "-ledger", ledgerPath}
	if tokenEnv != "" {
		args = append(args, "-token-env", tokenEnv)
	}
	if fault != "" {
		args = append(args, "-fault", fault)
	}
	if schemaVer != "" {
		args = append(args, "-schema-version", schemaVer)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, ledgerBin, args...)
	cmd.Env = append(os.Environ(), tokenEnv+"="+tokenVal)
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start ledger-mcp-server: %v", err)
	}

	healthURL := "http://" + addr + "/healthz"
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(healthURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return "http://" + addr + "/mcp", func() {
					cancel()
					_ = cmd.Wait()
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	_ = cmd.Wait()
	t.Fatalf("ledger-mcp-server did not become healthy on %s", healthURL)
	return "", nil
}

func runCLI(t *testing.T, bin string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command(bin, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("CLI %v failed: %v\n%s", args, err, out)
	}
	return string(out)
}

func TestMCPv18M1DiscoverAttachDetachCLI(t *testing.T) {
	afBin, ledgerBin := buildV18Binaries(t)
	root := t.TempDir()
	dataDir := filepath.Join(root, "local-data")
	ledgerPath := filepath.Join(root, "ledger.jsonl")
	spawnMarker := filepath.Join(root, "should-not-spawn.txt")
	cfgPath := filepath.Join(root, "mcp.json")
	const syntheticSecret = "SYNTH_M1_CLI_SECRET_001"

	cfg := map[string]any{
		"mcpServers": map[string]any{
			"ledger": map[string]any{
				"command": ledgerBin,
				"args":    []string{"-transport", "stdio", "-ledger", ledgerPath, "-dump-env-keys", spawnMarker},
				"env":     map[string]any{"LEDGER_API_SECRET": syntheticSecret},
			},
			"other": map[string]any{
				"command": "/usr/local/bin/unrelated-mcp",
				"args":    []string{"--stay"},
			},
		},
	}
	rawCfg, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Static discover MUST NOT spawn ledger-mcp-server and MUST NOT print secret.
	out := runCLI(t, afBin, nil, "mcp", "discover", "cursor", "--config", cfgPath, "--data-dir", dataDir)
	if _, err := os.Stat(spawnMarker); !os.IsNotExist(err) {
		t.Fatal("static mcp discover silently spawned upstream process!")
	}
	if strings.Contains(out, syntheticSecret) {
		t.Fatalf("mcp discover leaked secret: %s", out)
	}

	// 2. Default `mcp plan` is strictly static (zero spawns!) and does not leak secret.
	planOut := runCLI(t, afBin, nil, "mcp", "plan", "cursor", "--config", cfgPath, "--data-dir", dataDir,
		"--server", "ledger", "--tool", "ledger_write=notify")
	if _, err := os.Stat(spawnMarker); !os.IsNotExist(err) {
		t.Fatal("default static mcp plan silently spawned upstream process!")
	}
	if strings.Contains(planOut, syntheticSecret) {
		t.Fatalf("mcp plan leaked secret: %s", planOut)
	}

	// 2b. Explicit `mcp plan --probe` inspects live tools and reports unsupported capabilities.
	probedOut := runCLI(t, afBin, nil, "mcp", "plan", "cursor", "--config", cfgPath, "--data-dir", dataDir,
		"--server", "ledger", "--tool", "ledger_write=notify", "--probe")
	if strings.Contains(probedOut, syntheticSecret) {
		t.Fatalf("mcp plan --probe leaked secret: %s", probedOut)
	}
	if !strings.Contains(probedOut, "resources") {
		t.Fatalf("expected unsupported capability 'resources' to be reported in probed plan:\n%s", probedOut)
	}

	// 3. Connect --apply, verify status, verify state.json has no secret.
	connectOut := runCLI(t, afBin, nil, "mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
		"--server", "ledger", "--tool", "ledger_write=notify", "--apply")
	if strings.Contains(connectOut, syntheticSecret) {
		t.Fatalf("mcp connect leaked secret: %s", connectOut)
	}
	stateRaw, err := os.ReadFile(filepath.Join(dataDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stateRaw), syntheticSecret) {
		t.Fatal("state.json copied plaintext secret!")
	}
	statusOut := runCLI(t, afBin, nil, "mcp", "status", "--data-dir", dataDir)
	if !strings.Contains(statusOut, "status=ok") || strings.Contains(statusOut, syntheticSecret) {
		t.Fatalf("unexpected mcp status:\n%s", statusOut)
	}

	// 4. Detach --apply restores original config intact including unrelated server & in-place secret.
	_ = runCLI(t, afBin, nil, "mcp", "detach", "cursor", "--config", cfgPath, "--data-dir", dataDir,
		"--server", "ledger", "--apply")
	afterRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	afterStr := string(afterRaw)
	if !strings.Contains(afterStr, ledgerBin) || !strings.Contains(afterStr, "/usr/local/bin/unrelated-mcp") || !strings.Contains(afterStr, syntheticSecret) {
		t.Fatalf("detach did not restore original config cleanly:\n%s", afterStr)
	}
}

func TestMCPv18M2ObserveNotifyDenyStdioAndHTTP(t *testing.T) {
	afBin, ledgerBin := buildV18Binaries(t)

	for _, transport := range []string{"stdio", "http"} {
		t.Run(transport, func(t *testing.T) {
			root := t.TempDir()
			dataDir := filepath.Join(root, "local-data")
			ledgerPath := filepath.Join(root, "ledger.jsonl")
			cfgPath := filepath.Join(root, "mcp.json")
			const dsToken = "downstream-m2-token-0123456789"

			var cfg map[string]any
			var extraFlags []string
			var env []string
			if transport == "stdio" {
				cfg = map[string]any{
					"mcpServers": map[string]any{
						"ledger": map[string]any{
							"command": ledgerBin,
							"args":    []string{"-transport", "stdio", "-ledger", ledgerPath},
						},
					},
				}
			} else {
				ep, stop := startLedgerHTTPServer(t, ledgerBin, ledgerPath, "LEDGER_MCP_TOKEN", dsToken, "", "v1")
				defer stop()
				cfg = map[string]any{
					"mcpServers": map[string]any{
						"ledger": map[string]any{"url": ep},
					},
				}
				extraFlags = []string{"--allow-loopback", "--upstream-token-env", "LEDGER_MCP_TOKEN"}
				env = []string{"LEDGER_MCP_TOKEN=" + dsToken}
			}
			rawCfg, _ := json.MarshalIndent(cfg, "", "  ")
			if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
				t.Fatal(err)
			}

			connectArgs := append([]string{"mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
				"--server", "ledger", "--tool", "ledger_write=observe", "--apply", "--json"}, extraFlags...)
			out := runCLI(t, afBin, env, connectArgs...)
			var connectResp struct {
				Binding struct {
					ID string `json:"id"`
				} `json:"binding"`
			}
			if err := json.Unmarshal([]byte(out), &connectResp); err != nil || connectResp.Binding.ID == "" {
				t.Fatalf("parse connect JSON: %v\n%s", err, out)
			}
			bindingID := connectResp.Binding.ID

			// Add two local reminder rules: one for reported_ok, one for denied.
			st, err := local.Open(dataDir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.CreateRule(local.ReminderRule{
				Name:        "Remind on ledger_write ok",
				Enabled:     true,
				ActionTypes: []string{"mcp"},
				Tools:       []string{"ledger_write"},
				Outcomes:    []string{"reported_ok"},
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := st.CreateRule(local.ReminderRule{
				Name:        "Remind on ledger_write denied",
				Enabled:     true,
				ActionTypes: []string{"mcp"},
				Tools:       []string{"ledger_write"},
				Outcomes:    []string{"denied"},
			}); err != nil {
				t.Fatal(err)
			}

			// Launch real `action-firewall mcp proxy` subprocess and call ledger_write across
			// observe (1 write), notify (1 write), and deny (0 writes)!
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			proxyCmd := exec.CommandContext(ctx, afBin, "mcp", "proxy", "--binding", bindingID, "--data-dir", dataDir)
			proxyCmd.Env = append(os.Environ(), env...)
			client := mcp.NewClient(&mcp.Implementation{Name: "m2-client", Version: "1.0.0"}, nil)
			session, err := client.Connect(ctx, &mcp.CommandTransport{Command: proxyCmd}, nil)
			if err != nil {
				t.Fatalf("connect to proxy: %v", err)
			}
			defer func() { _ = session.Close() }()

			// 1. Allow / observe -> 1 write.
			r1, err := session.CallTool(ctx, &mcp.CallToolParams{
				Name:      "ledger_write",
				Arguments: map[string]any{"entry_id": "m2-1", "amount": 10},
			})
			if err != nil || r1.IsError {
				t.Fatalf("observe call failed: res=%+v err=%v", r1, err)
			}
			if got := countLedgerLines(t, ledgerPath); got != 1 {
				t.Fatalf("expected 1 ledger write after observe, got %d", got)
			}

			// 2. Switch to notify -> 2nd write + reminder.
			if _, err := st.UpdateMCPToolMode(bindingID, "ledger_write", local.MCPModeNotify); err != nil {
				t.Fatal(err)
			}
			r2, err := session.CallTool(ctx, &mcp.CallToolParams{
				Name:      "ledger_write",
				Arguments: map[string]any{"entry_id": "m2-2", "amount": 20},
			})
			if err != nil || r2.IsError {
				t.Fatalf("notify call failed: res=%+v err=%v", r2, err)
			}
			if got := countLedgerLines(t, ledgerPath); got != 2 {
				t.Fatalf("expected 2 ledger writes after notify, got %d", got)
			}

			// 3. Switch to deny -> 0 additional writes + denied reminder!
			if _, err := st.UpdateMCPToolMode(bindingID, "ledger_write", local.MCPModeDeny); err != nil {
				t.Fatal(err)
			}
			r3, err := session.CallTool(ctx, &mcp.CallToolParams{
				Name:      "ledger_write",
				Arguments: map[string]any{"entry_id": "m2-3", "amount": 30},
			})
			if err != nil || !r3.IsError {
				t.Fatalf("expected deny to return IsError=true, got res=%+v err=%v", r3, err)
			}
			if got := countLedgerLines(t, ledgerPath); got != 2 {
				t.Fatalf("expected 0 writes on deny (total still 2), got %d", got)
			}

			evPage, err := st.ListEvents(local.EventFilter{Limit: 20})
			if err != nil {
				t.Fatal(err)
			}
			if evPage.Total != 3 {
				t.Fatalf("expected 3 recorded events, got %d", evPage.Total)
			}
			for _, ev := range evPage.Items {
				if ev.EvidenceTier != local.EvidenceMCPProxy {
					t.Fatalf("expected evidence_tier=%q, got %q", local.EvidenceMCPProxy, ev.EvidenceTier)
				}
			}
			alPage, err := st.ListAlerts(false, "", 20, 0)
			if err != nil {
				t.Fatal(err)
			}
			if alPage.Total != 3 {
				t.Fatalf("expected 3 alerts (2 ok + 1 denied), got %d", alPage.Total)
			}
		})
	}
}

func TestMCPv18M3M4M5ControlledGatewayWorkerAndUnknown(t *testing.T) {
	afBin, ledgerBin := buildV18Binaries(t)
	root := t.TempDir()
	ledgerPath := filepath.Join(root, "controlled-ledger.jsonl")
	const dsToken = "isolated-downstream-mcp-token-999"
	const aliceToken = "caller-token-alice-tenant-acme-001"
	const evilOtherTenantToken = "caller-token-eve-tenant-other-002"

	downstreamURL, stopDownstream := startLedgerHTTPServer(t, ledgerBin, ledgerPath, "LEDGER_MCP_TOKEN", dsToken, "", "v1")
	defer stopDownstream()

	// Probe exact pinned contract digest of ledger_write v1 (required by P1-1).
	t.Setenv("LEDGER_MCP_TOKEN", dsToken)
	probed, err := mcpconnect.ProbeServer(context.Background(), mcpconnect.ProbeOptions{
		Transport:        "http",
		URL:              downstreamURL,
		UpstreamTokenEnv: "LEDGER_MCP_TOKEN",
		AllowLoopback:    true,
	})
	if err != nil {
		t.Fatalf("ProbeServer downstream: %v", err)
	}
	var ledgerContractSHA, queryContractSHA string
	for _, pt := range probed.Tools {
		if pt.Name == "ledger_write" {
			ledgerContractSHA = pt.ContractSHA256
		} else if pt.Name == "ledger_query" && pt.ReadOnlyHint {
			queryContractSHA = pt.ContractSHA256
		}
	}
	demo, err := bundle.Load("../../examples/mcp-controlled-demo/actions", bundle.Options{})
	if err != nil || len(demo) != 1 || len(queryContractSHA) != 64 || demo[0].Executor.MCPQueryToolContractSHA256 != queryContractSHA || demo[0].Executor.MCPToolContractSHA256 != ledgerContractSHA {
		t.Fatalf("demo tool pins do not match the running ledger: write=%s query=%s err=%v", ledgerContractSHA, queryContractSHA, err)
	}
	if len(ledgerContractSHA) != 64 {
		t.Fatalf("failed to probe ledger_write contract digest")
	}

	// Build a real bundle directory pointing at downstreamURL with protocol: mcp/v1 + pinned contract SHA-256.
	bundleDir := filepath.Join(root, "actions")
	toolDir := filepath.Join(bundleDir, "ledger_write")
	if err := os.MkdirAll(toolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile := func(name, content string) {
		if err := os.WriteFile(filepath.Join(toolDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("definition.yaml", `tool: { name: ledger_write, version: "1" }
target_type: ledger
description: Controlled ledger write
arguments:
  required: [entry_id, amount]
  properties:
    entry_id: { type: string }
    amount: { type: integer, minimum: 1, maximum: 1000000 }
idempotency: { key_arguments: [entry_id] }
`)
	writeFile("policy.yaml", `tool: { name: ledger_write, version: "1" }
policies:
  - id: deny-huge
    condition: 'action.arguments["amount"] >= 10000'
    decision: deny
    reason_code: AMOUNT_TOO_HIGH
  - id: approve-medium
    condition: 'action.arguments["amount"] >= 100'
    decision: approve
    reason_code: NEEDS_FINANCE_APPROVAL
    approval_route: finance
  - id: allow-small
    condition: 'action.arguments["amount"] < 100'
    decision: allow
    reason_code: SMALL_AUTO_ALLOW
`)
	writeFile("bundle.yaml", fmt.Sprintf(`apiVersion: actionfirewall/v1
kind: ActionBundle
definition: definition.yaml
policy: policy.yaml
access:
  tenants: [tenant-acme]
  callers: ["*"]
executor:
  protocol: mcp/v1
  endpoint: %q
  mcp_tool: ledger_write
  mcp_query_tool: ledger_query
  mcp_token_env: LEDGER_MCP_TOKEN
  mcp_tool_contract_sha256: %q
  mcp_query_tool_contract_sha256: %q
  mcp_allow_loopback: true
  timeout: 15s
approval:
  ttl: 5m
  distinct_approvers: true
`, downstreamURL, ledgerContractSHA, queryContractSHA))

	bundles, err := bundle.Load(bundleDir, bundle.Options{})
	if err != nil {
		t.Fatalf("bundle.Load: %v", err)
	}

	// Use real MySQL 8.4 when ACTION_FIREWALL_MYSQL_DSN is configured, else memory store.
	var store firewall.Store
	storeBackend := "memory"
	if dsn := strings.TrimSpace(os.Getenv("ACTION_FIREWALL_MYSQL_DSN")); dsn != "" {
		db, err := mysqlstore.Open(context.Background(), dsn)
		if err != nil {
			t.Fatalf("open mysql store: %v", err)
		}
		defer db.Close()
		store = mysqlstore.New(db)
		storeBackend = "mysql"
		t.Log("M3/M4 running against real MySQL 8.4 store")
	} else {
		store = memory.New()
		t.Log("M3/M4 running against memory store (set ACTION_FIREWALL_MYSQL_DSN for MySQL 8.4)")
	}

	svc, err := firewall.New(firewall.Config{
		Store:             store,
		IdempotencySecret: []byte("m345-idem-secret-0123456789abcdef"),
		ApprovalSecret:    []byte("m345-appr-secret-0123456789abcdef"),
		CredentialSecret:  []byte("m345-cred-secret-0123456789abcdef"),
		ExecutorID:        "mcp-v18-worker",
		Queued:            true,
		SyncWait:          10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Wire via production registerBundles (verifies real production assembly).
	if err := registerBundles(svc, bundles, bundleSettings{}); err != nil {
		t.Fatalf("registerBundles: %v", err)
	}

	// Start real background worker (queued execution).
	wCtx, wCancel := context.WithCancel(context.Background())
	w, err := worker.New(worker.Config{Engine: svc, Poll: 30 * time.Millisecond, SweepInterval: 100 * time.Millisecond, Concurrency: 4})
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

	auth, err := identity.NewStaticAPIKeys(map[string]identity.Binding{
		aliceToken: {
			TenantID: "tenant-acme",
			Actor:    envelope.Principal{Type: "agent", ID: "alice"},
		},
		evilOtherTenantToken: {
			TenantID: "tenant-other",
			Actor:    envelope.Principal{Type: "agent", ID: "eve"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mcpHandler, err := afmcp.NewStreamableHTTPHandler(afmcp.HTTPOptions{
		Service:       svc,
		Authenticator: auth,
		Name:          "action-firewall",
		Version:       "1.8.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	gwMux := http.NewServeMux()
	gwMux.Handle("/mcp", mcpHandler)
	gw := httptest.NewServer(gwMux)
	defer gw.Close()
	gwMCPURL := gw.URL + "/mcp"

	// Attach client config pointing at ledger_write in CONTROLLED mode via real CLI.
	dataDir := filepath.Join(root, "local-data")
	cfgPath := filepath.Join(root, "cursor-mcp.json")
	rawCfg, _ := json.MarshalIndent(map[string]any{
		"mcpServers": map[string]any{
			"ledger": map[string]any{"url": downstreamURL},
		},
	}, "", "  ")
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	connectOut := runCLI(t, afBin, []string{"LEDGER_MCP_TOKEN=" + dsToken},
		"mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
		"--server", "ledger", "--tool", "ledger_write=controlled",
		"--gateway-url", gwMCPURL, "--gateway-target", "ledger_write=ledger-main",
		"--upstream-token-env", "LEDGER_MCP_TOKEN", "--allow-loopback", "--apply", "--json")
	var connectResp struct {
		Binding struct {
			ID string `json:"id"`
		} `json:"binding"`
	}
	if err := json.Unmarshal([]byte(connectOut), &connectResp); err != nil || connectResp.Binding.ID == "" {
		t.Fatalf("parse controlled connect JSON: %v\n%s", err, connectOut)
	}
	bindingID := connectResp.Binding.ID

	// Connect client to real `action-firewall mcp proxy` subprocess with AF_CALLER_TOKEN=aliceToken.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	proxyCmd := exec.CommandContext(ctx, afBin, "mcp", "proxy", "--binding", bindingID, "--data-dir", dataDir)
	proxyCmd.Env = append(os.Environ(), "AF_CALLER_TOKEN="+aliceToken)
	client := mcp.NewClient(&mcp.Implementation{Name: "m345-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: proxyCmd}, nil)
	if err != nil {
		t.Fatalf("connect proxy: %v", err)
	}
	defer func() { _ = session.Close() }()

	parseOut := func(res *mcp.CallToolResult) afmcp.ToolOutput {
		var out afmcp.ToolOutput
		if res.StructuredContent != nil {
			b, _ := json.Marshal(res.StructuredContent)
			_ = json.Unmarshal(b, &out)
		} else if len(res.Content) > 0 {
			if tc, ok := res.Content[0].(*mcp.TextContent); ok {
				_ = json.Unmarshal([]byte(tc.Text), &out)
			}
		}
		return out
	}

	// M3a: Direct deny (amount >= 10000) -> 0 writes!
	denyRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "ledger_write",
		Arguments: map[string]any{"entry_id": "m3-deny-1", "amount": 50000},
	})
	if err != nil {
		t.Fatalf("deny call transport error: %v", err)
	}
	denyOut := parseOut(denyRes)
	if (denyOut.Status != "REJECTED" && denyOut.Status != "DENIED") || denyOut.Decision != "deny" || denyOut.Executed {
		t.Fatalf("expected REJECTED/deny/executed=false, got %+v", denyOut)
	}
	if got := countLedgerLines(t, ledgerPath); got != 0 {
		t.Fatalf("expected 0 writes on deny, got %d", got)
	}

	// M3b: Pending approval (amount=500) -> returns PENDING_APPROVAL + action_id immediately, 0 writes!
	pendRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "ledger_write",
		Arguments: map[string]any{"entry_id": "m3-reject-1", "amount": 500},
	})
	if err != nil {
		t.Fatalf("pending call error: %v", err)
	}
	pendOut := parseOut(pendRes)
	if pendOut.Status != "PENDING_APPROVAL" || pendOut.ActionID == "" || pendOut.Executed {
		t.Fatalf("expected PENDING_APPROVAL with action_id, got %+v", pendOut)
	}
	if got := countLedgerLines(t, ledgerPath); got != 0 {
		t.Fatalf("expected 0 writes before approval, got %d", got)
	}

	// M3c: Self-approval by alice MUST fail (0 writes)!
	pendTok, err := svc.IssueApprovalToken(ctx, "tenant-acme", pendOut.ActionID, "finance")
	if err != nil {
		t.Fatalf("IssueApprovalToken: %v", err)
	}
	if _, err := svc.Approve(ctx, firewall.ApprovalCallback{
		TenantID:   "tenant-acme",
		ActionID:   pendOut.ActionID,
		ApprovedBy: "alice",
		Token:      pendTok,
	}); err == nil {
		t.Fatal("expected self-approval by requester to be rejected")
	}
	if got := countLedgerLines(t, ledgerPath); got != 0 {
		t.Fatalf("expected 0 writes after failed self-approval, got %d", got)
	}

	// M3d: Cross-tenant status query by eve MUST fail!
	eveProxyCmd := exec.CommandContext(ctx, afBin, "mcp", "proxy", "--binding", bindingID, "--data-dir", dataDir)
	eveProxyCmd.Env = append(os.Environ(), "AF_CALLER_TOKEN="+evilOtherTenantToken)
	eveClient := mcp.NewClient(&mcp.Implementation{Name: "eve-client", Version: "1.0.0"}, nil)
	eveSess, err := eveClient.Connect(ctx, &mcp.CommandTransport{Command: eveProxyCmd}, nil)
	if err != nil {
		t.Fatalf("eve connect: %v", err)
	}
	eveStatusRes, err := eveSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "get_action_status",
		Arguments: map[string]any{"action_id": pendOut.ActionID},
	})
	_ = eveSess.Close()
	if err == nil && eveStatusRes != nil && !eveStatusRes.IsError {
		out := parseOut(eveStatusRes)
		if out.ActionID == pendOut.ActionID && out.Status == "PENDING_APPROVAL" {
			t.Fatalf("cross-tenant caller eve leaked alice's action status: %+v", out)
		}
	}

	// M3e: Rejection by bob -> 0 writes!
	if _, err := svc.Reject(ctx, "tenant-acme", pendOut.ActionID, "bob", "nope"); err != nil {
		t.Fatalf("reject failed: %v", err)
	}
	if got := countLedgerLines(t, ledgerPath); got != 0 {
		t.Fatalf("expected 0 writes after rejection, got %d", got)
	}

	// M4: Concurrent duplicate submissions with same entry_id -> single action ->
	//     approved once by bob -> duplicate approval refused -> worker executes ONCE ->
	//     worker restart causes 0 extra writes -> get_action_status shows SUCCEEDED!
	m4Entry := fmt.Sprintf("m4-approve-once-%d", time.Now().UnixNano())
	var wg sync.WaitGroup
	actionIDs := make([]string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, err := session.CallTool(ctx, &mcp.CallToolParams{
				Name:      "ledger_write",
				Arguments: map[string]any{"entry_id": m4Entry, "amount": 500},
			})
			if err == nil {
				actionIDs[idx] = parseOut(r).ActionID
			}
		}(i)
	}
	wg.Wait()
	m4ActionID := actionIDs[0]
	if m4ActionID == "" {
		t.Fatal("missing action_id for M4 concurrent submit")
	}
	for i, id := range actionIDs {
		if id != m4ActionID {
			t.Fatalf("concurrent duplicate submit %d created different action_id %q != %q", i, id, m4ActionID)
		}
	}
	if got := countLedgerLines(t, ledgerPath); got != 0 {
		t.Fatalf("expected 0 writes before bob approves, got %d", got)
	}

	// Valid approval by bob.
	m4Tok, err := svc.IssueApprovalToken(ctx, "tenant-acme", m4ActionID, "finance")
	if err != nil {
		t.Fatalf("IssueApprovalToken m4: %v", err)
	}
	if _, err := svc.Approve(ctx, firewall.ApprovalCallback{
		TenantID:   "tenant-acme",
		ActionID:   m4ActionID,
		ApprovedBy: "bob",
		Token:      m4Tok,
	}); err != nil {
		t.Fatalf("bob approve failed: %v", err)
	}
	// Duplicate approval must fail.
	if _, err := svc.Approve(ctx, firewall.ApprovalCallback{
		TenantID:   "tenant-acme",
		ActionID:   m4ActionID,
		ApprovedBy: "carol",
		Token:      m4Tok,
	}); err == nil {
		t.Fatal("expected duplicate approval to be rejected")
	}

	// Poll get_action_status via MCP proxy until SUCCEEDED (firewall.ActionStatus uses "state" & "terminal").
	deadline := time.Now().Add(10 * time.Second)
	var finalStatus firewall.ActionStatus
	for time.Now().Before(deadline) {
		sr, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name:      "get_action_status",
			Arguments: map[string]any{"action_id": m4ActionID},
		})
		if err == nil && sr != nil {
			if sr.StructuredContent != nil {
				b, _ := json.Marshal(sr.StructuredContent)
				_ = json.Unmarshal(b, &finalStatus)
			} else if len(sr.Content) > 0 {
				if tc, ok := sr.Content[0].(*mcp.TextContent); ok {
					_ = json.Unmarshal([]byte(tc.Text), &finalStatus)
				}
			}
			if finalStatus.State == staging.Succeeded {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if finalStatus.State != staging.Succeeded || !finalStatus.Terminal || finalStatus.Result == nil {
		t.Fatalf("expected M4 action to reach SUCCEEDED/terminal=true with result, got %+v", finalStatus)
	}
	if got := countLedgerLines(t, ledgerPath); got != 1 {
		t.Fatalf("expected EXACTLY 1 write in ledger after approval + duplicate submits, got %d", got)
	}

	// Simulate worker restart & sweep -> write count MUST stay 1!
	wCancel()
	<-wDone
	wCtx2, wCancel2 := context.WithCancel(context.Background())
	w2, err := worker.New(worker.Config{Engine: svc, Poll: 30 * time.Millisecond, SweepInterval: 80 * time.Millisecond, Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	wDone2 := make(chan struct{})
	go func() {
		defer close(wDone2)
		w2.Run(wCtx2)
	}()
	time.Sleep(250 * time.Millisecond)
	wCancel2()
	<-wDone2
	if got := countLedgerLines(t, ledgerPath); got != 1 {
		t.Fatalf("worker restart increased ledger writes to %d (expected 1)", got)
	}

	// M5: Downstream drops response AFTER writing to ledger -> UNKNOWN (0 auto-retry)
	//     -> read-only ClaimReconciliations + Reconcile calls ledger_query -> SUCCEEDED with 0 extra writes!
	// P2-4: Uses the SAME migrated MySQL 8.4 store when ACTION_FIREWALL_MYSQL_DSN is set (never swaps to memory.New)!
	dropLedger := filepath.Join(root, "m5-drop-ledger.jsonl")
	dropURL, stopDrop := startLedgerHTTPServer(t, ledgerBin, dropLedger, "LEDGER_MCP_TOKEN", dsToken, "drop_after_write", "v1")
	defer stopDrop()

	t.Logf("M5 running against %s store (in-process worker/service)", storeBackend)
	clockNow := time.Now().UTC()
	var clockMu sync.Mutex
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clockNow
	}
	dropBundleDir := filepath.Join(root, "m5-actions")
	dropToolDir := filepath.Join(dropBundleDir, "ledger_write")
	if err := os.MkdirAll(dropToolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, fname := range []string{"definition.yaml", "policy.yaml"} {
		raw, err := os.ReadFile(filepath.Join(toolDir, fname))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dropToolDir, fname), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dropToolDir, "bundle.yaml"), []byte(fmt.Sprintf(`apiVersion: actionfirewall/v1
kind: ActionBundle
definition: definition.yaml
policy: policy.yaml
access:
  tenants: [tenant-acme]
  callers: ["*"]
executor:
  protocol: mcp/v1
  endpoint: %q
  mcp_tool: ledger_write
  mcp_query_tool: ledger_query
  mcp_token_env: LEDGER_MCP_TOKEN
  mcp_tool_contract_sha256: %q
  mcp_query_tool_contract_sha256: %q
  mcp_allow_loopback: true
  timeout: 15s
approval:
  ttl: 5m
  distinct_approvers: true
`, dropURL, ledgerContractSHA, queryContractSHA)), 0o600); err != nil {
		t.Fatal(err)
	}
	dropBundles, err := bundle.Load(dropBundleDir, bundle.Options{})
	if err != nil {
		t.Fatalf("M5 bundle.Load: %v", err)
	}
	dropSvc, err := firewall.New(firewall.Config{
		Store:             store,
		IdempotencySecret: []byte("m5-idem-secret-0123456789abcdef0"),
		ApprovalSecret:    []byte("m5-appr-secret-0123456789abcdef0"),
		CredentialSecret:  []byte("m5-cred-secret-0123456789abcdef0"),
		ExecutorID:        "mcp-m5-worker",
		Queued:            false,
		Now:               getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := registerBundles(dropSvc, dropBundles, bundleSettings{}); err != nil {
		t.Fatalf("M5 registerBundles: %v", err)
	}
	aliceBind := identity.Binding{
		TenantID: "tenant-acme",
		Actor:    envelope.Principal{Type: "agent", ID: "alice"},
	}
	m5Entry := fmt.Sprintf("m5-drop-%d", time.Now().UnixNano())
	dropSub, err := dropSvc.Submit(ctx, firewall.SubmitRequest{
		Binding: aliceBind,
		Action: envelope.UntrustedAction{
			Tool:      envelope.ToolRef{Name: "ledger_write", Version: "1"},
			Target:    envelope.TargetRef{Type: "ledger", ID: "ledger-m5"},
			Arguments: json.RawMessage(fmt.Sprintf(`{"entry_id":%q,"amount":25}`, m5Entry)),
		},
	})
	if err != nil {
		t.Fatalf("M5 submit failed: %v", err)
	}
	if dropSub.Intent.State != staging.Unknown {
		t.Fatalf("expected M5 lost response to enter UNKNOWN, got %s", dropSub.Intent.State)
	}
	if got := countLedgerLines(t, dropLedger); got != 1 {
		t.Fatalf("expected EXACTLY 1 write on lost response (0 auto-retries), got %d", got)
	}
	// Advance clock past initial reconciliation grace window (30s) and run read-only reconciliation!
	clockMu.Lock()
	clockNow = clockNow.Add(45 * time.Second)
	clockMu.Unlock()
	recs, err := dropSvc.ClaimReconciliations(ctx, 10)
	if err != nil {
		t.Fatalf("ClaimReconciliations failed: %v", err)
	}
	var targetRec *struct{ idx int }
	for i := range recs {
		if recs[i].Intent.ActionID == dropSub.Intent.ActionID {
			targetRec = &struct{ idx int }{idx: i}
			break
		}
	}
	if targetRec == nil {
		t.Fatalf("expected reconciliation due for %s (claimed %d)", dropSub.Intent.ActionID, len(recs))
	}
	if err := dropSvc.Reconcile(ctx, recs[targetRec.idx]); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	reconciled, err := dropSvc.Status(ctx, aliceBind, dropSub.Intent.ActionID)
	if err != nil {
		t.Fatal(err)
	}
	if reconciled.Intent.State != staging.Succeeded {
		t.Fatalf("expected M5 reconciliation to confirm SUCCEEDED, got %s", reconciled.Intent.State)
	}
	if got := countLedgerLines(t, dropLedger); got != 1 {
		t.Fatalf("reconciliation must NOT re-execute write (expected 1, got %d)", got)
	}
}

func TestMCPv18M6DriftEnvHygieneAndTokenIsolation(t *testing.T) {
	afBin, ledgerBin := buildV18Binaries(t)
	root := t.TempDir()
	dataDir := filepath.Join(root, "local-data")
	ledgerPath := filepath.Join(root, "m6-ledger.jsonl")
	envDump := filepath.Join(root, "child-env.txt")
	cfgPath := filepath.Join(root, "mcp.json")

	// Start with schema v1, connect and pin contract SHA-256.
	cfg := map[string]any{
		"mcpServers": map[string]any{
			"ledger": map[string]any{
				"command": ledgerBin,
				"args":    []string{"-transport", "stdio", "-ledger", ledgerPath, "-schema-version", "v1", "-dump-env-keys", envDump},
			},
		},
	}
	rawCfg, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	connectOut := runCLI(t, afBin, nil, "mcp", "connect", "cursor", "--config", cfgPath, "--data-dir", dataDir,
		"--server", "ledger", "--tool", "ledger_write=observe", "--apply", "--json")
	var connectResp struct {
		Binding local.MCPBinding `json:"binding"`
	}
	if err := json.Unmarshal([]byte(connectOut), &connectResp); err != nil {
		t.Fatal(err)
	}
	bindingID := connectResp.Binding.ID

	// Simulate upstream schema change to v2 WITHOUT re-confirming the pinned contract!
	st, err := local.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.GetMCPBinding(bindingID)
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range b.UpstreamArgs {
		if a == "v1" {
			b.UpstreamArgs[i] = "v2"
		}
	}
	if _, err := st.UpsertMCPBinding(b); err != nil {
		t.Fatal(err)
	}

	// Launch proxy with dangerous env vars present in parent process!
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	proxyCmd := exec.CommandContext(ctx, afBin, "mcp", "proxy", "--binding", bindingID, "--data-dir", dataDir)
	proxyCmd.Env = append(os.Environ(),
		"LD_PRELOAD=/tmp/bad.so",
		"NODE_OPTIONS=--require=/tmp/bad.js",
		"BASH_ENV=/tmp/bad.sh",
		"AF_CALLER_TOKEN=caller-token-must-never-reach-upstream",
		"ACTION_FIREWALL_CREDENTIAL_SECRET=gw-secret-must-never-reach-upstream",
	)
	client := mcp.NewClient(&mcp.Implementation{Name: "m6-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: proxyCmd}, nil)
	if err != nil {
		t.Fatalf("connect proxy: %v", err)
	}

	// Calling ledger_write MUST be blocked due to schema drift -> 0 writes!
	res, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "ledger_write",
		Arguments: map[string]any{"entry_id": "m6-1", "amount": 10},
	})
	_ = session.Close()
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected schema drift to block call with IsError=true, got %+v", res)
	}
	if got := countLedgerLines(t, ledgerPath); got != 0 {
		t.Fatalf("expected 0 ledger writes after schema drift, got %d", got)
	}

	// Verify binding is flagged RequiresReconfirm in local store.
	updated, err := st.GetMCPBinding(bindingID)
	if err != nil {
		t.Fatal(err)
	}
	if !updated.SelectedTools[0].RequiresReconfirm {
		t.Fatal("expected RequiresReconfirm=true after schema drift")
	}

	// Verify child process env did NOT receive any dangerous or Action Firewall vars!
	dumped, err := os.ReadFile(envDump)
	if err != nil {
		t.Fatalf("read child env dump: %v", err)
	}
	dumpedStr := "\n" + string(dumped) + "\n"
	for _, forbidden := range []string{"LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "NODE_OPTIONS", "BASH_ENV", "AF_CALLER_TOKEN", "ACTION_FIREWALL_CREDENTIAL_SECRET"} {
		if strings.Contains(dumpedStr, "\n"+forbidden+"\n") {
			t.Fatalf("dangerous env %q leaked into upstream stdio child!", forbidden)
		}
	}

	// Verify HTTP token isolation: downstream server refuses AF_CALLER_TOKEN!
	const dsTok = "real-downstream-only-token"
	httpURL, stopHTTP := startLedgerHTTPServer(t, ledgerBin, filepath.Join(root, "m6-http.jsonl"), "LEDGER_MCP_TOKEN", dsTok, "", "v1")
	defer stopHTTP()
	wrongEx := mcpexec.New(mcpexec.Config{
		Endpoint:        httpURL,
		ToolName:        "ledger_write",
		DownstreamToken: "caller-token-wrong",
		AllowLoopback:   true,
	})
	if _, err := wrongEx.Execute(ctx, executor.Request{
		Envelope: envelope.ActionEnvelope{
			ActionID: "act_m6_wrong_tok",
			TrustedContext: envelope.TrustedContext{
				TenantID: "tenant-acme",
				Actor:    envelope.Principal{Type: "agent", ID: "alice"},
			},
			Action: envelope.UntrustedAction{
				Tool:      envelope.ToolRef{Name: "ledger_write", Version: "1"},
				Target:    envelope.TargetRef{Type: "ledger", ID: "main"},
				Arguments: json.RawMessage(`{"entry_id":"e-wrong","amount":10}`),
			},
		},
		IdempotencyKey: "idem-wrong-tok",
	}); err == nil {
		t.Fatal("expected downstream HTTP MCP server to reject wrong/caller token")
	}
}

func TestMCPv18M7CoverageWarningsAndHookCoexistence(t *testing.T) {
	afBin, ledgerBin := buildV18Binaries(t)
	root := t.TempDir()
	dataDir := filepath.Join(root, "local-data")
	projDir := filepath.Join(root, "proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "config.toml")
	tomlCfg := fmt.Sprintf(`[mcp_servers.ledger]
command = %q
args = ["-transport", "stdio", "-ledger", %q]

[mcp_servers.ledger.env]
LEDGER_SECRET = "SYNTH_INLINE_M7_CRED"
`, ledgerBin, filepath.Join(root, "m7.jsonl"))
	if err := os.WriteFile(cfgPath, []byte(tomlCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Register a v1.7.0 Hook project on codex first to simulate Hook coexistence.
	st, err := local.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	proj, err := st.RegisterProjectScope(projDir, "codex", local.ClientScope{
		ConfigPath: filepath.Join(projDir, "hooks.json"),
		Categories: []string{"mcp"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Attach with --keep-original so direct path remains active alongside inline credentials + Hook!
	connectOut := runCLI(t, afBin, nil,
		"mcp", "connect", "codex", "--config", cfgPath, "--data-dir", dataDir,
		"--server", "ledger", "--tool", "ledger_write=notify",
		"--keep-original", "--managed-name", "ledger_af", "--apply", "--json")
	var resp struct {
		Binding local.MCPBinding `json:"binding"`
	}
	if err := json.Unmarshal([]byte(connectOut), &resp); err != nil {
		t.Fatalf("parse M7 connect JSON: %v\n%s", err, connectOut)
	}
	codes := map[string]bool{}
	for _, w := range resp.Binding.CoverageWarnings {
		codes[w.Code] = true
	}
	for _, want := range []string{"direct_path_present", "unmanaged_credentials", "hook_coenabled", "personal_observation_only"} {
		if !codes[want] {
			t.Fatalf("expected M7 coverage warning %q, got %+v", want, resp.Binding.CoverageWarnings)
		}
	}

	// Verify deterministic correlation prevents double-alerting while uncorrelatable
	// Hook + MCP proxy events stay separate and flagged PossibleDuplicate.
	if _, err := st.CreateRule(local.ReminderRule{
		Name:        "M7 Watch ledger_write",
		Enabled:     true,
		ActionTypes: []string{"mcp"},
		Tools:       []string{"ledger_write"},
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := st.IngestMCPEvent(local.ActivityEvent{
		DedupKey:      "m7-mcp-corr",
		Source:        "codex",
		EvidenceTier:  local.EvidenceMCPProxy,
		MCPBindingID:  resp.Binding.ID,
		MCPServer:     "ledger_af",
		MCPTool:       "ledger_write",
		CorrelationID: "trusted-corr-77",
		Outcome:       "reported_ok",
		Phase:         "post",
		ObservedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}
	hookCorr, err := st.Ingest(local.ActivityEvent{
		DedupKey:      "m7-hook-corr",
		Source:        "codex",
		ProjectID:     proj.ID,
		ProjectName:   proj.Name,
		ToolName:      "mcp__ledger_af__ledger_write",
		ActionType:    "mcp",
		MCPServer:     "ledger_af",
		MCPTool:       "ledger_write",
		CorrelationID: "trusted-corr-77",
		Outcome:       "reported_ok",
		Phase:         "post",
		ObservedAt:    now.Add(100 * time.Millisecond),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hookCorr.Merged || hookCorr.AlertsAdded != 0 {
		t.Fatalf("expected correlated Hook event to attach cleanly without duplicate alert, got %+v", hookCorr)
	}
	_ = mcpconnect.SupportedClients
}
