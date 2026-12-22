package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"action-firewall/internal/facts"
	"action-firewall/internal/identity"
	"action-firewall/internal/storage/mysql"
)

func TestEnvExampleNonDemoConfigAndSecretFailFast(t *testing.T) {
	// 1. Non-demo mode MUST fail fast on missing or short secrets.
	for _, key := range []string{
		"ACTION_FIREWALL_IDEMPOTENCY_SECRET",
		"ACTION_FIREWALL_APPROVAL_SECRET",
		"ACTION_FIREWALL_CREDENTIAL_SECRET",
	} {
		t.Setenv(key, "")
		if _, err := loadRequiredSecret(key, filepath.Join(t.TempDir(), "audit.jsonl"), false); err == nil {
			t.Fatalf("expected missing %s to fail fast in non-demo mode", key)
		}
		t.Setenv(key, "too-short")
		if _, err := loadRequiredSecret(key, filepath.Join(t.TempDir(), "audit.jsonl"), false); err == nil {
			t.Fatalf("expected short %s to fail fast in non-demo mode", key)
		}
	}

	// 2. Demo mode persists generated secrets across restarts in the data dir.
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	t.Setenv("ACTION_FIREWALL_IDEMPOTENCY_SECRET", "")
	first, err := loadRequiredSecret("ACTION_FIREWALL_IDEMPOTENCY_SECRET", auditPath, true)
	if err != nil || len(first) < 32 {
		t.Fatalf("first demo secret failed: len=%d err=%v", len(first), err)
	}
	second, err := loadRequiredSecret("ACTION_FIREWALL_IDEMPOTENCY_SECRET", auditPath, true)
	if err != nil || string(first) != string(second) {
		t.Fatalf("demo secret rotated across restart: %q vs %q (err=%v)", first, second, err)
	}

	// 3. Parse the exact commented non-demo JSON token examples from .env.example.
	raw, err := os.ReadFile(filepath.Join("..", "..", ".env.example"))
	if err != nil {
		t.Fatal(err)
	}
	var callerLine, approverLine string
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "#"))
		if strings.HasPrefix(line, "ACTION_FIREWALL_CALLER_TOKENS=") {
			callerLine = strings.TrimPrefix(line, "ACTION_FIREWALL_CALLER_TOKENS=")
		}
		if strings.HasPrefix(line, "ACTION_FIREWALL_APPROVER_TOKENS=") {
			approverLine = strings.TrimPrefix(line, "ACTION_FIREWALL_APPROVER_TOKENS=")
		}
	}
	if callerLine == "" || approverLine == "" {
		t.Fatal("missing caller/approver JSON examples in .env.example")
	}

	var callers map[string]identity.Binding
	if err := json.Unmarshal([]byte(callerLine), &callers); err != nil {
		t.Fatalf("parse .env.example caller tokens: %v", err)
	}
	if _, err := identity.NewStaticAPIKeys(callers); err != nil {
		t.Fatalf("validate .env.example caller tokens: %v", err)
	}
	var approvers map[string]identity.ApproverIdentity
	if err := json.Unmarshal([]byte(approverLine), &approvers); err != nil {
		t.Fatalf("parse .env.example approver tokens: %v", err)
	}
	if _, err := identity.NewStaticApproverTokens(approvers); err != nil {
		t.Fatalf("validate .env.example approver tokens: %v", err)
	}
}

func randomSecret(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestServeSecretMatrix(t *testing.T) {
	secretKeys := []string{
		"ACTION_FIREWALL_IDEMPOTENCY_SECRET",
		"ACTION_FIREWALL_APPROVAL_SECRET",
		"ACTION_FIREWALL_CREDENTIAL_SECRET",
	}
	publicValues := []string{
		"demo-idempotency-secret-0123456789abcdef",
		"demo-approval-secret-0123456789abcdef01",
		"demo-credential-secret-0123456789abcdef",
		"replace-with-at-least-32-random-bytes",
		"changeme-0123456789abcdef0123456789abcd",
		"change-me-0123456789abcdef0123456789abc",
		"your-super-secret-0123456789abcdef01234",
		"example-secret-0123456789abcdef01234567",
	}

	// Case 1: Demo mode + public demo secrets -> accepted.
	t.Run("demo_mode_with_demo_secrets", func(t *testing.T) {
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		t.Setenv("ACTION_FIREWALL_IDEMPOTENCY_SECRET", "demo-idempotency-secret-0123456789abcdef")
		t.Setenv("ACTION_FIREWALL_APPROVAL_SECRET", "demo-approval-secret-0123456789abcdef01")
		t.Setenv("ACTION_FIREWALL_CREDENTIAL_SECRET", "demo-credential-secret-0123456789abcdef")
		for _, k := range secretKeys {
			if _, err := loadRequiredSecret(k, auditPath, true); err != nil {
				t.Fatalf("demo mode rejected demo secret for %s: %v", k, err)
			}
		}
		if err := validateFactToken("demo-fact-token-0123456789", "http://demo-backend:8090/facts", true); err != nil {
			t.Fatalf("demo mode rejected demo fact token: %v", err)
		}
	})

	// Case 2: Non-demo mode + missing secrets -> fail-fast.
	t.Run("non_demo_missing_secrets_fail_fast", func(t *testing.T) {
		t.Setenv("ACTION_FIREWALL_DEMO_MODE", "false")
		for _, k := range secretKeys {
			t.Setenv(k, "")
		}
		t.Setenv("ACTION_FIREWALL_FACT_ENDPOINT", "http://facts.internal/facts")
		t.Setenv("ACTION_FIREWALL_FACT_TOKEN", "")
		if err := runServe([]string{"-addr", "127.0.0.1:0"}, &bytes.Buffer{}); err == nil {
			t.Fatal("expected runServe to fail fast on missing secrets in non-demo mode")
		}
		if err := validateFactToken("", "http://facts.internal/facts", false); err == nil {
			t.Fatal("expected missing fact token to fail fast when endpoint is set in non-demo mode")
		}
	})

	// Case 3: Non-demo mode + public demo/placeholder secrets -> fail-fast.
	t.Run("non_demo_public_demo_secrets_fail_fast", func(t *testing.T) {
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		for _, k := range secretKeys {
			for _, bad := range publicValues {
				t.Setenv(k, bad)
				if _, err := loadRequiredSecret(k, auditPath, false); err == nil {
					t.Fatalf("non-demo mode accepted public/placeholder %s=%q", k, bad)
				}
			}
		}
		for _, badFact := range []string{
			"demo-fact-token-0123456789",
			"replace-with-random-fact-token",
			"changeme-fact-token-1234",
			"example-fact-token-1234",
			"your-fact-token-123456",
		} {
			if err := validateFactToken(badFact, "http://facts.internal/facts", false); err == nil {
				t.Fatalf("non-demo mode accepted public/placeholder fact token %q", badFact)
			}
		}
		// Full runServe invocation with docker-compose demo secrets must also fail fast.
		t.Setenv("ACTION_FIREWALL_DEMO_MODE", "false")
		t.Setenv("ACTION_FIREWALL_IDEMPOTENCY_SECRET", "demo-idempotency-secret-0123456789abcdef")
		t.Setenv("ACTION_FIREWALL_APPROVAL_SECRET", "demo-approval-secret-0123456789abcdef01")
		t.Setenv("ACTION_FIREWALL_CREDENTIAL_SECRET", "demo-credential-secret-0123456789abcdef")
		t.Setenv("ACTION_FIREWALL_FACT_TOKEN", "demo-fact-token-0123456789")
		if err := runServe([]string{"-addr", "127.0.0.1:0"}, &bytes.Buffer{}); err == nil {
			t.Fatal("expected runServe to fail fast with public demo secrets in non-demo mode")
		}
	})

	// Case 4: Non-demo mode + independent strong random secrets -> accepted & /readyz returns 200.
	t.Run("non_demo_strong_random_secrets_ready", func(t *testing.T) {
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		s1, s2, s3, ft := randomSecret(t, 24), randomSecret(t, 24), randomSecret(t, 24), randomSecret(t, 16)
		t.Setenv("ACTION_FIREWALL_DEMO_MODE", "false")
		t.Setenv("ACTION_FIREWALL_IDEMPOTENCY_SECRET", s1)
		t.Setenv("ACTION_FIREWALL_APPROVAL_SECRET", s2)
		t.Setenv("ACTION_FIREWALL_CREDENTIAL_SECRET", s3)
		t.Setenv("ACTION_FIREWALL_FACT_TOKEN", ft)
		for _, k := range secretKeys {
			if _, err := loadRequiredSecret(k, auditPath, false); err != nil {
				t.Fatalf("non-demo mode rejected strong random %s: %v", k, err)
			}
		}
		if err := validateFactToken(ft, "http://facts.internal/facts", false); err != nil {
			t.Fatalf("non-demo mode rejected strong random fact token: %v", err)
		}

		dsn := os.Getenv("ACTION_FIREWALL_MYSQL_DSN")
		if dsn == "" {
			if os.Getenv("REQUIRE_MYSQL_TESTS") == "1" {
				t.Fatal("REQUIRE_MYSQL_TESTS=1 but ACTION_FIREWALL_MYSQL_DSN is not set")
			}
			t.Skip("ACTION_FIREWALL_MYSQL_DSN not set; skipping live /readyz check")
		}

		// Build and start the real binary in non-demo mode with strong random secrets,
		// then verify GET /readyz returns HTTP 200 and shuts down cleanly on SIGINT.
		repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(t.TempDir(), "action-firewall")
		buildCmd := exec.Command("go", "build", "-o", bin, ".")
		buildCmd.Dir = filepath.Join(repoRoot, "cmd", "action-firewall")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("build action-firewall failed: %v\n%s", err, string(out))
		}

		port := freePort(t)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		cmd := exec.Command(bin, "serve",
			"-addr", addr,
			"-definition", filepath.Join(repoRoot, "examples", "refund-demo", "action-definition.yaml"),
			"-policy", filepath.Join(repoRoot, "policies", "refund.yaml"),
			"-audit", auditPath,
			"-migrations", filepath.Join(repoRoot, "migrations"),
		)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		cmd.Stdout = &bytes.Buffer{}
		cmd.Env = append(os.Environ(),
			"ACTION_FIREWALL_DEMO_MODE=false",
			"ACTION_FIREWALL_AUTO_MIGRATE=false",
			"ACTION_FIREWALL_MYSQL_DSN="+dsn,
			"ACTION_FIREWALL_IDEMPOTENCY_SECRET="+s1,
			"ACTION_FIREWALL_APPROVAL_SECRET="+s2,
			"ACTION_FIREWALL_CREDENTIAL_SECRET="+s3,
			"ACTION_FIREWALL_FACT_ENDPOINT=http://127.0.0.1:9/facts",
			"ACTION_FIREWALL_FACT_TOKEN="+ft,
			"ACTION_FIREWALL_EXEC_ENDPOINT=http://127.0.0.1:9/execute",
			`ACTION_FIREWALL_CALLER_TOKENS={"prod-caller-tok-0123456789abcdef":{"tenant_id":"t_prod","actor":{"type":"user","id":"svc_1"}}}`,
			`ACTION_FIREWALL_APPROVER_TOKENS={"prod-approver-tok-0123456789abcdef":{"approver_id":"ops_1","tenant_id":"t_prod","allowed_routes":["*"],"can_manage":true}}`,
		)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start serve failed: %v", err)
		}
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(syscall.SIGINT)
				done := make(chan struct{})
				go func() {
					_ = cmd.Wait()
					close(done)
				}()
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					_ = cmd.Process.Kill()
				}
			}
		})

		client := &http.Client{Timeout: 2 * time.Second}
		readyURL := fmt.Sprintf("http://%s/readyz", addr)
		deadline := time.Now().Add(10 * time.Second)
		var lastErr error
		var readyOK bool
		for time.Now().Before(deadline) {
			resp, err := client.Get(readyURL)
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					readyOK = true
					break
				}
				lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			} else {
				lastErr = err
			}
			time.Sleep(150 * time.Millisecond)
		}
		if !readyOK {
			t.Fatalf("non-demo serve /readyz did not become ready: %v\nstderr:\n%s", lastErr, stderr.String())
		}
	})
}

func TestServeShadowModeZeroExecution(t *testing.T) {
	dsn := os.Getenv("ACTION_FIREWALL_MYSQL_DSN")
	if dsn == "" {
		if os.Getenv("REQUIRE_MYSQL_TESTS") == "1" {
			t.Fatal("REQUIRE_MYSQL_TESTS=1 but ACTION_FIREWALL_MYSQL_DSN is not set")
		}
		t.Skip("ACTION_FIREWALL_MYSQL_DSN not set")
	}

	tenantID := "t_shadow_" + randomSecret(t, 6)
	factToken := randomSecret(t, 16)
	var execCalls atomic.Int64

	// Local downstream stub: serves authoritative facts and counts any /execute calls.
	mux := http.NewServeMux()
	mux.Handle("POST /facts", facts.Handler(factToken, func(_ context.Context, q facts.Query) (facts.Snapshot, error) {
		snap := facts.Snapshot{
			TenantID: q.TenantID,
			Target:   q.Target,
			Facts: map[string]any{
				"owner_id":        "user_alice",
				"currency":        "CNY",
				"paid_amount":     int64(900),
				"refunded_amount": int64(0),
				"return_received": true,
			},
			SourceVersion: "orders-api-v1",
			ObservedAt:    time.Now().UTC(),
		}
		h, err := facts.Hash(snap)
		if err != nil {
			return facts.Snapshot{}, err
		}
		snap.SnapshotHash = h
		return snap, nil
	}))
	mux.HandleFunc("POST /execute", func(w http.ResponseWriter, _ *http.Request) {
		execCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"SUCCEEDED"}`))
	})
	downstream := httptest.NewServer(mux)
	defer downstream.Close()

	// Clean up test rows after serve exits.
	t.Cleanup(func() {
		db, err := mysql.Open(context.Background(), dsn)
		if err != nil {
			return
		}
		defer db.Close()
		for _, q := range []string{
			"DELETE FROM approval_grants WHERE tenant_id = ?",
			"DELETE FROM idempotency_slots WHERE tenant_id = ?",
			"DELETE FROM action_intents WHERE tenant_id = ?",
		} {
			_, _ = db.ExecContext(context.Background(), q, tenantID)
		}
	})

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "action-firewall")
	buildCmd := exec.Command("go", "build", "-o", bin, ".")
	buildCmd.Dir = filepath.Join(repoRoot, "cmd", "action-firewall")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build action-firewall failed: %v\n%s", err, string(out))
	}

	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	auditPath := filepath.Join(t.TempDir(), "shadow_serve_audit.jsonl")
	callerTok := "shadow-caller-" + randomSecret(t, 12)
	approverTok := "shadow-approver-" + randomSecret(t, 12)

	cmd := exec.Command(bin, "serve",
		"-addr", addr,
		"-definition", filepath.Join(repoRoot, "examples", "refund-demo", "action-definition.yaml"),
		"-policy", filepath.Join(repoRoot, "policies", "refund.yaml"),
		"-audit", auditPath,
		"-migrations", filepath.Join(repoRoot, "migrations"),
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Stdout = &bytes.Buffer{}
	cmd.Env = append(os.Environ(),
		"ACTION_FIREWALL_DEMO_MODE=false",
		"ACTION_FIREWALL_AUTO_MIGRATE=false",
		"ACTION_FIREWALL_SHADOW_MODE=true",
		"ACTION_FIREWALL_MYSQL_DSN="+dsn,
		"ACTION_FIREWALL_IDEMPOTENCY_SECRET="+randomSecret(t, 24),
		"ACTION_FIREWALL_APPROVAL_SECRET="+randomSecret(t, 24),
		"ACTION_FIREWALL_CREDENTIAL_SECRET="+randomSecret(t, 24),
		"ACTION_FIREWALL_FACT_ENDPOINT="+downstream.URL+"/facts",
		"ACTION_FIREWALL_FACT_TOKEN="+factToken,
		"ACTION_FIREWALL_EXEC_ENDPOINT="+downstream.URL+"/execute",
		fmt.Sprintf(`ACTION_FIREWALL_CALLER_TOKENS={"%s":{"tenant_id":"%s","actor":{"type":"user","id":"user_alice"}}}`, callerTok, tenantID),
		fmt.Sprintf(`ACTION_FIREWALL_APPROVER_TOKENS={"%s":{"approver_id":"ops_1","tenant_id":"%s","allowed_routes":["*"],"can_manage":true}}`, approverTok, tenantID),
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start shadow serve failed: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGINT)
			done := make(chan struct{})
			go func() {
				_ = cmd.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
			}
		}
	})

	client := &http.Client{Timeout: 3 * time.Second}
	baseURL := "http://" + addr
	deadline := time.Now().Add(10 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if r, err := client.Get(baseURL + "/readyz"); err == nil {
			_ = r.Body.Close()
			if r.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("shadow serve not ready\nstderr:\n%s", stderr.String())
	}

	// 1. /api/v1/meta reports shadow_mode: true.
	metaReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/meta", nil)
	metaReq.Header.Set("Authorization", "Bearer "+approverTok)
	metaRes, err := client.Do(metaReq)
	if err != nil {
		t.Fatal(err)
	}
	metaBody, _ := io.ReadAll(metaRes.Body)
	_ = metaRes.Body.Close()
	if metaRes.StatusCode != http.StatusOK || !strings.Contains(string(metaBody), `"shadow_mode":true`) {
		t.Fatalf("expected shadow_mode:true in /api/v1/meta, got %d %s", metaRes.StatusCode, string(metaBody))
	}

	// 2. Submit an allow action -> MUST return shadow_mode:true, executed:false, and execCalls == 0.
	subReq, _ := http.NewRequest(http.MethodPost, baseURL+"/v1/actions/submit", strings.NewReader(`{"tool":{"name":"refund_order","version":"1"},"target":{"type":"order","id":"ord_shadow_1"},"arguments":{"amount":200,"currency":"CNY"}}`))
	subReq.Header.Set("Authorization", "Bearer "+callerTok)
	subReq.Header.Set("Content-Type", "application/json")
	subRes, err := client.Do(subReq)
	if err != nil {
		t.Fatal(err)
	}
	subBody, _ := io.ReadAll(subRes.Body)
	_ = subRes.Body.Close()
	if subRes.StatusCode != http.StatusOK ||
		!strings.Contains(string(subBody), `"shadow_mode":true`) ||
		!strings.Contains(string(subBody), `"executed":false`) ||
		!strings.Contains(string(subBody), `"decision":"allow"`) {
		t.Fatalf("unexpected shadow submit response: %d %s", subRes.StatusCode, string(subBody))
	}
	if execCalls.Load() != 0 {
		t.Fatalf("downstream /execute MUST NOT be called in shadow mode, got %d calls", execCalls.Load())
	}

	// 3. Audit log recorded shadow:true and would_decide:allow.
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditBytes), `"shadow":true`) || !strings.Contains(string(auditBytes), `"would_decide":"allow"`) {
		t.Fatalf("shadow audit log missing expected shadow metadata: %s", string(auditBytes))
	}
}

func TestParseNotifyChannels(t *testing.T) {
	if ch, err := parseNotifyChannels(""); err != nil || ch != nil {
		t.Fatalf("empty env should return nil, nil; got %v, %v", ch, err)
	}
	ch, err := parseNotifyChannels(`{"team-db-alerts":{"type":"slack","url":"https://hooks.example.test/services/1"}}`)
	if err != nil || len(ch) != 1 {
		t.Fatalf("valid channels failed: %v, %v", ch, err)
	}
	if _, err := parseNotifyChannels(`{"bad":{"type":"irc","url":"https://hooks.example.test"}}`); err == nil {
		t.Fatal("expected unsupported type error")
	}
	if _, err := parseNotifyChannels(`{"bad":{"type":"generic","url":"javascript:alert(1)"}}`); err == nil {
		t.Fatal("expected invalid URL error")
	}
}
