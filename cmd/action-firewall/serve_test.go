package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"action-firewall/internal/identity"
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
