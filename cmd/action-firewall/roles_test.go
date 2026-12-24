package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// The API and the worker as separate processes that share only the database.
func TestServeInSeparateRoles(t *testing.T) {
	dsn := mysqltest.Database(t, "../../migrations")
	const caller, approver = "roles-caller-token-0123456789", "roles-approver-token-0123456"
	factToken, credentialSecret := randomSecret(t, 16), randomSecret(t, 24)
	backend := httptest.NewServer(demobackend.New(factToken, []byte(credentialSecret)).Handler())
	defer backend.Close()
	dir := t.TempDir()
	bin := filepath.Join(dir, exeName("action-firewall"))
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	env := append(os.Environ(),
		"ACTION_FIREWALL_DEMO_MODE=false", "ACTION_FIREWALL_AUTO_MIGRATE=false", "ACTION_FIREWALL_MYSQL_DSN="+dsn,
		"ACTION_FIREWALL_IDEMPOTENCY_SECRET="+randomSecret(t, 24), "ACTION_FIREWALL_APPROVAL_SECRET="+randomSecret(t, 24),
		"ACTION_FIREWALL_CREDENTIAL_SECRET="+credentialSecret, "ACTION_FIREWALL_FACT_TOKEN="+factToken,
		"ACTION_FIREWALL_FACT_ENDPOINT="+backend.URL+"/facts", "ACTION_FIREWALL_EXEC_ENDPOINT="+backend.URL+"/execute",
		"ACTION_FIREWALL_QUERY_ENDPOINT="+backend.URL+"/query", "ACTION_FIREWALL_VERIFIES_CREDENTIAL=true",
	)
	tokens := []string{
		`ACTION_FIREWALL_CALLER_TOKENS={"` + caller + `":{"tenant_id":"tenant_commerce","actor":{"type":"user","id":"user_alice"}}}`,
		`ACTION_FIREWALL_APPROVER_TOKENS={"` + approver + `":{"approver_id":"fin_1","tenant_id":"tenant_commerce","allowed_routes":["finance"]}}`,
	}
	get := func(url string) int {
		res, err := http.Get(url)
		if err != nil {
			return 0
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	start := func(role string, extra ...string) (base string) {
		t.Helper()
		base = fmt.Sprintf("127.0.0.1:%d", freePort(t))
		cmd := exec.Command(bin, "serve", "-role", role, "-addr", base, "-audit", "off",
			"-definition", "../../examples/refund-demo/action-definition.yaml", "-policy", "../../policies/refund.yaml")
		logs := &lockedBuffer{}
		cmd.Env, cmd.Stdout, cmd.Stderr = append(env, extra...), logs, logs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { stopProcess(cmd) })
		base = "http://" + base
		for deadline := time.Now().Add(15 * time.Second); get(base+"/readyz") != 200; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s is not ready:\n%s", role, logs)
			}
		}
		return base
	}
	api := start("api", tokens...)
	call := func(method, path, token, prefer, body string, status int) map[string]any {
		t.Helper()
		req, err := http.NewRequest(method, api+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Prefer", prefer)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil || res.StatusCode != status {
			t.Fatalf("%s %s = %d %s, want %d", method, path, res.StatusCode, raw, status)
		}
		return out
	}
	refund := func(order string, amount int) string {
		return fmt.Sprintf(`{"tool":{"name":"refund_order"},"target":{"type":"order","id":%q},"arguments":{"amount":%d,"currency":"CNY"}}`, order, amount)
	}

	queued := call("POST", "/v2/actions", caller, "", refund("order_ok", 499), 202)
	if queued["state"] != "APPROVED" {
		t.Fatalf("without a worker = %v", queued)
	}
	worker := start("worker") // needs no tokens: it answers nobody
	if get(worker+"/v2/actions/x") != 404 || get(worker+"/api/v1/meta") != 404 || get(worker+"/mcp") != 404 {
		t.Error("the worker offers an API")
	}
	done := call("POST", "/v1/actions/submit", caller, "", refund("order_ok", 499), 200)
	if done["status"] != "SUCCEEDED" || done["replayed"] != true || done["action_id"] != queued["action_id"] {
		t.Fatalf("replay = %v", done)
	}

	pending := call("POST", "/v2/actions", caller, "wait=30", refund("order_approve", 680), 202)
	id, _ := pending["action_id"].(string)
	approved := call("POST", "/api/v1/intents/"+id+"/approve", approver, "", `{"route_id":"finance"}`, 200)
	if approved["executed"] != true || approved["intent"].(map[string]any)["state"] != "SUCCEEDED" {
		t.Fatalf("approved = %v", approved)
	}
	history := call("GET", "/api/v1/intents/"+id+"/timeline", approver, "", "", 200)
	if chain := history["chain"].(map[string]any); chain["verified"] != true || len(history["events"].([]any)) != 5 {
		t.Fatalf("timeline = %v", history)
	}

	pending = call("POST", "/v2/actions", caller, "", refund("order_dual", 5200), 202)
	id, _ = pending["action_id"].(string)
	if got := call("POST", "/v2/actions/"+id+"/cancel", caller, "", "", 200); got["state"] != "REJECTED" || got["reason_code"] != "CALLER_CANCELLED" {
		t.Fatalf("cancelled = %v", got)
	}

	db, err := mysql.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("DROP TABLE outbox_events"); err != nil {
		t.Fatal(err)
	}
	if get(api+"/readyz") != 503 || get(worker+"/readyz") != 503 || get(worker+"/healthz") != 200 {
		t.Error("ready although the database cannot be used")
	}
}

func TestServeFailsIfThePortIsTaken(t *testing.T) {
	dsn := mysqltest.Database(t, "../../migrations")
	taken := httptest.NewServer(http.NotFoundHandler())
	defer taken.Close()
	setenv(t, map[string]string{"ACTION_FIREWALL_DEMO_MODE": "true", "ACTION_FIREWALL_MYSQL_DSN": dsn, "ACTION_FIREWALL_AUTO_MIGRATE": "false"})
	err := runServe([]string{"-addr", taken.Listener.Addr().String(), "-audit", filepath.Join(t.TempDir(), "audit.jsonl"),
		"-definition", "../../examples/refund-demo/action-definition.yaml", "-policy", "../../policies/refund.yaml"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("runServe() = %v", err)
	}
}

func TestSeparateRolesNeedCommonSecrets(t *testing.T) {
	setenv(t, map[string]string{"ACTION_FIREWALL_DEMO_MODE": "true", "ACTION_FIREWALL_MYSQL_DSN": "x", "ACTION_FIREWALL_IDEMPOTENCY_SECRET": ""})
	for _, role := range []string{"api", "worker"} {
		if err := runServe([]string{"-role", role}, io.Discard); err == nil || !strings.Contains(err.Error(), "ACTION_FIREWALL_IDEMPOTENCY_SECRET") {
			t.Errorf("%s: %v", role, err)
		}
	}
	if err := runServe([]string{"-role", "both"}, io.Discard); err == nil || !strings.Contains(err.Error(), "role") {
		t.Errorf("unknown role: %v", err)
	}
}
