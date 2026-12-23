package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"action-firewall/internal/demobackend"
	"action-firewall/internal/storage/mysqltest"
)

// What the released v0.4 has stored goes on under this version, with the same files
// and also after they have moved into a bundle (ADR 0001 section 10). It needs that
// program, so it only runs if these variables name it and its migrations:
//
//	ACTION_FIREWALL_TEST_V04_BINARY, ACTION_FIREWALL_TEST_V04_MIGRATIONS
//
// TestActionsOfV04GoOnAfterTheUpgrade in internal/firewall always runs, but only
// imitates v0.4.
func TestUpgradeFromTheReleasedV04(t *testing.T) {
	v04, oldMigrations := os.Getenv("ACTION_FIREWALL_TEST_V04_BINARY"), os.Getenv("ACTION_FIREWALL_TEST_V04_MIGRATIONS")
	if v04 == "" || oldMigrations == "" {
		t.Skip("ACTION_FIREWALL_TEST_V04_BINARY and ACTION_FIREWALL_TEST_V04_MIGRATIONS are not set")
	}
	const definition, policy = "../../examples/refund-demo/action-definition.yaml", "../../policies/refund.yaml"
	files := []string{"-definition", definition, "-policy", policy}
	bin := filepath.Join(t.TempDir(), exeName("action-firewall"))
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	for _, bundled := range []bool{false, true} {
		t.Run(fmt.Sprintf("bundled=%v", bundled), func(t *testing.T) {
			dsn := mysqltest.Empty(t)
			clearSettings(t)
			const alice, freq, reviewer = "upgrade-caller-alice-012345", "upgrade-caller-freq-0123456", "upgrade-approver-token-01234"
			factToken, credentialSecret := randomSecret(t, 16), randomSecret(t, 24)
			backend := httptest.NewServer(demobackend.New(factToken, []byte(credentialSecret)).Handler())
			defer backend.Close()
			caller := func(user string) string {
				return `{"tenant_id":"tenant_commerce","actor":{"type":"user","id":"` + user + `"}}`
			}
			setenv(t, map[string]string{
				"ACTION_FIREWALL_MYSQL_DSN": dsn, "ACTION_FIREWALL_FACT_TOKEN": factToken, "ACTION_FIREWALL_CREDENTIAL_SECRET": credentialSecret,
				"ACTION_FIREWALL_IDEMPOTENCY_SECRET": randomSecret(t, 24), "ACTION_FIREWALL_APPROVAL_SECRET": randomSecret(t, 24),
				"ACTION_FIREWALL_FACT_ENDPOINT": backend.URL + "/facts", "ACTION_FIREWALL_EXEC_ENDPOINT": backend.URL + "/execute",
				"ACTION_FIREWALL_QUERY_ENDPOINT": backend.URL + "/query",
				"ACTION_FIREWALL_CALLER_TOKENS":  `{"` + alice + `":` + caller("user_alice") + `,"` + freq + `":` + caller("user_freq") + `}`,
				"ACTION_FIREWALL_APPROVER_TOKENS": `{"` + reviewer + `":{"approver_id":"admin","tenant_id":"tenant_commerce","allowed_routes":["*"],
					"can_manage":true}}`,
			})
			base, prefer := "", ""
			call := func(method, path, token, body string) map[string]any {
				t.Helper()
				req, err := http.NewRequest(method, base+path, strings.NewReader(body))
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
				if err := json.Unmarshal(raw, &out); err != nil || res.StatusCode >= 300 {
					t.Fatalf("%s %s = %d %s", method, path, res.StatusCode, raw)
				}
				return out
			}
			submit := func(token, order string, amount int, want string) string {
				t.Helper()
				out := call("POST", "/v2/actions", token, fmt.Sprintf(
					`{"tool":{"name":"refund_order"},"target":{"type":"order","id":%q},"arguments":{"amount":%d,"currency":"CNY"}}`, order, amount))
				if out["state"] != want {
					t.Fatalf("%s = %v, want %s", order, out, want)
				}
				return out["action_id"].(string)
			}

			// v0.4 without a worker, so that a permitted action stays APPROVED.
			migrate := exec.Command(v04, "migrate", "-migrations", oldMigrations)
			if out, err := migrate.CombinedOutput(); err != nil {
				t.Fatalf("migrate: %v\n%s", err, out)
			}
			var stop func()
			base, stop = startGateway(t, v04, append(files, "-role", "api")...)
			approved := submit(alice, "order_ok", 300, "APPROVED")
			pending := submit(alice, "order_approve", 680, "PENDING_APPROVAL")
			quarantined := ""
			for i := 1; i <= 6 && quarantined == ""; i++ {
				out := call("POST", "/v2/actions", freq, fmt.Sprintf(
					`{"tool":{"name":"refund_order"},"target":{"type":"order","id":"order_freq_%d"},"arguments":{"amount":10,"currency":"CNY"}}`, i))
				if out["state"] == "QUARANTINED" {
					quarantined = out["action_id"].(string)
				}
			}
			if quarantined == "" {
				t.Fatal("nothing was quarantined")
			}
			versionOf := func(id string) string {
				return call("GET", "/api/v1/intents/"+id, reviewer, "")["intent"].(map[string]any)["policy_version"].(string)
			}
			v1 := versionOf(pending)
			if strings.HasPrefix(v1, "v2-") {
				t.Fatalf("v0.4 made the version %s", v1)
			}
			stop()

			// The upgrade.
			if out, err := exec.Command(bin, "migrate", "-migrations", "../../migrations").CombinedOutput(); err != nil || !strings.Contains(string(out), "006_") {
				t.Fatalf("migrate: %v\n%s", err, out)
			}
			args := files
			if bundled {
				dir := t.TempDir()
				for name, from := range map[string]string{"definition.yaml": definition, "policy.yaml": policy} {
					raw, err := os.ReadFile(from)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.MkdirAll(filepath.Join(dir, "refund"), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, "refund", name), raw, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(filepath.Join(dir, "refund", "bundle.yaml"), []byte(`
apiVersion: actionfirewall/v1
kind: ActionBundle
definition: definition.yaml
policy: policy.yaml
access: {tenants: [tenant_commerce], callers: [user_alice, user_freq]}
facts: {protocol: facts/v1, endpoint: "`+backend.URL+`/facts", token_env: ACTION_FIREWALL_FACT_TOKEN}
executor: {protocol: exec/v2, endpoint: "`+backend.URL+`/execute", query_endpoint: "`+backend.URL+`/query"}
approval: {allow_self_approval: true}
`), 0o600); err != nil {
					t.Fatal(err)
				}
				args = []string{"-actions-dir", dir}
			}
			base, _ = startGateway(t, bin, args...)

			// The slots of v0.4 are known: a repeated submission waits for the first one.
			prefer = "wait=20"
			if again := submit(alice, "order_ok", 300, "SUCCEEDED"); again != approved {
				t.Errorf("a repeated submission became %s", again)
			}
			if out := call("POST", "/api/v1/intents/"+pending+"/approve", reviewer, `{"route_id":"finance"}`); out["executed"] != true {
				t.Errorf("waiting for approval: %v", out)
			}
			call("POST", "/api/v1/intents/"+quarantined+"/release-quarantine", reviewer, `{"mode":"recheck","reason":"checked"}`)
			if out := call("GET", "/v2/actions/"+quarantined, freq, ""); out["state"] != "SUCCEEDED" {
				t.Errorf("quarantined: %v", out)
			}
			for _, id := range []string{approved, pending, quarantined} {
				if v := versionOf(id); v != v1 {
					t.Errorf("%s has the version %s now", id, v)
				}
				if chain := call("GET", "/api/v1/intents/"+id+"/timeline", reviewer, "")["chain"].(map[string]any); chain["verified"] != true {
					t.Errorf("chain of %s = %v", id, chain)
				}
			}
			if v := versionOf(submit(alice, "order_ok", 100, "REJECTED")); !strings.HasPrefix(v, "v2-") {
				t.Errorf("a new action has the version %s", v)
			}
			if out, err := exec.Command(bin, "audit", "verify").CombinedOutput(); err != nil {
				t.Errorf("audit verify: %v\n%s", err, out)
			}
		})
	}
}
