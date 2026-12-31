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
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

// What an earlier version has stored goes on under this one, with the same files, after
// they have moved into a bundle (ADR 0001 section 10), and with changed ones (section 11).
// It needs that program, so it only runs if these variables name it and its migrations:
//
//	ACTION_FIREWALL_TEST_V04_BINARY, ACTION_FIREWALL_TEST_V04_MIGRATIONS
//	ACTION_FIREWALL_TEST_V05_BINARY, ACTION_FIREWALL_TEST_V05_MIGRATIONS
//
// The upgrade tests in internal/firewall always run, but only imitate those versions.
func TestUpgradeFromTheReleasedV04(t *testing.T) { testUpgrade(t, "V04") }
func TestUpgradeFromTheReleasedV05(t *testing.T) { testUpgrade(t, "V05") }

// Release qualification supplies both the binaries and their own migrations.
// Run the same in-flight scenarios as for the earlier installation formats.
func TestUpgradeToWorkspaceConsole(t *testing.T) {
	for _, version := range []string{"V16", "V19"} {
		t.Run(version, func(t *testing.T) { testUpgrade(t, version) })
	}
}

func testUpgrade(t *testing.T, version string) {
	names := [2]string{"ACTION_FIREWALL_TEST_" + version + "_BINARY", "ACTION_FIREWALL_TEST_" + version + "_MIGRATIONS"}
	old, oldMigrations := os.Getenv(names[0]), os.Getenv(names[1])
	if old == "" || oldMigrations == "" {
		t.Skipf("%s and %s are not set", names[0], names[1])
	}
	const definition, policy = "../../examples/refund-demo/action-definition.yaml", "../../policies/refund.yaml"
	files := []string{"-definition", definition, "-policy", policy}
	bin := filepath.Join(t.TempDir(), exeName("action-firewall"))
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	for _, variant := range []string{"same files", "bundled", "changed files"} {
		bundled, changed := variant == "bundled", variant == "changed files"
		t.Run(variant, func(t *testing.T) {
			dsn := mysqltest.Empty(t)
			clearSettings(t)
			const alice, freq, reviewer = "upgrade-caller-alice-012345", "upgrade-caller-freq-0123456", "upgrade-approver-token-01234"
			factToken, credentialSecret := randomSecret(t, 16), randomSecret(t, 24)
			service := demobackend.New(factToken, []byte(credentialSecret))
			backend := httptest.NewServer(service.Handler())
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
			answer := func(method, path, token, body string) (int, map[string]any) {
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
				if err := json.Unmarshal(raw, &out); err != nil {
					t.Fatalf("%s %s = %d %s", method, path, res.StatusCode, raw)
				}
				return res.StatusCode, out
			}
			call := func(method, path, token, body string) map[string]any {
				t.Helper()
				status, out := answer(method, path, token, body)
				if status >= 300 {
					t.Fatalf("%s %s = %d %v", method, path, status, out)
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

			// The old version without a worker, so that a permitted action stays APPROVED.
			migrate := exec.Command(old, "migrate", "-migrations", oldMigrations)
			if out, err := migrate.CombinedOutput(); err != nil {
				t.Fatalf("migrate: %v\n%s", err, out)
			}
			var stop func()
			var uncertain string
			if (version == "V16" || version == "V19") && !bundled && !changed {
				// Commit the downstream effect under the older binary, but lose
				// its reply. Only the new worker may reconcile this attempt.
				service.SetFault("order_dual", demobackend.Fault{DropResponse: true})
				base, stop = startGateway(t, old, files...)
				prefer = "wait=20"
				uncertain = submit(alice, "order_dual", 120, "UNKNOWN")
				stop()
				prefer = ""
			}
			base, stop = startGateway(t, old, append(files, "-role", "api")...)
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
			intent := func(id string) map[string]any {
				return call("GET", "/api/v1/intents/"+id, reviewer, "")["intent"].(map[string]any)
			}
			versionOf := func(id string) string { return intent(id)["policy_version"].(string) }
			v1 := versionOf(pending)
			if strings.HasPrefix(v1, "v2-") != (version != "V04") {
				t.Fatalf("%s made the version %s", version, v1)
			}
			stop()

			// The upgrade.
			wantMigration := map[string]string{"V04": "007_", "V05": "007_", "V16": "013_", "V19": "0 new migrations"}[version]
			if out, err := exec.Command(bin, "migrate", "-migrations", "../../migrations").CombinedOutput(); err != nil || !strings.Contains(string(out), wantMigration) {
				t.Fatalf("migrate: %v\n%s", err, out)
			}
			args := files
			if changed {
				raw, err := os.ReadFile(policy)
				if err != nil {
					t.Fatal(err)
				}
				lower := filepath.Join(t.TempDir(), "policy.yaml")
				if err := os.WriteFile(lower, bytes.ReplaceAll(raw, []byte("500"), []byte("400")), 0o600); err != nil {
					t.Fatal(err)
				}
				args = []string{"-definition", definition, "-policy", lower}
			}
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
			base, stop = startGateway(t, bin, args...)

			// The slots of the old version are known: a repeated submission waits for the first one.
			prefer = "wait=20"
			if again := submit(alice, "order_ok", 300, "SUCCEEDED"); again != approved {
				t.Errorf("a repeated submission became %s", again)
			}
			release := func() {
				t.Helper()
				call("POST", "/api/v1/intents/"+quarantined+"/release-quarantine", reviewer, `{"mode":"recheck","reason":"checked"}`)
			}
			if changed {
				// What people saw does not count for other rules, so they are asked again.
				if status, out := answer("POST", "/api/v1/intents/"+pending+"/approve", reviewer, `{"route_id":"finance","expected_round":1}`); status != http.StatusConflict {
					t.Errorf("approved what was asked under the old files: %d %v", status, out)
				}
				for deadline := time.Now().Add(30 * time.Second); intent(pending)["approval_round"] != 2.0; time.Sleep(50 * time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatalf("not evaluated again: %v", intent(pending))
					}
				}
				release()
				if it := intent(quarantined); it["state"] != "QUARANTINED" || it["policy_version"] == v1 {
					t.Errorf("released under the old files: %v", it)
				}
			}
			if out := call("POST", "/api/v1/intents/"+pending+"/approve", reviewer, `{"route_id":"finance"}`); out["executed"] != true {
				t.Errorf("waiting for approval: %v", out)
			}
			release()
			if out := call("GET", "/v2/actions/"+quarantined, freq, ""); out["state"] != "SUCCEEDED" {
				t.Errorf("quarantined: %v", out)
			}
			for _, id := range []string{approved, pending, quarantined} {
				if v := versionOf(id); (v != v1) != changed {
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
			if (version == "V16" || version == "V19") && !bundled && !changed {
				for deadline := time.Now().Add(65 * time.Second); intent(uncertain)["state"] != "SUCCEEDED"; time.Sleep(200 * time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatal("prior UNKNOWN did not reconcile")
					}
				}
				if chain := call("GET", "/api/v1/intents/"+uncertain+"/timeline", reviewer, "")["chain"].(map[string]any); chain["verified"] != true {
					t.Fatal("unverified UNKNOWN chain")
				}
				stop()
				base, stop = startGateway(t, old, files...)
				if again := submit(alice, "order_ok", 300, "SUCCEEDED"); again != approved || versionOf(pending) != v1 {
					t.Error("rollback lost a slot or changed policy provenance")
				}
				if again := submit(alice, "order_dual", 120, "SUCCEEDED"); again != uncertain {
					t.Fatal("rollback lost reconciled slot")
				}
				journal := service.Journal()
				for _, rows := range [][]demobackend.Execution{journal.Received, journal.Applied} {
					n := 0
					for _, row := range rows {
						if row.TargetID == "order_dual" {
							n++
						}
					}
					if n != 1 {
						t.Fatalf("expected exactly one original write, got %d", n)
					}
				}
				stop()
			}
		})
	}
}
