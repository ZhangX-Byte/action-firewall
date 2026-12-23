package main

import (
	"bytes"
	"encoding/json"
	"errors"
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
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

const exampleActions = "../../examples/actions"

// clearSettings hides what the environment of the developer may have.
func clearSettings(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "ACTION_FIREWALL_") {
			t.Setenv(name, "")
		}
	}
}

// copyActions copies the example bundles and applies edits to them: file, old, new.
func copyActions(t *testing.T, edits ...[3]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(exampleActions)); err != nil {
		t.Fatal(err)
	}
	for _, e := range edits {
		path := filepath.Join(dir, e[0])
		if e[1] == "" { // a new file
			if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(e[2]), 0o600)); err != nil {
				t.Fatal(err)
			}
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), e[1]) {
			t.Fatalf("%s has no %q", e[0], e[1])
		}
		if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(raw), e[1], e[2])), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// A bundle with the secret of the gateway hands it to its downstream, which could sign
// approvals or messages with it then.
func TestABundleMustNotUseASecretOfTheGateway(t *testing.T) {
	const other = "6f0c9d1e7a3b4c6d8e2f1a0b9c8d7e6f"
	dir := copyActions(t, secretOfItsOwn)
	for _, name := range []string{"ACTION_FIREWALL_IDEMPOTENCY_SECRET", "ACTION_FIREWALL_APPROVAL_SECRET", "ACTION_FIREWALL_CREDENTIAL_SECRET", "ACTION_FIREWALL_WEBHOOK_SECRET"} {
		for _, global := range []string{name, name + "_PREVIOUS"} {
			for _, own := range []string{"ORDERS_SECRET", "ORDERS_SECRET_PREVIOUS"} {
				clearSettings(t)
				setenv(t, map[string]string{"ORDERS_SECRET": other, own: testWebhookSecret, global: testWebhookSecret})
				err := run([]string{"bundle", "check", dir}, nil, io.Discard)
				if err == nil || !strings.Contains(err.Error(), global) || strings.Contains(err.Error(), testWebhookSecret) {
					t.Errorf("%s = %s: %v", own, global, err)
				}
				setenv(t, map[string]string{own: "", global: ""})
			}
		}
	}
	// serve does the same, and tells the service about the webhook secret.
	clearSettings(t)
	setenv(t, map[string]string{"ORDERS_SECRET": testWebhookSecret, "ACTION_FIREWALL_WEBHOOK_SECRET": other, "ACTION_FIREWALL_WEBHOOK_SECRET_PREVIOUS": testWebhookSecret,
		"ACTION_FIREWALL_RESULT_WEBHOOK_URL": "https://hooks.internal/x"})
	_, _, signing, err := loadWebhooks(false)
	if err != nil || len(signing.Keys()) != 2 {
		t.Fatal(signing, err)
	}
	if _, err := loadBundles(dir, bundleSettings{Demo: false, FactToken: "0123456789abcdef0123", Timing: timing{CredentialTTL: time.Minute, ExecutionWindow: 5 * time.Minute, Poll: time.Second, Sweep: time.Second}}); err == nil ||
		!strings.Contains(err.Error(), "ACTION_FIREWALL_WEBHOOK_SECRET_PREVIOUS") {
		t.Errorf("serve: %v", err)
	}
}

func TestBundleCheck(t *testing.T) {
	const refund = "refund_order/bundle.yaml"
	notify := [3]string{"refund_order/policy.yaml", "approval_route: finance", "approval_route: finance\n    notify: [ops]"}
	for _, tc := range []struct {
		name     string
		edits    [][3]string
		env      map[string]string
		out, err []string
	}{
		{name: "the examples", out: []string{"note: ACTION_FIREWALL_FACT_TOKEN is not set\n", "ok: refund_order 1 in ", "ok: run_sql 1 in ", "sql/mysql", "limits: 1", "v2-"}},
		{name: "with a token", env: map[string]string{"ACTION_FIREWALL_FACT_TOKEN": "0123456789abcdef0123"}, out: []string{"ok: refund_order"}},
		{name: "a bad token", env: map[string]string{"ACTION_FIREWALL_FACT_TOKEN": "tiny-sk"}, err: []string{refund, "facts.token_env", "at least 16 bytes"}},
		{name: "a public token", env: map[string]string{"ACTION_FIREWALL_FACT_TOKEN": "demo-fact-token-0123456789"}, err: []string{"placeholder"}},
		{name: "a public token in demo mode", env: map[string]string{"ACTION_FIREWALL_DEMO_MODE": "true", "ACTION_FIREWALL_FACT_TOKEN": "demo-fact-token-0123456789"}, out: []string{"ok: run_sql"}},
		{name: "a name of the demo", edits: [][3]string{{"run_sql/definition.yaml", "name: run_sql", "name: execute_sql"}, {"run_sql/policy.yaml", "name: run_sql", "name: execute_sql"}},
			env: map[string]string{"ACTION_FIREWALL_DEMO_MODE": "true"}, err: []string{"execute_sql is already defined"}},
		{name: "a name of the gateway", edits: [][3]string{{"run_sql/definition.yaml", "name: run_sql", "name: get_action_status"}, {"run_sql/policy.yaml", "name: run_sql", "name: get_action_status"}},
			err: []string{"get_action_status is already defined"}},
		{name: "a timeout against the credential", edits: [][3]string{{refund, "timeout: 10s", "timeout: 55s"}}, err: []string{refund, "executor.timeout", "credential lifetime"}},
		{name: "the same timeout with a longer credential", edits: [][3]string{{refund, "timeout: 10s", "timeout: 55s"}},
			env: map[string]string{"ACTION_FIREWALL_CREDENTIAL_TTL": "2m"}, out: []string{"ok: refund_order"}},
		{name: "a channel without any configuration", edits: [][3]string{notify}, out: []string{`note: `, `channel "ops" is unknown`, "ok: refund_order"}},
		{name: "an unknown channel", edits: [][3]string{notify}, env: map[string]string{"ACTION_FIREWALL_NOTIFY_CHANNELS": `{"dev":{"type":"generic","url":"https://hooks.internal/x"}}`},
			err: []string{"policy.yaml", `"ops"`}},
		{name: "a directory without a bundle", edits: [][3]string{{"notes/README.md", "", "about these bundles"}}, out: []string{"note: ", "notes has no bundle.yaml and is ignored", "ok: run_sql"}},
		{name: "a secret of its own", edits: [][3]string{secretOfItsOwn}, out: []string{"note: ORDERS_SECRET: is not set\n", "ok: refund_order"}},
		{name: "with that secret", edits: [][3]string{secretOfItsOwn}, env: map[string]string{"ORDERS_SECRET": testWebhookSecret},
			out: []string{"credential key " + keys.ID([]byte(testWebhookSecret))}},
		{name: "only the previous one", edits: [][3]string{secretOfItsOwn}, env: map[string]string{"ORDERS_SECRET": "", "ORDERS_SECRET_PREVIOUS": testWebhookSecret},
			err: []string{refund, "executor.secret_env", "ORDERS_SECRET"}},
		{name: "a public secret", edits: [][3]string{secretOfItsOwn}, env: map[string]string{"ORDERS_SECRET": "demo-credential-secret-0123456789abcdef"}, err: []string{"placeholder"}},
		{name: "mistakes in both", edits: [][3]string{{refund, "exec/v2", "exec/v9"}, {"run_sql/bundle.yaml", "sql/mysql", "sql/oracle"}}, err: []string{"exec/v9", "sql/oracle"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearSettings(t)
			setenv(t, tc.env)
			var out bytes.Buffer
			err := run([]string{"bundle", "check", copyActions(t, tc.edits...)}, nil, &out)
			if (err != nil) != (tc.err != nil) {
				t.Fatalf("err = %v, output:\n%s", err, &out)
			}
			for _, want := range tc.out {
				if !strings.Contains(out.String(), want) {
					t.Errorf("%q is missing in:\n%s", want, &out)
				}
			}
			for _, want := range tc.err {
				if !strings.Contains(filepath.ToSlash(err.Error()), want) {
					t.Errorf("%q is missing in: %v", want, err)
				}
			}
			if text := fmt.Sprint(out.String(), err); strings.Contains(text, testWebhookSecret) || strings.Contains(text, "127.0.0.1") || strings.Contains(text, "tiny-sk") {
				t.Errorf("an endpoint or a token is printed: %s", text)
			}
		})
	}
	for _, args := range [][]string{{"bundle"}, {"bundle", "check"}, {"bundle", "check", "a", "b"}, {"bundle", "test", "a"}, {"bundle", "check", "-h"}} {
		if err := run(args, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if err := run([]string{"bundle", "check", t.TempDir()}, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "no bundle") {
		t.Errorf("empty directory: %v", err)
	}
}

var secretOfItsOwn = [3]string{"refund_order/bundle.yaml", "executor:\n", "executor:\n  secret_env: ORDERS_SECRET\n"}

// All of this fails before the database is touched.
func TestServeChecksItsActionsDirectory(t *testing.T) {
	good := copyActions(t)
	bad := copyActions(t, [3]string{"refund_order/bundle.yaml", "exec/v2", "exec/v9"})
	ownToken := copyActions(t, [3]string{"refund_order/bundle.yaml", "ACTION_FIREWALL_FACT_TOKEN", "ORDERS_TOKEN"}, [3]string{"run_sql/bundle.yaml", "ACTION_FIREWALL_FACT_TOKEN", "ORDERS_TOKEN"})
	ownSecret := copyActions(t, secretOfItsOwn)
	withDir := func(dir string) map[string]string { return map[string]string{"ACTION_FIREWALL_ACTIONS_DIR": dir} }
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{"with a policy", []string{"-actions-dir", good, "-policy", "x.yaml"}, nil, "-definition and -policy"},
		{"with a definition", []string{"-definition", "x.yaml"}, withDir(good), "-definition and -policy"},
		{"blank", []string{"-actions-dir", " "}, nil, "needs a directory"},
		{"missing", []string{"-actions-dir", filepath.Join(good, "nowhere")}, nil, "actions directory"},
		{"a mistake", []string{"-role", "worker"}, withDir(bad), "exec/v9"},
		{"no secret", nil, map[string]string{"ACTION_FIREWALL_ACTIONS_DIR": ownSecret, "ACTION_FIREWALL_FACT_TOKEN": "0123456789abcdef0123"}, "ORDERS_SECRET: is not set"},
		{"no token", []string{"-role", "api"}, withDir(good), "ACTION_FIREWALL_FACT_TOKEN: is not set"},
		{"an endpoint that no bundle uses needs no token", nil, map[string]string{"ACTION_FIREWALL_ACTIONS_DIR": ownToken, "ORDERS_TOKEN": "0123456789abcdef0123",
			"ACTION_FIREWALL_FACT_ENDPOINT": "https://old.internal/facts"}, "ACTION_FIREWALL_MYSQL_DSN is required"},
		{"everything right so far", nil, map[string]string{"ACTION_FIREWALL_ACTIONS_DIR": good, "ACTION_FIREWALL_FACT_TOKEN": "0123456789abcdef0123",
			"ACTION_FIREWALL_POLICY_PATH": "ignored.yaml"}, "ACTION_FIREWALL_MYSQL_DSN is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearSettings(t)
			setenv(t, map[string]string{"ACTION_FIREWALL_IDEMPOTENCY_SECRET": randomSecret(t, 24), "ACTION_FIREWALL_APPROVAL_SECRET": randomSecret(t, 24),
				"ACTION_FIREWALL_CREDENTIAL_SECRET": randomSecret(t, 24)})
			setenv(t, tc.env)
			if err := runServe(tc.args, io.Discard); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestTheAdaptersOfABundle(t *testing.T) {
	clearSettings(t)
	t.Setenv("ORDERS_TOKEN", "orders-token-0123456789")
	dir := copyActions(t, [3]string{"refund_order/bundle.yaml", "ACTION_FIREWALL_FACT_TOKEN", "ORDERS_TOKEN"},
		[3]string{"run_sql/bundle.yaml", "exec/v2", "exec/v1"}, [3]string{"run_sql/bundle.yaml", `  query_endpoint: "http://127.0.0.1:8090/query"`, ""},
		[3]string{"run_sql/bundle.yaml", "  verifies_credential: true", ""})
	times, err := loadTiming()
	if err != nil {
		t.Fatal(err)
	}
	s := bundleSettings{Timing: times, FactToken: "gateway-token-0123456789"}
	bundles, err := loadBundles(dir, s)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := firewall.New(firewall.Config{Store: memory.New(), IdempotencySecret: []byte("0123456789abcdef0123456789abcdef")})
	if err != nil {
		t.Fatal(err)
	}
	if err := registerBundles(svc, bundles, s); err != nil {
		t.Fatal(err)
	}
	refund, _ := svc.Registration("refund_order")
	sql, _ := svc.Registration("run_sql")
	if got := fmt.Sprintf("%+v", refund.Facts); !strings.Contains(got, "orders-token-0123456789") || !strings.Contains(got, "facts/v2") || !strings.Contains(got, "[amount currency]") ||
		!strings.Contains(got, "MaxAge:30s") || !strings.Contains(got, "RequireAll:true") {
		t.Errorf("facts = %s", got)
	}
	if got := fmt.Sprintf("%+v", sql.Facts); !strings.Contains(got, "gateway-token-0123456789") {
		t.Errorf("facts = %s", got)
	}
	want := executor.HTTPQueryExecutor{HTTPExecutor: executor.HTTPExecutor{Endpoint: "http://127.0.0.1:8090/execute"}, QueryEndpoint: "http://127.0.0.1:8090/query", VerifiesCredential: true}
	if refund.Executor != executor.Executor(want) {
		t.Errorf("executor = %+v", refund.Executor)
	}
	if _, canAsk := sql.Executor.(executor.Querier); canAsk {
		t.Error("exec/v1 can be asked about results")
	}
	fixtures := bundleFixtures(svc)
	for _, name := range []string{"refund", "refund_order", "run_sql"} {
		if _, err := fixtures(name); err == nil {
			t.Errorf("%s has a fixture of another policy", name)
		}
	}
	if _, err := fixtures("execute_sql"); err != nil {
		t.Error(err)
	}
}

// The example bundles in real processes: the API, a worker and the demo backend.
func TestServeWithAnActionsDirectory(t *testing.T) {
	dsn := mysqltest.Database(t, "../../migrations")
	clearSettings(t)
	const alice, coder, stranger = "bundle-caller-alice-0123456", "bundle-caller-coder-0123456", "bundle-caller-other-0123456"
	const approver = "bundle-approver-token-012345"
	factToken, credentialSecret := randomSecret(t, 16), randomSecret(t, 24)
	backend := httptest.NewServer(demobackend.New(factToken, []byte(credentialSecret)).Handler())
	defer backend.Close()
	var edits [][3]string
	for _, name := range []string{"refund_order", "run_sql"} {
		edits = append(edits, [3]string{name + "/bundle.yaml", "http://127.0.0.1:8090", backend.URL})
	}
	actions := copyActions(t, edits...)
	bin := filepath.Join(t.TempDir(), exeName("action-firewall"))
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	caller := func(tenant, agent string) string {
		return `{"tenant_id":"` + tenant + `","actor":{"type":"user","id":"user_alice"},"agent":{"type":"agent","id":"` + agent + `"}}`
	}
	setenv(t, map[string]string{
		"ACTION_FIREWALL_ACTIONS_DIR": actions, "ACTION_FIREWALL_MYSQL_DSN": dsn, "ACTION_FIREWALL_FACT_TOKEN": factToken,
		"ACTION_FIREWALL_IDEMPOTENCY_SECRET": randomSecret(t, 24), "ACTION_FIREWALL_APPROVAL_SECRET": randomSecret(t, 24),
		"ACTION_FIREWALL_CREDENTIAL_SECRET": credentialSecret,
		"ACTION_FIREWALL_CALLER_TOKENS": `{"` + alice + `":` + caller("tenant_commerce", "support-agent") + `,"` + coder + `":` + caller("tenant_engineering", "coding-agent") +
			`,"` + stranger + `":` + caller("tenant_commerce", "other-agent") + `}`,
		"ACTION_FIREWALL_APPROVER_TOKENS": `{"` + approver + `":{"approver_id":"fin_1","tenant_id":"tenant_commerce","allowed_routes":["finance"]}}`,
	})
	base, _ := startGateway(t, bin, "-role", "api")
	startGateway(t, bin, "-role", "worker")
	call := func(method, path, token, body string) (int, string, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return res.StatusCode, string(raw), out
	}
	refund := func(tool, order string, amount int) string {
		return fmt.Sprintf(`{"tool":{"name":%q},"target":{"type":"order","id":%q},"arguments":{"amount":%d,"currency":"CNY"}}`, tool, order, amount)
	}

	code, raw, done := call("POST", "/v1/actions/submit", alice, refund("refund_order", "order_ok", 499))
	if code != 200 || done["status"] != "SUCCEEDED" {
		t.Fatalf("refund = %d %s", code, raw)
	}
	id, _ := done["action_id"].(string)
	if _, raw, d := call("GET", "/api/v1/intents/"+id, approver, ""); !strings.Contains(raw, `"state":"settled"`) || !strings.Contains(raw, `"amount":499`) || d["limits"] == nil {
		t.Errorf("detail = %s", raw)
	}
	code, raw, large := call("POST", "/v2/actions", alice, refund("refund_order", "order_approve", 680))
	if code != 202 || large["state"] != "PENDING_APPROVAL" {
		t.Fatalf("large refund = %d %s", code, raw)
	}
	id, _ = large["action_id"].(string)
	if code, raw, _ := call("POST", "/api/v1/intents/"+id+"/approve", approver, `{"route_id":"finance"}`); code != 200 || !strings.Contains(raw, "SUCCEEDED") {
		t.Errorf("approve = %d %s", code, raw)
	}
	forbidden, forbiddenBody, _ := call("POST", "/v2/actions", stranger, refund("refund_order", "order_ok", 1))
	unknown, unknownBody, _ := call("POST", "/v2/actions", stranger, refund("refund_nothing", "order_ok", 1))
	if forbidden != 404 || unknown != 404 || forbiddenBody != unknownBody {
		t.Errorf("forbidden = %d %s, unknown = %d %s", forbidden, forbiddenBody, unknown, unknownBody)
	}
	sql := func(statement string) (int, string) {
		body, _ := json.Marshal(map[string]any{"tool": map[string]string{"name": "run_sql"}, "target": map[string]string{"type": "database", "id": "staging_orders_db"},
			"arguments": map[string]string{"sql": statement}})
		code, raw, _ := call("POST", "/v1/actions/submit", coder, string(body))
		return code, raw
	}
	for statement, want := range map[string]string{
		"UPDATE orders SET status = 'x' WHERE id = 42":                "SUCCEEDED",
		"UPDATE orders SET status = 'x' WHERE id = 42 OR 1 = 1":       "PENDING_APPROVAL",
		"UPDATE orders SET status = 'x' WHERE id = 42; DELETE FROM t": "SQL_MULTIPLE_STATEMENTS",
		"DROP TABLE orders":                            "SQL_STATEMENT_NOT_ALLOWED",
		"DELETE FROM customers WHERE id = 1":           "SQL_TABLE_NOT_ALLOWED",
		"UPDATE orders SET a = SLEEP(9) WHERE id = 42": "SQL_FUNCTION_NOT_ALLOWED",
	} {
		if code, raw := sql(statement); !strings.Contains(raw, want) {
			t.Errorf("%s: %d %s, want %s", statement, code, raw, want)
		}
	}
	_, active, _ := call("GET", "/api/v1/policies/active", approver, "")
	if !strings.Contains(active, "actor_day_amount") || strings.Contains(active, backend.URL) || strings.Contains(active, "FACT_TOKEN") {
		t.Errorf("active policies = %s", active)
	}
	if n := toolCount(t, base, alice); n != 2 { // refund_order and get_action_status
		t.Errorf("alice sees %d tools", n)
	}
	if n := toolCount(t, base, stranger); n != 1 {
		t.Errorf("a stranger sees %d tools", n)
	}
}

func toolCount(t *testing.T, base, token string) int {
	t.Helper()
	cs, err := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "t", Version: "1"}, nil).Connect(t.Context(), &sdkmcp.StreamableClientTransport{
		Endpoint: base + "/mcp", HTTPClient: &http.Client{Transport: bearerTransport(token)}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	list, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return len(list.Tools)
}

type bearerTransport string

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}
