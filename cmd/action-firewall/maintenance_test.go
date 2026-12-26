package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/metrics"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"

	"go.yaml.in/yaml/v3"
)

func TestMaintenanceSettings(t *testing.T) {
	off := map[string]string{"ACTION_FIREWALL_OUTBOX_RETENTION": "", "ACTION_FIREWALL_ANCHOR_DIR": "", "ACTION_FIREWALL_ANCHOR_WEBHOOK_URL": "",
		"ACTION_FIREWALL_METRICS_ADDR": "", "ACTION_FIREWALL_WEBHOOK_SECRET": "", "ACTION_FIREWALL_WEBHOOK_SECRET_PREVIOUS": ""}
	setenv(t, off)
	if m, err := loadMaintenance(":8080", false); err != nil || m != (maintenance{OutboxRetention: 720 * time.Hour}) {
		t.Errorf("without settings: %+v, %v", m, err)
	}
	for name, tc := range map[string]struct {
		env map[string]string
		bad string // in the error; empty if accepted
	}{
		"short retention":      {map[string]string{"ACTION_FIREWALL_OUTBOX_RETENTION": "1h"}, "ACTION_FIREWALL_OUTBOX_RETENTION"},
		"endless retention":    {map[string]string{"ACTION_FIREWALL_OUTBOX_RETENTION": "100000h"}, "ACTION_FIREWALL_OUTBOX_RETENTION"},
		"retention in days":    {map[string]string{"ACTION_FIREWALL_OUTBOX_RETENTION": "30d"}, "ACTION_FIREWALL_OUTBOX_RETENTION"},
		"a week":               {map[string]string{"ACTION_FIREWALL_OUTBOX_RETENTION": "168h"}, ""},
		"unsigned webhook":     {map[string]string{"ACTION_FIREWALL_ANCHOR_WEBHOOK_URL": "https://x.internal/a"}, "ACTION_FIREWALL_WEBHOOK_SECRET"},
		"webhook":              {map[string]string{"ACTION_FIREWALL_ANCHOR_WEBHOOK_URL": "https://x.internal/a", "ACTION_FIREWALL_WEBHOOK_SECRET": testWebhookSecret}, ""},
		"metrics without port": {map[string]string{"ACTION_FIREWALL_METRICS_ADDR": "9464"}, "ACTION_FIREWALL_METRICS_ADDR"},
		"metrics on the API":   {map[string]string{"ACTION_FIREWALL_METRICS_ADDR": ":8080"}, "ACTION_FIREWALL_METRICS_ADDR"},
		"metrics":              {map[string]string{"ACTION_FIREWALL_METRICS_ADDR": ":9464"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			setenv(t, off)
			setenv(t, tc.env)
			m, err := loadMaintenance(":8080", false)
			if tc.bad == "" && err != nil || tc.bad != "" && (err == nil || !strings.Contains(err.Error(), tc.bad)) {
				t.Fatalf("%+v, %v", m, err)
			}
			if err != nil && strings.Contains(err.Error(), "x.internal") {
				t.Errorf("the address may be a secret: %v", err)
			}
			if (m.AnchorWebhook != nil) != (m.signingKeys(nil) != nil) {
				t.Error("nobody checks that a bundle does not have the secret of the webhook")
			}
		})
	}

	setenv(t, off)
	_, _, err := maintain(memory.New(), maintenance{AnchorDir: filepath.Join(t.TempDir(), "missing")}, "test", newGatewayMetrics(nil))
	if err == nil || !strings.Contains(err.Error(), "ACTION_FIREWALL_ANCHOR_DIR") {
		t.Errorf("a directory that is not mounted: %v", err)
	}
}

func TestFailedJobsAreCounted(t *testing.T) {
	registry := metrics.New()
	jobs, deliver, err := maintain(failingStore{memory.New()}, maintenance{OutboxRetention: time.Hour}, "test", newGatewayMetrics(registry))
	if err != nil || deliver != nil {
		t.Fatal(deliver, err)
	}
	for _, job := range jobs {
		if err := job.Run(t.Context()); err == nil {
			t.Errorf("%s did not fail", job.Name)
		}
		if line := `action_firewall_job_failures_total{task="` + job.Name + `"} 1`; !strings.Contains(string(registry.Text()), line) {
			t.Errorf("no %s", line)
		}
	}
}

type failingStore struct{ ports.Store }

var errNoDatabase = errors.New("no database")

func (failingStore) CloseAnchor(context.Context, ports.CloseAnchorInput) (ports.Anchor, bool, error) {
	return ports.Anchor{}, false, errNoDatabase
}
func (failingStore) LastVerification(context.Context) (ports.Verification, bool, error) {
	return ports.Verification{}, false, errNoDatabase
}
func (failingStore) PurgeOutbox(context.Context, ports.PurgeOutboxInput) (int, error) {
	return 0, errNoDatabase
}

// ---------------------------------------------------------------------------
// Sign-in

const oidcFile = `issuers:
  - issuer: %[1]s
    audience: gateway-callers
    algorithms: [ES256]
    jwks_url: %[1]s/keys
    callers: {tenant: acme, principal_claim: sub}
  - issuer: %[1]s
    audience: gateway-approvers
    algorithms: [ES256]
    jwks_url: %[1]s/keys
    approvers: {tenant: acme, principal_claim: sub, roles_claim: groups, roles: {finance: {routes: [finance]}}}
`

func TestSignInSettings(t *testing.T) {
	t.Setenv("ACTION_FIREWALL_OIDC_CONFIG", "")
	if p, err := loadSignIn(false); p != nil || err != nil {
		t.Errorf("without a file: %v, %v", p, err)
	}
	good := fmt.Sprintf(oidcFile, "https://login.example")
	for name, tc := range map[string]struct {
		text string
		demo bool
		says string
	}{
		"good":          {text: good},
		"demo":          {text: good, demo: true, says: "ACTION_FIREWALL_DEMO_MODE"},
		"wrong field":   {text: strings.Replace(good, "audience: gateway-callers", "audience: ''", 1), says: "issuers[0].audience"},
		"unknown field": {text: strings.Replace(good, "audience: gateway-callers", "client_secret: hunter2", 1), says: "client_secret"},
		"no secret":     {text: strings.TrimRight(good, "\n") + "\n    sign_in: {name: Company, client_id: gateway-approvers, client_secret_env: AF_TEST_CLIENT_SECRET}\n", says: "AF_TEST_CLIENT_SECRET is not set"},
		"wrong type":    {text: strings.Replace(good, "algorithms: [ES256]", "algorithms: hunter2", 1), says: "line 4"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "oidc.yaml")
			if err := os.WriteFile(path, []byte(tc.text), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("ACTION_FIREWALL_OIDC_CONFIG", path)
			p, err := loadSignIn(tc.demo)
			if tc.says == "" {
				if err != nil || !p.HasCallers() || !p.HasApprovers() {
					t.Fatal(p, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.says) || !strings.Contains(err.Error(), "ACTION_FIREWALL_OIDC_CONFIG") || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("error %v", err)
			}
			if !tc.demo && !strings.Contains(err.Error(), "oidc.yaml") {
				t.Errorf("does not name the file: %v", err)
			}
		})
	}
	t.Setenv("ACTION_FIREWALL_OIDC_CONFIG", filepath.Join(t.TempDir(), "missing.yaml"))
	if _, err := loadSignIn(false); err == nil || !strings.Contains(err.Error(), "missing.yaml") {
		t.Errorf("a missing file: %v", err)
	}
}

func TestSignInNextToStaticTokens(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		point, _ := key.PublicKey.Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
			"x": b64(point[1:33]), "y": b64(point[33:])}}})
	}))
	defer issuer.Close()
	token := func(audience string) string {
		claims, _ := json.Marshal(map[string]any{"iss": issuer.URL, "aud": audience, "sub": "mia", "groups": []string{"finance"},
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()})
		text := b64([]byte(`{"alg":"ES256","kid":"k1","typ":"JWT"}`)) + "." + b64(claims)
		sum := sha256.Sum256([]byte(text))
		r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return text + "." + b64(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
	}
	path := filepath.Join(t.TempDir(), "oidc.yaml")
	if err := os.WriteFile(path, fmt.Appendf(nil, oidcFile, issuer.URL), 0o600); err != nil {
		t.Fatal(err)
	}
	setenv(t, map[string]string{"ACTION_FIREWALL_OIDC_CONFIG": path, "ACTION_FIREWALL_CALLER_TOKENS": "", "ACTION_FIREWALL_APPROVER_TOKENS": ""})
	signIn, err := loadSignIn(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := loadTokenMaps(false, nil); err == nil {
		t.Error("nobody could sign in")
	}
	if _, _, _, err := loadTokenMaps(false, signIn); err != nil {
		t.Errorf("the maps are not needed: %v", err)
	}

	const caller, approver = "static-caller-token-01234", "static-approver-token-0123"
	svc, err := firewall.New(firewall.Config{Store: memory.New(), IdempotencySecret: []byte(testWebhookSecret), Queued: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := registerEmbeddedRefund(svc, "http://127.0.0.1:1/facts", "a-fact-token-of-a-test", "http://127.0.0.1:1/execute"); err != nil {
		t.Fatal(err)
	}
	h, err := newConsole(serverConfig{SignIn: signIn,
		CallerTokens:   map[string]identity.Binding{caller: {TenantID: "acme", Actor: envelope.Principal{Type: "user", ID: "bot"}}},
		ApproverTokens: map[string]identity.ApproverIdentity{approver: {ApproverID: "leo", TenantID: "acme", AllowedRoutes: []string{"finance"}}},
	}, svc, func(context.Context) error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, token string
		status      int
	}{
		{"/v2/actions/act_x", caller, 404}, {"/v2/actions/act_x", token("gateway-callers"), 404},
		{"/v2/actions/act_x", token("gateway-approvers"), 401}, {"/v2/actions/act_x", "nonsense-token-0123456789", 401},
		{"/api/v1/intents/act_x", approver, 404}, {"/api/v1/intents/act_x", token("gateway-approvers"), 404},
		{"/api/v1/intents/act_x", token("gateway-callers"), 401},
	} {
		req := httptest.NewRequest("GET", tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("%s with %.20s... = %d %s, want %d", tc.path, tc.token, rec.Code, rec.Body, tc.status)
		}
	}
}

// ---------------------------------------------------------------------------
// Metrics

func TestGatewayMetrics(t *testing.T) {
	registry := metrics.New()
	m := newGatewayMetrics(registry)
	tools := map[string]bool{"refund": true}
	m.tools.Store(&tools)
	m.Submitted("refund", "allow")
	m.Submitted("made-up-by-a-caller", "deny")
	m.Executed("refund", staging.Succeeded, true, 300*time.Millisecond)
	m.Executed("refund", staging.Unknown, true, time.Second)
	m.Executed("refund", staging.Failed, false, 0)
	m.LeaseExpired("refund", staging.Unknown)
	m.LeaseExpired("refund", staging.Quarantined)
	m.Reconciled("refund", "exhausted")
	m.Delivered("anchor", "dead")
	m.WatchEvalError("refund", "evaluation_error")
	m.WatchEvalError("refund", "rule_cost_exceeded")
	m.WatchEvalError("made-up-by-a-caller", "timeout")
	if err := (shadowCounter{memory.New(), m}).AddShadowCounts(t.Context(), []ports.ShadowCount{
		{ToolName: "refund", ReleaseID: "r", Hour: time.Now().UTC().Truncate(time.Hour), Active: "allow", Shadow: "allow", Evaluations: 3},
		{ToolName: "refund", ReleaseID: "r", Hour: time.Now().UTC().Truncate(time.Hour), Active: "allow", Shadow: "deny", Evaluations: 2},
	}); err != nil {
		t.Fatal(err)
	}
	if err := (repeatCounter{deadlockedDB{}, m.repeated}).InTx(t.Context(), func(lifecycle.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	text := string(registry.Text())
	for _, line := range []string{
		`action_firewall_submissions_total{tool="refund",decision="allow"} 1`, `action_firewall_submissions_total{tool="other",decision="deny"} 1`,
		`action_firewall_executions_total{tool="refund",outcome="succeeded"} 1`, `action_firewall_executions_total{tool="refund",outcome="unknown"} 1`,
		`action_firewall_executions_total{tool="refund",outcome="not_sent"} 1`, `action_firewall_execution_duration_seconds_count{tool="refund"} 2`,
		`action_firewall_leases_expired_total{tool="refund",work="execution"} 1`, `action_firewall_leases_expired_total{tool="refund",work="recheck"} 1`,
		`action_firewall_reconciliations_total{tool="refund",result="exhausted"} 1`, `action_firewall_deliveries_total{kind="anchor",result="dead"} 1`,
		`action_firewall_shadow_evaluations_total{tool="refund",result="same"} 3`, `action_firewall_shadow_evaluations_total{tool="refund",result="different"} 2`,
		`action_firewall_transactions_repeated_total 2`,
		`action_firewall_watch_eval_errors_total{tool="refund",reason="evaluation_error"} 1`,
		`action_firewall_watch_eval_errors_total{tool="refund",reason="rule_cost_exceeded"} 1`,
		`action_firewall_watch_eval_errors_total{tool="other",reason="timeout"} 1`,
	} {
		if !strings.Contains(text, line+"\n") {
			t.Errorf("no %s", line)
		}
	}
	if strings.Contains(text, "made-up") {
		t.Error("a caller can choose label values")
	}
	off := newGatewayMetrics(nil) // must not panic
	off.Submitted("refund", "allow")
	off.Executed("refund", staging.Succeeded, true, time.Second)
	off.WatchEvalError("refund", "evaluation_error")
	off.jobFailed("anchors")
}

// TestWatchEvalErrorMetricEndpoint verifies P2-1 end-to-end against a live /metrics
// HTTP listener: Watch evaluation errors increment action_firewall_watch_eval_errors_total
// on initial submission, normal Watch submissions do not increment it, idempotent
// replays do not double-count, and /metrics never exposes sensitive or high-cardinality values.
func TestWatchEvalErrorMetricEndpoint(t *testing.T) {
	registry := metrics.New()
	m := newGatewayMetrics(registry)
	addr, stop, err := serveMetrics("127.0.0.1:0", registry)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	def, err := envelope.LoadActionDefinition([]byte(`
tool: { name: execute_sql, version: "1" }
target_type: database
arguments:
  required: [sql]
  properties:
    sql: { type: string, max_length: 32768 }
idempotency: { key_arguments: [sql] }
facts: { requested: [environment] }
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Compile([]byte(`
tool: { name: execute_sql, version: "1" }
policies:
  - id: allow-stg
    condition: 'facts["environment"] == "staging"'
    decision: allow
    reason_code: STG_OK
`), def)
	if err != nil {
		t.Fatal(err)
	}
	wErr, err := watch.Compile([]byte(`
apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: watch-secret-id-999
    name: Secret Watch Name XYZ
    severity: warning
    condition: 'action.arguments["sql"] > 100'
  - id: watch-over-cost
    name: Over cost rule
    severity: warning
    condition: 'action.arguments["sql"] == action.arguments["sql"]'
`), def)
	if err != nil {
		t.Fatal(err)
	}
	store := memory.New()
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		Meter:             m,
		IdempotencySecret: []byte(testWebhookSecret),
		ApprovalSecret:    []byte(testWebhookSecret),
		CredentialSecret:  []byte(testWebhookSecret),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine:   pol,
		Watches:  wErr,
		Facts:    staticFactsProvider{facts: map[string]any{"environment": "staging"}},
		Executor: staticOKExecutor{},
	}); err != nil {
		t.Fatal(err)
	}
	m.known(svc)

	// 1. Trigger a real initial submission with a long SQL that causes BOTH
	// evaluation_error (string > int) and rule_cost_exceeded (long string == long string).
	longSQL := "UPDATE orders SET note = '" + strings.Repeat("a", 1500) + "' WHERE id = 1"
	req := firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_secret_abc", Actor: envelope.Principal{Type: "user", ID: "alice_secret_id"}},
		Action: envelope.UntrustedAction{
			Tool:          def.Tool,
			Target:        envelope.TargetRef{Type: "database", ID: "stg_db"},
			Arguments:     json.RawMessage(fmt.Sprintf(`{"sql":%q}`, longSQL)),
			IntentSummary: "TOP_SECRET_SUMMARY_TOKEN_777",
		},
	}
	sub1, err := svc.Submit(t.Context(), req)
	if err != nil || sub1.Intent.State != staging.Succeeded {
		t.Fatalf("initial submit = %+v, err=%v", sub1, err)
	}
	// 2. Idempotent replay of the exact same request MUST NOT double-count!
	sub2, err := svc.Submit(t.Context(), req)
	if err != nil || !sub2.Replayed {
		t.Fatalf("replay submit = %+v, err=%v", sub2, err)
	}

	resp, err := http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(bodyBytes)
	for _, want := range []string{
		`action_firewall_watch_eval_errors_total{tool="execute_sql",reason="evaluation_error"} 1`,
		`action_firewall_watch_eval_errors_total{tool="execute_sql",reason="rule_cost_exceeded"} 1`,
	} {
		if !strings.Contains(body, want+"\n") {
			t.Fatalf("missing metric %q in /metrics:\n%s", want, body)
		}
	}
	for _, forbidden := range []string{"tenant_secret_abc", "alice_secret_id", "watch-secret-id-999", "Secret Watch Name XYZ", "TOP_SECRET_SUMMARY_TOKEN_777", "UPDATE orders"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("/metrics leaked forbidden value %q", forbidden)
		}
	}
}

type staticFactsProvider struct{ facts map[string]any }

func (p staticFactsProvider) Fetch(_ context.Context, req facts.Query) (facts.Snapshot, error) {
	return facts.Snapshot{
		TenantID:      req.TenantID,
		Target:        req.Target,
		Facts:         p.facts,
		SourceVersion: "v1",
		ObservedAt:    time.Now().UTC(),
	}, nil
}

type staticOKExecutor struct{}

func (staticOKExecutor) Execute(_ context.Context, _ executor.Request) (json.RawMessage, error) {
	return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
}

type deadlockedDB struct{ lifecycle.DB }

func (deadlockedDB) InTx(_ context.Context, fn func(lifecycle.Tx) error) error {
	return errors.Join(fn(nil), fn(nil), fn(nil))
}

func TestAScrapeAsksTheDatabaseSeldom(t *testing.T) {
	registry, now, asked := metrics.New(), time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC), 0
	var failure error
	store := memory.New()
	svc, err := firewall.New(firewall.Config{Store: store, IdempotencySecret: []byte(testWebhookSecret)})
	if err != nil {
		t.Fatal(err)
	}
	m := newGatewayMetrics(registry)
	m.observe(store, svc, func() time.Time { return now }, func(context.Context) (census, error) {
		asked++
		return census{actions: map[staging.State]waitingCount{staging.Unknown: {n: 2, oldest: now.Add(-time.Minute)}}}, failure
	}, func(context.Context) (backlog, error) { return backlog{dead: waitingCount{n: 1}}, nil })
	for range 5 {
		text := string(registry.Text())
		if !strings.Contains(text, `action_firewall_actions{state="UNKNOWN"} 2`) || !strings.Contains(text, `action_firewall_oldest_action_age_seconds{state="UNKNOWN"} 60`) ||
			!strings.Contains(text, `action_firewall_outbox_messages{status="dead"} 1`) || strings.Contains(text, "action_firewall_audit_breaks") {
			t.Fatalf("%s", text)
		}
	}
	if asked != 1 {
		t.Errorf("asked %d times", asked)
	}
	now, failure = now.Add(censusKept), errNoDatabase
	for range 3 {
		if text := string(registry.Text()); strings.Contains(text, "action_firewall_actions{") || !strings.Contains(text, `action_firewall_metrics_source_up{source="actions"} 0`) {
			t.Fatalf("an old value is shown: %s", text)
		}
	}
	if asked != 2 {
		t.Errorf("asked %d times, the last of them in vain", asked)
	}
}

// Every rule asks for a metric that exists, with labels that it has, and says what to do.
func TestAlertRules(t *testing.T) {
	raw, err := os.ReadFile("../../docs/operations/alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Groups []struct {
			Rules []struct {
				Alert, Expr, For    string
				Labels, Annotations map[string]string
			}
		}
	}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	if err := dec.Decode(&file); err != nil {
		t.Fatal(err)
	}
	runbook, err := os.ReadFile("../../docs/operations/runbook.md")
	if err != nil {
		t.Fatal(err)
	}
	fired, err := os.ReadFile("../../docs/operations/alerts_test.yml") // for promtool, in CI
	if err != nil {
		t.Fatal(err)
	}
	m := newGatewayMetrics(metrics.New())
	source, err := os.ReadFile("metrics.go")
	if err != nil {
		t.Fatal(err)
	}
	name := regexp.MustCompile(`action_firewall_[a-z0-9_]+`)
	value := regexp.MustCompile(`(\w+)="(\w+)"`)
	alerts := map[string]bool{}
	for _, rule := range file.Groups[0].Rules {
		alerts[rule.Alert] = true
		used := name.FindAllString(rule.Expr, -1)
		if len(used) == 0 && rule.Alert != "ActionFirewallDown" {
			t.Errorf("%s asks for none of our metrics", rule.Alert)
		}
		for _, n := range used {
			if !m.names[strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(n, "_bucket"), "_sum"), "_count")] {
				t.Errorf("%s asks for %s, which does not exist", rule.Alert, n)
			}
		}
		for _, v := range value.FindAllStringSubmatch(rule.Expr, -1) {
			state := staging.State(v[2])
			known := v[1] == "job" || v[1] == "state" && strings.Contains(fmt.Sprint(waitingStates), string(state))
			if !known && !strings.Contains(string(source), `"`+v[2]+`"`) {
				t.Errorf("%s asks for %s, a value that nothing has", rule.Alert, v[0])
			}
		}
		if !strings.Contains(string(runbook), "\n## "+rule.Alert+"\n") {
			t.Errorf("the runbook has no section %s", rule.Alert)
		}
		if !strings.Contains(string(fired), "- alertname: "+rule.Alert+"\n") {
			t.Errorf("alerts_test.yml never fires %s", rule.Alert)
		}
		if want := "docs/operations/runbook.md#" + strings.ToLower(rule.Alert); rule.Annotations["runbook"] != want || rule.Annotations["summary"] == "" || rule.Labels["severity"] == "" {
			t.Errorf("%s: %v %v, want %s", rule.Alert, rule.Annotations, rule.Labels, want)
		}
		if rule.For != "" {
			if _, err := time.ParseDuration(strings.Replace(rule.For, "1d", "24h", 1)); err != nil {
				t.Errorf("%s: for %q", rule.Alert, rule.For)
			}
		}
	}
	for _, heading := range regexp.MustCompile(`(?m)^## (\w+)$`).FindAllStringSubmatch(string(runbook), -1) {
		if !alerts[heading[1]] {
			t.Errorf("the runbook explains %s, which is no alert", heading[1])
		}
	}
	for _, n := range name.FindAllString(string(runbook), -1) {
		if !m.names[n] {
			t.Errorf("the runbook names %s, which does not exist", n)
		}
	}
}

// The real thing: every role has metrics, a worker anchors and copies, and audit verify
// compares.
func TestServeWithMetricsAndAnchors(t *testing.T) {
	dsn := mysqltest.Database(t, "../../migrations")
	clearSettings(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, exeName("action-firewall"))
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	copies := filepath.Join(dir, "anchors")
	if err := os.Mkdir(copies, 0o700); err != nil {
		t.Fatal(err)
	}
	setenv(t, map[string]string{
		"ACTION_FIREWALL_MYSQL_DSN": dsn, "ACTION_FIREWALL_IDEMPOTENCY_SECRET": randomSecret(t, 24), "ACTION_FIREWALL_APPROVAL_SECRET": randomSecret(t, 24),
		"ACTION_FIREWALL_CREDENTIAL_SECRET": randomSecret(t, 24), "ACTION_FIREWALL_ANCHOR_DIR": copies,
		"ACTION_FIREWALL_FACT_TOKEN": randomSecret(t, 16), "ACTION_FIREWALL_FACT_ENDPOINT": "http://127.0.0.1:1/facts",
		"ACTION_FIREWALL_CALLER_TOKENS":   `{"metrics-caller-token-01234":{"tenant_id":"acme","actor":{"type":"user","id":"mia"}}}`,
		"ACTION_FIREWALL_APPROVER_TOKENS": `{"metrics-approver-token-012":{"approver_id":"leo","tenant_id":"acme","allowed_routes":["finance"]}}`,
	})
	files := []string{"-definition", "../../examples/refund-demo/action-definition.yaml", "-policy", "../../policies/refund.yaml"}
	read := func(url string) (int, string) {
		res, err := http.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, string(body)
	}
	for _, role := range []string{"api", "worker"} {
		addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
		t.Setenv("ACTION_FIREWALL_METRICS_ADDR", addr)
		base, stop := startGateway(t, bin, append(files, "-role", role)...)
		status, text := read("http://" + addr + "/metrics")
		if role == "worker" {
			for deadline := time.Now().Add(15 * time.Second); !strings.Contains(text, "action_firewall_audit_anchored_until") && time.Now().Before(deadline); time.Sleep(time.Second) {
				status, text = read("http://" + addr + "/metrics") // the answer is kept for 10s
			}
			if !strings.Contains(text, "action_firewall_audit_anchored_until") {
				t.Errorf("no anchor:\n%s", text)
			}
		}
		if status != 200 || strings.Count(text, "action_firewall_metrics_source_up{") != 4 || strings.Contains(text, "source_up{source=\"actions\"} 0") {
			t.Errorf("%s: %d\n%s", role, status, text)
		}
		for _, source := range []string{"actions", "audit", "outbox", "policies"} {
			if !strings.Contains(text, `action_firewall_metrics_source_up{source="`+source+`"} 1`) {
				t.Errorf("%s cannot read %s", role, source)
			}
		}
		if !strings.Contains(text, `action_firewall_policy_loaded_seq{tool="refund_order"} 0`) || !strings.Contains(text, `action_firewall_actions{state="APPROVED"} 0`) {
			t.Errorf("%s:\n%s", role, text)
		}
		if status, _ := read("http://" + addr + "/api/v1/meta"); status != 404 {
			t.Errorf("the metrics address answers callers: %d", status)
		}
		if _, body := read(base + "/metrics"); strings.Contains(body, "action_firewall_") {
			t.Error("the public address has the metrics")
		}
		stop()
	}
	out, err := exec.Command(bin, "audit", "verify", "-anchors", copies).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "1 anchors are the same in the copy") {
		t.Errorf("audit verify: %v\n%s", err, out)
	}
	if out, err := exec.Command(bin, "audit", "verify", "-anchors", t.TempDir()).CombinedOutput(); err == nil || !strings.Contains(string(out), "nothing was compared") {
		t.Errorf("an empty copy: %v\n%s", err, out)
	}
}
