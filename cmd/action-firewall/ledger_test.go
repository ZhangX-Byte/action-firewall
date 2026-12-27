package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

type scenarioReport struct {
	Before, After demobackend.Ledger
	Steps         []struct {
		Method, Path string
		Status       int `json:"http_status"`
		Request      struct{ Target struct{ ID string } }
		Checked      *checkedFacts
		Response     struct {
			Status   string
			ID       string   `json:"action_id"`
			Failure  string   `json:"failure_reason"`
			Matches  []string `json:"matched_rules"`
			Replayed bool
		}
	}
}

func TestDemoGuidedLedger(t *testing.T) {
	rt, err := buildDemoRuntime("")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()
	get := func(path, tok string) *httptest.ResponseRecorder {
		return demoDoJSON(rt.handler, "GET", "/api/v1/"+path, tok, nil)
	}
	for _, path := range []string{"demo/state", "meta"} {
		for _, key := range []string{"", "invalid"} {
			if code := get(path, key).Code; code != 401 {
				t.Fatalf("%s: %d", path, code)
			}
		}
	}
	boot := get("demo/bootstrap", "")
	var info map[string]any
	if boot.Code != 200 || json.Unmarshal(boot.Body.Bytes(), &info) != nil || info["demo_mode"] != true || info["default_tenant"] != demobackend.WorkspaceCompany || info["default_role"] != "user_bob" {
		t.Fatalf("invalid bootstrap: %s", boot.Body.String())
	}
	session := demoDoJSON(rt.handler, "POST", "/api/v1/demo/session", "", map[string]any{"tenant_id": demobackend.WorkspaceCompany, "role": "finance_reviewer"})
	var login struct{ Token string }
	if session.Code != 200 || json.Unmarshal(session.Body.Bytes(), &login) != nil || login.Token == "" {
		t.Fatal("missing finance session")
	}
	if !strings.Contains(get("meta", login.Token).Body.String(), `"approver_id":"finance_reviewer"`) {
		t.Fatal("incorrect identity")
	}
	order := func(l demobackend.Ledger, id string) demobackend.OrderView {
		t.Helper()
		for _, o := range l.Orders {
			if o.ID == id {
				return o
			}
		}
		t.Fatalf("missing order %s", id)
		return demobackend.OrderView{}
	}
	check := func(name string, n int) scenarioReport {
		t.Helper()
		rec := demoDoJSON(rt.handler, "POST", "/api/v1/demo/trigger", login.Token, map[string]string{"scenario_id": name})
		var report scenarioReport
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &report) != nil || len(report.Steps) != n {
			t.Fatalf("%s status=%d steps=%d", name, rec.Code, len(report.Steps))
		}
		for _, s := range report.Steps {
			if s.Method != "POST" || s.Path != "/v1/actions/submit" || strings.Contains(rec.Body.String(), login.Token) || strings.Contains(rec.Body.String(), "demo-caller-") {
				t.Fatal("invalid trace")
			}
		}
		return report
	}
	a := check("allow_refund", 1)
	pre, post := order(a.Before, "order_ok"), order(a.After, "order_ok")
	if pre.Paid != 90000 || pre.Refunded != 0 || post.Refunded != 49900 || post.Remaining != 40100 || post.Version != 2 || a.Steps[0].Response.Status != "SUCCEEDED" {
		t.Fatalf("before=%+v after=%+v", pre, post)
	}
	state := get("demo/state", login.Token)
	var l demobackend.Ledger
	if state.Code != 200 || json.Unmarshal(state.Body.Bytes(), &l) != nil || order(l, "order_ok") != post {
		t.Fatal("live state differs from after")
	}
	for _, word := range []string{"token", "owner_id", "secret", "credential", "receipt", "attempt", "idempotency"} {
		if strings.Contains(state.Body.String(), word) {
			t.Fatalf("unexpected %s in ledger", word)
		}
	}
	if next := check("allow_refund", 1); !next.Steps[0].Response.Replayed || next.Steps[0].Response.ID != a.Steps[0].Response.ID || order(next.After, "order_ok") != post {
		t.Fatal("duplicate changed ledger")
	}
	if bad := check("spoofed_identity_rejected", 1).Steps[0]; bad.Status != 400 || bad.Checked != nil {
		t.Fatal("spoof evaluated")
	}
	conflict := check("if_match_conflict", 1)
	s := conflict.Steps[0]
	if s.Checked == nil || s.Checked.Version != "orders-api-v1" || s.Checked.Hash == "" || s.Checked.Values["paid_amount"] != float64(2000) || order(conflict.After, "order_conflict").Version != 2 || s.Response.Failure != "DOWNSTREAM_VERSION_CONFLICT" {
		t.Fatalf("incorrect conflict trace: %+v", s)
	}
	settle := check("settlement_partial_allow", 1)
	p0, p1 := settle.Before.Payees[0], settle.After.Payees[0]
	if p0.ID != "payee_ok" || p0.Legacy != 30000 || p0.New != 70000 || p1.Legacy != 15000 || p1.New != 40000 || p1.Version != 2 {
		t.Fatalf("settlement amounts %+v -> %+v", p0, p1)
	}
	live := get("demo/state", login.Token)
	var liveLedger demobackend.Ledger
	if live.Code != 200 || json.Unmarshal(live.Body.Bytes(), &liveLedger) != nil {
		t.Fatal("demo state did not return a ledger snapshot")
	}
	var livePayee demobackend.PayeeView
	for _, payee := range liveLedger.Payees {
		if payee.ID == "payee_ok" {
			livePayee = payee
		}
	}
	if livePayee.Legacy != 15000 || livePayee.New != 40000 {
		t.Fatalf("state units or settlement snapshot incorrect: %+v", livePayee)
	}
	burst := check("frequency_quarantine", 6)
	seen := map[string]bool{}
	for i, step := range burst.Steps {
		want, amount := "SUCCEEDED", int64(10000)
		if i == 5 {
			want, amount = "QUARANTINED", 0
		}
		id := fmt.Sprintf("order_freq_%d", i+1)
		if step.Status != 200 || step.Checked == nil || step.Request.Target.ID != id || step.Response.Status != want || len(step.Response.Matches) == 0 || step.Response.ID == "" || seen[step.Response.ID] || order(burst.After, id).Refunded != amount {
			t.Fatalf("step %d: %+v", i+1, step)
		}
		seen[step.Response.ID] = true
	}
}

// Run the same serve + HTTP backend combination as Compose. It has a database of its own,
// since serve refuses one with idempotency slots of other secrets (ADR 0001 section 11).
func TestDockerDemoRoundIsolation(t *testing.T) {
	dsn := mysqltest.Database(t, "../../migrations")
	db, err := mysql.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const factToken = "demo-fact-token-0123456789"
	const secret = "demo-credential-secret-0123456789abcdef"
	backend := demobackend.NewWithRounds(factToken, []byte(secret))
	server := httptest.NewServer(backend.Handler())
	defer server.Close()
	firstTenants := backend.ActiveTenants()
	firstCompany := firstTenants[demobackend.WorkspaceCompany]
	firstEng := firstTenants[demobackend.WorkspaceEngineering]
	defer func() {
		afterTenants := backend.ActiveTenants()
		for _, table := range []string{"approval_grants", "execution_attempts", "audit_events", "outbox_events", "action_intents", "idempotency_slots", "console_catalog"} {
			if _, err := db.Exec("DELETE FROM "+table+" WHERE tenant_id IN (?, ?, ?, ?)",
				firstCompany, firstEng, afterTenants[demobackend.WorkspaceCompany], afterTenants[demobackend.WorkspaceEngineering]); err != nil {
				t.Error(err)
			}
		}
	}()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	bin := filepath.Join(dir, exeName("firewall"))
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	cmd := exec.Command(bin, "serve", "-addr", addr, "-audit", path, "-definition", "../../examples/refund-demo/action-definition.yaml", "-policy", "../../policies/refund.yaml")
	cmd.Env = append(os.Environ(), "ACTION_FIREWALL_MYSQL_DSN="+dsn, "ACTION_FIREWALL_AUTO_MIGRATE=false", "ACTION_FIREWALL_DEMO_MODE=true", "ACTION_FIREWALL_DEMO_BACKEND_URL="+server.URL,
		"ACTION_FIREWALL_CREDENTIAL_SECRET="+secret, "ACTION_FIREWALL_FACT_TOKEN="+factToken, "ACTION_FIREWALL_FACT_ENDPOINT=", "ACTION_FIREWALL_EXEC_ENDPOINT=",
		"ACTION_FIREWALL_APPROVAL_SECRET=", "ACTION_FIREWALL_IDEMPOTENCY_SECRET=")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer stopProcess(cmd)
	client := http.Client{Timeout: 5 * time.Second}
	base := "http://" + addr
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if resp, e := client.Get(base + "/readyz"); e == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("serve not ready")
		}
	}
	var token string
	call := func(endpoint, body string, status int) map[string]any {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		req, err := http.NewRequest(method, base+"/api/v1/"+endpoint, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var data map[string]any
		if res.StatusCode != status || json.NewDecoder(res.Body).Decode(&data) != nil {
			t.Fatalf("%s returned HTTP %d", endpoint, res.StatusCode)
		}
		return data
	}
	token = call("demo/session", `{"role":"finance_reviewer"}`, 200)["token"].(string)
	trigger := func() string {
		res := call("demo/trigger", `{"scenario_id":"pending_approval"}`, 200)["response"].(map[string]any)
		if res["status"] != "PENDING_APPROVAL" {
			t.Fatalf("expected fresh approval, got %v", res["status"])
		}
		return res["action_id"].(string)
	}
	scenarios := call("scenarios", "", 200)["items"].([]any)
	if len(scenarios) != 2 {
		t.Fatal("missing company scenarios")
	}
	firstScenario := scenarios[0].(map[string]any)["id"].(string)
	id := trigger()
	if call("intents/"+id+"/approve", `{"route_id":"finance"}`, 200)["intent"].(map[string]any)["state"] != "SUCCEEDED" {
		t.Fatal("failed approval")
	}
	if call("audit", "", 200)["total"].(float64) == 0 {
		t.Fatal("missing initial audit")
	}
	call("demo/reset", "{}", 200)
	newRound := call("demo/state", "", 200)
	afterTenants := backend.ActiveTenants()
	if newRound["tenant_id"] == firstCompany || newRound["round"] != float64(2) || newRound["tenant_id"] != afterTenants[demobackend.WorkspaceCompany] {
		t.Fatal("company tenant did not advance")
	}
	if afterTenants[demobackend.WorkspaceEngineering] == firstEng {
		t.Fatal("engineering tenant did not advance on reset")
	}
	call("intents/"+id, "", 404)
	// Reset submits ten new requests across two scenarios. The entire
	// projection, including audit events, must belong to the new round.
	stats := call("stats", "", 200)
	if stats["total"] != float64(10) || stats["eval"].(map[string]any)["total_evaluations"].(float64) < 10 {
		t.Fatalf("unexpected new round stats %v", stats)
	}
	page := call("intents?view=all", "", 200)
	if page["total"] != float64(10) {
		t.Fatalf("unexpected new request count %v", page["total"])
	}
	fresh := map[string]bool{}
	for _, row := range page["items"].([]any) {
		it := row.(map[string]any)
		if it["tenant_id"] != newRound["tenant_id"] || it["action_id"] == id {
			t.Fatal("old intent visible")
		}
		fresh[it["action_id"].(string)] = true
	}
	history := call("audit", "", 200)
	if history["total"] == float64(0) || call("audit?action_id="+id, "", 200)["total"] != float64(0) {
		t.Fatal("audit not isolated")
	}
	roundScenarios := call("scenarios", "", 200)["items"].([]any)
	if len(roundScenarios) != 2 {
		t.Fatal("missing reset scenarios")
	}
	for _, row := range roundScenarios {
		sc := row.(map[string]any)
		if sc["id"] == firstScenario || sc["revision"] != float64(1) {
			t.Fatal("previous scenario reused")
		}
		fresh["catalog_"+sc["id"].(string)] = true
	}
	for _, row := range history["events"].([]any) {
		event := row.(map[string]any)
		if event["tenant_id"] != newRound["tenant_id"] || !fresh[event["action_id"].(string)] {
			t.Fatal("unexpected audit entry in reset round")
		}
	}
	if trigger() == id {
		t.Fatal("old action reused")
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM action_intents WHERE tenant_id=? AND action_id=? AND state='SUCCEEDED'", firstCompany, id).Scan(&count); err != nil || count != 1 {
		t.Fatal("previous intent lost")
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Contains(data, []byte(id)) {
		t.Fatal("previous audit lost")
	}
}

// The names of a demo round are known, though its tenant is new in every round.
func TestApproversOfADemoRound(t *testing.T) {
	static, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		"token-of-the-finance-lead": {ApproverID: "lead", TenantID: demobackend.WorkspaceCommerce, AllowedRoutes: []string{"finance"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth := roundAuth{approvers: static, demo: &httpDemoHandler{}}
	const round = "demo_0123456789abcdef01234567_r2_"
	for _, tenant := range []string{demobackend.WorkspaceCommerce, round + "com"} {
		known, complete := auth.Approvers(tenant)
		if !complete || len(known) != 1 || known[0].ApproverID != "lead" || known[0].TenantID != tenant {
			t.Errorf("%s: %+v, %v", tenant, known, complete)
		}
	}
	for _, tenant := range []string{round + "eng", "acme", "acme_com"} {
		if known, _ := auth.Approvers(tenant); len(known) != 0 {
			t.Errorf("%s: %+v", tenant, known)
		}
	}
}
