package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
	"github.com/ZhangX-Byte/action-firewall/sdk"
)

func teamBinary(t *testing.T, pkg string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), exeName("action-firewall"))
	if out, err := exec.Command("go", "build", "-o", bin, pkg).CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

type teamGateway struct {
	base string
}

func (g *teamGateway) call(token, path string, body any) (int, map[string]any, error) {
	method := http.MethodGet
	var data []byte
	if body != nil {
		method = http.MethodPost
		data, _ = json.Marshal(body)
	}
	req, err := http.NewRequest(method, g.base+"/api/v1/"+path, bytes.NewReader(data))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	res, err := (&http.Client{Timeout: 45 * time.Second}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	var out map[string]any
	err = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out, err
}

func (g *teamGateway) expect(t *testing.T, token, path string, body any, want int) map[string]any {
	t.Helper()
	code, out, err := g.call(token, path, body)
	if err != nil || code != want {
		t.Fatalf("%s: got %d, expected %d (%v, %v)", path, code, want, out["error"], err)
	}
	return out
}

// The proxy loses a reply only AFTER the separate SDK process has committed
// the voucher and execution receipt in the business DB. No fixture toggles
// exist in that service or in the gateway.
func TestTeamVoucherLifecycle(t *testing.T) {
	dsn, business := mysqltest.Database(t, "../../migrations"), mysqltest.Empty(t)
	clearSettings(t)
	bin := teamBinary(t, ".")
	issuer := teamBinary(t, "../../examples/voucher-service")
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	factsKey, execKey := randomSecret(t, 24), randomSecret(t, 32)
	cmd := exec.Command(issuer)
	cmd.Env = append(os.Environ(), "VOUCHER_ADDR="+addr, "VOUCHER_DSN="+business,
		"VOUCHER_FACT_TOKEN="+factsKey, "VOUCHER_CREDENTIAL_SECRET="+execKey, "VOUCHER_CREDENTIAL_SECRET_PREVIOUS=")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopProcess(cmd) })
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(25 * time.Millisecond) {
		if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("test voucher process did not start")
		}
	}
	db, err := mysql.Open(t.Context(), business)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, customer := range []string{"small", "large", "changed", "lost", "manual", "after", "probe1", "probe2"} {
		if _, err := db.Exec(`INSERT INTO customers (tenant_id,id,active,problems) VALUES ('shop',?,true,'["damaged","late_delivery"]')`, customer); err != nil {
			t.Fatal(err)
		}
	}
	origin, _ := url.Parse("http://" + addr)
	proxy := httputil.NewSingleHostReverseProxy(origin)
	var lose atomic.Bool
	var writes, queries atomic.Int32
	proxy.ModifyResponse = func(res *http.Response) error {
		switch res.Request.URL.Path {
		case "/execute":
			writes.Add(1)
			if lose.Swap(false) {
				_ = res.Body.Close()
				res.StatusCode = http.StatusGatewayTimeout
				res.Body = io.NopCloser(strings.NewReader(""))
				res.ContentLength = 0
				res.Header.Del("Content-Length")
			}
		case "/query":
			queries.Add(1)
		}
		return nil
	}
	downstream := httptest.NewServer(proxy)
	defer downstream.Close()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("../../examples/voucher-service/actions")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "send_voucher", "bundle.yaml")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, bytes.ReplaceAll(raw, []byte("http://127.0.0.1:9100"), []byte(downstream.URL)), 0600); err != nil {
		t.Fatal(err)
	}
	const (
		caller   = "voucher-test-caller-012345"
		self     = "voucher-test-initiator-012345"
		lead     = "voucher-test-reviewer-012345"
		finance  = "voucher-test-finance-012345"
		author   = "voucher-test-author-012345"
		reviewer = "voucher-test-editor-012345"
	)
	people := map[string]any{}
	person := func(key, id string, admin bool, routes ...string) {
		people[key] = map[string]any{"tenant_id": "shop", "approver_id": id, "policy_admin": admin, "watch_admin": admin, "can_manage": admin, "allowed_routes": routes}
	}
	person(self, "mia", false, "support_lead")
	person(lead, "lead", false, "support_lead", "finance")
	person(finance, "finance", false, "finance")
	person(author, "author", true, "finance")
	person(reviewer, "reviewer", true, "finance")
	asJSON := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	setenv(t, map[string]string{
		"ACTION_FIREWALL_MYSQL_DSN": dsn, "ACTION_FIREWALL_ACTIONS_DIR": dir,
		"ACTION_FIREWALL_APPROVER_TOKENS":    asJSON(people),
		"ACTION_FIREWALL_CALLER_TOKENS":      `{"` + caller + `":{"tenant_id":"shop","actor":{"type":"user","id":"mia"},"agent":{"type":"agent","id":"support-agent"}}}`,
		"ACTION_FIREWALL_IDEMPOTENCY_SECRET": randomSecret(t, 32), "ACTION_FIREWALL_APPROVAL_SECRET": randomSecret(t, 32),
		"ACTION_FIREWALL_CREDENTIAL_SECRET": randomSecret(t, 32),
		"VOUCHER_CREDENTIAL_SECRET":         execKey, "VOUCHER_FACT_TOKEN": factsKey,
	})
	g := &teamGateway{}
	var stop func()
	start := func() {
		g.base, stop = startGateway(t, bin)
	}
	start()
	submit := func(customer string, amount int, reason string, want sdk.State) sdk.ActionStatus {
		t.Helper()
		client, err := sdk.NewClient(g.base, caller, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		result, err := client.Submit(ctx, sdk.Action{Tool: sdk.Tool{Name: "send_voucher"}, Target: sdk.Target{Type: "customer", ID: customer}, Arguments: map[string]any{"amount": amount, "reason": reason}})
		replayed := result.Replayed
		for err == nil && (result.State == sdk.StateApproved || result.State == sdk.StateRechecking || result.State == sdk.StateExecuting) {
			time.Sleep(30 * time.Millisecond)
			result, err = client.Status(ctx, result.ActionID)
		}
		result.Replayed = replayed
		if err != nil || result.State != want {
			t.Fatalf("submit %s: %v, %s (%s), want %s", customer, err, result.State, result.Reason, want)
		}
		return result
	}
	approve := func(key, id, route string, want int) {
		t.Helper()
		g.expect(t, key, "intents/"+id+"/approve", map[string]any{"route_id": route, "expected_round": 1}, want)
	}
	checkLedger := func(id string) string {
		t.Helper()
		var rows int
		var receipt string
		err := db.QueryRow(`SELECT COUNT(*), COALESCE(MAX(e.detail->>'$.voucher'),'') FROM vouchers v JOIN executions e ON e.tenant_id=v.tenant_id AND e.action_id=v.action_id WHERE v.action_id=? AND e.state='APPLIED' AND e.detail->>'$.voucher'=CONCAT('V-',v.id)`, id).Scan(&rows, &receipt)
		if err != nil || rows != 1 || receipt == "" {
			t.Fatalf("voucher/receipt mismatch: %d %v", rows, err)
		}
		return receipt
	}
	small := submit("small", 30, "late_delivery", sdk.StateSucceeded)
	waitForPersistedAlert(t, g.base, author, small.ActionID, "small-voucher-request")
	checkLedger(small.ActionID)
	if again := submit("small", 30, "late_delivery", sdk.StateSucceeded); !again.Replayed || again.ActionID != small.ActionID || writes.Load() != 1 {
		t.Fatal("repeated voucher reached executor twice")
	}
	large := submit("large", 150, "late_delivery", sdk.StatePendingApproval)
	approve(self, large.ActionID, "support_lead", 403)
	approve(lead, large.ActionID, "support_lead", 200)
	approve(lead, large.ActionID, "finance", 403)
	if writes.Load() != 1 {
		t.Fatal("first person could execute alone")
	}
	approve(finance, large.ActionID, "finance", 200)
	checkLedger(large.ActionID)
	changed := submit("changed", 135, "late_delivery", sdk.StatePendingApproval)
	approve(lead, changed.ActionID, "support_lead", 200)
	if _, err := db.Exec(`UPDATE customers SET active=false,version=version+1 WHERE id='changed'`); err != nil {
		t.Fatal(err)
	}
	approve(finance, changed.ActionID, "finance", 200)
	state := func(id string) string {
		return g.expect(t, author, "intents/"+id, nil, 200)["intent"].(map[string]any)["state"].(string)
	}
	if got := state(changed.ActionID); got != "REJECTED" || writes.Load() != 2 {
		t.Fatalf("changed fact: %s, writes %d", got, writes.Load())
	}
	lose.Store(true)
	manual := submit("manual", 38, "late_delivery", sdk.StateUnknown)
	ref := checkLedger(manual.ActionID)
	resolve := map[string]string{"outcome": "SUCCEEDED", "reason": "matched business ledger", "evidence_ref": ref}
	g.expect(t, lead, "intents/"+manual.ActionID+"/resolve-unknown", resolve, 403)
	g.expect(t, reviewer, "intents/"+manual.ActionID+"/resolve-unknown", resolve, 200)
	if state(manual.ActionID) != "SUCCEEDED" || writes.Load() != 3 {
		t.Fatal("manual reconciliation changed the ledger")
	}
	lose.Store(true)
	lost := submit("lost", 45, "late_delivery", sdk.StateUnknown)
	checkLedger(lost.ActionID)
	stop()
	// Restart the actual worker with the initiator's review token withdrawn. The
	// UNKNOWN row must survive and the worker must query, never re-execute.
	delete(people, self)
	t.Setenv("ACTION_FIREWALL_APPROVER_TOKENS", asJSON(people))
	start()
	g.expect(t, self, "meta", nil, 401)
	if again := submit("lost", 45, "late_delivery", sdk.StateUnknown); !again.Replayed || again.ActionID != lost.ActionID {
		t.Fatal("unknown idempotency slot was lost")
	}
	before := writes.Load()
	current := g.expect(t, author, "actions/send_voucher", nil, 200)
	conn := current["connection"].(map[string]any)
	if conn["mode"] != "downstream" || conn["supports_query"] != true || conn["last_state"] != "UNKNOWN" {
		t.Fatal("wrong diagnostic", conn)
	}
	const releases = "policies/releases"
	input := map[string]any{"tool": "send_voucher", "policy_version": current["policy_version"], "policy_seq": current["policy_seq"], "handoff": true,
		"change": map[string]any{"kind": "approve", "route": "support_lead", "source": "arguments", "field": "reason", "operator": "==", "value": "damaged"}}
	preview := func() map[string]any {
		p := g.expect(t, author, "policies/impact", input, 200)
		if p["scope"] != "workspace" || p["handoff_id"] == nil {
			t.Fatal("missing scope or receipt")
		}
		return map[string]any{"tool": p["tool"], "yaml": p["yaml"], "handoff_id": p["handoff_id"], "preview_id": p["preview_id"]}
	}
	p, q, stale := preview(), preview(), preview()
	var wg sync.WaitGroup
	results := make(chan int, 2)
	for _, b := range []map[string]any{p, q} {
		wg.Go(func() { code, _, _ := g.call(author, releases, b); results <- code })
	}
	wg.Wait()
	a, b := <-results, <-results
	if !(a == 201 && b == 409 || a == 409 && b == 201) {
		t.Fatalf("concurrent imports: %d %d", a, b)
	}
	path := releases + "/send_voucher/" + p["handoff_id"].(string)
	draft := g.expect(t, author, path, nil, 200)["release"].(map[string]any)
	if draft["author"] != "author" || draft["state"] != "DRAFT" || draft["yaml"] != p["yaml"] || before != writes.Load() {
		t.Fatal("unexpected draft or business write")
	}
	valid := g.expect(t, author, path+"/validate", map[string]any{"expected_revision": draft["revision"]}, 200)["release"].(map[string]any)
	review := map[string]any{"expected_revision": valid["revision"], "reason": "checked replay and boundaries", "acknowledged_report": valid["report_hash"]}
	g.expect(t, author, path+"/approve", review, 403)
	g.expect(t, reviewer, path+"/approve", review, 200)
	g.expect(t, reviewer, path+"/activate", map[string]any{"replaces_seq": current["policy_seq"], "reason": "reviewed"}, 200)
	g.expect(t, author, releases, stale, 409)
	after := submit("after", 25, "damaged", sdk.StatePendingApproval)
	approve(lead, after.ActionID, "support_lead", 200)
	checkLedger(after.ActionID)
	for deadline := time.Now().Add(55 * time.Second); state(lost.ActionID) != "SUCCEEDED"; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("worker did not reconcile the lost receipt")
		}
	}
	if queries.Load() != 1 || writes.Load() != 5 {
		t.Fatalf("execute=%d query=%d", writes.Load(), queries.Load())
	}
	checkLedger(lost.ActionID)
	for _, id := range []string{small.ActionID, large.ActionID, changed.ActionID, manual.ActionID, lost.ActionID, after.ActionID} {
		if g.expect(t, author, "intents/"+id+"/timeline", nil, 200)["chain"].(map[string]any)["verified"] != true {
			t.Fatal("invalid action chain")
		}
	}
	stop()
	if out, err := exec.Command(bin, "audit", "verify").CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	probe := exec.Command(bin, "conformance", "-bundle", filepath.Join(dir, "send_voucher"), "-target", "probe1,probe2",
		"-arguments", `{"amount":80,"reason":"late_delivery"}`, "-this-is-a-test-system")
	if out, err := probe.CombinedOutput(); err != nil {
		t.Fatal("conformance", err, string(out))
	}
}
