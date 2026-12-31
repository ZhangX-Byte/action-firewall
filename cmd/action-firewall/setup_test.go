package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSkillInit(t *testing.T) {
	t.Setenv("LC_ALL", "en_US.UTF-8")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	for _, tc := range []struct{ cmd, in, contains string }{
		{"init", "\n", "Install for one client"},
		{"init", "1\n", "installed"},
		{"skill list", "", "current"},
		{"skill update codex", "", "unchanged"},
		{"skill remove codex", "", "removed"},
		{"init --client claude-code", "", "installed"},
	} {
		var out bytes.Buffer
		if err := run(strings.Fields(tc.cmd), strings.NewReader(tc.in), &out); err != nil || !strings.Contains(out.String(), tc.contains) {
			t.Fatal(out.String(), err)
		}
	}
	export := filepath.Join(home, "space here")
	if err := run([]string{"skill", "export", export}, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(export, "action-firewall", "references", "plans.md"))
	if err != nil {
		t.Fatal(err)
	}
	example := strings.SplitN(strings.SplitN(string(raw), "```json", 2)[1], "```", 2)[0]
	var out bytes.Buffer
	if err := run([]string{"validate", "--json", "--dir", home, "--file", "-"}, strings.NewReader(example), &out); err != nil || !json.Valid(out.Bytes()) {
		t.Fatal(out.String(), err)
	}
}

func TestSkillLanguageCLI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LC_ALL", "ko_KR.UTF-8")
	for _, tc := range []struct{ cmd, in, language, invocation string }{
		{"init", "1\n", "ko", "$action-firewall "},
		{"skill install claude-code --lang zh", "", "zh", "/action-firewall "},
		{"skill update --lang=ja codex", "", "ja", "$action-firewall "},
		{"skill update codex", "", "ja", "$action-firewall "},
		{"init --lang en --client cursor", "", "en", "action-firewall "},
	} {
		var out bytes.Buffer
		if err := run(strings.Fields(tc.cmd), strings.NewReader(tc.in), &out); err != nil {
			t.Fatal(tc.cmd, err)
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if !strings.Contains(out.String(), "["+tc.language+"]") || !strings.HasPrefix(lines[len(lines)-1], tc.invocation) {
			t.Fatal(tc.cmd, out.String())
		}
	}
	var out bytes.Buffer
	if err := run([]string{"skill", "export", home, "--lang", "xx"}, nil, &out); err == nil || out.Len() != 0 {
		t.Fatal("unexpected export")
	}
	if _, err := os.Stat(filepath.Join(home, "action-firewall")); !os.IsNotExist(err) {
		t.Fatal("invalid language created a skill")
	}
}

func TestSetupAgainstDemo(t *testing.T) {
	rt, err := buildDemoRuntime("")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()
	if err := rt.console.start(t.Context()); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rt.handler)
	defer srv.Close()
	t.Setenv("AF_CONSOLE_URL", srv.URL)
	tok := companyToken(demoTokComAdmin)
	t.Setenv("AF_CONSOLE_TOKEN", tok)
	call := func(cmd, input string) map[string]any {
		t.Helper()
		var out bytes.Buffer
		if err := run(strings.Fields(cmd+" --json --online"), strings.NewReader(input), &out); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		var fields map[string]any
		if json.Unmarshal(out.Bytes(), &fields) != nil || strings.Contains(out.String(), tok) || strings.Contains(out.String(), "report_signature") {
			t.Fatal("bad or sensitive output")
		}
		return fields
	}
	apply := func(flags, input string) map[string]any {
		t.Helper()
		p := call("plan --file - "+flags, input)
		key, ok := p["confirm"].(string)
		if !ok || len(key) != 64 {
			t.Fatal("missing preview")
		}
		result := call("apply --file - "+flags+" --confirm "+key, input)
		return result["receipt"].(map[string]any)
	}
	if len(call("inspect", "")["actions"].([]any)) < 2 {
		t.Fatal("empty demo")
	}
	trigger := demoDoJSON(rt.handler, "POST", "/api/v1/demo/trigger", tok, map[string]string{"scenario_id": "pending_approval"})
	var source struct {
		Response struct {
			ID string `json:"action_id"`
		} `json:"response"`
	}
	if trigger.Code != 200 || json.Unmarshal(trigger.Body.Bytes(), &source) != nil || source.Response.ID == "" {
		t.Fatal("no demo record", trigger.Code)
	}
	record := " --file - --tool refund_order --from-record " + source.Response.ID
	change := `{"id":"verify-limit","kind":"approve","field":"amount","source":"arguments","operator":">=","value":"500","currency":"CNY","route":"finance"}`
	p := call("plan --kind policy"+record, change)
	if p["confirm"] != nil || p["status"] != "preview_only" || p["yaml"] != nil || p["replay"].(map[string]any)["replayed"].(float64) < 1 {
		t.Fatal("demo reviewer must only see a summary for shared tools", p)
	}
	alertPlan := call("plan --kind watch"+record, `{"kind":"watch","id":"watch-refunds","source":"arguments","field":"amount","operator":">=","value":"500","currency":"CNY","name":"Review refunds"}`)
	if alertPlan["confirm"] != nil || alertPlan["replay"].(map[string]any)["business_decisions_changed"] != float64(0) {
		t.Fatal("watch should be preview-only", alertPlan)
	}
	gate := apply("--kind gate", `{"name":"Schedule","key":"schedule","target_type":"shift","fields":[{"name":"request_id","type":"string","required":true,"key":true}]}`)
	tool := gate["tool"].(string)
	if !strings.HasPrefix(tool, "gate_") {
		t.Fatal(tool)
	}
	info := call("inspect --tool "+tool, "")["action"].(map[string]any)
	if info["origin"] != "local_gate" {
		t.Fatal("wrong action type")
	}
	stale := `{"name":"Stale","tools":[]}`
	key := call("plan --file - --kind scenario", stale)["confirm"].(string)
	rev := apply("--kind rename --tool "+tool, `{"name":"Schedule review","revision":1}`)
	if rev["revision"] != float64(2) {
		t.Fatal(rev)
	}
	var out bytes.Buffer
	if err := run(strings.Fields("apply --online --file - --kind scenario --confirm "+key), strings.NewReader(stale), &out); err == nil || !strings.Contains(err.Error(), "baseline") || out.Len() != 0 {
		t.Fatal("accepted a stale online preview", err)
	}
	sc := apply("--kind scenario", fmt.Sprintf(`{"name":"Shifts","description":"","tools":[%q]}`, tool))
	sc = apply("--kind scenario", fmt.Sprintf(`{"name":"Rota","id":%q,"revision":1,"tools":[%q]}`, sc["id"], tool))
	if sc["revision"] != float64(2) {
		t.Fatal(sc)
	}
	cand := fmt.Sprintf(`tool: {name: %s, version: "1"}
policies:
  - id: review
    decision: approve
    condition: 'true'
    reason_code: REVIEW
    approval_route: tech_lead
`, tool)
	t.Chdir(t.TempDir())
	cases := "samples.jsonl"
	sample := fmt.Sprintf(`{"case":"one","envelope":{"contract_version":"0.1","request_id":"r1","action_id":"a1","trusted_context":{"tenant_id":"tenant_company","actor":{"type":"user","id":"mia"},"nonce":"n1","expires_at":"2030-01-01T00:00:00Z"},"untrusted_action":{"tool":{"name":%q,"version":"1"},"target":{"type":"shift","id":"s1"},"arguments":{"request_id":"1"}}},"facts":{},"counters":{},"idempotency_key_seen":false}`, tool)
	if err := os.WriteFile(cases, []byte(sample), 0600); err != nil {
		t.Fatal(err)
	}
	flags := "--kind policy --tool " + tool + " --cases " + cases
	preview := call("plan --file - "+flags, cand)
	if preview["replay"].(map[string]any)["changed"] != float64(1) {
		t.Fatal("missing replay diff")
	}
	draft := apply(flags, cand)
	if !strings.EqualFold(draft["release"].(map[string]any)["state"].(string), "draft") {
		t.Fatal(draft)
	}
	if call("inspect --tool "+tool, "")["action"].(map[string]any)["policy_version"] != info["policy_version"] {
		t.Fatal("policy activated")
	}
	add := `{"id":"extra","decision":"deny","reason_code":"EXTRA","condition":"true"}`
	extra := call("plan --file - --add-rule "+flags, add)
	if extra["validation"].(map[string]any)["rule_count"] != float64(2) || extra["operation"] != "append_rule" {
		t.Fatal("lost existing gate policy")
	}
	if receipt := apply("--add-rule "+flags, add); receipt["release"] == nil {
		t.Fatal("missing policy receipt")
	}
	watch := `apiVersion: actionfirewall/v1
kind: WatchSet
tool: {name: execute_sql, version: "1"}
watches:
  - id: preview-only
    name: Test alert
    severity: warning
    fields: [action.arguments.sql]
    keywords: [UPDATE]
`
	rep := call("plan --kind watch --tool execute_sql --file -", watch)
	if rep["confirm"] != nil || rep["replay"].(map[string]any)["replayed_samples"] == float64(0) {
		t.Fatal("incorrect watch preview")
	}
	options := call("inspect --tool execute_sql --kind watch", "")["watch_options"].(map[string]any)
	if len(options["allowed_fields"].([]any)) == 0 || options["watches_yaml"] != nil || options["rules"] != nil {
		t.Fatal("invalid watch options")
	}
	alert := `{"id":"extra","name":"Extra","severity":"info","fields":["action.arguments.sql"],"keywords":["synthetic-test-phrase"]}`
	added := call("plan --kind watch --tool execute_sql --file - --add-rule", alert)
	raw, _ := json.Marshal(added)
	if added["validation"].(map[string]any)["rule_count"] != added["action"].(map[string]any)["watch_count"].(float64)+1 ||
		strings.Contains(string(raw), "synthetic-test-phrase") || added["confirm"] != nil ||
		added["action"].(map[string]any)["watch_version"] != call("inspect --tool execute_sql", "")["action"].(map[string]any)["watch_version"] {
		t.Fatal("watch addition changed live state, exposed keywords or lost prior rules")
	}
	t.Setenv("AF_CONSOLE_TOKEN", companyToken(demoTokComFinance))
	if err := run(strings.Fields("plan --online --kind watch --tool execute_sql --file -"), strings.NewReader(watch), &out); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatal("missing watch permission check", err)
	}
}

func TestOnlineRequestBoundaries(t *testing.T) {
	t.Setenv("AF_CONSOLE_TOKEN", "")
	t.Setenv("AF_CALLER_TOKEN", "never-use-this")
	t.Setenv("AF_CONSOLE_URL", "https://example.invalid")
	var out bytes.Buffer
	if err := run([]string{"inspect", "--online"}, nil, &out); err == nil || !strings.Contains(err.Error(), "AF_CONSOLE_TOKEN") {
		t.Fatal(err)
	}
	t.Setenv("AF_CONSOLE_TOKEN", "private-approver-token")
	for _, raw := range []string{"http://example.com", "https://user:password@host", "https://host/?token=secret", "https://host/mcp"} {
		t.Setenv("AF_CONSOLE_URL", raw)
		if err := run([]string{"inspect", "--online"}, nil, &out); err == nil || strings.Contains(err.Error(), raw) {
			t.Fatal(err)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/meta" || r.Header.Get("Authorization") != "Bearer private-approver-token" {
			t.Error("unexpected request")
		}
		w.Header().Set("Location", "/redirect")
		http.Error(w, "private-approver-token", 307)
	}))
	defer server.Close()
	t.Setenv("AF_CONSOLE_URL", server.URL)
	if err := run([]string{"inspect", "--online"}, nil, &out); err == nil || strings.Contains(err.Error(), "private-approver-token") || out.Len() != 0 {
		t.Fatal(err)
	}
	for _, s := range []string{"apply --file -", "inspect --file -", "apply --online --kind watch --tool one --file - --confirm x", "plan --tool one --file -", "plan --online --kind gate --file - --dir ."} {
		if err := run(strings.Fields(s), strings.NewReader("{}"), &out); err == nil {
			t.Fatal(s)
		}
	}
}
