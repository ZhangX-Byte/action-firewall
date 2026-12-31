package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/setup"
)

func TestLiveHitAuditOrderAndScope(t *testing.T) {
	r := newErrorRig(t, nil)
	since := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	for i, tenant := range []string{"t1", "t2", "t1", "t1"} {
		err := r.store.AppendAudit(t.Context(), audit.Event{TenantID: tenant, ActionID: fmt.Sprintf("act_%d", i), Tool: "update_limit",
			EventType: "action.evaluated", OccurredAt: since.Add(time.Duration(i-2) * time.Second)})
		if err != nil {
			t.Fatal(err)
		}
	}
	const path = "/api/v1/audit?tool=update_limit&event_type=action.evaluated&limit=1"
	for _, tc := range []struct {
		query, order, id string
		total            int
	}{
		{"", "", "act_3", 3},
		{"&oldest_since=" + since.Format(time.RFC3339), "asc", "act_2", 2},
		{"&oldest_since=" + since.Add(-time.Second).Format(time.RFC3339), "asc", "act_2", 2},
	} {
		res := r.do("GET", path+tc.query, errReviewer, "")
		var page struct {
			Total  int
			Order  string
			Events []audit.Event
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &page) != nil || page.Order != tc.order || page.Total != tc.total || len(page.Events) != 1 || page.Events[0].ActionID != tc.id {
			t.Fatalf("query %s: %d %s", tc.query, res.Code, res.Body)
		}
	}
	for _, suffix := range []string{"", "bad", "2026-01-05T12:00:00Z&oldest_since=bad"} {
		if res := r.do("GET", path+"&oldest_since="+suffix, errReviewer, ""); res.Code != 400 {
			t.Fatalf("invalid oldest_since accepted: %d", res.Code)
		}
	}
}

func TestRecordImpactFirstWatch(t *testing.T) {
	r := newErrorRig(t, nil)
	first := r.submit(t, "first", "10", 200)
	auth, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		errReviewer: {TenantID: "t1", ApproverID: "watch-admin", WatchAdmin: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	callers, err := identity.NewStaticAPIKeys(map[string]identity.Binding{
		errCaller: {TenantID: "t1", Actor: envelope.Principal{ID: "alice", Type: "user"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{Service: r.svc, ApproverAuth: auth, CallerAuth: callers})
	if err != nil {
		t.Fatal(err)
	}
	r.handler = srv.Handler()
	releaseReader, ok := srv.readImpact.begin("t1", time.Now())
	if !ok {
		t.Fatal("reader slot unavailable")
	}
	defer releaseReader() // a watch administrator has independent capacity
	base, err := r.svc.GetTenantWatch(t.Context(), "t1", "update_limit", false)
	if err != nil || base.WatchVersion != "watch-empty" {
		t.Fatal(err, base)
	}
	req := impactRequest{Tool: base.Tool, ActionID: first.ActionID, Version: base.PolicyVersion, Seq: new(uint64), Change: &recordChange{
		ID: "limit-watch", Name: "Large changes", Kind: "watch", Source: "arguments", Field: "limit", Operator: ">=", Value: "10", WatchVersion: base.WatchVersion, WatchSeq: &base.Seq,
	}}
	res := r.do("POST", "/api/v1/policies/impact", errReviewer, asJSON(req))
	var p struct {
		Scope  string                     `json:"scope"`
		Base   string                     `json:"base_yaml"`
		YAML   string                     `json:"yaml"`
		Report firewall.SignedWatchReplay `json:"watch"`
	}
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &p) != nil || p.Scope != "workspace" || p.Base != base.WatchesYAML || p.Report.AlertsAdded != 1 || p.Report.BusinessDecisionsChanged != 0 || r.exec.calls != 1 {
		t.Fatal(res.Code, res.Body)
	}
	publish := func(text string, want int) {
		t.Helper()
		rec := r.do("POST", "/api/v1/watches/update_limit/publish", errReviewer, asJSON(map[string]any{"watches_yaml": text, "expected_seq": 0, "reason": "reviewed history", "report": p.Report, "acknowledged_report_hash": p.Report.ReportHash, "acknowledged_findings": p.Report.Findings}))
		if rec.Code != want {
			t.Fatal(rec.Code, rec.Body)
		}
	}
	publish(p.YAML+"\n", 409)
	publish(p.YAML, 200)
	publish(p.YAML, 409)
	next := r.submit(t, "second", "11", 200)
	if next.Status != "SUCCEEDED" || next.PolicyVersion != first.PolicyVersion || r.exec.calls != 2 {
		t.Fatal(next)
	}
	messages, err := r.svc.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 5)
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range messages {
		if err := r.svc.Deliver(t.Context(), msg); err != nil {
			t.Fatal(err)
		}
	}
	alerts, err := r.store.AlertsForAction(t.Context(), "t1", next.ActionID, "watch-admin")
	if err != nil || len(alerts) != 1 || alerts[0].WatchID != "limit-watch" || r.exec.calls != 2 {
		t.Fatal(err, alerts, r.exec.calls)
	}
}

type countedHistory struct {
	firewall.Store
	reads atomic.Int32
}

func (s *countedHistory) RecentDecisions(ctx context.Context, f ports.RecentFilter) ([]ports.RecentDecision, error) {
	s.reads.Add(1)
	return s.Store.RecentDecisions(ctx, f)
}

func TestRecordImpactSkillConfirm(t *testing.T) {
	history := new(countedHistory)
	r := newErrorRig(t, nil, func(cfg *firewall.Config, _ *firewall.ActionRegistration) {
		history.Store = cfg.Store
		cfg.Store = history
	})
	id := r.submit(t, "acct", "10", 200).ActionID
	srv := httptest.NewServer(r.handler)
	defer srv.Close()
	t.Setenv("AF_CONSOLE_URL", srv.URL)
	t.Setenv("AF_CONSOLE_TOKEN", errAdminAnn)
	occupy := func(pool *impactAdmission) {
		t.Helper()
		for _, tenant := range []string{"t1", "t2"} {
			release, ok := pool.begin(tenant, time.Now())
			if !ok {
				t.Fatal("could not reserve test slot")
			}
			t.Cleanup(release)
		}
	}
	occupy(&r.server.readImpact) // a policy admin can still preview
	change := `{"kind":"deny","id":"limit-deny","source":"arguments","field":"limit","operator":">=","value":"10"}`
	req := setup.Request{Command: "plan", Kind: "policy", Tool: "update_limit", FromRecord: id, Input: []byte(change)}
	result, err := setup.Online(req)
	if err != nil {
		t.Fatal(err)
	}
	out := result.(map[string]any)
	occupy(&r.server.impact) // CLI confirmation needs neither replay pool
	req.Command, req.Confirm = "apply", out["confirm"].(string)
	if strings.Contains(asJSON(result), id) || out["yaml"] != nil {
		t.Fatal("raw record exposed")
	}
	r.submit(t, "another", "11", 200)
	req.Input = []byte(strings.Replace(change, "10", "9", 1))
	if _, err := setup.Online(req); err == nil {
		t.Fatal("modified preview accepted")
	}
	req.Input = []byte(change)
	if receipt, err := setup.Online(req); err != nil || !strings.Contains(asJSON(receipt), `"state":"DRAFT"`) {
		t.Fatal("no draft receipt", err, receipt)
	}
	if _, err := setup.Online(req); err == nil {
		t.Fatal("confirmation replayed")
	}
	r.server.previews.mu.Lock()
	defer r.server.previews.mu.Unlock()
	if history.reads.Load() != 1 || len(r.server.previews.items) != 0 {
		t.Fatalf("history reads=%d, unclaimed previews=%d", history.reads.Load(), len(r.server.previews.items))
	}
}

func TestImpactAdmission(t *testing.T) {
	var p impactAdmission
	now := time.Now()
	first, ok := p.begin("a", now)
	if !ok {
		t.Fatal("first preview refused")
	}
	if _, ok := p.begin("a", now.Add(time.Second)); ok {
		t.Fatal("two simultaneous previews for one tenant")
	}
	second, ok := p.begin("b", now)
	if !ok {
		t.Fatal("second tenant refused")
	}
	if _, ok := p.begin("c", now); ok {
		t.Fatal("global preview limit exceeded")
	}
	first()
	second()
	for range 7 {
		end, ok := p.begin("a", now)
		if !ok {
			t.Fatal("burst refused")
		}
		end()
	}
	if _, ok := p.begin("a", now); ok {
		t.Fatal("burst limit exceeded")
	}
	if end, ok := p.begin("a", now.Add(time.Second)); !ok {
		t.Fatal("quota did not refill")
	} else {
		end()
	}
	r := newErrorRig(t, nil)
	reg, _ := r.svc.Registration("update_limit")
	release, ok := r.server.impact.begin("t1", now)
	if !ok {
		t.Fatal("no test slot")
	}
	defer release()
	body := impactRequest{Tool: "update_limit", Version: reg.Engine.Version(), Seq: new(uint64), YAML: tighterPolicy}
	res := r.do("POST", "/api/v1/policies/impact", errAdminAnn, asJSON(body))
	if res.Code != 429 || res.Header().Get("Retry-After") != "1" || !strings.Contains(res.Body.String(), "impact_busy") {
		t.Fatal(res.Code, res.Body)
	}
	if res := r.do("POST", "/api/v1/policies/impact", errReviewer, asJSON(body)); res.Code != 403 {
		t.Fatal("reader reached privileged YAML admission", res.Code)
	}
	body.YAML = ""
	body.ActionID = r.submit(t, "account", "10", 200).ActionID
	body.Change = &recordChange{Kind: "watch", ID: "notice", Source: "arguments", Field: "limit", Operator: ">=", Value: "10"}
	if res := r.do("POST", "/api/v1/policies/impact", errReviewer, asJSON(body)); res.Code != 403 {
		t.Fatal("reader reached watch admission", res.Code)
	}
	body.Change.Kind = "deny"
	if res := r.do("POST", "/api/v1/policies/impact", errReviewer, asJSON(body)); res.Code != 200 {
		t.Fatal("admin preview blocked read-only traffic", res.Code, res.Body)
	}
	end, ok := r.server.readImpact.begin("t1", now)
	if !ok {
		t.Fatal("reader slot unavailable")
	}
	defer end()
	if res := r.do("POST", "/api/v1/policies/impact", errReviewer, asJSON(body)); res.Code != 429 {
		t.Fatal("reader bypassed its own admission limit", res.Code)
	}
}

func TestDraftPreviewIsolation(t *testing.T) {
	r := newErrorRig(t, nil)
	reg, _ := r.svc.Registration("update_limit")
	var p draftPreviews
	a := identity.ApproverIdentity{TenantID: "a", ApproverID: "ann", Issuer: "one"}
	b := identity.ApproverIdentity{TenantID: "b", ApproverID: "ann", Issuer: "one"}
	issue := func(who identity.ApproverIdentity) string {
		t.Helper()
		id, err := p.issue(who, reg, tighterPolicy)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	kept, first := issue(b), issue(a)
	for range previewActorLimit {
		issue(a)
	}
	if len(p.items) != 1+previewActorLimit || p.items[first].tenant != "" {
		t.Fatal("actor quota did not retire its oldest preview")
	}
	for i := range previewTenantLimit + 1 {
		a.ApproverID = fmt.Sprint(i)
		issue(a)
	}
	if len(p.items) != 1+previewTenantLimit {
		t.Fatal("tenant quota exceeded")
	}
	for _, field := range []string{"issuer", "tenant", "actor", "tool", "yaml"} {
		who, tool, text := b, "update_limit", tighterPolicy
		switch field {
		case "issuer":
			who.Issuer = "two"
		case "tenant":
			who.TenantID = "a"
		case "actor":
			who.ApproverID = "bob"
		case "tool":
			tool = "different"
		case "yaml":
			text += "\n"
		}
		if p.consume(kept, who, tool, text) != nil {
			t.Fatalf("accepted wrong %s", field)
		}
	}
	for i := len(p.items); i < previewGlobalLimit; i++ {
		p.items[fmt.Sprint(i)] = draftPreview{tenant: fmt.Sprint(i), until: time.Now().Add(time.Minute)}
	}
	a.TenantID = "new"
	issue(a)
	issue(a)
	if len(p.items) != previewGlobalLimit || p.consume(kept, b, "update_limit", tighterPolicy) == nil || p.consume(kept, b, "update_limit", tighterPolicy) != nil {
		t.Fatal("lost another tenant's single slot or accepted a reused preview")
	}
}

func TestRecordImpactCurrency(t *testing.T) {
	def, err := envelope.LoadActionDefinition([]byte(`tool: {name: issue_credit, version: "1"}
target_type: account
arguments:
  required: [amount_minor, currency]
  properties:
    amount_minor: {type: integer}
    payout: {type: integer}
    limit: {type: integer}
    minor_version: {type: integer}
    retry_balance: {type: integer}
    currency: {type: string, max_length: 3}
    order_id: {type: string, max_length: 64}
idempotency: {key_arguments: [amount_minor, currency]}
facts: {requested: [total, currency]}
`), nil)
	if err != nil {
		t.Fatal(err)
	}
	base, err := policy.Compile([]byte(`tool: {name: issue_credit, version: "1"}
policies:
  - {id: normal, decision: allow, condition: 'true', reason_code: NORMAL}
`), def)
	if err != nil {
		t.Fatal(err)
	}
	reg := firewall.ActionRegistration{Engine: base}
	it := intentSummary{Action: json.RawMessage(`{"arguments":{"amount_minor":500,"currency":"USD","order_id":"synthetic"}}`)}
	c := recordChange{Kind: "approve", Source: "arguments", Field: "amount_minor", Operator: ">=", Value: "500", Currency: "USD"}
	expr, ok := c.condition(reg, it)
	if !ok {
		t.Fatal("missing condition")
	}
	raw, err := base.AppendRule(policy.Rule{ID: "review", Decision: policy.Approve, Condition: expr, Reason: "REVIEW", Route: "finance"})
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := base.Draft(raw)
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]policy.Decision{
		`{"amount_minor":499,"currency":"USD"}`: policy.Allow,
		`{"amount_minor":500,"currency":"USD"}`: policy.Approve,
		`{"amount_minor":501,"currency":"USD"}`: policy.Approve,
		`{"amount_minor":501,"currency":"EUR"}`: policy.Allow,
		`{"amount_minor":501}`:                  policy.Deny,
		`{"currency":"USD"}`:                    policy.Deny,
	} {
		in := policy.EvaluationInput{Facts: map[string]any{}, Counters: map[string]int64{}, IdempotencyKeySeen: new(bool), Envelope: envelope.ActionEnvelope{
			ContractVersion: envelope.ContractVersion, ActionID: "a", RequestID: "r", TrustedContext: envelope.TrustedContext{TenantID: "t", Actor: envelope.Principal{Type: "user", ID: "u"}, Nonce: "n", ExpiresAt: time.Now().Add(time.Minute)},
			Action: envelope.UntrustedAction{Tool: def.Tool, Target: envelope.TargetRef{Type: def.TargetType, ID: "acct"}, Arguments: json.RawMessage(raw)},
		}}
		if got := candidate.Evaluate(t.Context(), in); got.Decision != want {
			t.Errorf("%s: %+v", raw, got)
		}
	}
	for _, currency := range []string{"", "EUR", "usd"} {
		c.Currency = currency
		if _, ok := c.condition(reg, it); ok {
			t.Fatal("invalid source currency")
		}
	}
	c.Field, c.Value, c.Operator, c.Currency = "order_id", "synthetic", "==", ""
	if _, ok := c.condition(reg, it); ok {
		t.Fatal("private field allowed")
	}
	for _, tc := range []struct{ source, field string }{{"arguments", "payout"}, {"arguments", "limit"}, {"facts", "total"}} {
		t.Run(tc.field, func(t *testing.T) {
			sample := intentSummary{Action: json.RawMessage(`{"arguments":{"payout":5000,"limit":5000,"currency":"USD"}}`),
				FactSnapshot: json.RawMessage(`{"total":5000,"currency":"USD"}`)}
			change := recordChange{Kind: "deny", Source: tc.source, Field: tc.field, Operator: ">=", Value: "5000"}
			if _, ok := change.condition(reg, sample); ok {
				t.Fatal("missing currency accepted")
			}
			change.Currency = "USD"
			expr, ok := change.condition(reg, sample)
			if !ok {
				t.Fatal("valid currency rejected")
			}
			text, err := base.AppendRule(policy.Rule{ID: "cap", Decision: policy.Deny, Condition: expr, Reason: "CAP"})
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := base.Draft(text)
			if err != nil {
				t.Fatal(err)
			}
			for currency, want := range map[string]policy.Decision{"USD": policy.Deny, "JPY": policy.Allow} {
				argCode, factCode := currency, "JPY"
				if tc.source == "facts" {
					argCode, factCode = "JPY", currency
				}
				args := fmt.Sprintf(`{"amount_minor":5000,"payout":5000,"limit":5000,"currency":%q}`, argCode)
				in := policy.EvaluationInput{Facts: map[string]any{"total": int64(5000), "currency": factCode}, Counters: map[string]int64{}, IdempotencyKeySeen: new(bool), Envelope: envelope.ActionEnvelope{
					ContractVersion: envelope.ContractVersion, ActionID: "a", RequestID: "r", TrustedContext: envelope.TrustedContext{TenantID: "t", Actor: envelope.Principal{Type: "user", ID: "u"}, Nonce: "n", ExpiresAt: time.Now().Add(time.Minute)},
					Action: envelope.UntrustedAction{Tool: def.Tool, Target: envelope.TargetRef{Type: def.TargetType, ID: "acct"}, Arguments: json.RawMessage(args)},
				}}
				if got := candidate.Evaluate(t.Context(), in); got.Decision != want || want == policy.Deny && got.Reason != "CAP" {
					t.Errorf("%s: %+v", currency, got)
				}
			}
		})
	}
	it.Action = json.RawMessage(`{"arguments":{"minor_version":1,"retry_balance":3,"payout":3}}`)
	for _, name := range []string{"minor_version", "retry_balance", "payout"} {
		c := recordChange{Kind: "deny", Source: "arguments", Field: name, Operator: ">=", Value: "1"}
		if _, ok := c.condition(reg, it); ok != (name != "payout") {
			t.Errorf("incorrect unit handling for %s", name)
		}
	}
}

func TestRecordImpactPrivateFields(t *testing.T) {
	def, err := envelope.LoadActionDefinition([]byte(`tool: {name: credit, version: "1"}
target_type: account
arguments:
  required: [category]
  properties:
    category: {type: string, enum: [retail, wholesale]}
    order_no: {type: integer}
    order_number: {type: string, enum: [private]}
    recipient: {type: string, enum: [private]}
    note: {type: string, enum: [private]}
    remark: {type: string, max_length: 128}
    arbitrary: {type: string, max_length: 128}
idempotency: {key_arguments: [category]}
facts: {requested: [category, order_number, value_minor, payout, minor_version, retry_balance]}
`), nil)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := policy.Compile([]byte(`tool: {name: credit, version: "1"}
policies: [{id: base, decision: allow, condition: 'true', reason_code: BASE}]
`), def)
	if err != nil {
		t.Fatal(err)
	}
	reg := firewall.ActionRegistration{Engine: eng}
	it := intentSummary{Action: json.RawMessage(`{"arguments":{"category":"retail","order_no":123,"order_number":"private","recipient":"private","note":"private","remark":"private","arbitrary":"private"}}`), FactSnapshot: json.RawMessage(`{"category":"retail","order_number":123,"value_minor":1,"payout":3,"minor_version":2,"retry_balance":3}`)}
	for _, name := range []string{"value_minor", "payout", "minor_version", "retry_balance"} {
		c := recordChange{Kind: "allow", Source: "facts", Field: name, Operator: "<", Value: "10"}
		if _, ok := c.condition(reg, it); ok != (name == "minor_version" || name == "retry_balance") {
			t.Errorf("incorrect currency requirement for fact %s", name)
		}
	}
	for _, kind := range []string{"watch", "approve", "deny"} {
		for _, f := range []string{"order_no", "order_number", "recipient", "note", "remark", "arbitrary", "category"} {
			c := recordChange{Kind: kind, Source: "arguments", Field: f, Operator: "==", Value: "private"}
			if f == "order_no" {
				c.Value = "123"
			}
			if _, ok := c.condition(reg, it); ok {
				t.Fatalf("%s: %s accepted", kind, f)
			}
		}
		c := recordChange{Kind: kind, Source: "arguments", Field: "category", Operator: "==", Value: "wholesale"}
		if expr, ok := c.condition(reg, it); !ok || strings.Contains(expr, "retail") || !strings.Contains(expr, "wholesale") {
			t.Fatal(expr, ok)
		}
		c.Source, c.Value = "facts", "retail"
		if _, ok := c.condition(reg, it); ok {
			t.Fatal("untyped string fact accepted")
		}
		c.Field, c.Value = "order_number", "123"
		if _, ok := c.condition(reg, it); ok {
			t.Fatal("numeric order number accepted")
		}
	}
}

func TestImpactScopeAndUnchangedRules(t *testing.T) {
	def, err := envelope.LoadActionDefinition([]byte(`tool: {name: scope_check, version: "1"}
target_type: account
arguments:
  required: [units, code]
  properties:
    units: {type: integer}
    code: {type: string, max_length: 32}
idempotency: {key_arguments: [units, code]}
`), nil)
	if err != nil {
		t.Fatal(err)
	}
	const source = `# keep this comment
tool: {name: scope_check, version: "1"}
disallow_self_approval: true
policies:
  - {id: normal, decision: allow, condition: 'true', reason_code: NORMAL}
  - {id: restricted, condition: 'action.arguments["code"] in ["100", "200"]', decision: deny, reason_code: STOP}
  - {id: review, condition: '(action.arguments["units"] > 100 && action.arguments["code"] != "A") || action.arguments["units"] > 200', decision: approve, reason_code: REVIEW, approval_route: ops}
`
	eng, err := policy.Compile([]byte(source), def)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := eng.AppendRule(policy.Rule{ID: "extra", Decision: policy.Approve, Route: "ops", Condition: `action.arguments["units"] > 0`, Reason: "MORE"})
	if err != nil || !strings.HasPrefix(string(raw), source) {
		t.Fatal(err, string(raw))
	}
	updated, err := eng.Draft(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !updated.RuleSummaries()[3].DisallowSelfApproval || len(policy.RuleChanges(eng, updated)) != 1 {
		t.Fatal("changed approval inheritance or existing rules")
	}
	in := policy.EvaluationInput{Facts: map[string]any{}, Counters: map[string]int64{}, IdempotencyKeySeen: new(bool), Envelope: envelope.ActionEnvelope{ContractVersion: envelope.ContractVersion, ActionID: "a", RequestID: "r", TrustedContext: envelope.TrustedContext{TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "u"}, Nonce: "n", ExpiresAt: time.Now().Add(time.Minute)}, Action: envelope.UntrustedAction{Tool: def.Tool, Target: envelope.TargetRef{Type: def.TargetType, ID: "acct"}, Arguments: json.RawMessage(`{"units":0,"code":"100"}`)}}}
	for _, e := range []*policy.Engine{eng, updated} {
		if got := e.Evaluate(t.Context(), in); got.Decision != policy.Deny || got.Reason != "STOP" {
			t.Fatal(got)
		}
	}
	for _, tc := range []struct {
		tenants []string
		want    string
	}{{[]string{"t1"}, "workspace"}, {[]string{"t1", "t2"}, "shared"}, {[]string{"*"}, "shared"}} {
		r := newErrorRig(t, nil)
		if err := r.svc.RegisterBundle(bundle.Bundle{Engine: eng, Access: bundle.Access{Tenants: tc.tenants, Callers: []string{"*"}}}, nil, r.exec, nil); err != nil {
			t.Fatal(err)
		}
		active := r.policies(t, "/api/v1/policies/active", errAdminAnn)["scope_check"]
		if active["policy_scope"] != tc.want || active["yaml"] != source {
			t.Fatal(active)
		}
		res := r.do("GET", "/api/v1/actions/scope_check", errAdminAnn, "")
		var detail struct {
			Scope string `json:"policy_scope"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &detail) != nil || detail.Scope != tc.want {
			t.Fatal(res.Code, res.Body)
		}
		preview := func(text string, code int) {
			t.Helper()
			body := impactRequest{Tool: "scope_check", Version: eng.Version(), Seq: new(uint64), YAML: text, Unchanged: []string{"normal", "restricted", "review"}}
			res := r.do("POST", "/api/v1/policies/impact", errAdminAnn, asJSON(body))
			var p struct {
				Scope string `json:"scope"`
				Base  string `json:"base_yaml"`
				ID    string `json:"preview_id"`
			}
			if res.Code != code || json.Unmarshal(res.Body.Bytes(), &p) != nil || (code == 200 && (p.Scope != tc.want || p.Base != source || p.ID == "")) || (code != 200 && p.ID != "") {
				t.Fatal(res.Code, res.Body)
			}
		}
		preview(string(raw), 200)
		preview(strings.Replace(string(raw), `["100", "200"]`, `[100, 200]`, 1), 422)
		preview(strings.Replace(string(raw), "disallow_self_approval: true", "disallow_self_approval: false", 1), 422)
	}
}

func TestRecordImpactToApproval(t *testing.T) {
	r := newErrorRig(t, nil)
	var action string
	for _, n := range []string{"9", "10", "11"} {
		action = r.submit(t, "account"+n, n, 200).ActionID
	}
	version := r.policies(t, "/api/v1/policies/active", errReviewer)["update_limit"]["policy_version"].(string)
	change := recordChange{ID: "review-limit", Kind: "approve", Route: "finance", Source: "arguments", Field: "limit", Operator: ">=", Value: "10"}
	req := impactRequest{Tool: "update_limit", Version: version, Seq: new(uint64), ActionID: action, Change: &change}
	type preview struct {
		Base   string         `json:"base_yaml"`
		ID     string         `json:"preview_id"`
		Scope  string         `json:"scope"`
		YAML   string         `json:"yaml"`
		Report release.Report `json:"report"`
	}
	post := func(token string, code int) preview {
		t.Helper()
		res := r.do("POST", "/api/v1/policies/impact", token, asJSON(req))
		var p preview
		if res.Code != code || json.Unmarshal(res.Body.Bytes(), &p) != nil {
			t.Fatalf("%d: %s", res.Code, res.Body)
		}
		return p
	}
	read := post(errReviewer, 200)
	if read.ID != "" || read.YAML != "" || read.Base != "" || read.Report.Replayed != 3 || read.Report.Tightened.Total != 2 || read.Scope != "shared" {
		t.Fatalf("read-only: %+v", read)
	}
	post(errAdminBen, 404)
	change.Kind = "allow"
	post(errAdminAnn, 422)
	change.Kind = "approve"
	req.Version = "obsolete"
	post(errAdminAnn, 409)
	req.Version = version
	p := post(errAdminAnn, 200)
	if p.ID == "" || !strings.Contains(p.YAML, "disallow_self_approval: true") || !strings.Contains(p.YAML, "HIGH_RISK") || r.exec.calls != 3 {
		t.Fatal("baseline not preserved or preview had effects", p)
	}
	body := func(p preview) string {
		return asJSON(map[string]string{"tool": req.Tool, "yaml": p.YAML, "preview_id": p.ID})
	}
	r.release(t, "", errAdminBen, body(p), 409)
	r.release(t, "", errReviewer, body(p), 403)
	stale := post(errAdminAnn, 200)
	rel := r.release(t, "", errAdminAnn, body(p), 201).Release
	r.release(t, "", errAdminAnn, body(p), 409)
	path := "/update_limit/" + rel.ReleaseID
	rel = r.release(t, path+"/validate", errAdminAnn, asJSON(map[string]any{"expected_revision": rel.Revision}), 200).Release
	approval := asJSON(map[string]any{"expected_revision": rel.Revision, "reason": "reviewed boundary tests", "acknowledged_report": rel.ReportHash})
	r.release(t, path+"/approve", errAdminAnn, approval, 403)
	r.release(t, path+"/approve", errAdminBen, approval, 200)
	r.release(t, path+"/activate", errAdminBen, `{"replaces_seq":0}`, 200)
	r.release(t, "", errAdminAnn, body(stale), 409)
	if got := r.submit(t, "newaccount", "10", 202); got.Status != "PENDING_APPROVAL" || r.exec.calls != 3 {
		t.Fatal(got)
	}
}

func TestImpactEmptyTenant(t *testing.T) {
	r := newErrorRig(t, nil)
	r.submit(t, "private_target", "10", 200)
	version := r.policies(t, "/api/v1/policies/active", errAdminBen)["update_limit"]["policy_version"]
	res := r.do("POST", "/api/v1/policies/impact", errAdminBen, asJSON(map[string]any{"tool": "update_limit", "yaml": tighterPolicy, "policy_version": version, "policy_seq": 0}))
	if res.Code != 200 || !strings.Contains(res.Body.String(), "NOTHING_REPLAYED") || strings.Contains(res.Body.String(), "private_target") {
		t.Fatal(res.Code, res.Body)
	}
}
