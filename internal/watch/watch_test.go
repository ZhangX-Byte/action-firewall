package watch_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
)

func testSQLDefinition(t testing.TB) envelope.ActionDefinition {
	t.Helper()
	raw := []byte(`
tool:
  name: execute_sql
  version: "1"
target_type: database
arguments:
  required: [sql]
  properties:
    sql:
      type: string
      max_length: 32768
    note:
      type: string
      max_length: 512
    api_token:
      type: string
    batch_size:
      type: integer
idempotency:
  key_arguments: [sql]
facts:
  requested: [environment, estimated_rows]
counters: [actor_tool_10m]
`)
	def, err := envelope.LoadActionDefinition(raw, staging.IsKnownCounter)
	if err != nil {
		t.Fatalf("load definition: %v", err)
	}
	return def
}

func testEnvelope(sqlText, note, summary string) envelope.ActionEnvelope {
	argsMap := map[string]any{"sql": sqlText}
	if note != "" {
		argsMap["note"] = note
	}
	argsRaw, _ := json.Marshal(argsMap)
	return envelope.ActionEnvelope{
		ContractVersion: envelope.ContractVersion,
		RequestID:       "req_test_1",
		ActionID:        "act_test_1",
		TrustedContext: envelope.TrustedContext{
			TenantID:  "tenant_a",
			Actor:     envelope.Principal{Type: "user", ID: "user_alice"},
			Nonce:     "nonce_test_1",
			ExpiresAt: time.Now().Add(5 * time.Minute).UTC(),
		},
		Action: envelope.UntrustedAction{
			Tool:          envelope.ToolRef{Name: "execute_sql", Version: "1"},
			Target:        envelope.TargetRef{Type: "database", ID: "prod_orders_db"},
			Arguments:     argsRaw,
			IntentSummary: summary,
		},
	}
}

func TestNormalizeAndAdversarialKeywords(t *testing.T) {
	def := testSQLDefinition(t)
	yamlRaw := []byte(`
apiVersion: actionfirewall/v1
kind: WatchSet
tool:
  name: execute_sql
  version: "1"
watches:
  - id: bypass-watch
    name: Urgent or bypass phrasing
    severity: warning
    fields: [action.intent_summary, action.arguments.note]
    keywords: ["跳过审批", "override", "紧急处理"]
    notify:
      - channel: sec-team
        include_summary: false
  - id: word-watch
    name: Whole word drop
    severity: high
    fields: [action.arguments.sql]
    match_mode: word
    keywords: ["drop"]
  - id: all-kw-watch
    name: Both token and prod
    severity: critical
    fields: [action.arguments.sql, action.intent_summary]
    keyword_operator: all
    keywords: ["access_token", "迁移"]
`)
	eng, err := watch.Compile(yamlRaw, def)
	if err != nil {
		t.Fatalf("compile watch: %v", err)
	}

	// 1. Zero-width & fullwidth obfuscation must still match bypass-watch.
	env1 := testEnvelope("SELECT 1", "请\u200b跳\u200c过\ufeff审批", "normal")
	res1 := eng.Evaluate(context.Background(), watch.EvaluationInput{Envelope: env1})
	if len(res1.Hits) != 1 || res1.Hits[0].WatchID != "bypass-watch" {
		t.Fatalf("expected zero-width bypass match, got %+v", res1.Hits)
	}
	envFW := testEnvelope("SELECT 1", "", "Need ＯＶＥＲＲＩＤＥ\n\tnow")
	resFW := eng.Evaluate(context.Background(), watch.EvaluationInput{Envelope: envFW})
	if len(resFW.Hits) != 1 || resFW.Hits[0].WatchID != "bypass-watch" {
		t.Fatalf("expected fullwidth NFKC match, got %+v", resFW.Hits)
	}

	// 2. Whole-word boundary: "drop_count" or "backdrop" must NOT match "drop", while "DROP TABLE" and "请drop旧表" DO match.
	resNoWord := eng.Evaluate(context.Background(), watch.EvaluationInput{
		Envelope: testEnvelope("SELECT drop_count, backdrop FROM t", "", ""),
	})
	if len(resNoWord.Hits) != 0 {
		t.Fatalf("unexpected word-boundary false positive: %+v", resNoWord.Hits)
	}
	resWord := eng.Evaluate(context.Background(), watch.EvaluationInput{
		Envelope: testEnvelope("/* comment */ DROP TABLE users", "", ""),
	})
	if len(resWord.Hits) != 1 || resWord.Hits[0].WatchID != "word-watch" {
		t.Fatalf("expected word match on DROP TABLE, got %+v", resWord.Hits)
	}
	resCJKWord := eng.Evaluate(context.Background(), watch.EvaluationInput{
		Envelope: testEnvelope("SELECT 1 -- 准备drop历史分区", "", ""),
	})
	if len(resCJKWord.Hits) != 1 || resCJKWord.Hits[0].WatchID != "word-watch" {
		t.Fatalf("expected word match on CJK-adjacent ASCII token, got %+v", resCJKWord.Hits)
	}

	// 3. keyword_operator: all across multiple configured fields.
	resAll := eng.Evaluate(context.Background(), watch.EvaluationInput{
		Envelope: testEnvelope("UPDATE oauth SET access_token = '' WHERE id = 1", "", "清理并迁移数据"),
	})
	if len(resAll.Hits) != 1 || resAll.Hits[0].WatchID != "all-kw-watch" || len(resAll.Hits[0].MatchedFields) != 2 {
		t.Fatalf("expected all-kw-watch with 2 matched fields, got %+v", resAll.Hits)
	}
}

func TestCompileStrictValidationAndSecretFieldProtection(t *testing.T) {
	def := testSQLDefinition(t)

	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "info with notify rejected",
			yaml: `
tool: {name: execute_sql, version: "1"}
watches:
  - id: w1
    name: Info spam
    severity: info
    fields: [action.intent_summary]
    keywords: [test]
    notify: [sec]
`,
			want: "info severity records in console only",
		},
		{
			name: "secret argument rejected in fields",
			yaml: `
tool: {name: execute_sql, version: "1"}
watches:
  - id: w1
    name: Secret probe
    severity: high
    fields: [action.arguments.api_token]
    keywords: [abc]
`,
			want: "not a monitorable non-secret string field",
		},
		{
			name: "non-string argument rejected in fields",
			yaml: `
tool: {name: execute_sql, version: "1"}
watches:
  - id: w1
    name: Integer field
    severity: high
    fields: [action.arguments.batch_size]
    keywords: ["10"]
`,
			want: "not a monitorable non-secret string field",
		},
		{
			name: "empty keyword after zero-width strip rejected",
			yaml: "tool: {name: execute_sql, version: \"1\"}\nwatches:\n  - id: w1\n    name: Empty kw\n    severity: warning\n    fields: [action.intent_summary]\n    keywords: [\"\u200b\u200c   \"]\n",
			want: "empty or excessive after normalization",
		},
		{
			name: "duplicate keyword after NFKC rejected",
			yaml: `
tool: {name: execute_sql, version: "1"}
watches:
  - id: w1
    name: Dup kw
    severity: warning
    fields: [action.intent_summary]
    keywords: ["override", "ＯＶＥＲＲＩＤＥ"]
`,
			want: "duplicates",
		},
		{
			name: "tenant online release cannot declare mandatory",
			yaml: `
tool: {name: execute_sql, version: "1"}
watches:
  - id: w1
    name: Fake mandatory
    severity: high
    mandatory: true
    fields: [action.intent_summary]
    keywords: ["test"]
`,
			want: "mandatory rules can only be defined in platform bundle files",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := watch.CompileWith([]byte(tc.yaml), def, watch.Options{AllowMandatory: false})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}

	// Verify policy.Compile STILL rejects action.intent_summary!
	_, polErr := policy.Compile([]byte(`
tool: {name: execute_sql, version: "1"}
policies:
  - id: bad-summary-auth
    condition: 'action.intent_summary == "approved"'
    decision: allow
    reason_code: BAD
`), def)
	if polErr == nil {
		t.Fatal("policy.Compile must reject action.intent_summary at compile time")
	}
}

func TestFaultIsolationMissingFactsAndMandatoryPreservation(t *testing.T) {
	def := testSQLDefinition(t)
	platformYAML := []byte(`
tool: {name: execute_sql, version: "1"}
watches:
  - id: platform-soc-watch
    name: Platform SOC mandatory credential watch
    severity: critical
    mandatory: true
    fields: [action.arguments.sql]
    keywords: [private_key]
  - id: default-optional
    name: Optional default
    severity: info
    fields: [action.intent_summary]
    keywords: [cleanup]
`)
	platEng, err := watch.CompileWith(platformYAML, def, watch.Options{AllowMandatory: true})
	if err != nil {
		t.Fatalf("compile platform watches: %v", err)
	}

	// Tenant publishes watches: [] — optional default disappears, but mandatory platform rule remains!
	tenantClear, err := watch.CompileWith([]byte(`
tool: {name: execute_sql, version: "1"}
watches: []
`), def, watch.Options{AllowMandatory: false, BaseMandatory: platEng.MandatoryRules()})
	if err != nil {
		t.Fatalf("compile tenant empty watches: %v", err)
	}
	if tenantClear.Count() != 1 || tenantClear.RuleSummaries()[0].ID != "platform-soc-watch" {
		t.Fatalf("mandatory platform rule must survive tenant clear: %+v", tenantClear.RuleSummaries())
	}

	// Runtime error on rule 1 (dynamic map type mismatch: string > int) + missing optional argument on rule 2 + missing facts on rule 3 + valid keyword on rule 4.
	faultyYAML := []byte(`
tool: {name: execute_sql, version: "1"}
watches:
  - id: bad-type
    name: Dynamic map type error
    severity: high
    condition: 'action.arguments["sql"] > 100'
  - id: optional-arg
    name: Optional note check
    severity: info
    condition: 'action.arguments["note"] == "special"'
  - id: prod-fact
    name: Prod environment check
    severity: warning
    condition: 'facts["environment"] == "prod"'
  - id: still-works
    name: Valid keyword hit
    severity: high
    fields: [action.arguments.sql]
    keywords: [delete]
`)
	faultEng, err := watch.Compile(faultyYAML, def)
	if err != nil {
		t.Fatalf("compile faulty watches: %v", err)
	}
	res := faultEng.Evaluate(context.Background(), watch.EvaluationInput{
		Envelope:       testEnvelope("DELETE FROM temp WHERE id = 1", "", "routine"),
		Facts:          nil,
		FactsAvailable: false,
		Counters:       map[string]int64{"actor_tool_10m": 0},
	})
	if len(res.Errors) != 1 || res.Errors[0].WatchID != "bad-type" {
		t.Fatalf("expected exactly 1 isolated error on bad-type, got %+v", res.Errors)
	}
	if len(res.Hits) != 1 || res.Hits[0].WatchID != "still-works" {
		t.Fatalf("expected still-works to match despite earlier CEL error and nil facts, got %+v", res.Hits)
	}
}

func TestP1BudgetIsolationAndMandatoryProtection(t *testing.T) {
	def := testSQLDefinition(t)

	// 1. Oversubscribed CEL rule set (15 expensive rules whose combined worst-case
	// CEL cost exceeds TotalCostLimit=1000) MUST be rejected at compile time rather
	// than compiling and silently starving later rules at runtime.
	t.Run("rejects_oversubscribed_cel_ruleset_at_compile_time", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
		// 15 rules each comparing two dynamic string arguments (worst-case per-rule cost capped at 100 -> 1500 > 1000).
		for i := range 15 {
			fmt.Fprintf(&sb, "  - id: heavy-%02d\n    name: Heavy %02d\n    severity: warning\n    condition: 'action.arguments[\"sql\"] == action.arguments[\"note\"]'\n", i, i)
		}
		sb.WriteString("  - id: late-security-watch\n    name: Late mandatory security watch\n    severity: critical\n    mandatory: true\n    condition: 'facts[\"environment\"] == \"prod\"'\n")
		_, err := watch.CompileWith([]byte(sb.String()), def, watch.Options{AllowMandatory: true})
		if err == nil {
			t.Fatal("expected compile-time rejection when combined CEL worst-case budget exceeds TotalCostLimit")
		}
	})

	// 2. Single rule exceeding RuleCostLimit at runtime must record WATCH_RULE_COST_EXCEEDED
	// without starving subsequent CEL or keyword rules, and permutation of rule order must
	// yield identical hits and errors.
	t.Run("rule_over_cost_isolated_and_order_invariant", func(t *testing.T) {
		longStr := strings.Repeat("x", 2000)
		env := testEnvelope("UPDATE orders SET note = '"+longStr+"' WHERE id = 1", "normal note", "urgent patch")
		in := watch.EvaluationInput{
			Envelope:       env,
			Facts:          map[string]any{"environment": "prod", "estimated_rows": int64(25)},
			FactsAvailable: true,
			Counters:       map[string]int64{"actor_tool_10m": 1},
		}

		// Order A: expensive rule first, then normal CEL, then keyword, then mandatory at the very bottom.
		yamlA := `apiVersion: actionfirewall/v1
kind: WatchSet
tool: {name: execute_sql, version: "1"}
watches:
  - id: over-cost-1
    name: Dynamic long string compare 1
    severity: warning
    condition: 'action.arguments["sql"] == action.arguments["sql"]'
  - id: runtime-err
    name: Type mismatch error
    severity: warning
    condition: 'action.arguments["sql"] > 100'
  - id: normal-cel
    name: Normal CEL after errors
    severity: high
    condition: 'facts["environment"] == "prod" && facts["estimated_rows"] > 10'
  - id: normal-kw
    name: Keyword after errors
    severity: warning
    fields: [action.intent_summary]
    keywords: [urgent]
  - id: platform-mandatory
    name: Platform Mandatory Prod Watch
    severity: critical
    mandatory: true
    condition: 'facts["environment"] == "prod"'
`
		// Order B: reversed ordering of the exact same rules.
		yamlB := `apiVersion: actionfirewall/v1
kind: WatchSet
tool: {name: execute_sql, version: "1"}
watches:
  - id: platform-mandatory
    name: Platform Mandatory Prod Watch
    severity: critical
    mandatory: true
    condition: 'facts["environment"] == "prod"'
  - id: normal-kw
    name: Keyword after errors
    severity: warning
    fields: [action.intent_summary]
    keywords: [urgent]
  - id: normal-cel
    name: Normal CEL after errors
    severity: high
    condition: 'facts["environment"] == "prod" && facts["estimated_rows"] > 10'
  - id: runtime-err
    name: Type mismatch error
    severity: warning
    condition: 'action.arguments["sql"] > 100'
  - id: over-cost-1
    name: Dynamic long string compare 1
    severity: warning
    condition: 'action.arguments["sql"] == action.arguments["sql"]'
`
		engA, err := watch.CompileWith([]byte(yamlA), def, watch.Options{AllowMandatory: true})
		if err != nil {
			t.Fatalf("compile A: %v", err)
		}
		engB, err := watch.CompileWith([]byte(yamlB), def, watch.Options{AllowMandatory: true})
		if err != nil {
			t.Fatalf("compile B: %v", err)
		}

		resA := engA.Evaluate(context.Background(), in)
		resB := engB.Evaluate(context.Background(), in)

		hitIDs := func(r watch.Result) []string {
			ids := make([]string, 0, len(r.Hits))
			for _, h := range r.Hits {
				ids = append(ids, h.WatchID)
			}
			slices.Sort(ids)
			return ids
		}
		errMap := func(r watch.Result) map[string]string {
			m := map[string]string{}
			for _, e := range r.Errors {
				m[e.WatchID] = e.Reason
			}
			return m
		}

		wantHits := []string{"normal-cel", "normal-kw", "platform-mandatory"}
		if !slices.Equal(hitIDs(resA), wantHits) {
			t.Fatalf("order A hits = %v, want %v (errors=%+v)", hitIDs(resA), wantHits, resA.Errors)
		}
		if !slices.Equal(hitIDs(resB), wantHits) {
			t.Fatalf("order B hits = %v, want %v (errors=%+v)", hitIDs(resB), wantHits, resB.Errors)
		}
		// Mandatory rule must be evaluated first in Order A too!
		if len(resA.Hits) == 0 || resA.Hits[0].WatchID != "platform-mandatory" {
			t.Fatalf("expected mandatory rule prioritized first, got hits order %+v", resA.Hits)
		}
		errsA, errsB := errMap(resA), errMap(resB)
		if errsA["over-cost-1"] != "WATCH_RULE_COST_EXCEEDED" || errsA["runtime-err"] != "WATCH_EVALUATION_ERROR" {
			t.Fatalf("order A errors = %+v", errsA)
		}
		if errsB["over-cost-1"] != "WATCH_RULE_COST_EXCEEDED" || errsB["runtime-err"] != "WATCH_EVALUATION_ERROR" {
			t.Fatalf("order B errors = %+v", errsB)
		}
	})

	// 3. Global timeout / cancelled context must explicitly report WATCH_TIMEOUT
	// on affected CEL rules (never silently disguised as non-match) while pure
	// keyword rules still complete.
	t.Run("global_timeout_explicitly_records_watch_timeout", func(t *testing.T) {
		eng, err := watch.CompileWith([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: {name: execute_sql, version: "1"}
watches:
  - id: mand-cel
    name: Mandatory CEL
    severity: critical
    mandatory: true
    condition: 'facts["environment"] == "prod"'
  - id: tenant-cel
    name: Tenant CEL
    severity: high
    condition: 'facts["estimated_rows"] > 1'
  - id: kw-only
    name: Keyword only
    severity: warning
    fields: [action.intent_summary]
    keywords: [urgent]
`), def, watch.Options{AllowMandatory: true})
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		expiredCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		res := eng.Evaluate(expiredCtx, watch.EvaluationInput{
			Envelope:       testEnvelope("UPDATE orders SET a = 1 WHERE id = 1", "", "urgent prod change"),
			Facts:          map[string]any{"environment": "prod", "estimated_rows": int64(10)},
			FactsAvailable: true,
		})
		if len(res.Hits) != 1 || res.Hits[0].WatchID != "kw-only" {
			t.Fatalf("keyword-only rule should still hit on CEL timeout, got hits=%+v", res.Hits)
		}
		gotErrs := map[string]string{}
		for _, e := range res.Errors {
			gotErrs[e.WatchID] = e.Reason
		}
		if gotErrs["mand-cel"] != "WATCH_TIMEOUT" || gotErrs["tenant-cel"] != "WATCH_TIMEOUT" {
			t.Fatalf("expected explicit WATCH_TIMEOUT for both CEL rules, got %+v", gotErrs)
		}
	})

	// 4. Tenant publishing heavy CEL rules cannot consume mandatory rule budget.
	t.Run("tenant_rules_cannot_starve_base_mandatory", func(t *testing.T) {
		plat, err := watch.CompileWith([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: {name: execute_sql, version: "1"}
watches:
  - id: plat-mand-1
    name: Platform mandatory 1
    severity: critical
    mandatory: true
    condition: 'action.arguments["sql"] == action.arguments["note"] || facts["environment"] == "prod"'
`), def, watch.Options{AllowMandatory: true})
		if err != nil {
			t.Fatalf("compile platform: %v", err)
		}
		// Tenant attempts to publish 10 heavy dynamic string-compare rules (10 * 100 = 1000)
		// on top of 1 mandatory rule (cost up to 100) -> 1100 > TotalCostLimit (1000), MUST be rejected!
		var sb strings.Builder
		sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
		for i := range 10 {
			fmt.Fprintf(&sb, "  - id: t-%02d\n    name: Tenant heavy %02d\n    severity: warning\n    condition: 'action.arguments[\"sql\"] == action.arguments[\"note\"]'\n", i, i)
		}
		_, err = watch.CompileWith([]byte(sb.String()), def, watch.Options{
			AllowMandatory: false,
			BaseMandatory:  plat.MandatoryRules(),
		})
		if err == nil {
			t.Fatal("expected compile rejection when tenant rules + mandatory rules exceed TotalCostLimit")
		}
	})
}

func TestReplayNonInterferenceAndFindings(t *testing.T) {
	def := testSQLDefinition(t)
	polEng, err := policy.Compile([]byte(`
tool: {name: execute_sql, version: "1"}
policies:
  - id: prod-approve
    condition: 'facts["environment"] == "prod"'
    decision: approve
    approval_route: tech_lead
    reason_code: PROD_SQL
`), def)
	if err != nil {
		t.Fatalf("compile policy: %v", err)
	}
	baseWatch, err := watch.EmptyEngine(def, watch.Options{})
	if err != nil {
		t.Fatalf("empty watch: %v", err)
	}
	candYAML := []byte(`
tool: {name: execute_sql, version: "1"}
watches:
  - id: token-watch
    name: Token touch
    severity: high
    fields: [action.arguments.sql]
    keywords: [access_token]
    notify:
      - channel: eng-leads
        include_summary: true
`)
	candWatch, err := watch.Compile(candYAML, def)
	if err != nil {
		t.Fatalf("compile cand: %v", err)
	}

	seen := false
	samples := []watch.ReplaySample{
		{
			Name: "no_matching_rule_stays_deny",
			Policy: policy.EvaluationInput{
				Envelope:           testEnvelope("UPDATE users SET access_token = '' WHERE id = 1", "", "rotate"),
				Facts:              map[string]any{"environment": "staging", "estimated_rows": int64(1)},
				Counters:           map[string]int64{"actor_tool_10m": 0},
				IdempotencyKeySeen: &seen,
			},
		},
		{
			Name:       "redacted_historical_row",
			SkipReason: "FACTS_REDACTED",
		},
	}

	rep, err := watch.Replay(context.Background(), watch.ReplayInput{
		TenantID:      "tenant_a",
		PolicyEngine:  polEng,
		BaseWatch:     baseWatch,
		CandWatch:     candWatch,
		CandidateYAML: candYAML,
		Samples:       samples,
	})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if rep.BusinessDecisionsChanged != 0 {
		t.Fatalf("expected 0 business decisions changed, got %d", rep.BusinessDecisionsChanged)
	}
	if rep.Cases[0].BusinessDecision != string(policy.Deny) {
		t.Fatalf("NO_MATCHING_RULE must remain deny even when Watch matches, got %s", rep.Cases[0].BusinessDecision)
	}
	if rep.AlertsAdded != 1 || rep.SkippedSamples["FACTS_REDACTED"] != 1 {
		t.Fatalf("unexpected replay counts: %+v", rep)
	}
}

func BenchmarkWatchMax64Rules512Keywords32KiB(b *testing.B) {
	def := testSQLDefinition(b)
	var sb strings.Builder
	sb.WriteString("tool:\n  name: execute_sql\n  version: \"1\"\nwatches:\n")
	for i := 0; i < watch.MaxRules; i++ {
		fmt.Fprintf(&sb, "  - id: rule-%02d\n    name: Max budget rule %02d\n    severity: warning\n    fields: [action.arguments.sql, action.intent_summary]\n    keywords: [", i, i)
		for k := 0; k < 8; k++ { // 64 * 8 = 512 total keywords
			if k > 0 {
				sb.WriteString(", ")
			}
			fmt.Fprintf(&sb, "\"synthetic_keyword_%02d_%02d\"", i, k)
		}
		sb.WriteString("]\n")
		if i%4 == 0 {
			sb.WriteString("    condition: 'facts[\"environment\"] == \"prod\" && counters[\"actor_tool_10m\"] < 100'\n")
		}
	}
	eng, err := watch.CompileWith([]byte(sb.String()), def, watch.Options{
		Inspector: nil,
	})
	if err != nil {
		b.Fatalf("compile max watch set: %v", err)
	}
	// Adversarial 31.5 KiB SQL payload + hit at the tail.
	bigSQL := "UPDATE orders SET note = '" + strings.Repeat("aaaa_bbbb_cccc_dddd_", 1550) + " synthetic_keyword_63_07' WHERE id = 1"
	env := testEnvelope(bigSQL, "", strings.Repeat("urgent review ", 30))
	args, err := def.Arguments.Normalize(env.Action.Arguments)
	if err != nil {
		b.Fatalf("normalize args: %v", err)
	}
	in := watch.EvaluationInput{
		Envelope:       env,
		Arguments:      args,
		Facts:          map[string]any{"environment": "prod", "estimated_rows": int64(10)},
		FactsAvailable: true,
		Counters:       map[string]int64{"actor_tool_10m": 2},
		Inspection:     &inspect.Report{Statement: "UPDATE", HasWhere: true},
	}

	ctx := context.Background()
	res := eng.Evaluate(ctx, in)
	if len(res.Hits) != 1 || res.Hits[0].WatchID != "rule-63" {
		b.Fatalf("expected tail hit rule-63, got %+v", res.Hits)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.Evaluate(ctx, in)
	}
}

func BenchmarkPolicyVsWatchOverhead(b *testing.B) {
	def := testSQLDefinition(b)
	polEng, err := policy.Compile([]byte(`
tool: {name: execute_sql, version: "1"}
policies:
  - id: allow-stg
    condition: 'facts["environment"] == "staging" && facts["estimated_rows"] <= 50'
    decision: allow
    reason_code: STG_OK
  - id: approve-prod
    condition: 'facts["environment"] == "prod"'
    decision: approve
    approval_route: tech_lead
    reason_code: PROD_SQL
`), def)
	if err != nil {
		b.Fatalf("compile policy: %v", err)
	}

	typicalWatch, err := watch.Compile([]byte(`
apiVersion: actionfirewall/v1
kind: WatchSet
tool: {name: execute_sql, version: "1"}
watches:
  - id: hotfix-keyword
    name: Urgent hotfix
    severity: warning
    fields: [action.arguments.sql, action.intent_summary]
    keywords: [hotfix, emergency, bypass, drop, truncate]
  - id: sensitive-col
    name: Sensitive column touch
    severity: high
    fields: [action.arguments.sql]
    keywords: [password, api_key, secret, token]
    condition: 'facts["environment"] == "prod"'
  - id: bulk-write
    name: Bulk write awareness
    severity: info
    condition: 'facts["estimated_rows"] >= 10'
`), def)
	if err != nil {
		b.Fatalf("compile typical watch: %v", err)
	}

	var maxYAML strings.Builder
	maxYAML.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool:\n  name: execute_sql\n  version: \"1\"\nwatches:\n")
	for i := 0; i < watch.MaxRules; i++ {
		fmt.Fprintf(&maxYAML, "  - id: rule-%02d\n    name: Max budget rule %02d\n    severity: warning\n    fields: [action.arguments.sql, action.intent_summary]\n    keywords: [", i, i)
		for k := 0; k < 8; k++ {
			if k > 0 {
				maxYAML.WriteString(", ")
			}
			fmt.Fprintf(&maxYAML, "\"synthetic_keyword_%02d_%02d\"", i, k)
		}
		maxYAML.WriteString("]\n")
		if i%4 == 0 {
			maxYAML.WriteString("    condition: 'facts[\"environment\"] == \"prod\" && counters[\"actor_tool_10m\"] < 100'\n")
		}
	}
	maxWatch, err := watch.Compile([]byte(maxYAML.String()), def)
	if err != nil {
		b.Fatalf("compile max watch: %v", err)
	}

	seen := false
	normalEnv := testEnvelope("UPDATE orders SET status = 'shipped' WHERE id = 42", "", "Routine staging order update")
	normalArgs, _ := def.Arguments.Normalize(normalEnv.Action.Arguments)
	normalPolIn := policy.EvaluationInput{
		Envelope:           normalEnv,
		Facts:              map[string]any{"environment": "staging", "estimated_rows": int64(12)},
		Counters:           map[string]int64{"actor_tool_10m": 1},
		IdempotencyKeySeen: &seen,
	}
	normalWatchIn := watch.EvaluationInput{
		Envelope:       normalEnv,
		Arguments:      normalArgs,
		Facts:          normalPolIn.Facts,
		FactsAvailable: true,
		Counters:       normalPolIn.Counters,
	}

	// Adversarial 31.5 KiB SQL with zero-width characters and tail keyword hit.
	advSQL := "UPDATE orders SET note = '" + strings.Repeat("a\u200bb_c\u200cd_e_f_g_h_i_j_", 1200) + " synthetic_keyword_63_07' WHERE id = 1"
	advEnv := testEnvelope(advSQL, "", strings.Repeat("urgent review ", 30))
	advArgs, _ := def.Arguments.Normalize(advEnv.Action.Arguments)
	advPolIn := policy.EvaluationInput{
		Envelope:           advEnv,
		Facts:              map[string]any{"environment": "prod", "estimated_rows": int64(10)},
		Counters:           map[string]int64{"actor_tool_10m": 2},
		IdempotencyKeySeen: &seen,
	}
	advWatchIn := watch.EvaluationInput{
		Envelope:       advEnv,
		Arguments:      advArgs,
		Facts:          advPolIn.Facts,
		FactsAvailable: true,
		Counters:       advPolIn.Counters,
		Inspection:     &inspect.Report{Statement: "UPDATE", HasWhere: true},
	}

	reportPercentiles := func(b *testing.B, samples []int64, elapsed time.Duration) {
		b.Helper()
		if len(samples) == 0 {
			return
		}
		slices.Sort(samples)
		at := func(pct float64) float64 {
			idx := int(float64(len(samples)-1) * pct)
			return float64(samples[idx]) / 1000.0
		}
		b.ReportMetric(at(0.50), "p50_us")
		b.ReportMetric(at(0.95), "p95_us")
		b.ReportMetric(at(0.99), "p99_us")
		if elapsed > 0 {
			b.ReportMetric(float64(len(samples))/elapsed.Seconds(), "ops/s")
		}
	}

	ctx := context.Background()
	b.Run("baseline_policy_only_normal", func(b *testing.B) {
		lat := make([]int64, 0, b.N)
		b.ReportAllocs()
		b.ResetTimer()
		start := time.Now()
		for i := 0; i < b.N; i++ {
			t0 := time.Now()
			_ = polEng.Evaluate(ctx, normalPolIn)
			lat = append(lat, time.Since(t0).Nanoseconds())
		}
		elapsed := time.Since(start)
		b.StopTimer()
		reportPercentiles(b, lat, elapsed)
	})

	b.Run("policy_plus_watch_3rules_normal", func(b *testing.B) {
		lat := make([]int64, 0, b.N)
		b.ReportAllocs()
		b.ResetTimer()
		start := time.Now()
		for i := 0; i < b.N; i++ {
			t0 := time.Now()
			_ = polEng.Evaluate(ctx, normalPolIn)
			_ = typicalWatch.Evaluate(ctx, normalWatchIn)
			lat = append(lat, time.Since(t0).Nanoseconds())
		}
		elapsed := time.Since(start)
		b.StopTimer()
		reportPercentiles(b, lat, elapsed)
	})

	b.Run("baseline_policy_only_32KiB", func(b *testing.B) {
		lat := make([]int64, 0, b.N)
		b.ReportAllocs()
		b.ResetTimer()
		start := time.Now()
		for i := 0; i < b.N; i++ {
			t0 := time.Now()
			_ = polEng.Evaluate(ctx, advPolIn)
			lat = append(lat, time.Since(t0).Nanoseconds())
		}
		elapsed := time.Since(start)
		b.StopTimer()
		reportPercentiles(b, lat, elapsed)
	})

	b.Run("policy_plus_watch_64rules_512kw_32KiB", func(b *testing.B) {
		lat := make([]int64, 0, b.N)
		b.ReportAllocs()
		b.ResetTimer()
		start := time.Now()
		for i := 0; i < b.N; i++ {
			t0 := time.Now()
			_ = polEng.Evaluate(ctx, advPolIn)
			_ = maxWatch.Evaluate(ctx, advWatchIn)
			lat = append(lat, time.Since(t0).Nanoseconds())
		}
		elapsed := time.Since(start)
		b.StopTimer()
		reportPercentiles(b, lat, elapsed)
	})

	b.Run("policy_plus_watch_64rules_512kw_32KiB_parallel", func(b *testing.B) {
		var mu sync.Mutex
		var lat []int64
		b.ReportAllocs()
		b.ResetTimer()
		start := time.Now()
		b.RunParallel(func(pb *testing.PB) {
			local := make([]int64, 0, 256)
			for pb.Next() {
				t0 := time.Now()
				_ = polEng.Evaluate(ctx, advPolIn)
				_ = maxWatch.Evaluate(ctx, advWatchIn)
				local = append(local, time.Since(t0).Nanoseconds())
			}
			mu.Lock()
			lat = append(lat, local...)
			mu.Unlock()
		})
		elapsed := time.Since(start)
		b.StopTimer()
		reportPercentiles(b, lat, elapsed)
	})
}

func TestReplaySummaryVeto(t *testing.T) {
	def := testSQLDefinition(t)
	const shared = `tool: {name: execute_sql, version: "1"}
watches:
  - id: include
    name: Allowed
    severity: high
    fields: [action.arguments.sql]
    keywords: [update]
    notify: [{channel: ops, include_summary: true}]
`
	const veto = `  - id: no-summary
    name: Private
    severity: high
    fields: [action.arguments.sql]
    keywords: [orders]
    notify: [ops]
`
	compile := func(src string) *watch.Engine {
		t.Helper()
		e, err := watch.Compile([]byte(src), def)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	base := compile(shared + veto)
	sample := watch.ReplaySample{Name: "orders", Policy: policy.EvaluationInput{Envelope: testEnvelope("UPDATE orders SET qty = 1 WHERE id = 3", "", "private")}}
	for _, tc := range []struct {
		name, source    string
		replay, exposed bool
	}{
		{"unchanged", shared + veto, true, false},
		{"removed", shared, true, true},
		{"no samples", shared, false, true},
		{"no longer matches", shared + strings.Replace(veto, "orders", "people", 1), true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := watch.ReplayInput{TenantID: "tenant_a", BaseWatch: base, CandWatch: compile(tc.source)}
			if tc.replay {
				in.Samples = []watch.ReplaySample{sample}
			}
			report, err := watch.Replay(t.Context(), in)
			if err != nil || slices.Contains(report.Findings, watch.FindingSummaryExposed) != tc.exposed || (report.SummaryExposureChanged == 1) != (tc.replay && tc.exposed) {
				t.Fatalf("exposure count=%d findings=%v err=%v", report.SummaryExposureChanged, report.Findings, err)
			}
		})
	}
}

func TestReplayPreservesExactIntegerFacts(t *testing.T) {
	def := testSQLDefinition(t)
	engine, err := watch.Compile([]byte(`tool: {name: execute_sql, version: "1"}
watches:
  - id: exact-value
    name: Exact
    severity: high
    condition: 'facts["estimated_rows"] == 9007199254740993'
`), def)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := watch.Replay(t.Context(), watch.ReplayInput{CandWatch: engine, Samples: []watch.ReplaySample{{
		Name: "exact integer", Policy: policy.EvaluationInput{Envelope: testEnvelope("UPDATE orders SET x=1 WHERE id=1", "", ""), Facts: map[string]any{"estimated_rows": int64(9007199254740993)}},
	}}})
	if err != nil || rep.AlertsAdded != 1 || rep.EvaluationErrors != 0 {
		t.Fatalf("expected one exact match: %+v, %v", rep, err)
	}
}
