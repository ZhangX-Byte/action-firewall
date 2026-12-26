package watch_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
)

func buildAudit1003YAML(position string, reverseTenants bool) []byte {
	var tenantRules []string
	for i := range 10 {
		tenantRules = append(tenantRules, fmt.Sprintf(`  - id: r%d
    name: SQL self compare %d
    severity: warning
    condition: 'action.arguments["sql"] == action.arguments["sql"]'
`, i, i))
	}
	if reverseTenants {
		slices.Reverse(tenantRules)
	}
	mandRule := `  - id: m0
    name: Mandatory row check
    severity: critical
    mandatory: true
    condition: 'facts["estimated_rows"] > 5'
`
	var sb strings.Builder
	sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
	switch position {
	case "beginning":
		sb.WriteString(mandRule)
		for _, r := range tenantRules {
			sb.WriteString(r)
		}
	case "middle":
		for _, r := range tenantRules[:5] {
			sb.WriteString(r)
		}
		sb.WriteString(mandRule)
		for _, r := range tenantRules[5:] {
			sb.WriteString(r)
		}
	case "end":
		for _, r := range tenantRules {
			sb.WriteString(r)
		}
		sb.WriteString(mandRule)
	default:
		panic("unknown position: " + position)
	}
	return []byte(sb.String())
}

func auditSQLInput(sqlLen int) watch.EvaluationInput {
	return watch.EvaluationInput{
		Envelope:       testEnvelope(strings.Repeat("x", sqlLen), "", ""),
		Facts:          map[string]any{"estimated_rows": int64(8), "environment": "prod"},
		FactsAvailable: true,
	}
}

func sortedHitIDs(r watch.Result) []string {
	out := make([]string, 0, len(r.Hits))
	for _, h := range r.Hits {
		out = append(out, h.WatchID)
	}
	slices.Sort(out)
	return out
}

func TestWatchBudgetMandatoryAtBeginning(t *testing.T) {
	def := testSQLDefinition(t)
	eng, err := watch.CompileWith(buildAudit1003YAML("beginning", false), def, watch.Options{AllowMandatory: true})
	t.Logf("mandatory=beginning compile_err=%v", err)
	if err == nil {
		res := eng.Evaluate(context.Background(), auditSQLInput(960))
		t.Fatalf("expected compile rejection for 1003-cost ruleset (mandatory at beginning), but compiled and evaluated: cost=%d hits=%d errors=%+v",
			res.Cost, len(res.Hits), res.Errors)
	}
}

func TestWatchBudgetMandatoryAtMiddle(t *testing.T) {
	def := testSQLDefinition(t)
	eng, err := watch.CompileWith(buildAudit1003YAML("middle", false), def, watch.Options{AllowMandatory: true})
	t.Logf("mandatory=middle compile_err=%v", err)
	if err == nil {
		res := eng.Evaluate(context.Background(), auditSQLInput(960))
		t.Fatalf("expected compile rejection for 1003-cost ruleset (mandatory at middle), but compiled and evaluated: cost=%d hits=%d errors=%+v",
			res.Cost, len(res.Hits), res.Errors)
	}
}

func TestWatchBudgetMandatoryAtEnd(t *testing.T) {
	def := testSQLDefinition(t)
	eng, err := watch.CompileWith(buildAudit1003YAML("end", false), def, watch.Options{AllowMandatory: true})
	t.Logf("mandatory=end compile_err=%v", err)
	if err == nil {
		res := eng.Evaluate(context.Background(), auditSQLInput(960))
		t.Fatalf("expected compile rejection for 1003-cost ruleset (mandatory at end), but compiled and evaluated: cost=%d hits=%d errors=%+v",
			res.Cost, len(res.Hits), res.Errors)
	}
}

func TestWatchBudgetAdmissionOrderInvariant(t *testing.T) {
	def := testSQLDefinition(t)
	cases := []struct {
		name    string
		pos     string
		reverse bool
	}{
		{"mandatory_first", "beginning", false},
		{"mandatory_middle", "middle", false},
		{"mandatory_end", "end", false},
		{"mandatory_end_reversed_tenants", "end", true},
		{"mandatory_first_reversed_tenants", "beginning", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng, err := watch.CompileWith(buildAudit1003YAML(tc.pos, tc.reverse), def, watch.Options{AllowMandatory: true})
			t.Logf("case=%s compile_err=%v", tc.name, err)
			if err == nil {
				res := eng.Evaluate(context.Background(), auditSQLInput(960))
				t.Fatalf("case=%s bypassed compile admission: cost=%d hits=%d errors=%+v", tc.name, res.Cost, len(res.Hits), res.Errors)
			}
		})
	}
}

func TestWatchBudgetMixedRulesPermutation(t *testing.T) {
	def := testSQLDefinition(t)
	// Valid ruleset well within budget: 9 heavy SQL rules (900) + 1 mandatory (<= 4) + 1 cheap tenant (<= 4) + 1 keyword (0) <= 1000.
	rules := []string{
		`  - id: m0
    name: Mandatory row check
    severity: critical
    mandatory: true
    condition: 'facts["estimated_rows"] > 5'
`,
		`  - id: cheap-env
    name: Prod env check
    severity: high
    condition: 'facts["environment"] == "prod"'
`,
		`  - id: kw-urgent
    name: Urgent keyword
    severity: info
    fields: [action.intent_summary]
    keywords: [urgent]
`,
	}
	for i := range 9 {
		rules = append(rules, fmt.Sprintf(`  - id: r%d
    name: SQL compare %d
    severity: warning
    condition: 'action.arguments["sql"] == action.arguments["sql"]'
`, i, i))
	}

	buildOrder := func(order []string) []byte {
		var sb strings.Builder
		sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
		for _, r := range order {
			sb.WriteString(r)
		}
		return []byte(sb.String())
	}

	in := watch.EvaluationInput{
		Envelope:       testEnvelope(strings.Repeat("x", 960), "", "urgent release"),
		Facts:          map[string]any{"estimated_rows": int64(8), "environment": "prod"},
		FactsAvailable: true,
	}

	rev := slices.Clone(rules)
	slices.Reverse(rev)
	mid := append(slices.Clone(rules[3:7]), rules[0], rules[1], rules[2])
	mid = append(mid, rules[7:]...)

	var baseline []string
	for name, perm := range map[string][]string{"original": rules, "reversed": rev, "middle": mid} {
		eng, err := watch.CompileWith(buildOrder(perm), def, watch.Options{AllowMandatory: true})
		if err != nil {
			t.Fatalf("permutation %s failed to compile: %v", name, err)
		}
		res := eng.Evaluate(context.Background(), in)
		ids := sortedHitIDs(res)
		t.Logf("perm=%s cost=%d hits=%d errors=%+v", name, res.Cost, len(res.Hits), res.Errors)
		if len(res.Errors) != 0 {
			t.Fatalf("permutation %s unexpected errors: %+v", name, res.Errors)
		}
		if res.Cost > watch.TotalCostLimit {
			t.Fatalf("permutation %s cost=%d exceeded TotalCostLimit=%d", name, res.Cost, watch.TotalCostLimit)
		}
		if baseline == nil {
			baseline = ids
		} else if !slices.Equal(baseline, ids) {
			t.Fatalf("permutation %s hits=%v != baseline=%v", name, ids, baseline)
		}
		if len(ids) != 12 {
			t.Fatalf("permutation %s hits=%d, want 12", name, len(ids))
		}
	}
}

func TestWatchBudgetOnlineInheritedMandatory(t *testing.T) {
	def := testSQLDefinition(t)
	base, err := watch.CompileWith([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: {name: execute_sql, version: "1"}
watches:
  - id: m0
    name: Platform mandatory
    severity: critical
    mandatory: true
    condition: 'facts["estimated_rows"] > 5'
`), def, watch.Options{AllowMandatory: true})
	if err != nil {
		t.Fatalf("compile base: %v", err)
	}
	// Online tenant draft has 10 heavy SQL rules (1000) + inherited m0 (3) = 1003 > 1000 -> MUST reject!
	var sb strings.Builder
	sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
	for i := range 10 {
		fmt.Fprintf(&sb, "  - id: t%d\n    name: Tenant %d\n    severity: warning\n    condition: 'action.arguments[\"sql\"] == action.arguments[\"sql\"]'\n", i, i)
	}
	_, err = watch.CompileWith([]byte(sb.String()), def, watch.Options{
		AllowMandatory: false,
		BaseMandatory:  base.MandatoryRules(),
	})
	t.Logf("online_inherited_mandatory compile_err=%v", err)
	if err == nil {
		t.Fatal("expected online publish with BaseMandatory (1003 > 1000) to fail compile")
	}
}

func TestWatchBudgetExactlyAtLimit(t *testing.T) {
	def := testSQLDefinition(t)
	// 10 dynamic SQL self-compare rules -> each capped at RuleCostLimit=100 -> exact combined budget = 1000.
	var sb strings.Builder
	sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
	for i := range 10 {
		fmt.Fprintf(&sb, "  - id: eq%d\n    name: Exact %d\n    severity: warning\n    condition: 'action.arguments[\"sql\"] == action.arguments[\"sql\"]'\n", i, i)
	}
	eng, err := watch.CompileWith([]byte(sb.String()), def, watch.Options{AllowMandatory: false})
	if err != nil {
		t.Fatalf("expected exact 1000 budget to compile, got: %v", err)
	}
	res := eng.Evaluate(context.Background(), auditSQLInput(960))
	t.Logf("exactly_at_limit cost=%d hits=%d errors=%+v", res.Cost, len(res.Hits), res.Errors)
	if res.Cost != watch.TotalCostLimit || len(res.Hits) != 10 || len(res.Errors) != 0 {
		t.Fatalf("expected cost=%d hits=10 errors=0, got cost=%d hits=%d errors=%+v",
			watch.TotalCostLimit, res.Cost, len(res.Hits), res.Errors)
	}
}

func TestWatchBudgetOneOverLimit(t *testing.T) {
	def := testSQLDefinition(t)
	// 10 rules at 100 (= 1000) + 1 minimal boolean/literal CEL rule (>= 1) -> >= 1001 > 1000 -> MUST reject in every position!
	for _, pos := range []string{"beginning", "end"} {
		var sb strings.Builder
		sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
		extra := "  - id: over1\n    name: One over\n    severity: warning\n    condition: 'idempotency_key_seen'\n"
		if pos == "beginning" {
			sb.WriteString(extra)
		}
		for i := range 10 {
			fmt.Fprintf(&sb, "  - id: eq%d\n    name: Exact %d\n    severity: warning\n    condition: 'action.arguments[\"sql\"] == action.arguments[\"sql\"]'\n", i, i)
		}
		if pos == "end" {
			sb.WriteString(extra)
		}
		_, err := watch.CompileWith([]byte(sb.String()), def, watch.Options{AllowMandatory: false})
		t.Logf("one_over_limit pos=%s compile_err=%v", pos, err)
		if err == nil {
			t.Fatalf("pos=%s expected compile rejection for > 1000 budget", pos)
		}
	}
}

func TestWatchLongFactStringCostAccounting(t *testing.T) {
	def := testSQLDefinition(t)
	// Exact audit reproduction: 20 tenant rules comparing facts["environment"] == facts["environment"]
	// evaluated with 600-character facts["environment"].
	var sb strings.Builder
	sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
	for i := range 20 {
		fmt.Fprintf(&sb, "  - id: f%02d\n    name: Fact compare %02d\n    severity: warning\n    condition: 'facts[\"environment\"] == facts[\"environment\"]'\n", i, i)
	}
	eng, err := watch.CompileWith([]byte(sb.String()), def, watch.Options{AllowMandatory: false})
	t.Logf("20_fact_self_compare compile_err=%v", err)
	if err == nil {
		res := eng.Evaluate(context.Background(), watch.EvaluationInput{
			Envelope: testEnvelope("SELECT 1", "", ""),
			Facts: map[string]any{
				"estimated_rows": int64(8),
				"environment":    strings.Repeat("x", 600),
			},
			FactsAvailable: true,
		})
		t.Fatalf("audit P1-2 reproduction: 20 fact self-compare rules bypassed compile admission -> cost=%d hits=%d errors=%+v",
			res.Cost, len(res.Hits), res.Errors)
	}

	// Normal fact literal comparison MUST still compile cleanly even with 64 rules!
	var normalSB strings.Builder
	normalSB.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
	for i := range 20 {
		fmt.Fprintf(&normalSB, "  - id: nf%02d\n    name: Normal fact literal %02d\n    severity: warning\n    condition: 'facts[\"environment\"] == \"prod\"'\n", i, i)
	}
	normalEng, err := watch.CompileWith([]byte(normalSB.String()), def, watch.Options{AllowMandatory: false})
	if err != nil {
		t.Fatalf("normal fact literal rules must still compile: %v", err)
	}
	normalRes := normalEng.Evaluate(context.Background(), watch.EvaluationInput{
		Envelope:       testEnvelope("SELECT 1", "", ""),
		Facts:          map[string]any{"estimated_rows": int64(8), "environment": "prod"},
		FactsAvailable: true,
	})
	t.Logf("20_normal_fact_literal cost=%d hits=%d errors=%+v", normalRes.Cost, len(normalRes.Hits), normalRes.Errors)
	if len(normalRes.Hits) != 20 || len(normalRes.Errors) != 0 || normalRes.Cost > watch.TotalCostLimit {
		t.Fatalf("normal fact literal eval unexpected: cost=%d hits=%d errors=%+v", normalRes.Cost, len(normalRes.Hits), normalRes.Errors)
	}
}

func TestWatchDynamicArgumentCostAccounting(t *testing.T) {
	def := testSQLDefinition(t)
	// Exact audit reproduction: 10 dynamic SQL self-compare rules with 2000-byte SQL.
	var sb strings.Builder
	sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
	for i := range 10 {
		fmt.Fprintf(&sb, "  - id: sql%d\n    name: SQL compare %d\n    severity: warning\n    condition: 'action.arguments[\"sql\"] == action.arguments[\"sql\"]'\n", i, i)
	}
	eng, err := watch.CompileWith([]byte(sb.String()), def, watch.Options{AllowMandatory: false})
	if err != nil {
		t.Fatalf("10 SQL compare rules (budget 1000) compile err: %v", err)
	}
	res := eng.Evaluate(context.Background(), auditSQLInput(2000))
	t.Logf("10_sql_2000_chars cost=%d hits=%d errors=%d details=%+v", res.Cost, len(res.Hits), len(res.Errors), res.Errors)
	if res.Cost > watch.TotalCostLimit {
		t.Fatalf("actual cost %d exceeded TotalCostLimit %d (hits=%d errors=%+v)", res.Cost, watch.TotalCostLimit, len(res.Hits), res.Errors)
	}
	if len(res.Hits) != 0 || len(res.Errors) != 10 {
		t.Fatalf("expected 0 hits and 10 errors for 2000-char SQL, got hits=%d errors=%+v", len(res.Hits), res.Errors)
	}
}

func TestWatchActualCostCannotExceedTotalBudget(t *testing.T) {
	def := testSQLDefinition(t)
	// 10 fact self-compare rules (budget 1000) with 600-char fact (within budget) vs 2000-char fact (exceeds rule limit).
	var sb strings.Builder
	sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
	for i := range 10 {
		fmt.Fprintf(&sb, "  - id: fc%d\n    name: Fact compare %d\n    severity: warning\n    condition: 'facts[\"environment\"] == facts[\"environment\"]'\n", i, i)
	}
	eng, err := watch.CompileWith([]byte(sb.String()), def, watch.Options{AllowMandatory: false})
	if err != nil {
		t.Fatalf("10 fact self-compare compile: %v", err)
	}
	res600 := eng.Evaluate(context.Background(), watch.EvaluationInput{
		Envelope:       testEnvelope("SELECT 1", "", ""),
		Facts:          map[string]any{"environment": strings.Repeat("x", 600)},
		FactsAvailable: true,
	})
	t.Logf("10_fact_600_chars cost=%d hits=%d errors=%+v", res600.Cost, len(res600.Hits), res600.Errors)
	if res600.Cost > watch.TotalCostLimit || len(res600.Hits) != 10 || len(res600.Errors) != 0 {
		t.Fatalf("10_fact_600_chars unexpected: cost=%d hits=%d errors=%+v", res600.Cost, len(res600.Hits), res600.Errors)
	}
	res2000 := eng.Evaluate(context.Background(), watch.EvaluationInput{
		Envelope:       testEnvelope("SELECT 1", "", ""),
		Facts:          map[string]any{"environment": strings.Repeat("x", 2000)},
		FactsAvailable: true,
	})
	t.Logf("10_fact_2000_chars cost=%d hits=%d errors=%+v", res2000.Cost, len(res2000.Hits), res2000.Errors)
	if res2000.Cost > watch.TotalCostLimit || len(res2000.Hits) != 0 || len(res2000.Errors) != 10 {
		t.Fatalf("10_fact_2000_chars unexpected: cost=%d hits=%d errors=%+v", res2000.Cost, len(res2000.Hits), res2000.Errors)
	}
}

func TestWatchActualCostAboveEstimate(t *testing.T) {
	def := testSQLDefinition(t)
	// Short-circuitable dynamic rules where runtime actual cost exceeds RuleCostLimit (204 each)
	// on 2000-char SQL: must charge TRUE unclipped cost against poolUsed and halt remaining rules
	// with WATCH_COST_LIMIT_EXCEEDED rather than under-billing to r.costCap.
	var sb strings.Builder
	sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
	for i := range 10 {
		fmt.Fprintf(&sb, "  - id: sc%d\n    name: Short-circuit compare %d\n    severity: warning\n    condition: 'facts[\"estimated_rows\"] > 0 && action.arguments[\"sql\"] == action.arguments[\"sql\"]'\n", i, i)
	}
	eng, err := watch.CompileWith([]byte(sb.String()), def, watch.Options{AllowMandatory: false})
	if err != nil {
		t.Fatalf("compile short-circuit dynamic rules: %v", err)
	}
	res := eng.Evaluate(context.Background(), auditSQLInput(2000))
	ruleExceeded, totalExceeded := 0, 0
	for _, e := range res.Errors {
		switch e.Reason {
		case "WATCH_RULE_COST_EXCEEDED":
			ruleExceeded++
		case "WATCH_COST_LIMIT_EXCEEDED":
			totalExceeded++
		}
	}
	t.Logf("short_circuit_2000 cost=%d hits=%d rule_exceeded=%d total_exceeded=%d", res.Cost, len(res.Hits), ruleExceeded, totalExceeded)
	if len(res.Hits) != 0 || len(res.Errors) != 10 {
		t.Fatalf("expected 0 hits and 10 errors, got hits=%d errors=%+v", len(res.Hits), res.Errors)
	}
	// Result.Cost must NEVER exceed TotalCostLimit, and every single over-limit rule
	// must be isolated with WATCH_RULE_COST_EXCEEDED without burning pool budget.
	if res.Cost > watch.TotalCostLimit {
		t.Fatalf("actual cost %d exceeded TotalCostLimit %d (rule_exceeded=%d total_exceeded=%d)",
			res.Cost, watch.TotalCostLimit, ruleExceeded, totalExceeded)
	}
	if ruleExceeded != 10 || totalExceeded != 0 {
		t.Fatalf("expected all 10 rules isolated as WATCH_RULE_COST_EXCEEDED (0 WATCH_COST_LIMIT_EXCEEDED), got rule=%d total=%d",
			ruleExceeded, totalExceeded)
	}
}

func TestWatchShortCircuitOverLimitDoesNotStarveValidAndMandatoryRules(t *testing.T) {
	def := testSQLDefinition(t)
	var heavy []string
	for i := range 8 {
		heavy = append(heavy, fmt.Sprintf(`  - id: sc%d
    name: Short-circuit heavy %d
    severity: warning
    condition: 'facts["estimated_rows"] > 0 && action.arguments["sql"] == action.arguments["sql"]'
`, i, i))
	}
	mandRule := `  - id: mand-row
    name: Mandatory row guard
    severity: critical
    mandatory: true
    condition: 'facts["estimated_rows"] > 5'
`
	validBounded := `  - id: valid-prod
    name: Valid bounded prod watch
    severity: high
    condition: 'facts["environment"] == "prod"'
`
	validDynamicInBudget := `  - id: valid-dynamic-env
    name: Valid Phase 2b dynamic fact compare
    severity: warning
    condition: 'facts["environment"] == facts["environment"]'
`

	build := func(order []string) []byte {
		var sb strings.Builder
		sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
		for _, r := range order {
			sb.WriteString(r)
		}
		return []byte(sb.String())
	}

	orders := map[string][]string{
		"heavy_first_valid_and_mandatory_last": append(slices.Clone(heavy), validBounded, validDynamicInBudget, mandRule),
		"mandatory_middle_valid_last":          append(append(slices.Clone(heavy[:4]), mandRule), append(slices.Clone(heavy[4:]), validDynamicInBudget, validBounded)...),
		"mandatory_first_heavy_middle":         append(append([]string{mandRule, validBounded}, heavy...), validDynamicInBudget),
	}

	in := watch.EvaluationInput{
		Envelope:       testEnvelope(strings.Repeat("x", 2000), strings.Repeat("n", 50), "prod change"),
		Facts:          map[string]any{"estimated_rows": int64(8), "environment": "prod"},
		FactsAvailable: true,
	}

	wantHits := []string{"mand-row", "valid-dynamic-env", "valid-prod"}
	for name, perm := range orders {
		t.Run(name, func(t *testing.T) {
			eng, err := watch.CompileWith(build(perm), def, watch.Options{AllowMandatory: true})
			if err != nil {
				t.Fatalf("compile %s: %v", name, err)
			}
			res := eng.Evaluate(context.Background(), in)
			gotHits := sortedHitIDs(res)
			t.Logf("order=%s cost=%d hits=%v errors=%d", name, res.Cost, gotHits, len(res.Errors))
			if res.Cost > watch.TotalCostLimit {
				t.Fatalf("order=%s cost=%d exceeded TotalCostLimit=%d", name, res.Cost, watch.TotalCostLimit)
			}
			if res.Cost == 0 {
				t.Fatalf("order=%s expected non-zero truthful cost for legitimate rules, got 0", name)
			}
			if !slices.Equal(gotHits, wantHits) {
				t.Fatalf("order=%s hits=%v, want %v (errors=%+v)", name, gotHits, wantHits, res.Errors)
			}
			if len(res.Errors) != 8 {
				t.Fatalf("order=%s expected 8 isolated rule errors, got %+v", name, res.Errors)
			}
			for _, e := range res.Errors {
				if e.Reason != "WATCH_RULE_COST_EXCEEDED" {
					t.Fatalf("order=%s expected WATCH_RULE_COST_EXCEEDED for %s, got %s", name, e.WatchID, e.Reason)
				}
			}
		})
	}
}

func TestWatchRuntimeCostAccountingOnError(t *testing.T) {
	def := testSQLDefinition(t)
	eng, err := watch.CompileWith([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: {name: execute_sql, version: "1"}
watches:
  - id: err-type
    name: Type error
    severity: warning
    condition: 'action.arguments["sql"] > 100'
  - id: good-rule
    name: Good rule
    severity: high
    condition: 'facts["environment"] == "prod"'
`), def, watch.Options{AllowMandatory: false})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	res := eng.Evaluate(context.Background(), auditSQLInput(20))
	t.Logf("runtime_error_accounting cost=%d hits=%d errors=%+v", res.Cost, len(res.Hits), res.Errors)
	if len(res.Hits) != 1 || res.Hits[0].WatchID != "good-rule" {
		t.Fatalf("expected good-rule hit, got %+v", res.Hits)
	}
	if len(res.Errors) != 1 || res.Errors[0].WatchID != "err-type" || res.Errors[0].Reason != "WATCH_EVALUATION_ERROR" {
		t.Fatalf("expected err-type WATCH_EVALUATION_ERROR, got %+v", res.Errors)
	}
	if res.Cost == 0 || res.Cost > watch.TotalCostLimit {
		t.Fatalf("expected non-zero truthful cost <= %d, got %d", watch.TotalCostLimit, res.Cost)
	}
}

func TestWatchMandatoryBudgetUnderHeavyTenantRules(t *testing.T) {
	def := testSQLDefinition(t)
	// 9 heavy dynamic SQL rules (900) + 1 mandatory rule (3) = 903 <= 1000 -> compiles!
	// Even when 9 tenant rules appear BEFORE mandatory and receive 2000-char SQL,
	// mandatory MUST still hit with 0 errors and total cost must remain bounded.
	var sb strings.Builder
	sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
	for i := range 9 {
		fmt.Fprintf(&sb, "  - id: heavy%d\n    name: Heavy %d\n    severity: warning\n    condition: 'action.arguments[\"sql\"] == action.arguments[\"sql\"]'\n", i, i)
	}
	sb.WriteString(`  - id: mand-sec
    name: Mandatory security check
    severity: critical
    mandatory: true
    condition: 'facts["estimated_rows"] > 5'
`)
	eng, err := watch.CompileWith([]byte(sb.String()), def, watch.Options{AllowMandatory: true})
	if err != nil {
		t.Fatalf("compile 9 heavy + 1 mandatory: %v", err)
	}
	res := eng.Evaluate(context.Background(), auditSQLInput(2000))
	t.Logf("mandatory_under_heavy cost=%d hits=%+v errors=%d", res.Cost, sortedHitIDs(res), len(res.Errors))
	if !slices.Contains(sortedHitIDs(res), "mand-sec") {
		t.Fatalf("mandatory rule mand-sec was starved! hits=%+v errors=%+v", res.Hits, res.Errors)
	}
	if len(res.Errors) != 9 {
		t.Fatalf("expected 9 tenant errors, got %+v", res.Errors)
	}
	if res.Cost > watch.TotalCostLimit {
		t.Fatalf("total cost %d exceeded TotalCostLimit %d", res.Cost, watch.TotalCostLimit)
	}
}

func TestWatchBudgetDoesNotChangeBusinessDecision(t *testing.T) {
	def := testSQLDefinition(t)
	pol, err := policy.Compile([]byte(`
tool: {name: execute_sql, version: "1"}
policies:
  - id: prod-approve
    condition: 'facts["environment"] == "prod"'
    decision: approve
    approval_route: tech_lead
    reason_code: PROD_APPROVAL
`), def)
	if err != nil {
		t.Fatalf("compile policy: %v", err)
	}
	var sb strings.Builder
	sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: {name: execute_sql, version: \"1\"}\nwatches:\n")
	for i := range 9 {
		fmt.Fprintf(&sb, "  - id: heavy%d\n    name: Heavy %d\n    severity: warning\n    condition: 'action.arguments[\"sql\"] == action.arguments[\"sql\"]'\n", i, i)
	}
	sb.WriteString("  - id: mand-sec\n    name: Mandatory\n    severity: critical\n    mandatory: true\n    condition: 'facts[\"estimated_rows\"] > 5'\n")
	wEng, err := watch.CompileWith([]byte(sb.String()), def, watch.Options{AllowMandatory: true})
	if err != nil {
		t.Fatalf("compile watch: %v", err)
	}

	env := testEnvelope(strings.Repeat("x", 2000), "", "prod update")
	factsMap := map[string]any{"environment": "prod", "estimated_rows": int64(8)}
	counters := map[string]int64{"actor_tool_10m": 0}
	seen := false
	polRes := pol.Evaluate(context.Background(), policy.EvaluationInput{
		Envelope:           env,
		Facts:              factsMap,
		Counters:           counters,
		IdempotencyKeySeen: &seen,
	})
	watchRes := wEng.Evaluate(context.Background(), watch.EvaluationInput{
		Envelope:       env,
		Facts:          factsMap,
		FactsAvailable: true,
		Counters:       counters,
	})
	polResAfter := pol.Evaluate(context.Background(), policy.EvaluationInput{
		Envelope:           env,
		Facts:              factsMap,
		Counters:           counters,
		IdempotencyKeySeen: &seen,
	})
	t.Logf("policy_decision=%s watch_cost=%d watch_hits=%v watch_errors=%d", polRes.Decision, watchRes.Cost, sortedHitIDs(watchRes), len(watchRes.Errors))
	if polRes.Decision != policy.Approve || polResAfter.Decision != polRes.Decision || polResAfter.PolicyVersion != polRes.PolicyVersion {
		t.Fatalf("watch evaluation altered business decision: before=%+v after=%+v", polRes, polResAfter)
	}
}
