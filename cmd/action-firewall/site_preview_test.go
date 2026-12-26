package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
)

// The static site has no running gateway. Generate its preview data with the
// same definitions, policies and exit codes as the demo, without shipping any
// caller, session, endpoint credentials or evaluation envelopes to the page.
func TestSitePreviews(t *testing.T) {
	t.Chdir("../..")
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	load := func(definition, rules, fixtures string) (*policy.Engine, []policy.ReplayFixture) {
		def, err := envelope.LoadActionDefinition([]byte(definition), staging.IsKnownCounter)
		if err != nil {
			t.Fatal(err)
		}
		engine, err := policy.Compile([]byte(rules), def)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := policy.LoadReplayFixtures(strings.NewReader(fixtures), "")
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			t.Fatal("empty site preview fixture")
		}
		return engine, rows
	}
	type verdict struct {
		Tone   policy.Decision `json:"tone"`
		Reason string          `json:"reason"`
		Rules  []string        `json:"rules"`
		Exit   int             `json:"exitCode"`
	}
	eval := func(engine *policy.Engine, in policy.EvaluationInput) verdict {
		r := engine.Evaluate(t.Context(), in)
		if !slices.ContainsFunc(r.Hits, func(h policy.Hit) bool { return h.Reason == r.Reason && h.Decision == r.Decision }) {
			t.Fatalf("invalid preview: %+v", r)
		}
		return verdict{r.Decision, r.Reason, r.Matched, decisionCIExitCode(r.Decision)}
	}
	args := func(in *policy.EvaluationInput, values map[string]any) {
		data, err := json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
		in.Envelope.Action.Arguments = data
	}

	// Evaluate every reachable slider value. Keep only the points at which
	// a result changes so the browser needs no copy of the policy conditions.
	type point struct {
		From int `json:"from"`
		verdict
	}
	curve := func(first, last, step int, sample func(int) verdict) []point {
		var result []point
		var prev verdict
		for i := first; i <= last; i += step {
			v := sample(i)
			if prev.Tone != v.Tone || prev.Reason != v.Reason || !slices.Equal(prev.Rules, v.Rules) {
				result = append(result, point{i, v})
				prev = v
			}
		}
		return result
	}
	sql, sqlCases := load(demoSQLDefYAML, read("blueprints/team-sql-write.yaml"), demoSQLFixturesJSONL)
	query := sqlCases[0].EvaluationInput
	queries := map[string]any{}
	for name, statement := range map[string]string{
		"staging_allow":   "UPDATE orders SET status = 'archived' WHERE id = 42",
		"subquery_deny":   "UPDATE orders SET status = (SELECT s FROM states WHERE id = 1)",
		"cte_deny":        "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d",
		"for_update_deny": "SELECT * FROM orders WHERE id = 1 FOR UPDATE",
		"prod_approve":    "UPDATE orders SET status = 'reconciled' WHERE batch_id = 99",
	} {
		env, rows := "staging", int64(12)
		if name == "prod_approve" || name == "for_update_deny" {
			env, rows = "prod", 180
		}
		query.Envelope.Action.Target.ID = env + "_orders_db"
		query.Facts["environment"], query.Facts["estimated_rows"] = env, rows
		args(&query, map[string]any{"sql": statement})
		queries[name] = map[string]any{
			"sql": statement, "target": query.Envelope.Action.Target.ID, "result": eval(sql, query),
			"lexer": fmt.Sprintf("sql_op=%q, sql_has_where=%t, sql_multi_stmt=%t", policy.SQLOp(statement), policy.SQLHasWhere(statement), policy.SQLMultiStmt(statement)),
			"facts": fmt.Sprintf("environment=%q, row_estimate_available=true, estimated_rows=%d", env, rows),
		}
	}

	ci, ciCases := load(demoCIMergeDefYAML, read("blueprints/ci-merge-gate.yaml"), demoCIFixturesJSONL)
	pr := ciCases[0].EvaluationInput
	prs := map[string][]point{}
	for i := range 16 {
		pr.Facts["ai_authored"], pr.Facts["touches_sensitive_path"] = i&1 != 0, i&2 != 0
		pr.Facts["ci_passed"], pr.Facts["security_scan_passed"] = i&4 != 0, i&4 != 0
		pr.Facts["recent_merges_1h"] = int64(1)
		if i&8 != 0 {
			pr.Facts["recent_merges_1h"] = int64(12)
		}
		prs[fmt.Sprint(i)] = curve(10, 600, 1, func(n int) verdict {
			pr.Facts["changed_lines"] = int64(n)
			return eval(ci, pr)
		})
	}
	refund, refundCases := load(read("examples/refund-demo/action-definition.yaml"), read("policies/refund.yaml"), read("examples/refund-demo/cases.jsonl"))
	order := refundCases[0].EvaluationInput
	refunds := map[string][]point{}
	for i := range 4 {
		order.Facts["owner_id"] = order.Envelope.TrustedContext.Actor.ID
		if i&1 == 0 {
			order.Facts["owner_id"] = "another_user"
		}
		order.Counters["actor_tool_10m"] = int64(i>>1) * 5
		refunds[fmt.Sprint(i)] = curve(1, 900, 1, func(amount int) verdict {
			args(&order, map[string]any{"amount": amount, "currency": "CNY"})
			return eval(refund, order)
		})
	}
	settle, settlementCases := load(demoSettlementDefYAML, demoSettlementPolicyYAML, demoSettlementFixturesJSONL)
	settlements := map[string]any{}
	for _, row := range settlementCases {
		if row.Name != "partial-allow" && row.Name != "overdraw-deny" {
			continue
		}
		payee := row.EvaluationInput
		settlements[row.Name] = map[string]any{
			"legacyMinor": payee.Facts["legacy_available_minor"],
			"newMinor":    payee.Facts["new_available_minor"],
			"results": curve(0, 450, 10, func(n int) verdict {
				args(&payee, map[string]any{"legacy_clear_minor": (450 - n) * 100, "new_clear_minor": n * 100, "total_minor": 45000, "currency": "CNY"})
				return eval(settle, payee)
			}),
		}
	}
	if len(settlements) != 2 {
		t.Fatal("both settlement previews require a matching demo fixture")
	}

	if err := runBundle([]string{"check", "examples/actions"}, io.Discard); err != nil {
		t.Fatal(err)
	}

	// Evaluate real Watch Engines against concrete SQL, CI, and Refund samples so the
	// landing page Watch previews come from the real Go engine, never hardcoded mocks.
	type watchPreviewItem struct {
		Key       string   `json:"key"`
		Tool      string   `json:"tool"`
		Target    string   `json:"target"`
		Decision  string   `json:"decision"`
		Reason    string   `json:"reason"`
		WatchID   string   `json:"watchId"`
		WatchName string   `json:"watchName"`
		Severity  string   `json:"severity"`
		Channels  []string `json:"channels"`
		Delivery  string   `json:"delivery"`
		Mandatory bool     `json:"mandatory,omitempty"`
	}
	evalWatchPreview := func(key string, defYAML, watchYAML string, polEng *policy.Engine, in policy.EvaluationInput) watchPreviewItem {
		def, err := envelope.LoadActionDefinition([]byte(defYAML), staging.IsKnownCounter)
		if err != nil {
			t.Fatal(err)
		}
		wEng, err := watch.Compile([]byte(watchYAML), def)
		if err != nil {
			t.Fatal(err)
		}
		polRes := polEng.Evaluate(t.Context(), in)
		normArgs, err := def.Arguments.Normalize(in.Envelope.Action.Arguments)
		if err != nil {
			t.Fatal(err)
		}
		wRes := wEng.Evaluate(t.Context(), watch.EvaluationInput{
			Envelope:       in.Envelope,
			Arguments:      normArgs,
			Facts:          in.Facts,
			FactsAvailable: true,
			Counters:       in.Counters,
		})
		if len(wRes.Hits) == 0 {
			t.Fatalf("watch preview %q produced 0 hits", key)
		}
		h := wRes.Hits[0]
		channels := make([]string, 0, len(h.Notify))
		for _, n := range h.Notify {
			channels = append(channels, n.Channel)
		}
		delivery := "NONE"
		if len(channels) > 0 {
			delivery = "PREVIEW"
		}
		return watchPreviewItem{
			Key:       key,
			Tool:      def.Tool.Name,
			Target:    in.Envelope.Action.Target.ID,
			Decision:  strings.ToUpper(string(polRes.Decision)),
			Reason:    polRes.Reason,
			WatchID:   h.WatchID,
			WatchName: h.WatchName,
			Severity:  string(h.Severity),
			Channels:  channels,
			Delivery:  delivery,
			Mandatory: h.Mandatory,
		}
	}

	sqlWatchIn := sqlCases[0].EvaluationInput
	sqlWatchIn.Envelope.Action.Target.ID = "staging_orders_db"
	sqlWatchIn.Facts["environment"], sqlWatchIn.Facts["estimated_rows"] = "staging", int64(12)
	args(&sqlWatchIn, map[string]any{"sql": "DELETE FROM temp_sessions WHERE id = 42"})
	sqlWatchIn.Envelope.Action.IntentSummary = "Clean expired staging session row"

	ciWatchIn := ciCases[0].EvaluationInput
	ciWatchIn.Envelope.Action.Target.ID = "pr_418"
	ciWatchIn.Facts["ai_authored"], ciWatchIn.Facts["touches_sensitive_path"] = false, false
	ciWatchIn.Facts["ci_passed"], ciWatchIn.Facts["security_scan_passed"] = true, true
	ciWatchIn.Facts["recent_merges_1h"], ciWatchIn.Facts["changed_lines"] = int64(1), int64(80)
	ciWatchIn.Envelope.Action.IntentSummary = "Urgent hotfix for webhook retry backoff"

	refundWatchIn := refundCases[0].EvaluationInput
	refundWatchIn.Envelope.Action.Target.ID = "order_dispute_499"
	refundWatchIn.Facts["owner_id"] = refundWatchIn.Envelope.TrustedContext.Actor.ID
	refundWatchIn.Counters["actor_tool_10m"] = 0
	args(&refundWatchIn, map[string]any{"amount": 499, "currency": "CNY"})
	refundWatchIn.Envelope.Action.IntentSummary = "Customer reported damaged item and mentioned chargeback"

	watchPreviews := []watchPreviewItem{
		evalWatchPreview("sql", demoSQLDefYAML, demoSQLWatchesYAML, sql, sqlWatchIn),
		evalWatchPreview("ci", demoCIMergeDefYAML, demoCIMergeWatchesYAML, ci, ciWatchIn),
		evalWatchPreview("refund", read("examples/refund-demo/action-definition.yaml"), demoRefundWatchesYAML, refund, refundWatchIn),
	}

	data, err := json.MarshalIndent(map[string]any{
		"sql": queries, "ci": prs, "refund": refunds, "settlement": settlements,
		"watches": watchPreviews,
		"bundle":  read("examples/actions/run_sql/bundle.yaml"),
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	source := []byte("// Generated by TestSitePreviews. Do not edit.\nwindow.AF_PREVIEWS = " + string(data) + ";\n")
	if dir := os.Getenv("AF_SITE_PREVIEW_DIR"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, "previews.js"), source, 0644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !bytes.Equal(source, []byte(read("docs/previews.js"))) {
		t.Fatal("Refresh with AF_SITE_PREVIEW_DIR=docs go test -count=1 -run '^TestSitePreviews$' ./cmd/action-firewall")
	}
}
