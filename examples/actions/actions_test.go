// Package actions_test keeps the example bundles working with the demo backend.
package actions_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

const (
	boundUpdate   = "UPDATE orders SET status = 'archived' WHERE id = 42"
	unboundDelete = "DELETE FROM orders WHERE created_at < '2020-01-01'"
)

// reports is what the parser says about the statements of this test. Its own tests are
// in package mysqlsql, which WASM builds do not have.
type reports struct{ cfg inspect.Config }

func (r reports) Config() inspect.Config { return r.cfg }

func (r reports) Inspect(sql string) (inspect.Report, error) {
	switch sql {
	case boundUpdate:
		return inspect.Report{Statement: "UPDATE", HasWhere: true, Tables: []string{"orders"}, BoundColumns: []string{"id"}}, nil
	case unboundDelete:
		return inspect.Report{Statement: "DELETE", HasWhere: true, Tables: []string{"orders"}}, nil
	}
	return inspect.Report{}, inspect.Unparseable
}

func load(t *testing.T) map[string]bundle.Bundle {
	t.Helper()
	bundles, err := bundle.Load(".", bundle.Options{Inspectors: map[string]func(inspect.Config) inspect.Inspector{
		inspect.KindMySQL: func(cfg inspect.Config) inspect.Inspector { return reports{cfg} },
	}})
	if err != nil {
		t.Fatal(err)
	}
	byTool := map[string]bundle.Bundle{}
	for _, b := range bundles {
		byTool[b.Engine.Definition().Tool.Name] = b
	}
	if len(bundles) != 2 || len(byTool) != 2 {
		t.Fatalf("tools = %v", byTool)
	}
	return byTool
}

func TestExampleBundles(t *testing.T) {
	bundles := load(t)
	refund, sql := bundles["refund_order"], bundles["run_sql"]
	if l := refund.Engine.Limits(); len(l) != 1 || l[0].Name != "actor_day_amount" || l[0].Dimension != staging.DimensionActor ||
		l[0].Window != staging.WindowDay || l[0].Sum != "arguments.amount" {
		t.Errorf("limits = %+v", l)
	}
	if refund.Facts.Protocol != facts.ProtocolV2 || !slices.Equal(refund.Facts.SendArguments, []string{"amount", "currency"}) {
		t.Errorf("facts = %+v", refund.Facts)
	}
	if i := sql.Engine.Inspector(); i == nil || !slices.Equal(i.Config().AllowStatements, []string{"UPDATE", "DELETE"}) || i.Config().Argument != "sql" {
		t.Errorf("inspector = %+v", i)
	}
	for _, b := range bundles {
		if b.Approval.AllowSelfApproval || !b.Executor.VerifiesCredential || b.Engine.Definition().ApprovalTTL == 0 {
			t.Errorf("%s: %+v %+v", b.Path, b.Approval, b.Executor)
		}
	}
	// The demo backend renames its tenants at every reset.
	if !refund.Access.Permits("demo_0_r1_com", "support-agent") || refund.Access.Permits("demo_0_r1_com", "coding-agent") ||
		!sql.Access.Permits("demo_0_r1_eng", "coding-agent") || sql.Access.Permits("demo_0_r1_eng", "support-agent") {
		t.Error("the wrong agents may use the tools")
	}
}

func TestExampleBundlesWithTheDemoBackend(t *testing.T) {
	const token = "synthetic-token"
	secret := []byte("01234567890123456789012345678901")
	backend := httptest.NewServer(demobackend.New(token, secret).Handler())
	defer backend.Close()
	here := func(endpoint string) string {
		path, ok := strings.CutPrefix(endpoint, "http://127.0.0.1:8090/")
		if !ok {
			t.Errorf("%s is not the demo backend", endpoint)
		}
		return backend.URL + "/" + path
	}
	bundles := load(t)
	refund := func(amount string) string { return `{"amount":` + amount + `,"currency":"CNY"}` }
	statement := func(sql string) string {
		raw, _ := json.Marshal(map[string]string{"sql": sql})
		return string(raw)
	}
	for _, tc := range []struct {
		name, tool, target, arguments string
		used                          int64
		decision                      policy.Decision
		reason                        string
	}{
		{"small refund", "refund_order", "order_ok", refund("300"), 0, policy.Allow, "SMALL_REFUND"},
		{"order of somebody else", "refund_order", "order_other", refund("300"), 0, policy.Deny, "OWNER_MISMATCH"},
		{"second refund", "refund_order", "order_ok", refund("300"), 300, policy.Deny, "NOT_REFUNDABLE"},
		{"more than was paid", "refund_order", "order_approve", refund("2001"), 0, policy.Deny, "NOT_REFUNDABLE"},
		{"large refund", "refund_order", "order_approve", refund("501"), 0, policy.Approve, "LARGE_REFUND"},
		{"many small refunds", "refund_order", "order_approve", refund("500"), 1501, policy.Approve, "LARGE_REFUND"},
		{"up to the limit", "refund_order", "order_approve", refund("500"), 9500, policy.Approve, "LARGE_REFUND"},
		{"one more", "refund_order", "order_approve", refund("500"), 9501, policy.Deny, "DAILY_AMOUNT_EXCEEDED"},

		{"one row", "run_sql", "staging_orders_db", statement(boundUpdate), 0, policy.Allow, "ROWS_NAMED_BY_ID"},
		{"open range", "run_sql", "staging_orders_db", statement(unboundDelete), 0, policy.Approve, "ROWS_NOT_NAMED"},
		{"many rows", "run_sql", "prod_orders_db", statement(boundUpdate), 0, policy.Approve, "MANY_ROWS"},
		{"not understood", "run_sql", "staging_orders_db", statement("DROP everything"), 0, policy.Deny, "SQL_UNPARSEABLE"},
	} {
		b := bundles[tc.tool]
		def := b.Engine.Definition()
		tenant := demobackend.WorkspaceCommerce
		if tc.tool == "run_sql" {
			tenant = demobackend.WorkspaceEngineering
		}
		env := envelope.ActionEnvelope{
			ContractVersion: envelope.ContractVersion, RequestID: "req_1", ActionID: "act_1",
			TrustedContext: envelope.TrustedContext{TenantID: tenant, Actor: envelope.Principal{Type: "user", ID: "user_alice"}, Nonce: "nonce_1"},
			Action:         envelope.UntrustedAction{Tool: def.Tool, Target: envelope.TargetRef{Type: def.TargetType, ID: tc.target}, Arguments: json.RawMessage(tc.arguments)},
		}
		hash, err := env.ActionHash()
		if err != nil {
			t.Fatal(err)
		}
		snap, err := facts.HTTPProvider{Endpoint: here(b.Facts.Endpoint), Token: token, Protocol: b.Facts.Protocol, SendArguments: b.Facts.SendArguments,
			Rules: facts.Rules{MaxAge: b.Facts.MaxAge, MaxSkew: 5 * time.Second, RequireAll: true}}.Fetch(t.Context(), facts.Query{TenantID: tenant,
			Target: env.Action.Target, RequestedFacts: def.Facts.Requested, ActionID: env.ActionID, ActionHash: hash, Tool: def.Tool, Arguments: env.Action.Arguments})
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		seen := false
		usage := map[string]int64{}
		for _, l := range b.Engine.Limits() {
			usage[l.Name] = tc.used
		}
		res := b.Engine.Evaluate(context.Background(), policy.EvaluationInput{Envelope: env, Facts: snap.Facts, Counters: map[string]int64{}, IdempotencyKeySeen: &seen, Usage: usage})
		if res.Decision != tc.decision || res.Reason != tc.reason {
			t.Errorf("%s: %s %s, want %s %s", tc.name, res.Decision, res.Reason, tc.decision, tc.reason)
		}
		if res.Decision != policy.Allow {
			continue
		}
		scope := executor.CredentialScope{TenantID: tenant, ActionID: env.ActionID, AttemptID: "att_1", Tool: def.Tool.Name, Target: env.Action.Target,
			ActionHash: hash, ExpiresAt: time.Now().Add(time.Minute)}
		credential, err := executor.IssueCredential(secret, scope)
		if err != nil {
			t.Fatal(err)
		}
		downstream := executor.HTTPQueryExecutor{HTTPExecutor: executor.HTTPExecutor{Endpoint: here(b.Executor.Endpoint)}, QueryEndpoint: here(b.Executor.QueryEndpoint)}
		if out := executor.Run(context.Background(), downstream, executor.Request{Envelope: env, ActionHash: hash, IdempotencyKey: "key_" + def.Tool.Name,
			FactSourceVersion: snap.SourceVersion, AttemptID: "att_1", Credential: credential}); out.State != staging.Succeeded {
			t.Errorf("%s: %+v", tc.name, out)
		}
		scope.Purpose = executor.PurposeQuery
		if credential, err = executor.IssueCredential(secret, scope); err != nil {
			t.Fatal(err)
		}
		if answer := executor.RunQuery(context.Background(), downstream, executor.QueryRequest{TenantID: tenant, ActionID: env.ActionID, AttemptID: "att_1",
			IdempotencyKey: "key_" + def.Tool.Name, ActionHash: hash, Credential: credential}); answer.Status != executor.QueryApplied {
			t.Errorf("%s: query = %+v", tc.name, answer)
		}
	}
}
