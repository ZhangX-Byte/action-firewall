package policy_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

const storedDefinition = `
tool: {name: run_change, version: "1"}
target_type: database
arguments:
  required: [amount, sql]
  properties:
    amount: {type: integer, minimum: 0, maximum: 1000}
    sql: {type: string}
idempotency: {key_arguments: [amount]}
facts: {requested: [risky, ratio, big, text, list]}
counters: [actor_tool_10m]
`

// Every rule after the first asks for a value that a store could spoil.
const storedPolicy = `
tool: {name: run_change, version: "1"}
policies:
  - {id: day, condition: 'usage["day"] + action.arguments["amount"] > 100', decision: deny, reason_code: DAY}
  - {id: risky, condition: 'facts["risky"] == true', decision: quarantine, reason_code: RISKY}
  - {id: large, condition: 'action.arguments["amount"] > 50', decision: approve, reason_code: LARGE, approval_route: ops, disallow_self_approval: true}
  - {id: small, condition: 'action.arguments["amount"] <= 50', decision: allow, reason_code: SMALL}
  - {id: changed, condition: 'facts["ratio"] != 1.5 || facts["big"] != 9007199254740993 || facts["text"] != "ä <&> \u2028" || facts["list"] != [1, "2", true] || !inspect.has_where || context.agent.id != "bot"', decision: deny, reason_code: CHANGED}
`

type (
	exec     struct{}
	provider struct{}
	parser   struct{}
)

func (exec) Execute(context.Context, executor.Request) (json.RawMessage, error) {
	return json.RawMessage(`{"applied":true}`), nil
}

func (provider) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	if q.Target.ID == "silent" {
		return facts.Snapshot{}, errors.New("not now")
	}
	text := "ä <&> \u2028"
	if q.Target.ID == "secret" {
		text = "password=hunter2"
	}
	return facts.Snapshot{TenantID: q.TenantID, Target: q.Target, SourceVersion: "1", ObservedAt: time.Now(), Facts: map[string]any{
		"risky": q.Target.ID == "risky", "ratio": 1.5, "big": int64(9007199254740993), "text": text, "list": []any{1, "2", true},
	}}, nil
}

func (parser) Config() inspect.Config {
	return inspect.Config{Kind: inspect.KindMySQL, Argument: "sql", AllowStatements: []string{"UPDATE"}}
}

func (parser) Inspect(sql string) (inspect.Report, error) {
	if sql == "drop" {
		return inspect.Report{}, inspect.StatementNotAllowed
	}
	return inspect.Report{Statement: "UPDATE", HasWhere: true}, nil
}

// The rows are those that the gateway writes, not those that this package imagines: the
// policy that was in force gives the answer again that is stored with the action.
func TestReplayOfActionsOfTheGateway(t *testing.T) {
	t.Run("memory", func(t *testing.T) { replayTheGateway(t, memory.New()) })
	t.Run("mysql", func(t *testing.T) {
		db, err := mysql.Open(t.Context(), mysqltest.Database(t, "../../migrations"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		replayTheGateway(t, mysql.New(db))
	})
}

func replayTheGateway(t *testing.T, store firewall.Store) {
	def, err := envelope.LoadActionDefinition([]byte(storedDefinition), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	active, err := policy.CompileWith([]byte(storedPolicy), def, policy.Options{Inspector: parser{},
		Limits: []staging.Limit{{Name: "day", Dimension: staging.DimensionTarget, Window: staging.WindowDay, Sum: "arguments.amount"}}})
	if err != nil {
		t.Fatal(err)
	}
	everybody := bundle.Access{Tenants: []string{bundle.Everyone}, Callers: []string{bundle.Everyone}}
	services := map[bool]*firewall.Service{}
	for _, shadow := range []bool{false, true} {
		svc, err := firewall.New(firewall.Config{Store: store, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"), ShadowMode: shadow})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterBundle(bundle.Bundle{Engine: active, Access: everybody, Facts: &bundle.Facts{MaxAge: time.Minute}}, provider{}, exec{}, nil); err != nil {
			t.Fatal(err)
		}
		services[shadow] = svc
	}

	validation, err := policy.NewValidation(active, active)
	if err != nil {
		t.Fatal(err)
	}
	decisions := map[string]int{}
	for i, tc := range []struct {
		target, sql string
		amount      int
		state       staging.State
		reason      string
		skip        string
	}{
		{"db", "update", 40, staging.Succeeded, "", ""},
		{"db", "update", 50, staging.Succeeded, "", ""}, // counts and adds up the first one
		{"db", "update", 11, staging.Rejected, "DAY", release.SkipUsage},
		{"db2", "update", 60, staging.PendingApproval, "", ""},
		{"db4", "update", 20, staging.Succeeded, "", ""},
		{"db4", "update again", 20, staging.Rejected, "DUPLICATE_ACTION", release.SkipNoRules},
		{"risky", "update", 60, staging.Quarantined, "RISKY", ""},
		{"db3", "drop", 1, staging.Rejected, "SQL_STATEMENT_NOT_ALLOWED", release.SkipNoRules},
		{"silent", "update", 1, staging.Rejected, "MISSING_OR_INVALID_FACTS", release.SkipFacts},
		{"secret", "update", 1, staging.Rejected, "CHANGED", release.SkipRedacted},
		{"shadow", "update", 1, staging.Rejected, "SHADOW_ALLOW", release.SkipUsage}, // reserves nothing
	} {
		sub, err := services[tc.reason == "SHADOW_ALLOW"].Submit(t.Context(), firewall.SubmitRequest{
			ActionID: fmt.Sprint("act_", i),
			Binding:  identity.Binding{TenantID: "acme", Actor: envelope.Principal{Type: "user", ID: "alice"}, Agent: &envelope.Principal{Type: "agent", ID: "bot"}},
			Action: envelope.UntrustedAction{Tool: envelope.ToolRef{Name: "run_change"}, Target: envelope.TargetRef{Type: "database", ID: tc.target},
				Arguments: json.RawMessage(fmt.Sprintf(`{"amount":%d.0,"sql":%q}`, tc.amount, tc.sql))},
		})
		if err != nil {
			t.Fatal(err)
		}
		it, err := store.GetIntent(t.Context(), "acme", sub.ActionID)
		if err != nil || it.State != tc.state || it.FailureReason != tc.reason {
			t.Fatalf("%d is %s %s, want %s %s (%v)", i, it.State, it.FailureReason, tc.state, tc.reason, err)
		}
		one, err := policy.NewValidation(active, active)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(one.Replay(t.Context(), []staging.Intent{it}), validation.Replay(t.Context(), []staging.Intent{it})); err != nil {
			t.Fatal(err)
		}
		r, err := one.Report()
		if err != nil {
			t.Fatal(err)
		}
		if tc.skip != "" {
			if !maps.Equal(r.Skipped, map[string]int{tc.skip: 1}) || r.Replayed != 0 {
				t.Errorf("%d: %+v, want %s", i, r, tc.skip)
			}
			continue
		}
		decision := string(sub.Evaluation.Decision)
		if decisions[decision]++; !maps.Equal(r.Unchanged, map[string]int{decision: 1}) {
			t.Errorf("%d: %+v, want %s", i, r, decision)
		}
	}
	r, err := validation.Report()
	if err != nil || !maps.Equal(r.Unchanged, decisions) || !maps.Equal(decisions, map[string]int{"allow": 3, "approve": 1, "quarantine": 1}) || !r.From.Before(r.To) {
		t.Errorf("%+v, want %v, %v", r, decisions, err)
	}
}
