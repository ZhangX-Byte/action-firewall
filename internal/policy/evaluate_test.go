package policy

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"

	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
)

func genericDef() envelope.ActionDefinition {
	min := float64(0)
	var d envelope.ActionDefinition
	d.Tool = envelope.ToolRef{Name: "adjust_budget", Version: "1"}
	d.TargetType = "account"
	d.Arguments = envelope.ArgumentSchema{
		Required: []string{"delta"},
		Properties: map[string]envelope.ArgumentField{
			"delta": {Type: "integer", Minimum: &min},
		},
	}
	d.Idempotency.KeyArguments = []string{"delta"}
	d.Facts.Requested = []string{"owner_id", "account_active"}
	d.Counters = []string{"actor_tool_10m"}
	return d
}

func sampleInput(actor, owner string, active bool, delta, count int64, seen bool) EvaluationInput {
	return EvaluationInput{
		Envelope: envelope.ActionEnvelope{
			ContractVersion: envelope.ContractVersion,
			RequestID:       "req_1",
			ActionID:        "act_1",
			TrustedContext: envelope.TrustedContext{
				TenantID:  "tenant_a",
				Actor:     envelope.Principal{Type: "user", ID: actor},
				Nonce:     "nonce_1",
				ExpiresAt: time.Now().Add(time.Minute),
			},
			Action: envelope.UntrustedAction{
				Tool:      envelope.ToolRef{Name: "adjust_budget", Version: "1"},
				Target:    envelope.TargetRef{Type: "account", ID: "acct_1"},
				Arguments: json.RawMessage(`{"delta":` + jsonNumber(delta) + `}`),
			},
		},
		Facts:              map[string]any{"owner_id": owner, "account_active": active},
		Counters:           map[string]int64{"actor_tool_10m": count},
		IdempotencyKeySeen: &seen,
	}
}

func jsonNumber(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

const genericPolicy = `tool:
  name: adjust_budget
  version: "1"
policies:
  - id: active-required
    require:
      - account_active
    decision: deny
    reason_code: ACCOUNT_INACTIVE
  - id: owner-check
    condition: context.actor.id != facts["owner_id"]
    decision: deny
    reason_code: OWNER_MISMATCH
  - id: duplicate-check
    condition: idempotency_key_seen
    decision: deny
    reason_code: DUPLICATE_ACTION
  - id: frequency-guard
    condition: counters["actor_tool_10m"] >= 5
    decision: quarantine
    reason_code: FREQUENCY_LIMIT
  - id: large-delta-approval
    condition: action.arguments["delta"] > 500
    decision: approve
    reason_code: APPROVAL_REQUIRED
    approval_route: finance
  - id: small-delta-allow
    condition: action.arguments["delta"] > 0 && action.arguments["delta"] <= 500 && counters["actor_tool_10m"] < 5
    decision: allow
    reason_code: SELF_SERVICE
`

func TestConflictPriorityEvaluatesAllRulesWithoutShortCircuit(t *testing.T) {
	engine, err := Compile([]byte(genericPolicy), genericDef())
	if err != nil {
		t.Fatal(err)
	}
	res := engine.Evaluate(context.Background(), sampleInput("actor_1", "actor_2", true, 800, 6, false))
	if res.Decision != Deny || res.Reason != "OWNER_MISMATCH" {
		t.Fatalf("expected deny/OWNER_MISMATCH, got %+v", res)
	}
	for _, want := range []string{"owner-check", "frequency-guard", "large-delta-approval"} {
		if !slices.Contains(res.Matched, want) {
			t.Fatalf("matched rules %v missing %q", res.Matched, want)
		}
	}
}

// slowText stands for a process that is stopped in the middle of an evaluation, as a
// container is that has used up its share of the CPU.
type slowText struct {
	types.String
	pause time.Duration
}

func (s slowText) Equal(other ref.Val) ref.Val {
	time.Sleep(s.pause)
	return s.String.Equal(other)
}

func TestAPauseIsNoReasonToDeny(t *testing.T) {
	engine, err := Compile([]byte(`
tool: {name: adjust_budget, version: "1"}
policies:
  - {id: own, condition: 'facts["owner_id"] == context.actor.id', decision: allow, reason_code: OWN}
`), genericDef())
	if err != nil {
		t.Fatal(err)
	}
	in := sampleInput("actor_1", "actor_1", true, 100, 0, false)
	in.Facts["owner_id"] = slowText{"actor_1", 100 * time.Millisecond}
	if res := engine.Evaluate(context.Background(), in); res.Decision != Allow {
		t.Errorf("a pause of 100ms gave %s %s", res.Decision, res.Reason)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if res := engine.Evaluate(ended, in); res.Decision != Deny || res.Reason != "EVALUATION_TIMEOUT" {
		t.Errorf("without time: %s %s", res.Decision, res.Reason)
	}
}

func TestRecheckSatisfiesGrantedRouteAndBlocksNewRouteOrChangedHash(t *testing.T) {
	engine, err := Compile([]byte(genericPolicy), genericDef())
	if err != nil {
		t.Fatal(err)
	}
	in := sampleInput("actor_1", "actor_1", true, 800, 0, false)
	initial := engine.Evaluate(context.Background(), in)
	if initial.Decision != Approve || !slices.Equal(initial.ApprovalRoutes, []string{"finance"}) {
		t.Fatalf("unexpected initial evaluation: %+v", initial)
	}
	hash, err := in.Envelope.ActionHash()
	if err != nil {
		t.Fatal(err)
	}
	grants := []ApprovalGrant{{RouteID: "finance", ActionHash: hash, PolicyVersion: engine.Version()}}
	rechecked := engine.Recheck(context.Background(), in, grants)
	if rechecked.Decision != Allow || len(rechecked.ApprovalRoutes) != 0 {
		t.Fatalf("approved route was not satisfied: %+v", rechecked)
	}

	// Facts changed while awaiting approval -> deny still wins.
	inactive := sampleInput("actor_1", "actor_1", false, 800, 0, false)
	if denied := engine.Recheck(context.Background(), inactive, grants); denied.Decision != Deny || denied.Reason != "ACCOUNT_INACTIVE" {
		t.Fatalf("changed fact did not deny during recheck: %+v", denied)
	}

	// Action payload mutated -> grant hash mismatch fails closed.
	mutated := sampleInput("actor_1", "actor_1", true, 801, 0, false)
	if invalid := engine.Recheck(context.Background(), mutated, grants); invalid.Decision != Deny || invalid.Reason != "APPROVAL_INVALIDATED" {
		t.Fatalf("mutated action accepted during recheck: %+v", invalid)
	}
}
