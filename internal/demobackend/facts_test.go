package demobackend

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func (r *rig) facts(protocol string, q facts.Query) (facts.Snapshot, error) {
	p := facts.HTTPProvider{Endpoint: r.url + "/facts", Token: "synthetic-token", Protocol: protocol, SendArguments: []string{"amount", "currency"},
		Rules: facts.Rules{MaxAge: time.Minute, RequireAll: true}, Now: func() time.Time { return r.now }}
	return p.Fetch(context.Background(), q)
}

func TestFactsInBothProtocols(t *testing.T) {
	r := newRig(t)
	q := facts.Query{TenantID: WorkspaceCommerce, Target: envelope.TargetRef{Type: "order", ID: "order_ok"}, ActionID: "act_1", ActionHash: "hash_1",
		Tool: envelope.ToolRef{Name: "refund_order", Version: "1"}, RequestedFacts: []string{"owner_id", "paid_amount"}}
	ask := func(protocol, arguments string) (map[string]any, error) {
		q.Arguments = json.RawMessage(arguments)
		snap, err := r.facts(protocol, q)
		return snap.Facts, err
	}
	for _, protocol := range []string{facts.ProtocolV1, facts.ProtocolV2} {
		if got, err := ask(protocol, `{"amount":900,"currency":"CNY"}`); err != nil || got["owner_id"] != "user_alice" || got["paid_amount"] != int64(900) {
			t.Errorf("%s: %v, %v", protocol, got, err)
		}
	}

	// This fact depends on the arguments, so facts/v1 cannot ask for it.
	q.RequestedFacts = []string{"amount_refundable"}
	if got, err := ask(facts.ProtocolV1, `{"amount":900,"currency":"CNY"}`); err == nil {
		t.Errorf("facts/v1 got %v", got)
	}
	for arguments, want := range map[string]bool{
		`{"amount":900,"currency":"CNY"}`: true,
		`{"amount":1,"currency":"CNY"}`:   true,
		`{"amount":0,"currency":"CNY"}`:   false,
		`{"amount":901,"currency":"CNY"}`: false,
		`{"amount":900,"currency":"USD"}`: false,
		`{"currency":"CNY"}`:              false,
	} {
		if got, err := ask(facts.ProtocolV2, arguments); err != nil || got["amount_refundable"] != want {
			t.Errorf("%s: %v, %v, want %t", arguments, got, err, want)
		}
	}
	r.b.AddOrder("order_done", "user_alice", 900)
	done := r.b.orders[key(WorkspaceCommerce, "order_done")]
	done.RefundedAmount = 1
	r.b.orders[key(WorkspaceCommerce, "order_done")] = done
	q.Target.ID = "order_done"
	if got, err := ask(facts.ProtocolV2, `{"amount":100,"currency":"CNY"}`); err != nil || got["amount_refundable"] != false {
		t.Errorf("second refund: %v, %v", got, err)
	}
}

func TestRunSQLIsExecuted(t *testing.T) {
	r := newRig(t)
	req := r.request(first())
	req.Envelope.Action.Tool.Name = "run_sql"
	scope := r.scope(first(), "")
	scope.Tool = "run_sql"
	req.Credential = r.issue(scope)
	out, err := r.ex.Execute(context.Background(), req)
	if err != nil {
		t.Fatalf("%s, %v", out, err)
	}
	r.wantApplied("run_sql", "att_1")
	r.wantState("the same action again", r.execute(first()), staging.Succeeded)
}
