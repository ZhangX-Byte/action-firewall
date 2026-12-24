package memory

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func TestResetClearsEverything(t *testing.T) {
	store := New()
	now := time.Now()
	in := ports.StageInput{
		Intent: staging.Intent{TenantID: "t1", ActionID: "act_1", ActorID: "alice", ToolName: "mutate", IdempotencyKey: strings.Repeat("a", 64),
			NonceHash: strings.Repeat("c", 64), ActionHash: strings.Repeat("b", 64), PolicyVersion: "p1", ActionPayload: json.RawMessage(`{}`), ExpiresAt: now.Add(time.Minute)},
		Now: now,
		Decide: func(staging.DecisionContext) (staging.InitialDecision, error) {
			return staging.InitialDecision{State: staging.Approved, ClaimSlot: true, PermitUntil: now.Add(time.Minute), ApprovalRules: &staging.ApprovalRules{}}, nil
		},
		Effects: func(it staging.Intent) (ports.Effects, error) {
			return ports.Effects{Audit: []audit.Event{{EventID: "evt_1", TenantID: it.TenantID, ActionID: it.ActionID, EventType: "x", State: string(it.State), OccurredAt: now}},
				Outbox: []ports.OutboxMessage{{ID: "msg_1", Kind: "x", Payload: json.RawMessage(`{}`)}}}, nil
		},
	}
	for range 2 { // the same ids are free again
		if res, err := store.StageIntent(t.Context(), in); err != nil || res.Replayed {
			t.Fatalf("StageIntent = %+v, %v", res, err)
		}
		store.Reset()
		if states, err := store.CountByState(t.Context(), "t1"); err != nil || len(states) != 0 {
			t.Fatalf("after Reset: %v, %v", states, err)
		}
		if chain, err := store.AuditChain(t.Context(), "t1", "act_1", 0, 10); err != nil || len(chain) != 0 {
			t.Fatalf("after Reset: %v, %v", chain, err)
		}
	}
}

type toggleFacts struct {
	mu    sync.Mutex
	owner string
	risk  bool
}

func (f *toggleFacts) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	snap := facts.Snapshot{
		TenantID:      q.TenantID,
		Target:        q.Target,
		Facts:         map[string]any{"owner_id": f.owner, "high_risk": f.risk},
		SourceVersion: "v1",
		ObservedAt:    time.Now().UTC(),
	}
	h, err := facts.Hash(snap)
	if err != nil {
		return facts.Snapshot{}, err
	}
	snap.SnapshotHash = h
	return snap, nil
}

func TestMemoryStoreQuarantineReleaseNeverBypassesDeny(t *testing.T) {
	def, err := envelope.LoadActionDefinition([]byte(`
tool:
  name: update_item
  version: "1"
target_type: item
arguments:
  required: [amount]
  properties:
    amount:
      type: integer
      minimum: 1
idempotency:
  key_arguments: [amount]
facts:
  requested: [owner_id, high_risk]
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(`
tool:
  name: update_item
  version: "1"
policies:
  - id: owner-deny
    condition: 'context.actor.id != facts["owner_id"]'
    decision: deny
    reason_code: OWNER_MISMATCH
  - id: risk-q
    condition: 'facts["high_risk"] == true'
    decision: quarantine
    reason_code: RISK_FLAG
  - id: allow-ok
    condition: 'action.arguments["amount"] > 0'
    decision: allow
    reason_code: OK
`), def)
	if err != nil {
		t.Fatal(err)
	}
	store := New()
	fp := &toggleFacts{owner: "alice", risk: true}
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		Audit:             &audit.Memory{},
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{Engine: engine, Facts: fp}); err != nil {
		t.Fatal(err)
	}
	sub, err := svc.Submit(context.Background(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool:      envelope.ToolRef{Name: "update_item", Version: "1"},
			Target:    envelope.TargetRef{Type: "item", ID: "i1"},
			Arguments: json.RawMessage(`{"amount":10}`),
		},
	})
	if err != nil || sub.Intent.State != staging.Quarantined {
		t.Fatalf("expected QUARANTINED, got %+v err=%v", sub.Intent, err)
	}
	// Flip owner while quarantined -> release MUST still hit deny OWNER_MISMATCH!
	fp.mu.Lock()
	fp.owner = "bob"
	fp.mu.Unlock()
	rel, err := svc.ReleaseQuarantine(context.Background(), firewall.QuarantineReview{TenantID: "t1", ActionID: sub.ActionID, Mode: "recheck", ReviewedBy: "sec_1", Reason: "reviewed"})
	if err != nil || rel.Intent.State != staging.Rejected || rel.Evaluation.Reason != "OWNER_MISMATCH" {
		t.Fatalf("quarantine release MUST NOT bypass deny: state=%s reason=%s err=%v",
			rel.Intent.State, rel.Evaluation.Reason, err)
	}
}
