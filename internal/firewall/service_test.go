package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
)

type staticFacts struct {
	mu    sync.Mutex
	facts map[string]any
	err   error
}

func (f *staticFacts) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return facts.Snapshot{}, f.err
	}
	cp := make(map[string]any, len(f.facts))
	for k, v := range f.facts {
		cp[k] = v
	}
	return facts.Snapshot{
		TenantID: q.TenantID, Target: q.Target, Facts: cp,
		SourceVersion: "v1", ObservedAt: time.Now().UTC(),
	}, nil
}

type countingExec struct{ calls int }

func (c *countingExec) Execute(_ context.Context, _ executor.Request) (json.RawMessage, error) {
	c.calls++
	return json.RawMessage(`{"applied":true}`), nil
}

func TestGenericOrchestrationApprovalRecheckAndAuditCopy(t *testing.T) {
	defYAML := []byte(`
tool:
  name: update_quota
  version: "1"
target_type: project
arguments:
  required: [units]
  properties:
    units:
      type: integer
      minimum: 1
idempotency:
  key_arguments: [units]
facts:
  requested: [owner_id, active]
counters: [actor_tool_10m]
`)
	polYAML := []byte(`
tool:
  name: update_quota
  version: "1"
policies:
  - id: active-only
    require: [active]
    decision: deny
    reason_code: INACTIVE_PROJECT
  - id: owner-only
    condition: context.actor.id != facts["owner_id"]
    decision: deny
    reason_code: OWNER_MISMATCH
  - id: dup-guard
    condition: idempotency_key_seen
    decision: deny
    reason_code: DUPLICATE
  - id: big-quota-approval
    condition: action.arguments["units"] > 100
    decision: approve
    reason_code: QUOTA_APPROVAL
    approval_route: ops
  - id: small-quota-allow
    condition: action.arguments["units"] <= 100
    decision: allow
    reason_code: SELF_SERVICE
`)
	def, err := envelope.LoadActionDefinition(defYAML, staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile(polYAML, def)
	if err != nil {
		t.Fatal(err)
	}

	auditMem := &audit.Memory{}
	fp := &staticFacts{facts: map[string]any{"owner_id": "u1", "active": true}}
	exec := &countingExec{}
	tokens := map[string]string{}

	store := memory.New()
	svc, err := New(Config{
		Store:             store,
		Audit:             auditMem,
		IdempotencySecret: []byte("01234567890123456789012345678901"),
		ApprovalHook: func(_ context.Context, d ApprovalDispatch) error {
			tokens[d.Intent.ActionID] = d.Tokens["ops"]
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(ActionRegistration{Engine: engine, Facts: fp, Executor: exec}); err != nil {
		t.Fatal(err)
	}
	binding := identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "u1"}}

	// 1. Direct allow & execute + duplicate protection. A repeated submission is a
	// replay; the policy's own rule applies to another action in the same slot.
	sub, err := svc.Submit(context.Background(), SubmitRequest{
		Binding: binding,
		Action: envelope.UntrustedAction{
			Tool: def.Tool, Target: envelope.TargetRef{Type: "project", ID: "p1"},
			Arguments: json.RawMessage(`{"units":50}`),
		},
	})
	if err != nil || sub.Intent.State != staging.Succeeded || exec.calls != 1 {
		t.Fatalf("allow submission = %+v, err = %v, calls = %d", sub, err, exec.calls)
	}
	dup, err := svc.Submit(context.Background(), SubmitRequest{
		Binding: binding,
		Action: envelope.UntrustedAction{
			Tool: def.Tool, Target: envelope.TargetRef{Type: "project", ID: "p1"},
			Arguments: json.RawMessage(`{"units":50}`),
		},
	})
	if err != nil || !dup.Replayed || dup.ActionID != sub.ActionID || dup.Intent.State != staging.Succeeded || exec.calls != 1 {
		t.Fatalf("duplicate is not a replay: %+v, err=%v", dup, err)
	}
	fp.facts["owner_id"] = "u2"
	other, err := svc.Submit(context.Background(), SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "u2"}},
		Action: envelope.UntrustedAction{
			Tool: def.Tool, Target: envelope.TargetRef{Type: "project", ID: "p1"},
			Arguments: json.RawMessage(`{"units":50}`),
		},
	})
	if err != nil || other.Intent.State != staging.Rejected || other.Evaluation.Reason != "DUPLICATE" || !other.IdempotencyConflict || exec.calls != 1 {
		t.Fatalf("conflicting action was not rejected: %+v, err=%v", other, err)
	}
	fp.facts["owner_id"] = "u1"

	// 2. Approval staging -> fact changes during approval -> recheck denies.
	staged, err := svc.Submit(context.Background(), SubmitRequest{
		Binding: binding,
		Action: envelope.UntrustedAction{
			Tool: def.Tool, Target: envelope.TargetRef{Type: "project", ID: "p2"},
			Arguments: json.RawMessage(`{"units":250}`),
		},
	})
	if err != nil || staged.Intent.State != staging.PendingApproval {
		t.Fatalf("expected PENDING_APPROVAL, got %+v, err=%v", staged, err)
	}
	fp.mu.Lock()
	fp.facts["active"] = false
	fp.mu.Unlock()

	rechecked, err := svc.ApproveAndExecute(context.Background(), ApprovalCallback{
		TenantID: "tenant_a", ActionID: staged.ActionID, ApprovedBy: "ops_lead", Token: tokens[staged.ActionID],
	})
	if err != nil || rechecked.Intent.State != staging.Rejected || rechecked.Evaluation.Reason != "INACTIVE_PROJECT" || exec.calls != 1 {
		t.Fatalf("expected recheck rejection, got %+v, err=%v", rechecked, err)
	}

	// 3. Fact Provider failure during RECHECKING falls back to QUARANTINED via CAS.
	fp.mu.Lock()
	fp.facts["active"] = true
	fp.mu.Unlock()
	staged2, err := svc.Submit(context.Background(), SubmitRequest{
		Binding: binding,
		Action: envelope.UntrustedAction{
			Tool: def.Tool, Target: envelope.TargetRef{Type: "project", ID: "p_recheck_err"},
			Arguments: json.RawMessage(`{"units":300}`),
		},
	})
	if err != nil || staged2.Intent.State != staging.PendingApproval {
		t.Fatalf("expected PENDING_APPROVAL, got %+v err=%v", staged2, err)
	}
	fp.mu.Lock()
	fp.err = errors.New("fact provider upstream 503")
	fp.mu.Unlock()
	qSub, err := svc.ApproveAndExecute(context.Background(), ApprovalCallback{
		TenantID: "tenant_a", ActionID: staged2.ActionID, ApprovedBy: "ops_lead", Token: tokens[staged2.ActionID],
	})
	if err == nil || qSub.Intent.State != staging.Quarantined ||
		qSub.Intent.FailureClass != staging.FailurePreExecution || qSub.Intent.FailureReason != "RECHECK_FACT_PROVIDER_ERROR" {
		t.Fatalf("expected QUARANTINED fallback on recheck error, got sub=%+v err=%v", qSub, err)
	}
	fp.mu.Lock()
	fp.err = nil
	fp.mu.Unlock()

	// 4. The store holds the audit log. Losing the optional copy blocks nothing,
	// but the caller is told.
	auditMem.Fail = errors.New("disk full")
	copyLost, err := svc.Submit(context.Background(), SubmitRequest{
		Binding: binding,
		Action: envelope.UntrustedAction{
			Tool: def.Tool, Target: envelope.TargetRef{Type: "project", ID: "p3"},
			Arguments: json.RawMessage(`{"units":20}`),
		},
	})
	if err != nil || copyLost.Intent.State != staging.Succeeded || copyLost.AuditError != "audit_append_failed" || exec.calls != 2 {
		t.Fatalf("a lost copy must not block: %+v err=%v calls=%d", copyLost, err, exec.calls)
	}
	chain, err := store.AuditChain(context.Background(), "tenant_a", copyLost.ActionID, 0, 100)
	if err != nil || len(chain) != 4 {
		t.Fatalf("the store has %d events, want evaluated, claimed, allowed and executed (%v)", len(chain), err)
	}
}
