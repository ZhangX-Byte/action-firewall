package firewall_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
)

type staticFactProvider struct {
	facts map[string]any
}

func (p staticFactProvider) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	return facts.Snapshot{
		TenantID:      q.TenantID,
		Target:        q.Target,
		Facts:         p.facts,
		SourceVersion: "v1",
		ObservedAt:    time.Now().UTC(),
	}, nil
}

type noopExecutor struct {
	calls int
}

func (e *noopExecutor) Execute(_ context.Context, _ executor.Request) (json.RawMessage, error) {
	e.calls++
	return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
}

func TestDisallowSelfApprovalPreservesTokenAndSurvivesRestart(t *testing.T) {
	defYAML := `tool:
  name: run_db_change
  version: "1"
target_type: database
arguments:
  required: [amount]
  properties:
    amount: {type: integer, minimum: 1}
idempotency:
  key_arguments: [amount]
  scope: target
facts:
  requested: [env]
counters: [actor_tool_10m]
approval_ttl: 30m
`
	polYAML := `tool:
  name: run_db_change
  version: "1"
disallow_self_approval: true
policies:
  - id: approve-lead
    condition: 'action.arguments["amount"] >= 100'
    decision: approve
    reason_code: LEAD_REQUIRED
    approval_route: tech_lead
  - id: approve-ops
    condition: 'action.arguments["amount"] >= 500'
    decision: approve
    reason_code: OPS_REQUIRED
    approval_route: ops
    disallow_self_approval: false
  - id: allow-small
    condition: 'action.arguments["amount"] > 0'
    decision: allow
    reason_code: SMALL_OK
`
	def, err := envelope.LoadActionDefinition([]byte(defYAML), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(polYAML), def)
	if err != nil {
		t.Fatal(err)
	}

	store := memory.New()
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	sink, closeAudit, err := audit.NewFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAudit()

	secret := []byte("0123456789abcdef0123456789abcdef-self-approval-test")
	var dispatched map[string]string
	exec := &noopExecutor{}

	makeSvc := func() *firewall.Service {
		svc, err := firewall.New(firewall.Config{
			Store:             store,
			Audit:             sink,
			IdempotencySecret: secret,
			ApprovalHook: func(_ context.Context, d firewall.ApprovalDispatch) error {
				dispatched = d.Tokens
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterAction(firewall.ActionRegistration{
			Engine:   engine,
			Facts:    staticFactProvider{facts: map[string]any{"env": "prod"}},
			Executor: exec,
		}); err != nil {
			t.Fatal(err)
		}
		return svc
	}

	svc1 := makeSvc()
	sub, err := svc1.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{
			TenantID: "acme",
			Actor:    envelope.Principal{Type: "user", ID: "Alice_Dev"},
		},
		Action: envelope.UntrustedAction{
			Tool:      envelope.ToolRef{Name: "run_db_change", Version: "1"},
			Target:    envelope.TargetRef{Type: "database", ID: "prod_main"},
			Arguments: json.RawMessage(`{"amount": 600}`),
		},
	})
	if err != nil {
		t.Fatalf("submit failed: %v", err)
	}
	if sub.Intent.State != staging.PendingApproval {
		t.Fatalf("expected PENDING_APPROVAL, got %s", sub.Intent.State)
	}
	if !sub.Evaluation.SelfApprovalDisallowed["tech_lead"] || sub.Evaluation.SelfApprovalDisallowed["ops"] {
		t.Fatalf("unexpected SelfApprovalDisallowed map: %#v", sub.Evaluation.SelfApprovalDisallowed)
	}
	leadToken := dispatched["tech_lead"]
	opsToken := dispatched["ops"]
	if leadToken == "" || opsToken == "" {
		t.Fatalf("missing dispatched tokens: %#v", dispatched)
	}

	// 1. Actor tries to self-approve tech_lead with different case & whitespace -> blocked BEFORE consuming token.
	_, err = svc1.Approve(t.Context(), firewall.ApprovalCallback{
		TenantID:   "acme",
		ActionID:   sub.ActionID,
		ApprovedBy: "  alice_dev ",
		Token:      leadToken,
	})
	if !errors.Is(err, firewall.ErrSelfApprovalForbidden) {
		t.Fatalf("expected ErrSelfApprovalForbidden, got %v", err)
	}

	// Verify zero grants inserted yet.
	grants, err := store.ListGrants(t.Context(), "acme", sub.ActionID)
	if err != nil || len(grants) != 0 {
		t.Fatalf("expected 0 grants after blocked self-approval, got %d (err=%v)", len(grants), err)
	}

	// 2. Actor approves ops route (explicitly disallow_self_approval: false) -> allowed.
	opsRes, err := svc1.Approve(t.Context(), firewall.ApprovalCallback{
		TenantID:   "acme",
		ActionID:   sub.ActionID,
		ApprovedBy: "Alice_Dev",
		Token:      opsToken,
	})
	if err != nil {
		t.Fatalf("ops route approval should succeed: %v", err)
	}
	if opsRes.FullyApproved || opsRes.Intent.State != staging.PendingApproval {
		t.Fatalf("expected partial approval still PENDING_APPROVAL, got fully=%v state=%s", opsRes.FullyApproved, opsRes.Intent.State)
	}

	// 3. Simulate service restart (brand new Service sharing the same store & secret).
	svc2 := makeSvc()

	// Self-approval on tech_lead MUST still be rejected after partial approval & restart.
	_, err = svc2.Approve(t.Context(), firewall.ApprovalCallback{
		TenantID:   "acme",
		ActionID:   sub.ActionID,
		ApprovedBy: "ALICE_DEV",
		Token:      leadToken,
	})
	if !errors.Is(err, firewall.ErrSelfApprovalForbidden) {
		t.Fatalf("expected ErrSelfApprovalForbidden after restart, got %v", err)
	}

	// 4. Teammate uses the EXACT SAME leadToken (proving self-approval rejection did not burn it).
	doneSub, err := svc2.ApproveAndExecute(t.Context(), firewall.ApprovalCallback{
		TenantID:   "acme",
		ActionID:   sub.ActionID,
		ApprovedBy: "bob_lead",
		Token:      leadToken,
	})
	if err != nil {
		t.Fatalf("teammate approval with unburned token failed: %v", err)
	}
	if doneSub.Intent.State != staging.Succeeded || exec.calls != 1 {
		t.Fatalf("expected SUCCEEDED with 1 exec call, got state=%s calls=%d", doneSub.Intent.State, exec.calls)
	}

	// 5. Verify audit log recorded SELF_APPROVAL_FORBIDDEN and never leaked raw leadToken.
	events := auditFile(t, auditPath, sub.ActionID)
	foundBlocked := false
	for _, ev := range events {
		raw, _ := json.Marshal(ev)
		if strings.Contains(string(raw), leadToken) {
			t.Fatalf("audit event leaked raw approval token!")
		}
		if ev.EventType == "approval.self_approval_blocked" && ev.Reason == "SELF_APPROVAL_FORBIDDEN" {
			foundBlocked = true
		}
	}
	if !foundBlocked {
		t.Fatalf("expected approval.self_approval_blocked audit event")
	}
}
