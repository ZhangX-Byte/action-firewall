package firewall_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
)

const reviewDefinition = `
tool: {name: run_change, version: "1"}
target_type: database
arguments:
  required: [amount]
  properties:
    amount: {type: integer, minimum: 1}
idempotency:
  key_arguments: [amount]
facts:
  requested: [risky]
`

func reviewService(t *testing.T, policyYAML string, risky bool) (*firewall.Service, *memory.Store, *audit.Memory, *noopExecutor, map[string]string) {
	t.Helper()
	def, err := envelope.LoadActionDefinition([]byte(reviewDefinition), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(policyYAML), def)
	if err != nil {
		t.Fatal(err)
	}
	store, events, exec := memory.New(), &audit.Memory{}, &noopExecutor{}
	tokens := map[string]string{}
	svc, err := firewall.New(firewall.Config{
		Store: store, Audit: events, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		ApprovalHook: func(_ context.Context, d firewall.ApprovalDispatch) error {
			for route, tok := range d.Tokens {
				tokens[route] = tok
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine: engine, Facts: staticFactProvider{facts: map[string]any{"risky": risky}}, Executor: exec,
	}); err != nil {
		t.Fatal(err)
	}
	return svc, store, events, exec, tokens
}

func submitReviewed(t *testing.T, svc *firewall.Service, target string) firewall.Submission {
	t.Helper()
	sub, err := svc.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{
			TenantID: "acme", Actor: envelope.Principal{Type: "user", ID: "Alice_Dev"},
			Subject: &envelope.Principal{Type: "user", ID: "Carol_Owner"},
		},
		Action: envelope.UntrustedAction{
			Tool: envelope.ToolRef{Name: "run_change"}, Target: envelope.TargetRef{Type: "database", ID: target},
			Arguments: json.RawMessage(`{"amount":600}`),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return sub
}

// Redaction rewrites values stored under names such as "secret_ops", so the
// stored restriction is no longer a bool. That must not lift it.
func TestSelfApprovalStaysForbiddenForRedactedRouteNames(t *testing.T) {
	for _, route := range []string{"secret_ops", "token_admins", "credential_owners", "password_reset", "ops"} {
		t.Run(route, func(t *testing.T) {
			svc, store, events, exec, tokens := reviewService(t, strings.ReplaceAll(`
tool: {name: run_change, version: "1"}
policies:
  - {id: restricted, condition: 'action.arguments["amount"] > 100', decision: approve, reason_code: R, approval_route: ROUTE, disallow_self_approval: true}
  - {id: open, condition: 'action.arguments["amount"] > 100', decision: approve, reason_code: R, approval_route: open_route}
`, "ROUTE", route), false)
			sub := submitReviewed(t, svc, "db1")
			approve := func(who, route string) error {
				_, err := svc.ApproveAndExecute(t.Context(), firewall.ApprovalCallback{
					TenantID: "acme", ActionID: sub.ActionID, ApprovedBy: who, Token: tokens[route],
				})
				return err
			}
			for _, requester := range []string{"Alice_Dev", " alice_dev ", "carol_owner"} {
				if err := approve(requester, route); !errors.Is(err, firewall.ErrSelfApprovalForbidden) {
					t.Fatalf("%q approved their own action on route %s: err=%v", requester, route, err)
				}
			}
			if grants, _ := store.ListGrants(t.Context(), "acme", sub.ActionID); len(grants) != 0 {
				t.Fatalf("refused self-approval stored %d grants", len(grants))
			}
			for _, ev := range events.Events() {
				if ev.EventType == "approval.granted" {
					t.Fatal("refused self-approval was audited as granted")
				}
			}
			// The route that carries no restriction still accepts the requester.
			if err := approve("alice_dev", "open_route"); err != nil {
				t.Fatalf("unrestricted route refused the requester: %v", err)
			}
			if err := approve("bob_lead", route); err != nil || exec.calls != 1 {
				t.Fatalf("teammate could not approve: err=%v calls=%d", err, exec.calls)
			}
		})
	}
}

func TestSelfApprovalStillWorksForPoliciesWithoutRestriction(t *testing.T) {
	svc, _, _, exec, tokens := reviewService(t, `
tool: {name: run_change, version: "1"}
policies:
  - {id: open, condition: 'action.arguments["amount"] > 100', decision: approve, reason_code: R, approval_route: secret_ops}
`, false)
	sub := submitReviewed(t, svc, "db1")
	if _, err := svc.ApproveAndExecute(t.Context(), firewall.ApprovalCallback{
		TenantID: "acme", ActionID: sub.ActionID, ApprovedBy: "alice_dev", Token: tokens["secret_ops"],
	}); err != nil || exec.calls != 1 {
		t.Fatalf("policy without a restriction refused the requester: err=%v calls=%d", err, exec.calls)
	}
}

const quarantinePolicy = `
tool: {name: run_change, version: "1"}
policies:
  - {id: risky, condition: 'facts["risky"] == true', decision: quarantine, reason_code: RISKY}
  - {id: ok, condition: 'action.arguments["amount"] > 0', decision: allow, reason_code: OK}
`

func TestRequesterCannotReleaseTheirOwnQuarantine(t *testing.T) {
	svc, store, _, exec, _ := reviewService(t, quarantinePolicy, true)
	sub := submitReviewed(t, svc, "db1")
	if sub.Intent.State != staging.Quarantined {
		t.Fatalf("state = %s, want QUARANTINED", sub.Intent.State)
	}
	for _, requester := range []string{"Alice_Dev", " alice_dev", "CAROL_OWNER"} {
		_, err := svc.ReleaseQuarantine(t.Context(), firewall.QuarantineReview{TenantID: "acme", ActionID: sub.ActionID, Mode: "recheck", ReviewedBy: requester, Reason: "looks fine"})
		if err == nil || !strings.Contains(err.Error(), "SELF_REVIEW_FORBIDDEN") {
			t.Fatalf("%q released their own quarantine: err=%v", requester, err)
		}
	}
	it, err := store.GetIntent(t.Context(), "acme", sub.ActionID)
	if err != nil || it.State != staging.Quarantined || it.Version != sub.Intent.Version || exec.calls != 0 {
		t.Fatalf("refused release changed the intent: state=%s version=%d calls=%d err=%v", it.State, it.Version, exec.calls, err)
	}
	released, err := svc.ReleaseQuarantine(t.Context(), firewall.QuarantineReview{TenantID: "acme", ActionID: sub.ActionID, Mode: "recheck", ReviewedBy: "sec_reviewer", Reason: "checked"})
	if err != nil || released.Intent.State != staging.Succeeded || exec.calls != 1 {
		t.Fatalf("independent reviewer could not release: state=%s err=%v", released.Intent.State, err)
	}
}

func TestRequesterMayRejectTheirOwnQuarantinedAction(t *testing.T) {
	svc, _, _, exec, _ := reviewService(t, quarantinePolicy, true)
	sub := submitReviewed(t, svc, "db1")
	rejected, err := svc.ReleaseQuarantine(t.Context(), firewall.QuarantineReview{TenantID: "acme", ActionID: sub.ActionID, Mode: "reject", ReviewedBy: "alice_dev", Reason: "my mistake"})
	if err != nil || rejected.Intent.State != staging.Rejected || exec.calls != 0 {
		t.Fatalf("requester could not withdraw: state=%s err=%v", rejected.Intent.State, err)
	}
}
