package firewall_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
)

// TestA10MySQLHotWatchPublishPreservesInFlightDualApproval verifies A10 against
// a real MySQL 8.4 database:
//  1. Submit a dual-route approval action (finance + security) with a usage_ledger limit.
//  2. Complete route 1 (finance) approval and record all 6 business identity fields.
//  3. Publish Watch release #1, publish Watch release #2, and revert Watch back to file.
//  4. Assert policy_version, ActionHash, IdempotencyKey, ApprovalRound, existing grant,
//     and usage_ledger reserved amount are ALL completely unchanged.
//  5. Complete route 2 (security) approval and execute -> strictly 1 execution, SUCCEEDED.
func TestA10MySQLHotWatchPublishPreservesInFlightDualApproval(t *testing.T) {
	dsn := mysqltest.Database(t, "../../migrations")
	db, err := mysql.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := mysql.New(db)

	def, err := envelope.LoadActionDefinition([]byte(`
tool: { name: refund_order, version: "1" }
target_type: order
arguments:
  required: [amount]
  properties:
    amount: { type: integer, minimum: 1, maximum: 100000 }
idempotency: { key_arguments: [amount] }
facts: { requested: [owner_id] }
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	limit := staging.Limit{
		Name:      "actor_day_amount",
		Dimension: staging.DimensionActor,
		Window:    staging.WindowDay,
		Sum:       "arguments.amount",
		Timezone:  "UTC",
	}
	pol, err := policy.CompileWith([]byte(`
tool: { name: refund_order, version: "1" }
policies:
  - id: cap-day
    condition: 'usage["actor_day_amount"] + action.arguments["amount"] > 50000'
    decision: deny
    reason_code: DAILY_LIMIT
  - id: fin-route
    condition: 'action.arguments["amount"] >= 5000'
    decision: approve
    approval_route: finance
    reason_code: LARGE_FIN
  - id: sec-route
    condition: 'action.arguments["amount"] >= 5000'
    decision: approve
    approval_route: security
    reason_code: LARGE_SEC
`), def, policy.Options{Limits: []staging.Limit{limit}})
	if err != nil {
		t.Fatal(err)
	}
	initialWatchYAML := `apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: refund_order, version: "1" }
watches:
  - id: w-file-0
    name: Initial file watch
    severity: info
    condition: 'action.arguments["amount"] >= 1000'
`
	wFile, err := watch.CompileWith([]byte(initialWatchYAML), def, watch.Options{Limits: []staging.Limit{limit}, AllowMandatory: true})
	if err != nil {
		t.Fatal(err)
	}

	b := bundle.Bundle{
		Engine:      pol,
		Watches:     wFile,
		WatchesYAML: []byte(initialWatchYAML),
		Access:      bundle.Access{Tenants: []string{"tenant_a"}, Callers: []string{"*"}},
		Approval:    bundle.Approval{AllowSelfApproval: false, DistinctApprovers: true},
	}

	exec := &okExecutor{}
	provider := funcFacts(func(_ context.Context, q facts.Query) (facts.Snapshot, error) {
		return facts.Snapshot{
			TenantID: q.TenantID, Target: q.Target,
			Facts: map[string]any{"owner_id": "alice"}, SourceVersion: "v1", ObservedAt: time.Now().UTC(),
		}, nil
	})
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		ApprovalSecret:    []byte("abcdef0123456789abcdef0123456789"),
		CredentialSecret:  []byte("fedcba9876543210fedcba9876543210"),
		Queued:            true,
		SyncWait:          -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterBundle(b, provider, exec, nil); err != nil {
		t.Fatal(err)
	}

	// 1. Submit dual-route action (amount = 5200).
	sub, err := svc.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool:      def.Tool,
			Target:    envelope.TargetRef{Type: "order", ID: "ord_dual_5200"},
			Arguments: json.RawMessage(`{"amount":5200}`),
		},
	})
	if err != nil || sub.Intent.State != staging.PendingApproval {
		t.Fatalf("submit dual-route = %+v, err=%v", sub, err)
	}
	if !slices.Equal(sub.Intent.RequiredRoutes, []string{"finance", "security"}) {
		t.Fatalf("required routes = %v, want [finance security]", sub.Intent.RequiredRoutes)
	}

	// 2. Complete route 1 (finance) approval.
	finTok, err := svc.IssueApprovalToken(t.Context(), "tenant_a", sub.ActionID, "finance")
	if err != nil {
		t.Fatalf("issue finance token: %v", err)
	}
	if _, err := svc.Approve(t.Context(), firewall.ApprovalCallback{
		TenantID: "tenant_a", ActionID: sub.ActionID, ApprovedBy: "fin_lead", Token: finTok,
	}); err != nil {
		t.Fatalf("finance approve: %v", err)
	}

	// 3. Record all 6 business identity fields + MySQL usage_ledger reserved amount.
	midIntent, err := store.GetIntent(t.Context(), "tenant_a", sub.ActionID)
	if err != nil {
		t.Fatal(err)
	}
	midGrants, err := store.ListGrants(t.Context(), "tenant_a", sub.ActionID)
	if err != nil || len(midGrants) != 1 || midGrants[0].RouteID != "finance" {
		t.Fatalf("mid grants = %+v, %v", midGrants, err)
	}
	readReserved := func() int64 {
		t.Helper()
		var reserved int64
		if err := db.QueryRowContext(t.Context(),
			`SELECT COALESCE(SUM(reserved), 0) FROM usage_ledger WHERE tenant_id = ? AND tool_name = ? AND limit_name = ?`,
			"tenant_a", "refund_order", "actor_day_amount").Scan(&reserved); err != nil {
			t.Fatal(err)
		}
		return reserved
	}
	midReserved := readReserved()
	if midReserved != 5200 {
		t.Fatalf("initial usage_ledger reserved = %d, want 5200", midReserved)
	}

	// 4. Publish Watch release #1, publish Watch release #2, then revert back to file!
	publishWatch := func(expectedSeq uint64, watchID, reason string) uint64 {
		t.Helper()
		draft := `apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: refund_order, version: "1" }
watches:
  - id: ` + watchID + `
    name: Hot Watch ` + watchID + `
    severity: info
    condition: 'action.arguments["amount"] >= 500'
`
		rep, err := svc.ReplayTenantWatch(t.Context(), firewall.WatchReplayRequest{
			TenantID: "tenant_a", Tool: "refund_order", DraftYAML: draft, Source: "history",
		})
		if err != nil {
			t.Fatalf("replay %s: %v", watchID, err)
		}
		_, head, err := svc.PublishTenantWatch(t.Context(), firewall.PublishTenantWatchInput{
			TenantID:               "tenant_a",
			Tool:                   "refund_order",
			Author:                 "watch_ops",
			WatchesYAML:            draft,
			ExpectedSeq:            expectedSeq,
			AcknowledgedReportHash: rep.ReportHash,
			AcknowledgedFindings:   rep.Findings,
			Reason:                 reason,
			Report:                 &rep.ReplayReport,
			ReportSignature:        rep.ReportSignature,
		})
		if err != nil {
			t.Fatalf("publish %s: %v", watchID, err)
		}
		return head.Seq
	}
	seq1 := publishWatch(0, "w-hot-1", "first watch publish")
	seq2 := publishWatch(seq1, "w-hot-2", "second watch publish")
	reverted, err := svc.RevertTenantWatchToFile(t.Context(), "tenant_a", "refund_order", "watch_ops", "revert to file", seq2)
	if err != nil || reverted.Seq != seq2+1 {
		t.Fatalf("revert watch to file: %+v, %v", reverted, err)
	}

	// 5. Assert ALL 6 business invariants are 100% untouched in MySQL!
	afterWatchIntent, err := store.GetIntent(t.Context(), "tenant_a", sub.ActionID)
	if err != nil {
		t.Fatal(err)
	}
	afterWatchGrants, err := store.ListGrants(t.Context(), "tenant_a", sub.ActionID)
	if err != nil {
		t.Fatal(err)
	}
	if afterWatchIntent.PolicyVersion != midIntent.PolicyVersion ||
		afterWatchIntent.ActionHash != midIntent.ActionHash ||
		afterWatchIntent.IdempotencyKey != midIntent.IdempotencyKey ||
		afterWatchIntent.ApprovalRound != midIntent.ApprovalRound ||
		len(afterWatchGrants) != 1 || afterWatchGrants[0].TokenID != midGrants[0].TokenID || afterWatchGrants[0].RouteID != midGrants[0].RouteID ||
		readReserved() != midReserved {
		t.Fatalf("watch hot publish/revert mutated in-flight dual approval:\nmid=%+v grants=%+v reserved=%d\nafter=%+v grants=%+v reserved=%d",
			midIntent, midGrants, midReserved, afterWatchIntent, afterWatchGrants, readReserved())
	}

	// 6. Complete route 2 (security) approval and execute via Worker -> SUCCEEDED, strictly 1 execution!
	secTok, err := svc.IssueApprovalToken(t.Context(), "tenant_a", sub.ActionID, "security")
	if err != nil {
		t.Fatalf("issue security token: %v", err)
	}
	if _, err := svc.Approve(t.Context(), firewall.ApprovalCallback{
		TenantID: "tenant_a", ActionID: sub.ActionID, ApprovedBy: "sec_lead", Token: secTok,
	}); err != nil {
		t.Fatalf("security approve after watch hot-publish: %v", err)
	}
	claimed, err := svc.Claim(t.Context(), 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim approved action = %d, %v", len(claimed), err)
	}
	if _, err := svc.Process(t.Context(), claimed[0]); err != nil {
		t.Fatalf("process approved action: %v", err)
	}
	done, err := store.GetIntent(t.Context(), "tenant_a", sub.ActionID)
	if err != nil {
		t.Fatal(err)
	}
	if done.State != staging.Succeeded || exec.calls.Load() != 1 {
		t.Fatalf("final state=%s execCalls=%d, want SUCCEEDED/1", done.State, exec.calls.Load())
	}
}
