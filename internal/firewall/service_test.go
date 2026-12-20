package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/facts"
	"action-firewall/internal/identity"
	"action-firewall/internal/policy"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
)

type memStore struct {
	mu      sync.Mutex
	intents map[string]staging.Intent
	slots   map[string]string
	grants  map[string][]staging.ApprovalGrant
}

func newMemStore() *memStore {
	return &memStore{
		intents: make(map[string]staging.Intent),
		slots:   make(map[string]string),
		grants:  make(map[string][]staging.ApprovalGrant),
	}
}

func ik(t, a string) string { return t + "\x00" + a }

func (m *memStore) CreateIntent(_ context.Context, in mysql.CreateIntentInput) (staging.Intent, staging.DecisionContext, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it := in.Intent
	slotKey := ik(it.TenantID, it.IdempotencyKey)
	var dc staging.DecisionContext
	if holderID, ok := m.slots[slotKey]; ok {
		if h, exists := m.intents[ik(it.TenantID, holderID)]; exists {
			dc.Holder = &h
			dc.KeySeen = !staging.ReleasesIdempotencySlot(h.State, h.FailureClass)
		}
	}
	dc.Counters = make(map[string]int64, len(in.Counters))
	for _, spec := range in.Counters {
		var n int64
		for _, row := range m.intents {
			if row.TenantID == it.TenantID && row.ToolName == it.ToolName && row.ActorID == it.ActorID {
				n++
			}
		}
		dc.Counters[spec.Name] = n
	}
	d, err := in.Decide(dc)
	if err != nil {
		return staging.Intent{}, dc, err
	}
	it.State = d.State
	it.FailureReason = d.FailureReason
	it.RequiredRoutes = append([]string(nil), d.RequiredRoutes...)
	it.ResultPayload = d.ResultPayload
	it.ExecutorID = d.ExecutorID
	it.ExecutionAttemptID = d.AttemptID
	it.CreatedAt, it.UpdatedAt = in.Now, in.Now
	m.intents[ik(it.TenantID, it.ActionID)] = it
	if d.ClaimSlot {
		m.slots[slotKey] = it.ActionID
	}
	return it, dc, nil
}

func (m *memStore) GetIntent(_ context.Context, tenantID, actionID string) (staging.Intent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.intents[ik(tenantID, actionID)]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	return it, nil
}

func (m *memStore) Transition(_ context.Context, in mysql.TransitionInput) (staging.Intent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := ik(in.TenantID, in.ActionID)
	it, ok := m.intents[k]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	if it.State != in.From || it.Version != in.ExpectedVersion || it.ActionHash != in.ActionHash || it.PolicyVersion != in.PolicyVersion {
		return it, &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}
	it.State = in.To
	if in.FailureClass != "" {
		it.FailureClass = in.FailureClass
	}
	if in.FailureReason != "" {
		it.FailureReason = in.FailureReason
	}
	if len(in.Result) > 0 {
		it.ResultPayload = in.Result
	}
	if in.RequiredRoutes != nil {
		it.RequiredRoutes = append([]string(nil), in.RequiredRoutes...)
	}
	if in.ExecutorID != "" {
		it.ExecutorID = in.ExecutorID
	}
	if in.AttemptID != "" {
		it.ExecutionAttemptID = in.AttemptID
	}
	if in.FactSnapshotHash != "" {
		it.FactSnapshotHash = in.FactSnapshotHash
	}
	if in.FactSourceVersion != "" {
		it.FactSourceVersion = in.FactSourceVersion
	}
	it.Version++
	m.intents[k] = it
	return it, nil
}

func (m *memStore) Approve(_ context.Context, in mysql.ApproveInput) (mysql.ApproveResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := ik(in.TenantID, in.ActionID)
	it, ok := m.intents[k]
	if !ok {
		return mysql.ApproveResult{}, mysql.ErrNotFound
	}
	if it.State != staging.PendingApproval || it.Version != in.ExpectedVersion {
		return mysql.ApproveResult{Intent: it}, &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}
	g := staging.ApprovalGrant{
		TenantID: in.TenantID, ActionID: in.ActionID, RouteID: in.RouteID,
		ActionHash: in.ActionHash, PolicyVersion: in.PolicyVersion, ApprovedBy: in.ApprovedBy,
		TokenID: in.TokenID, TokenHash: in.TokenHash, ApprovedAt: in.Now, ExpiresAt: in.GrantExpires,
	}
	m.grants[k] = append(m.grants[k], g)
	var routes []string
	for _, item := range m.grants[k] {
		routes = append(routes, item.RouteID)
	}
	full := true
	for _, req := range it.RequiredRoutes {
		if !slices.Contains(routes, req) {
			full = false
		}
	}
	if full {
		it.State = staging.Approved
	}
	it.Version++
	m.intents[k] = it
	return mysql.ApproveResult{Intent: it, Grant: g, FullyApproved: full}, nil
}

func (m *memStore) Reject(_ context.Context, in mysql.RejectInput) (staging.Intent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := ik(in.TenantID, in.ActionID)
	it := m.intents[k]
	it.State = staging.Rejected
	it.FailureReason = in.Reason
	it.Version++
	m.intents[k] = it
	return it, nil
}

func (m *memStore) ReviewQuarantine(_ context.Context, in mysql.ReviewQuarantineInput) (staging.Intent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := ik(in.TenantID, in.ActionID)
	it, ok := m.intents[k]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	if it.State != staging.Quarantined || it.Version != in.ExpectedVersion || it.ActionHash != in.ActionHash || it.PolicyVersion != in.PolicyVersion {
		return it, &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}
	it.State = in.To
	it.QuarantineReviewedBy = in.ReviewedBy
	it.QuarantineReviewReason = in.Reason
	t := in.Now
	it.QuarantineReviewedAt = &t
	if in.To == staging.Rejected {
		it.FailureClass = staging.FailureManualReconciled
		it.FailureReason = "QUARANTINE_REJECTED"
	}
	it.Version++
	m.intents[k] = it
	return it, nil
}

func (m *memStore) ResolveUnknown(_ context.Context, in mysql.ResolveUnknownInput) (staging.Intent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := ik(in.TenantID, in.ActionID)
	it, ok := m.intents[k]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	if it.State != staging.Unknown || it.Version != in.ExpectedVersion || it.ActionHash != in.ActionHash || it.PolicyVersion != in.PolicyVersion {
		return it, &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}
	it.State = in.To
	it.FailureClass = staging.FailureManualReconciled
	it.FailureReason = in.Reason
	it.ManualResolvedBy = in.ResolvedBy
	t := in.Now
	it.ManualResolvedAt = &t
	it.Version++
	m.intents[k] = it
	return it, nil
}

func (m *memStore) ListIntents(_ context.Context, f mysql.ListIntentsFilter) ([]staging.Intent, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []staging.Intent
	for _, it := range m.intents {
		if it.TenantID == f.TenantID && (f.State == "" || it.State == f.State) {
			out = append(out, it)
		}
	}
	return out, int64(len(out)), nil
}

func (m *memStore) CountByState(_ context.Context, tenantID string) (map[staging.State]int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[staging.State]int64{}
	for _, it := range m.intents {
		if it.TenantID == tenantID {
			out[it.State]++
		}
	}
	return out, nil
}

func (m *memStore) ListGrants(_ context.Context, tenantID, actionID string) ([]staging.ApprovalGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]staging.ApprovalGrant(nil), m.grants[ik(tenantID, actionID)]...), nil
}

func (m *memStore) CountIntents(_ context.Context, specs []staging.CounterSpec, _, _, _, _ string, _ time.Time, _ string) (map[string]int64, error) {
	out := make(map[string]int64, len(specs))
	for _, s := range specs {
		out[s.Name] = 0
	}
	return out, nil
}

func (m *memStore) SlotHolder(_ context.Context, tenantID, key, self string) (*staging.Intent, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.slots[ik(tenantID, key)]
	if !ok {
		return nil, false, nil
	}
	it := m.intents[ik(tenantID, id)]
	return &it, it.ActionID != self && !staging.ReleasesIdempotencySlot(it.State, it.FailureClass), nil
}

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

func TestGenericOrchestrationApprovalRecheckAndFailClosedAudit(t *testing.T) {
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

	svc, err := New(Config{
		Store:             newMemStore(),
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

	// 1. Direct allow & execute + duplicate protection.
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
	if err != nil || dup.Intent.State != staging.Rejected || dup.Evaluation.Reason != "DUPLICATE" || exec.calls != 1 {
		t.Fatalf("duplicate was not rejected: %+v, err=%v", dup, err)
	}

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

	// 4. Audit unavailability fails closed before executing downstream.
	fp.mu.Lock()
	fp.facts["active"] = true
	fp.mu.Unlock()
	auditMem.Fail = errors.New("disk full")
	if _, err := svc.Submit(context.Background(), SubmitRequest{
		Binding: binding,
		Action: envelope.UntrustedAction{
			Tool: def.Tool, Target: envelope.TargetRef{Type: "project", ID: "p3"},
			Arguments: json.RawMessage(`{"units":20}`),
		},
	}); err == nil || exec.calls != 1 {
		t.Fatalf("expected fail-closed audit error without execution, err=%v calls=%d", err, exec.calls)
	}
}
