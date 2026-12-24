package ports

import (
	"errors"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

type validator interface{ Validate() error }

func TestInputValidation(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	later := now.Add(time.Minute)
	fx := func(staging.Intent) (Effects, error) { return Effects{}, nil }
	ref := Ref{TenantID: "tenant_a", ActionID: "act_1", ActionHash: "h", PolicyVersion: "p"}
	rules := &staging.ApprovalRules{}
	decide := func(staging.DecisionContext) (staging.InitialDecision, error) { return staging.InitialDecision{}, nil }

	stage := StageInput{Now: now, Decide: decide, Effects: fx}
	claim := ClaimInput{WorkerID: "w1", Lease: time.Second, Limit: 1, Now: now, Effects: fx}
	claimOne := ClaimIntentInput{Ref: ref, WorkerID: "w1", Lease: time.Second, Now: now, Effects: fx}
	reapprove := FinishRecheckInput{Ref: ref, To: staging.PendingApproval, RequiredRoutes: []string{"ops"}, ExpiresAt: later, ApprovalRules: rules, Now: now, Effects: fx}
	refuse := FinishRecheckInput{Ref: ref, To: staging.Rejected, FailureReason: "DENIED", Now: now, Effects: fx}
	begin := BeginInput{Ref: ref, WorkerID: "w1", ExecutorID: "e1", AttemptID: "att_1", Lease: time.Second, Now: now, Effects: fx}
	settle := SettleInput{Ref: ref, AttemptID: "att_1", To: staging.Succeeded, Now: now, Effects: fx}
	unknown := SettleInput{Ref: ref, AttemptID: "att_1", To: staging.Unknown, FailureClass: staging.FailureDownstreamTimeout, FailureReason: "X", NextRunAt: later, Now: now, Effects: fx}
	reconcile := ReconcileInput{Ref: ref, To: staging.Succeeded, EvidenceRef: "query:1", Now: now, Effects: fx}
	deferral := DeferInput{Ref: ref, NextRunAt: later, Now: now, Effects: fx}
	grant := GrantInput{Ref: ref, RouteID: "ops", ApprovedBy: "bob", TokenID: "apr_1", TokenExpires: later, PermitUntil: later, Now: now, Effects: fx}
	deny := DenyInput{Ref: ref, DeniedBy: "bob", Now: now, Effects: fx}
	cancel := CancelInput{Ref: ref, Now: now, Effects: fx}
	review := QuarantineInput{Ref: ref, ReviewedBy: "bob", Reason: "checked", Now: now, Effects: fx}
	resolve := ResolveInput{Ref: ref, Outcome: ResolvedNotApplied, ResolvedBy: "bob", EvidenceRef: "receipt", Now: now, Effects: fx}
	sweep := SweepInput{Limit: 1, Now: now, Effects: fx}
	leases := LeaseSweepInput{SweepInput: sweep, LegacyExecutionLease: time.Second}

	valid := map[string]validator{
		"stage": stage, "claim": claim, "claim one": claimOne, "reapprove": reapprove, "refuse": refuse, "begin": begin, "settle": settle,
		"unknown": unknown, "unknown for a person": with(unknown, func(in *SettleInput) { in.NextRunAt = time.Time{} }),
		"reconcile": reconcile, "defer": deferral, "give up": with(deferral, func(in *DeferInput) { in.NextRunAt = time.Time{} }),
		"grant": grant, "deny": deny, "cancel": cancel, "review": review, "resolve": resolve, "sweep": sweep, "leases": leases,
		"reconcile claim": ReconcileClaim{Lease: time.Second, Limit: MaxBatch, Now: now},
		"replay":          ReplayQuery{TenantID: "t", IdempotencyKey: "k", ActionHash: "h", ActorID: "a", Now: now},
	}
	for name, in := range valid {
		if err := in.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	invalid := map[string]validator{
		"stage without decision":     with(stage, func(in *StageInput) { in.Decide = nil }),
		"stage without effects":      with(stage, func(in *StageInput) { in.Effects = nil }),
		"claim without worker":       with(claim, func(in *ClaimInput) { in.WorkerID = "" }),
		"claim without lease":        with(claim, func(in *ClaimInput) { in.Lease = 0 }),
		"claim without limit":        with(claim, func(in *ClaimInput) { in.Limit = 0 }),
		"claim of too many":          with(claim, func(in *ClaimInput) { in.Limit = MaxBatch + 1 }),
		"claim without time":         with(claim, func(in *ClaimInput) { in.Now = time.Time{} }),
		"claim one without worker":   with(claimOne, func(in *ClaimIntentInput) { in.WorkerID = "" }),
		"claim one without lease":    with(claimOne, func(in *ClaimIntentInput) { in.Lease = 0 }),
		"claim one without action":   with(claimOne, func(in *ClaimIntentInput) { in.ActionID = "" }),
		"claim one without effects":  with(claimOne, func(in *ClaimIntentInput) { in.Effects = nil }),
		"reapprove without routes":   with(reapprove, func(in *FinishRecheckInput) { in.RequiredRoutes = nil }),
		"reapprove without rules":    with(reapprove, func(in *FinishRecheckInput) { in.ApprovalRules = nil }),
		"reapprove already over":     with(reapprove, func(in *FinishRecheckInput) { in.ExpiresAt = now }),
		"recheck back to APPROVED":   with(refuse, func(in *FinishRecheckInput) { in.To = staging.Approved }),
		"recheck to EXECUTING":       with(refuse, func(in *FinishRecheckInput) { in.To = staging.Executing }),
		"refusal without reason":     with(refuse, func(in *FinishRecheckInput) { in.FailureReason = "" }),
		"refusal with a sent class":  with(refuse, func(in *FinishRecheckInput) { in.FailureClass = staging.FailureDownstreamRejected }),
		"refusal with routes":        with(refuse, func(in *FinishRecheckInput) { in.RequiredRoutes = []string{"ops"} }),
		"begin without attempt":      with(begin, func(in *BeginInput) { in.AttemptID = "" }),
		"begin without lease":        with(begin, func(in *BeginInput) { in.Lease = 0 }),
		"begin without hash":         with(begin, func(in *BeginInput) { in.ActionHash = "" }),
		"settle to a non-result":     with(settle, func(in *SettleInput) { in.To = staging.Approved }),
		"settle as not applied":      with(unknown, func(in *SettleInput) { in.To, in.FailureClass = staging.Failed, staging.FailureNotApplied }),
		"settle without reason":      with(unknown, func(in *SettleInput) { in.FailureReason = "" }),
		"success with a next run":    with(settle, func(in *SettleInput) { in.NextRunAt = later }),
		"settle without attempt":     with(settle, func(in *SettleInput) { in.AttemptID = "" }),
		"reconcile without evidence": with(reconcile, func(in *ReconcileInput) { in.EvidenceRef = " " }),
		"reconcile as manual": with(reconcile, func(in *ReconcileInput) {
			in.To, in.FailureClass, in.FailureReason = staging.Failed, staging.FailureManualReconciled, "X"
		}),
		"reconcile without reason":      with(reconcile, func(in *ReconcileInput) { in.To, in.FailureClass = staging.Failed, staging.FailureNotApplied }),
		"defer into the past":           with(deferral, func(in *DeferInput) { in.NextRunAt = now }),
		"grant without approver":        with(grant, func(in *GrantInput) { in.ApprovedBy = " " }),
		"grant without token":           with(grant, func(in *GrantInput) { in.TokenID = "" }),
		"grant without window":          with(grant, func(in *GrantInput) { in.PermitUntil = now }),
		"deny without person":           with(deny, func(in *DenyInput) { in.DeniedBy = "" }),
		"cancel without tenant":         with(cancel, func(in *CancelInput) { in.TenantID = "" }),
		"review without reason":         with(review, func(in *QuarantineInput) { in.Reason = " " }),
		"resolve without evidence":      with(resolve, func(in *ResolveInput) { in.EvidenceRef = "" }),
		"resolve without person":        with(resolve, func(in *ResolveInput) { in.ResolvedBy = "" }),
		"resolve to something else":     with(resolve, func(in *ResolveInput) { in.Outcome = "MAYBE" }),
		"sweep without limit":           with(sweep, func(in *SweepInput) { in.Limit = 0 }),
		"leases without legacy default": with(leases, func(in *LeaseSweepInput) { in.LegacyExecutionLease = 0 }),
		"leases without time":           with(leases, func(in *LeaseSweepInput) { in.Now = time.Time{} }),
		"reconcile claim without lease": ReconcileClaim{Limit: 1, Now: now},
		"replay without actor":          ReplayQuery{TenantID: "t", IdempotencyKey: "k", ActionHash: "h", Now: now},
	}
	for name, in := range invalid {
		if err := in.Validate(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: got %v, want ErrInvalidInput", name, err)
		}
	}

	if err := review.ValidateRelease(); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("a release without an execution window: got %v, want ErrInvalidInput", err)
	}
	release := with(review, func(in *QuarantineInput) { in.PermitUntil = later })
	if err := release.ValidateRelease(); err != nil {
		t.Errorf("release: %v", err)
	}
	expired := with(grant, func(in *GrantInput) { in.TokenExpires = now })
	if err := expired.Validate(); !errors.Is(err, staging.ErrInvalidToken) {
		t.Errorf("an expired token: got %v, want ErrInvalidToken", err)
	}
	noEvidence := with(reconcile, func(in *ReconcileInput) { in.EvidenceRef = "" })
	if err := noEvidence.Validate(); !errors.Is(err, staging.ErrMissingEvidence) {
		t.Errorf("missing evidence: got %v, want ErrMissingEvidence", err)
	}
}

func with[T any](in T, change func(*T)) T {
	change(&in)
	return in
}

func TestCheckDecision(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	later := now.Add(time.Minute)
	rules := &staging.ApprovalRules{}
	approved := staging.InitialDecision{State: staging.Approved, ClaimSlot: true, PermitUntil: later, ApprovalRules: rules}
	pending := staging.InitialDecision{State: staging.PendingApproval, RequiredRoutes: []string{"ops"}, ClaimSlot: true, ApprovalRules: rules}
	quarantined := staging.InitialDecision{State: staging.Quarantined, FailureReason: "RISKY", ClaimSlot: true, ApprovalRules: rules}
	rejected := staging.InitialDecision{State: staging.Rejected, FailureReason: "DENIED"}

	for name, tc := range map[string]struct {
		d         staging.InitialDecision
		held      bool
		expiresAt time.Time
		ok        bool
	}{
		"approved":                   {approved, false, later, true},
		"pending":                    {pending, false, later, true},
		"quarantined":                {quarantined, false, now, true},
		"rejected":                   {rejected, false, now, true},
		"rejected while held":        {rejected, true, now, true},
		"approved while held":        {approved, true, later, false},
		"quarantined while held":     {quarantined, true, later, false},
		"approved without slot":      {with(approved, func(d *staging.InitialDecision) { d.ClaimSlot = false }), false, later, false},
		"approved without window":    {with(approved, func(d *staging.InitialDecision) { d.PermitUntil = now }), false, later, false},
		"approved without rules":     {with(approved, func(d *staging.InitialDecision) { d.ApprovalRules = nil }), false, later, false},
		"pending without routes":     {with(pending, func(d *staging.InitialDecision) { d.RequiredRoutes = nil }), false, later, false},
		"pending already over":       {pending, false, now, false},
		"rejected takes the slot":    {with(rejected, func(d *staging.InitialDecision) { d.ClaimSlot = true }), false, later, false},
		"rejected without reason":    {with(rejected, func(d *staging.InitialDecision) { d.FailureReason = "" }), false, later, false},
		"executing":                  {with(approved, func(d *staging.InitialDecision) { d.State = staging.Executing }), false, later, false},
		"undecided":                  {staging.InitialDecision{}, false, later, false},
		"failed":                     {with(rejected, func(d *staging.InitialDecision) { d.State = staging.Failed }), false, later, false},
		"pending without rules":      {with(pending, func(d *staging.InitialDecision) { d.ApprovalRules = nil }), false, later, false},
		"quarantined without a rule": {with(quarantined, func(d *staging.InitialDecision) { d.ApprovalRules = nil }), false, later, false},
	} {
		// A wrong decision is a bug of the engine. As ErrInvalidInput it would be
		// blamed on the caller.
		err := CheckDecision(tc.d, tc.held, tc.expiresAt, now)
		if tc.ok && err != nil || !tc.ok && (!errors.Is(err, ErrInvalidDecision) || errors.Is(err, ErrInvalidInput)) {
			t.Errorf("%s: got %v, valid: %v", name, err, tc.ok)
		}
	}
}

func TestReconcileDelay(t *testing.T) {
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute,
		10 * time.Minute, 10 * time.Minute, 10 * time.Minute, 10 * time.Minute, 10 * time.Minute}
	for i, d := range want {
		if got, ok := ReconcileDelay(uint32(i)); !ok || got != d {
			t.Errorf("ReconcileDelay(%d) = %s, %v, want %s", i, got, ok, d)
		}
	}
	for _, n := range []uint32{10, 11, 1 << 31} {
		if _, ok := ReconcileDelay(n); ok {
			t.Errorf("ReconcileDelay(%d) must end the queries", n)
		}
	}
}
