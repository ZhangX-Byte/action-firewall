package ports

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// The checks every store runs before it opens a transaction. They cover what the
// core can get wrong; the format of ids and hashes is up to the store.

// problem is empty when everything is fine.
type problem string

func check(ok bool, otherwise string) problem {
	if ok {
		return ""
	}
	return problem(otherwise)
}

func firstOf(problems ...problem) error { return firstAs(ErrInvalidInput, problems...) }

func firstAs(kind error, problems ...problem) error {
	for _, p := range problems {
		if p != "" {
			return fmt.Errorf("%w: %s", kind, p)
		}
	}
	return nil
}

func given(name, value string) problem {
	return check(strings.TrimSpace(value) != "", name+" is required")
}

func after(name string, t, now time.Time) problem {
	return check(t.After(now), name+" must be in the future")
}

func timed(now time.Time) problem { return check(!now.IsZero(), "Now is required") }

func change(now time.Time, fx EffectsFunc) problem {
	if p := timed(now); p != "" {
		return p
	}
	return check(fx != nil, "Effects are required")
}

func batch(limit int) problem {
	return check(limit > 0 && limit <= MaxBatch, fmt.Sprintf("Limit must be between 1 and %d", MaxBatch))
}

func lease(d time.Duration) problem { return check(d > 0, "a lease is required") }

func (r Ref) check() problem {
	return check(r.TenantID != "" && r.ActionID != "" && r.ActionHash != "" && r.PolicyVersion != "",
		"Ref needs a tenant, an action, an action hash and a policy version")
}

func (in ReplayQuery) Validate() error {
	return firstOf(timed(in.Now), given("TenantID", in.TenantID), given("IdempotencyKey", in.IdempotencyKey),
		given("ActionHash", in.ActionHash), given("ActorID", in.ActorID),
		check(in.PreviousKey != in.IdempotencyKey, "both secrets give the same key"))
}

func (in StageInput) Validate() error {
	return firstOf(change(in.Now, in.Effects), check(in.Decide != nil, "Decide is required"), in.checkLimits(),
		check(in.KeyID == "" || validKeyID(in.KeyID), "malformed KeyID"), in.checkPrevious())
}

func validKeyID(id string) bool { return id != "" && asciiUpTo(id, 32) }

func (in StageInput) checkPrevious() problem {
	if in.Previous == (SlotKey{}) {
		return ""
	}
	return checkSlots([]SlotKey{{Key: in.Intent.IdempotencyKey, KeyID: in.KeyID}, in.Previous})
}

// checkSlots checks the keys of a process with two secrets.
func checkSlots(slots []SlotKey) problem {
	for _, s := range slots {
		if s.Key == "" || !validKeyID(s.KeyID) {
			return "two secrets need two keys and their ids"
		}
	}
	return check(len(slots) == 2 && slots[0].Key != slots[1].Key && slots[0].KeyID != slots[1].KeyID, "two different keys are required")
}

// CheckDecision checks what the Decide callback of StageIntent returned. held
// says whether another action holds the slot, expiresAt is Intent.ExpiresAt.
func CheckDecision(d staging.InitialDecision, held bool, expiresAt, now time.Time) error {
	if d.State == staging.Rejected {
		return firstAs(ErrInvalidDecision, check(!d.ClaimSlot, "a rejected action must not claim the slot"),
			given("FailureReason", d.FailureReason))
	}
	var specific problem
	switch d.State {
	case staging.Approved:
		specific = after("PermitUntil", d.PermitUntil, now)
	case staging.PendingApproval:
		specific = check(len(d.RequiredRoutes) > 0 && expiresAt.After(now), "routes and a deadline in the future are required")
	case staging.Quarantined:
		specific = given("FailureReason", d.FailureReason)
	default:
		specific = problem("an action cannot start as " + string(d.State))
	}
	return firstAs(ErrInvalidDecision, specific, check(!held, "the idempotency slot is held"),
		check(d.ClaimSlot, "the action must claim its slot"), check(d.ApprovalRules != nil, "ApprovalRules are required"))
}

func (in ClaimInput) Validate() error {
	return firstOf(change(in.Now, in.Effects), given("WorkerID", in.WorkerID), lease(in.Lease), batch(in.Limit))
}

func (in ClaimIntentInput) Validate() error {
	return firstOf(in.Ref.check(), change(in.Now, in.Effects), given("WorkerID", in.WorkerID), lease(in.Lease))
}

func (in FinishRecheckInput) Validate() error {
	if err := firstOf(in.Ref.check(), change(in.Now, in.Effects), in.Ref.checkNew(in.NewVersion)); err != nil {
		return err
	}
	switch in.To {
	case staging.PendingApproval:
		return firstOf(check(len(in.RequiredRoutes) > 0, "RequiredRoutes are required"),
			check(in.ApprovalRules != nil, "ApprovalRules are required"), after("ExpiresAt", in.ExpiresAt, in.Now),
			check(in.FailureClass == "" && in.FailureReason == "", "a pending action has not failed"))
	case staging.Quarantined, staging.Rejected:
		return firstOf(given("FailureReason", in.FailureReason),
			check(in.FailureClass == "" || in.FailureClass == staging.FailurePreExecution, "nothing was sent"),
			check(in.RequiredRoutes == nil && in.ExpiresAt.IsZero(), "routes and deadline belong to PENDING_APPROVAL"))
	}
	return firstOf(problem("a recheck cannot end in " + string(in.To)))
}

func (in BeginInput) Validate() error {
	return firstOf(in.Ref.check(), change(in.Now, in.Effects), given("WorkerID", in.WorkerID),
		given("ExecutorID", in.ExecutorID), given("AttemptID", in.AttemptID), lease(in.Lease), in.Ref.checkNew(in.NewVersion),
		in.checkSlots())
}

func (in BeginInput) checkSlots() problem {
	if len(in.Slots) == 0 {
		return ""
	}
	return checkSlots(in.Slots)
}

func (r Ref) checkNew(version string) problem {
	return check(version != r.PolicyVersion, "NewVersion is only for another version than that of Ref")
}

func (in SettleInput) Validate() error {
	_, ok := OutcomeOf(in.To, in.FailureClass)
	return firstOf(in.Ref.check(), change(in.Now, in.Effects), given("AttemptID", in.AttemptID),
		check(ok, fmt.Sprintf("an execution cannot end in %s %s", in.To, in.FailureClass)),
		check(in.To == staging.Succeeded || strings.TrimSpace(in.FailureReason) != "", "FailureReason is required"),
		check(in.NextRunAt.IsZero() || in.To == staging.Unknown, "NextRunAt belongs to UNKNOWN"))
}

func (in ReconcileClaim) Validate() error {
	return firstOf(timed(in.Now), lease(in.Lease), batch(in.Limit))
}

func (in ReconcileInput) Validate() error {
	if err := firstOf(in.Ref.check(), change(in.Now, in.Effects)); err != nil {
		return err
	}
	if err := staging.ValidateReconciliation(staging.Unknown, in.To, in.FailureClass, in.EvidenceRef); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	return firstOf(check(in.To == staging.Succeeded || strings.TrimSpace(in.FailureReason) != "", "FailureReason is required"))
}

func (in DeferInput) Validate() error {
	return firstOf(in.Ref.check(), change(in.Now, in.Effects),
		check(in.NextRunAt.IsZero() || in.NextRunAt.After(in.Now), "NextRunAt must be in the future"))
}

func (in GrantInput) Validate() error {
	if err := firstOf(in.Ref.check(), change(in.Now, in.Effects), given("RouteID", in.RouteID), given("ApprovedBy", in.ApprovedBy), in.For.check(in.ApprovedBy),
		check(in.TokenID != "" || in.TokenHash != "", "a token id or hash is required"), after("PermitUntil", in.PermitUntil, in.Now)); err != nil {
		return err
	}
	if !in.TokenExpires.After(in.Now) {
		return staging.ErrInvalidToken
	}
	return nil
}

func (in DenyInput) Validate() error {
	return firstOf(in.Ref.check(), change(in.Now, in.Effects), given("DeniedBy", in.DeniedBy), in.For.check(in.DeniedBy))
}

func (in CancelInput) Validate() error { return firstOf(in.Ref.check(), change(in.Now, in.Effects)) }

// Validate leaves PermitUntil to ReleaseQuarantine, see ValidateRelease.
func (in QuarantineInput) Validate() error {
	return firstOf(in.Ref.check(), change(in.Now, in.Effects), given("ReviewedBy", in.ReviewedBy), given("Reason", in.Reason))
}

func (in QuarantineInput) ValidateRelease() error {
	if err := in.Validate(); err != nil {
		return err
	}
	return firstOf(after("PermitUntil", in.PermitUntil, in.Now))
}

func (in ResolveInput) Validate() error {
	return firstOf(in.Ref.check(), change(in.Now, in.Effects), given("ResolvedBy", in.ResolvedBy), given("EvidenceRef", in.EvidenceRef),
		check(in.Outcome == ResolvedSucceeded || in.Outcome == ResolvedFailed || in.Outcome == ResolvedNotApplied,
			fmt.Sprintf("unknown outcome %q", in.Outcome)))
}

func (in SweepInput) Validate() error { return firstOf(change(in.Now, in.Effects), batch(in.Limit)) }

func (in OutdatedInput) Validate() error {
	return firstOf(timed(in.Now), given("ToolName", in.ToolName), batch(in.Limit), after("RetryAt", in.RetryAt, in.Now),
		check(len(in.Accepted) > 0 && !slices.Contains(in.Accepted, ""), "Accepted versions are required"))
}

func (in ReevaluateInput) Validate() error {
	if err := firstOf(in.Ref.check(), change(in.Now, in.Effects), given("NewVersion", in.NewVersion), in.Ref.checkNew(in.NewVersion),
		check(in.To == staging.PendingApproval || in.RequiredRoutes == nil, "routes belong to PENDING_APPROVAL"),
		check(in.To == staging.Approved || in.PermitUntil.IsZero(), "PermitUntil belongs to APPROVED"),
		check(in.To == staging.Rejected || in.ApprovalRules != nil, "ApprovalRules are required")); err != nil {
		return err
	}
	switch in.To {
	case staging.PendingApproval:
		return firstOf(check(len(in.RequiredRoutes) > 0, "RequiredRoutes are required"), check(in.FailureReason == "", "a pending action has not failed"))
	case staging.Approved:
		return firstOf(after("PermitUntil", in.PermitUntil, in.Now), check(in.FailureReason == "", "a permitted action has not failed"))
	case staging.Quarantined, staging.Rejected:
		return firstOf(given("FailureReason", in.FailureReason))
	}
	return firstOf(problem("a new evaluation cannot end in " + string(in.To)))
}

func (in ReturnClaimInput) Validate() error {
	return firstOf(in.Ref.check(), change(in.Now, in.Effects), after("NextRunAt", in.NextRunAt, in.Now))
}

func (in CurrentVersionInput) Validate() error {
	return firstOf(timed(in.Now), given("ToolName", in.ToolName), given("Version", in.Version),
		check(in.Stale == nil || in.Stale.Version != "" && in.Stale.Version != in.Version, "Stale must be another version"))
}

func policyChange(tool string, now time.Time, fn PolicyAuditFunc) problem {
	if p := timed(now); p != "" {
		return p
	}
	if p := given("ToolName", tool); p != "" {
		return p
	}
	return check(fn != nil, "Audit is required")
}

func (in CreateReleaseInput) Validate() error {
	return firstOf(policyChange(in.ToolName, in.Now, in.Audit), given("ReleaseID", in.ReleaseID), given("Policy", in.Policy), given("Author", in.Author))
}

func (in ChangeReleaseInput) Validate() error {
	return firstOf(policyChange(in.ToolName, in.Now, in.Audit), given("ReleaseID", in.ReleaseID), given("By", in.Change.By),
		check(in.Change.Do != release.Activate && in.Change.Do != release.Retire, "ActivateRelease activates and retires"))
}

func (in ActivateInput) Validate() error {
	return firstOf(policyChange(in.ToolName, in.Now, in.Audit), given("By", in.By))
}

func (f RecentFilter) Validate() error {
	return firstOf(given("ToolName", f.ToolName), check(f.Limit > 0 && f.Limit <= MaxRecent, "Limit is out of range"))
}

func (c ShadowCount) Validate() error {
	return firstOf(given("ToolName", c.ToolName), given("ReleaseID", c.ReleaseID),
		check(!c.Hour.IsZero() && c.Hour.Equal(c.Hour.UTC().Truncate(time.Hour)), "a full hour is required"),
		check(decision(c.Active) && decision(c.Shadow), "unknown decision"), check(c.Evaluations > 0, "nothing was counted"))
}

func decision(d string) bool {
	return slices.Contains([]string{"allow", "approve", "quarantine", "deny"}, d)
}

func (f SlotFilter) Validate() error {
	return firstOf(batch(f.Limit), check(!f.Newest || f.After == nil, "After is only for the oldest first"))
}

func (in RekeyInput) Validate() error {
	for _, s := range in.Slots {
		if s.TenantID == "" || s.From == "" || s.ActionID == "" {
			return firstOf("a slot needs a tenant, a key and an action")
		}
		if s.Via != "" && (s.To == "" || s.Via == s.From || s.Via == s.To) {
			return firstOf("Via needs To and must be a third key")
		}
	}
	return firstOf(timed(in.Now), batch(len(in.Slots)), check(validKeyID(in.KeyID), "KeyID is required"))
}

func (in LeaseSweepInput) Validate() error {
	if err := in.SweepInput.Validate(); err != nil {
		return err
	}
	return firstOf(lease(in.LegacyExecutionLease))
}
