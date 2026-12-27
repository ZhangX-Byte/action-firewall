package ports

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

var (
	// ErrSelfApproval means that the requester of an action would take part in its approval.
	ErrSelfApproval   = errors.New("a requester cannot take part in the approval of the own action")
	ErrMemberApproval = errors.New("not an eligible member for the current approval step")
	// ErrReassigned means that somebody else decides this route in this round.
	ErrReassigned = errors.New("the route is assigned to another person")
	// ErrDelegationInvalid means that a delegation does not exist, or not for this
	// route and these people.
	ErrDelegationInvalid = errors.New("no such delegation for this route and person")
	// ErrDelegationEnded means that a delegation was ended or its time is over.
	ErrDelegationEnded = errors.New("the delegation has ended")
)

// ActingFor names the person whose right somebody uses. The zero value is the own right.
type ActingFor struct {
	DelegationID string
	Person       string
}

func (a ActingFor) check(by string) problem {
	if a == (ActingFor{}) {
		return ""
	}
	return firstProblem(check(a.DelegationID != "" && a.Person != "", "acting for somebody needs a delegation and a person"),
		check(!staging.SamePrincipal(a.Person, by), "nobody acts for themselves"))
}

func firstProblem(all ...problem) problem {
	for _, p := range all {
		if p != "" {
			return p
		}
	}
	return ""
}

// ApprovalOperations keep approvals going while people are away (ADR 0001 section 11).
//
// A store does not know who may approve a route or who is a policy admin. The caller has to
// check that before each call, a delegation being no such right: a delegate cannot lend or
// reassign what was only lent. Whatever depends on stored rows is checked by the store,
// under the lock of the action. Rights compare ids by bytes, refusals with
// staging.SamePrincipal.
type ApprovalOperations interface {
	// ReassignRoute makes To the only one who can approve a route of a PENDING_APPROVAL
	// action in its current round. It adds 1 to the version and keeps next_run_at, the
	// deadline and the round. A new round, and so also a new policy version, starts
	// without it. Nothing removes it otherwise.
	//
	// Checked after Ref, in this order: RouteID is required (ErrInvalidRoute), To and By
	// are not the requester (ErrSelfApproval), the rules are readable, the route has no
	// grant in this round (ErrConflict), with distinct approvers To has not granted
	// another route (ErrSameApprover), and the route is not assigned yet unless ByAdmin
	// (ErrReassigned). So after the first time only a policy admin can name somebody else.
	ReassignRoute(context.Context, ReassignInput) (staging.Intent, error)
	// ListReassignments returns those of every round, by route and round. Only those that
	// Intent.AssigneeOf selects count.
	ListReassignments(ctx context.Context, tenantID, actionID string) ([]staging.Reassignment, error)

	// CreateDelegation lets Delegate decide a route in the place of Delegator, from Now
	// until EndsAt, at most staging.MaxDelegation. A used id is ErrConflict.
	CreateDelegation(context.Context, CreateDelegationInput) (staging.Delegation, error)
	// EndDelegation ends it at once. Only one of its two people can do that, unless
	// ByAdmin; for others it is ErrDelegationInvalid like one that does not exist. If it
	// is over already it is returned next to ErrDelegationEnded. An approval that has
	// used it before counts.
	EndDelegation(context.Context, EndDelegationInput) (staging.Delegation, error)
	// ListDelegations returns the newest first. It takes no locks.
	ListDelegations(context.Context, DelegationFilter) ([]staging.Delegation, error)

	// EscalateWaiting finds PENDING_APPROVAL actions of a tool inside their deadline
	// whose round began at WaitingSince or before and was not escalated yet, the oldest
	// first, and commits escalated_at = Now with the effects. That is the claim: locked
	// rows are skipped, so each round gets the effects of exactly one call, or of none if
	// its transaction fails, and then it is still due. Only the messages in the effects
	// tell anybody. It changes neither the version nor updated_at, so it is in nobody's
	// way. A row without RoundStartedAt counts from its creation.
	EscalateWaiting(context.Context, EscalateInput) ([]staging.Intent, error)
}

type ReassignInput struct {
	Ref
	RouteID string
	To      string
	By      string
	// ByAdmin says that By is a policy admin.
	ByAdmin bool
	Reason  string // optional, redacted, at most 512 characters
	// DistinctApprovers is the one of GrantInput.
	DistinctApprovers bool
	Now               time.Time
	Effects           EffectsFunc
}

func (in ReassignInput) Validate() error {
	return firstOf(in.Ref.check(), change(in.Now, in.Effects), given("RouteID", in.RouteID), given("To", in.To), given("By", in.By),
		check(in.ByAdmin || !staging.SamePrincipal(in.To, in.By), "a route is assigned to another person"))
}

// DelegationAudit is the action id of the audit chain of a delegation, in its tenant.
func DelegationAudit(id string) string { return "delegation:" + id }

// DelegationAuditFunc returns the events of a change of a delegation. The rules of
// PolicyAuditFunc hold.
type DelegationAuditFunc func(staging.Delegation) ([]audit.Event, error)

// BuildDelegationAudit calls fn and checks the answer: at least one event, and all of
// them in the chain of the delegation.
func BuildDelegationAudit(fn DelegationAuditFunc, d staging.Delegation) ([]audit.Event, error) {
	events, err := fn(d)
	if err != nil {
		return nil, fmt.Errorf("build the audit events of a delegation: %w", err)
	}
	if len(events) == 0 || slices.ContainsFunc(events, func(ev audit.Event) bool { return ev.TenantID != d.TenantID || ev.ActionID != DelegationAudit(d.ID) }) {
		return nil, fmt.Errorf("%w: a delegation needs events in its own chain", ErrInvalidEffects)
	}
	return events, nil
}

type CreateDelegationInput struct {
	TenantID     string
	DelegationID string // at most 100 characters
	RouteID      string
	Delegator    string
	Delegate     string
	Reason       string // optional, redacted, at most 512 characters
	EndsAt       time.Time
	Now          time.Time
	Audit        DelegationAuditFunc
}

func (in CreateDelegationInput) Validate() error {
	return firstOf(timed(in.Now), check(in.Audit != nil, "Audit is required"), given("TenantID", in.TenantID), given("DelegationID", in.DelegationID),
		check(len(in.DelegationID) <= 100, "DelegationID is too long"), given("RouteID", in.RouteID), given("Delegator", in.Delegator), given("Delegate", in.Delegate),
		check(!staging.SamePrincipal(in.Delegator, in.Delegate), "a delegation needs two people"), after("EndsAt", in.EndsAt, in.Now),
		check(!in.EndsAt.After(in.Now.Add(staging.MaxDelegation)), fmt.Sprintf("a delegation ends after %s at the latest", staging.MaxDelegation)))
}

type EndDelegationInput struct {
	TenantID     string
	DelegationID string
	By           string
	ByAdmin      bool // By is a policy admin
	Now          time.Time
	Audit        DelegationAuditFunc
}

func (in EndDelegationInput) Validate() error {
	return firstOf(timed(in.Now), check(in.Audit != nil, "Audit is required"), given("TenantID", in.TenantID),
		given("DelegationID", in.DelegationID), given("By", in.By))
}

// DelegationFilter selects delegations by equality; empty fields match everything. Ids of
// people compare by bytes.
type DelegationFilter struct {
	TenantID     string // required
	DelegationID string
	RouteID      string
	Delegator    string
	Delegate     string
	ActiveAt     time.Time // zero: also those that are over
	Limit        int       // required and at most MaxBatch
}

func (f DelegationFilter) Validate() error {
	return firstOf(given("TenantID", f.TenantID), batch(f.Limit))
}

type EscalateInput struct {
	ToolName     string
	WaitingSince time.Time // Now - escalate_after
	Limit        int
	Now          time.Time
	Effects      EffectsFunc
}

func (in EscalateInput) Validate() error {
	return firstOf(change(in.Now, in.Effects), given("ToolName", in.ToolName), batch(in.Limit),
		check(!in.WaitingSince.IsZero() && in.WaitingSince.Before(in.Now), "WaitingSince must be in the past"))
}

// ---------------------------------------------------------------------------
// Retention

// Retention removes what nobody needs any more. Actions, slots, attempts, grants and audit
// events are never removed. Both methods work in one transaction, skip locked rows and
// return how many rows are gone; Limit means that there may be more.
type Retention interface {
	// PurgeOutbox removes messages that were delivered before DeliveredBefore. Those that
	// are open or dead stay. MarkDelivered does not know a removed message.
	PurgeOutbox(context.Context, PurgeOutboxInput) (int, error)
	// PurgeUsage removes rows whose window ended more than UsageRetention before Now and
	// that nothing is reserved in. An amount stays reserved as long as its action waits,
	// runs or is UNKNOWN, so no row is removed that such an action would still change.
	// Rows of SubmissionsLimit stay.
	PurgeUsage(context.Context, PurgeUsageInput) (int, error)
}

const (
	// UsageRetention is how long the ledger keeps a window after its end.
	UsageRetention = 40 * 24 * time.Hour
	// LongestWindow is more than any window lasts: a day with a change of the clock, or of
	// the side of the date line.
	LongestWindow = 72 * time.Hour
)

type PurgeOutboxInput struct {
	DeliveredBefore time.Time
	Limit           int
}

func (in PurgeOutboxInput) Validate() error {
	return firstOf(check(!in.DeliveredBefore.IsZero(), "DeliveredBefore is required"), batch(in.Limit))
}

type PurgeUsageInput struct {
	Now   time.Time
	Limit int
}

func (in PurgeUsageInput) Validate() error { return firstOf(timed(in.Now), batch(in.Limit)) }
