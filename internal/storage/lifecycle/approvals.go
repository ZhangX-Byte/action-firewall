package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

// people checks name, value pairs that go to columns with the name of a person.
func people(pairs ...string) error {
	for i := 0; i < len(pairs); i += 2 {
		if !columns.ValidPerson(pairs[i+1]) {
			return invalid("%s must be UTF-8 without control characters and at most 128 characters long", pairs[i])
		}
	}
	return nil
}

// checkFor checks the form of ports.ActingFor.
func checkFor(f ports.ActingFor) error {
	if f == (ports.ActingFor{}) {
		return nil
	}
	if !columns.ValidASCIIID(f.DelegationID) {
		return invalid("malformed delegation id")
	}
	return people("Person", f.Person)
}

// startRound makes the row ask people from now on.
func startRound(it *staging.Intent, now time.Time) { it.RoundStartedAt, it.EscalatedAt = &now, nil }

// checkDelegation decides whether by may use the right of somebody else for a route of
// the action. Without a route any required one will do. It holds a lock that lets the
// delegation end only after this transaction.
func checkDelegation(ctx context.Context, s step, by string, f ports.ActingFor, route string) error {
	if f == (ports.ActingFor{}) {
		return nil
	}
	d, err := s.tx.Delegation(ctx, s.before.TenantID, f.DelegationID, ShareLock)
	switch {
	case err != nil:
		return err
	case staging.MemberRoute(d.RouteID), d.Delegator != f.Person || d.Delegate != by || !slices.Contains(s.before.RequiredRoutes, d.RouteID) || route != "" && route != d.RouteID:
		return ports.ErrDelegationInvalid
	case !d.ActiveAt(s.now):
		return ports.ErrDelegationEnded
	case s.before.Involves(d.Delegator) || s.before.Involves(d.Delegate):
		return ports.ErrSelfApproval
	}
	return nil
}

// rulesOf returns the rules of a row, which may have none.
func rulesOf(it staging.Intent) (staging.ApprovalRules, error) {
	if len(it.ApprovalRules) == 0 {
		return staging.ApprovalRules{}, nil
	}
	return staging.ParseApprovalRules(it.ApprovalRules)
}

func (a Actions) ReassignRoute(ctx context.Context, in ports.ReassignInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	if err := people("To", in.To, "By", in.By); err != nil {
		return staging.Intent{}, err
	}
	if staging.MemberRoute(in.RouteID) {
		return staging.Intent{}, ports.ErrMemberApproval
	}
	if !columns.ValidASCII(in.RouteID, 64) {
		return staging.Intent{}, invalid("malformed route id")
	}
	return a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.PendingApproval}, now: in.Now, expires: true, holds: true, fx: effects{fn: in.Effects},
		apply: func(s step) (staging.Intent, error) {
			it := s.before
			if !slices.Contains(it.RequiredRoutes, in.RouteID) {
				return it, ports.ErrInvalidRoute
			}
			if it.Involves(in.To) || it.Involves(in.By) {
				return it, ports.ErrSelfApproval
			}
			rules, err := rulesOf(it)
			if err != nil {
				return it, err
			}
			assigned, err := s.tx.Reassignments(ctx, it.TenantID, it.ActionID)
			if err != nil {
				return it, err
			}
			grants, err := s.tx.Grants(ctx, it.TenantID, it.ActionID)
			if err != nil {
				return it, err
			}
			for _, g := range it.CurrentGrants(grants) {
				if g.RouteID == in.RouteID {
					return it, ports.ErrConflict
				}
				if (in.DistinctApprovers || rules.DistinctApprovers) && g.Involves(in.To) {
					return it, ports.ErrSameApprover
				}
			}
			if it.AssigneeOf(in.RouteID, assigned) != "" && !in.ByAdmin {
				return it, ports.ErrReassigned
			}
			if err := s.tx.PutReassignment(ctx, staging.Reassignment{TenantID: it.TenantID, ActionID: it.ActionID, Round: max(it.ApprovalRound, 1), RouteID: in.RouteID,
				AssignedTo: in.To, AssignedBy: in.By, Reason: columns.Reason(in.Reason), AssignedAt: s.now}); err != nil {
				return it, err
			}
			after := next(it, staging.PendingApproval, "", "", s.now)
			after.NextRunAt = it.NextRunAt
			return after, nil
		}})
}

func (a Actions) CreateDelegation(ctx context.Context, in ports.CreateDelegationInput) (staging.Delegation, error) {
	if err := in.Validate(); err != nil {
		return staging.Delegation{}, err
	}
	if err := people("Delegator", in.Delegator, "Delegate", in.Delegate); err != nil {
		return staging.Delegation{}, err
	}
	if !columns.ValidUTF8ID(in.TenantID) || !columns.ValidASCIIID(ports.DelegationAudit(in.DelegationID)) || staging.MemberRoute(in.RouteID) || !columns.ValidASCII(in.RouteID, 64) {
		return staging.Delegation{}, invalid("malformed tenant, delegation id or route id")
	}
	d := staging.Delegation{TenantID: in.TenantID, ID: in.DelegationID, RouteID: in.RouteID, Delegator: in.Delegator, Delegate: in.Delegate,
		Reason: columns.Reason(in.Reason), CreatedAt: utc(in.Now), EndsAt: utc(in.EndsAt)}
	if !d.EndsAt.After(d.CreatedAt) {
		return staging.Delegation{}, invalid("EndsAt must be in the future")
	}
	if err := a.DB.InTx(ctx, func(tx Tx) error {
		if err := tx.InsertDelegation(ctx, d); err != nil {
			return err
		}
		return delegationEvents(ctx, tx, in.Audit, d)
	}); err != nil {
		return staging.Delegation{}, err
	}
	return d, nil
}

// delegationEvents needs the lock on the delegation, which protects its chain.
func delegationEvents(ctx context.Context, tx Tx, describe ports.DelegationAuditFunc, d staging.Delegation) error {
	events, err := ports.BuildDelegationAudit(describe, d)
	if err != nil {
		return err
	}
	return logEvents(ctx, tx, events)
}

// logEvents appends events that a callback has built.
func logEvents(ctx context.Context, tx Tx, events []audit.Event) error {
	for _, ev := range events {
		if err := checkEvent(ev); err != nil {
			return fmt.Errorf("%w: %w", ports.ErrInvalidEffects, err)
		}
	}
	return takenEffect(appendEvents(ctx, tx, events))
}

func (a Actions) EndDelegation(ctx context.Context, in ports.EndDelegationInput) (staging.Delegation, error) {
	if err := in.Validate(); err != nil {
		return staging.Delegation{}, err
	}
	if err := people("By", in.By); err != nil {
		return staging.Delegation{}, err
	}
	var d staging.Delegation
	err := a.DB.InTx(ctx, func(tx Tx) (err error) {
		if d, err = tx.Delegation(ctx, in.TenantID, in.DelegationID, WriteLock); err != nil {
			return err
		}
		if !in.ByAdmin && in.By != d.Delegator && in.By != d.Delegate {
			return ports.ErrDelegationInvalid
		}
		now := utc(in.Now)
		if !d.ActiveAt(now) {
			return ports.ErrDelegationEnded
		}
		d.EndedAt, d.EndedBy = &now, in.By
		if err := tx.EndDelegation(ctx, d); err != nil {
			return err
		}
		return delegationEvents(ctx, tx, in.Audit, d)
	})
	if err != nil && !errors.Is(err, ports.ErrDelegationEnded) {
		return staging.Delegation{}, err
	}
	return d, err
}

func (a Actions) EscalateWaiting(ctx context.Context, in ports.EscalateInput) ([]staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	if err := checkTool(in.ToolName); err != nil {
		return nil, err
	}
	now := utc(in.Now)
	return a.each(ctx, Due{Kind: Escalatable, Now: now, ToolName: in.ToolName, WaitingSince: utc(in.WaitingSince)}, in.Limit, func(tx Tx, it staging.Intent) (staging.Intent, error) {
		if err := tx.SetEscalated(ctx, it.TenantID, it.ActionID, now); err != nil {
			return staging.Intent{}, err
		}
		return announce(ctx, tx, it, now, effects{fn: in.Effects})
	})
}

func (a Actions) PurgeOutbox(ctx context.Context, in ports.PurgeOutboxInput) (int, error) {
	if err := in.Validate(); err != nil {
		return 0, err
	}
	return a.purge(ctx, func(tx Tx) (int, error) { return tx.PurgeMessages(ctx, utc(in.DeliveredBefore), in.Limit) })
}

func (a Actions) PurgeUsage(ctx context.Context, in ports.PurgeUsageInput) (int, error) {
	if err := in.Validate(); err != nil {
		return 0, err
	}
	before := utc(in.Now.Add(-ports.UsageRetention - ports.LongestWindow))
	return a.purge(ctx, func(tx Tx) (int, error) { return tx.PurgeUsage(ctx, before, in.Limit) })
}

func (a Actions) purge(ctx context.Context, fn func(Tx) (int, error)) (int, error) {
	n := 0
	err := a.DB.InTx(ctx, func(tx Tx) (err error) {
		n, err = fn(tx)
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}
