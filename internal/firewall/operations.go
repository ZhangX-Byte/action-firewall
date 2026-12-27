package firewall

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Approvals while people are away (ADR 0001 section 11): escalation, reassignment and
// delegation. Like the store, this package does not know who holds a route or who is a
// policy admin. Whoever calls it has checked that, for everybody who is named.

// Reassignment asks that one person decides a route of a waiting action in this round.
type Reassignment struct {
	TenantID, ActionID, RouteID string
	To, By                      string
	ByAdmin                     bool // By is a policy admin
	Reason                      string
	SeenRound                   *uint32 // see ApprovalCallback
}

func (s *Service) Reassign(ctx context.Context, in Reassignment) (staging.Intent, staging.Reassignment, error) {
	now, reason := s.clock(), redact.Text(in.Reason)
	after, err := s.decide(ctx, in.TenantID, in.ActionID, func(current staging.Intent) (staging.Intent, error) {
		if in.SeenRound != nil && *in.SeenRound != max(current.ApprovalRound, 1) {
			return current, changedSince(current)
		}
		reg, err := s.approvable(ctx, current)
		if err != nil {
			return current, err
		}
		// Only for the event. The version makes it exact, because a reassignment raises it.
		assigned, err := s.store.ListReassignments(ctx, in.TenantID, in.ActionID)
		if err != nil {
			return current, err
		}
		j := s.journal(now)
		after, err := s.store.ReassignRoute(ctx, ports.ReassignInput{Ref: ports.RefOf(current), RouteID: in.RouteID, To: in.To, By: in.By, ByAdmin: in.ByAdmin,
			Reason: reason, DistinctApprovers: reg.DistinctApprovers, Now: now,
			Effects: j.effects(func(after staging.Intent) effect {
				details := map[string]any{"route_id": in.RouteID, "round": max(after.ApprovalRound, 1), "assigned_to": in.To, "by_admin": in.ByAdmin, "reason": reason}
				if before := current.AssigneeOf(in.RouteID, assigned); before != "" {
					details["replaces"] = before
				}
				return effect{events: []audit.Event{s.reviewed(after, "approval.reassigned", in.By, now, details)}}
			})})
		s.committed(ctx, j, err)
		if errors.Is(err, ports.ErrSelfApproval) || errors.Is(err, ports.ErrSameApprover) || errors.Is(err, ports.ErrReassigned) {
			s.note(ctx, s.reviewed(current, "approval.reassignment_refused", in.By, now, map[string]any{
				"route_id": in.RouteID, "assigned_to": in.To, "error": err.Error()}))
		}
		return after, err
	})
	if err != nil {
		return after, staging.Reassignment{}, err
	}
	return after, staging.Reassignment{TenantID: in.TenantID, ActionID: in.ActionID, Round: max(after.ApprovalRound, 1), RouteID: in.RouteID,
		AssignedTo: in.To, AssignedBy: in.By, Reason: reason, AssignedAt: now}, nil
}

// NewDelegation lends the approval of one route.
type NewDelegation struct {
	TenantID, RouteID   string
	Delegator, Delegate string
	Reason              string
	EndsAt              time.Time
}

func (s *Service) CreateDelegation(ctx context.Context, in NewDelegation) (staging.Delegation, error) {
	id, err := identity.RandomID("dlg_")
	if err != nil {
		return staging.Delegation{}, err
	}
	now := s.clock()
	describe, events := delegationAudit("delegation.created", in.Delegator, now)
	d, err := s.store.CreateDelegation(ctx, ports.CreateDelegationInput{TenantID: in.TenantID, DelegationID: id, RouteID: in.RouteID,
		Delegator: in.Delegator, Delegate: in.Delegate, Reason: redact.Text(in.Reason), EndsAt: in.EndsAt, Now: now, Audit: describe})
	if err == nil {
		s.mirror(*events...)
	}
	return d, err
}

// EndDelegation returns a delegation that is over already next to ports.ErrDelegationEnded.
func (s *Service) EndDelegation(ctx context.Context, tenantID, id, by string, byAdmin bool) (staging.Delegation, error) {
	now := s.clock()
	describe, events := delegationAudit("delegation.ended", by, now)
	d, err := s.store.EndDelegation(ctx, ports.EndDelegationInput{TenantID: tenantID, DelegationID: id, By: by, ByAdmin: byAdmin, Now: now, Audit: describe})
	if err == nil {
		s.mirror(*events...)
	}
	return d, err
}

// delegationAudit also returns what the last run of the callback has written.
func delegationAudit(eventType, by string, now time.Time) (ports.DelegationAuditFunc, *[]audit.Event) {
	var events []audit.Event
	return func(d staging.Delegation) ([]audit.Event, error) {
		events = []audit.Event{{EventID: newEventID(), OccurredAt: now, EventType: eventType, TenantID: d.TenantID, ActionID: ports.DelegationAudit(d.ID), ActorID: by,
			Details: map[string]any{"delegation_id": d.ID, "route_id": d.RouteID, "delegator": d.Delegator, "delegate": d.Delegate,
				"ends_at": d.EndsAt.Format(time.RFC3339), "reason": d.Reason}}}
		return events, nil
	}, &events
}

// onBehalf adds the person whose right was used to the details of an event.
func onBehalf(details map[string]any, f ports.ActingFor) map[string]any {
	if f == (ports.ActingFor{}) {
		return details
	}
	if details == nil {
		details = map[string]any{}
	}
	details["on_behalf_of"], details["delegation_id"] = f.Person, f.DelegationID
	return details
}

func (s *Service) escalateTool(ctx context.Context, reg ActionRegistration, now time.Time, j *journal) ([]staging.Intent, error) {
	rule := reg.bundle.Escalation
	return s.store.EscalateWaiting(ctx, ports.EscalateInput{ToolName: reg.Engine.Definition().Tool.Name, WaitingSince: now.Add(-rule.After), Limit: sweepBatch, Now: now,
		Effects: j.effects(func(after staging.Intent) effect {
			since := after.CreatedAt
			if after.RoundStartedAt != nil {
				since = *after.RoundStartedAt
			}
			eval, _ := storedEvaluation(after)
			eval.Decision, eval.ApprovalRoutes = policy.Approve, after.RequiredRoutes
			msg := s.channelMessage(after, eval, now)
			msg.WaitingSince, msg.ExpiresAt = &since, &after.ExpiresAt
			messages, events := s.toChannels(after, eval, rule.Notify, msg, now)
			return effect{messages: messages, events: append([]audit.Event{s.event(after, "approval.escalated", now, map[string]any{
				"round": max(after.ApprovalRound, 1), "waiting_since": since.UTC().Format(time.RFC3339), "escalate_after": rule.After.String(), "channels": rule.Notify,
			})}, events...)}
		})})
}

// ---------------------------------------------------------------------------
// What a page offers

// Reviewer is the person who looks at a waiting action.
type Reviewer struct {
	MemberEligible bool
	ID             string
	Holds          func(routeID string) bool // the own right to approve, not a lent one
	Admin          bool                      // a policy admin
	// Lent are delegations to this person by people who still hold the route.
	Lent []staging.Delegation
}

// RouteReview is one required route in the current round, as the engine would answer now.
type RouteReview struct {
	Member     *staging.MemberSlot
	Waiting    bool
	RouteID    string
	Grant      *staging.ApprovalGrant // nil: open
	AssignedTo string
	Own        bool                 // the person can approve with the own right
	Lent       []staging.Delegation // and with these
	Reassign   bool
}

// RouteReviews is empty for an action that nobody can approve now. Every decision is
// checked again when it comes.
func (s *Service) RouteReviews(it staging.Intent, grants []staging.ApprovalGrant, assigned []staging.Reassignment, who Reviewer) []RouteReview {
	now := s.clock()
	if it.State != staging.PendingApproval || !now.Before(it.ExpiresAt) {
		return nil
	}
	var rules staging.ApprovalRules
	readable := true
	if len(it.ApprovalRules) > 0 {
		var err error
		rules, err = staging.ParseApprovalRules(it.ApprovalRules)
		readable = err == nil
	}
	reg, _ := s.tools.get(it.ToolName)
	distinct, current := rules.DistinctApprovers || reg.DistinctApprovers, it.CurrentGrants(grants)
	may := func(route, assignee, person string) bool { // person is whose right is used, if not the own one
		g := staging.ApprovalGrant{ApprovedBy: who.ID, OnBehalfOf: person}
		switch {
		case assignee != "" && assignee != cmp.Or(person, who.ID), person != "" && (it.Involves(who.ID) || it.Involves(person)),
			person == "" && it.Involves(who.ID) && s.ownApprovalForbidden(it, route):
			return false
		}
		return !distinct || !slices.ContainsFunc(current, g.SharesPerson)
	}
	out := make([]RouteReview, 0, len(it.RequiredRoutes))
	for _, route := range it.RequiredRoutes {
		r := RouteReview{RouteID: route, AssignedTo: it.AssigneeOf(route, assigned)}
		if staging.MemberRoute(route) {
			r.Member = rules.Routes[route].Member
			r.Waiting = !rules.MemberReady(route, current)
		}
		if i := slices.IndexFunc(current, func(g staging.ApprovalGrant) bool { return g.RouteID == route }); i >= 0 {
			r.Grant = &current[i]
		} else if staging.MemberRoute(route) {
			r.Own = readable && who.MemberEligible && !r.Waiting && slices.Contains(r.Member.Members, who.ID) && may(route, r.AssignedTo, "")
		} else if readable {
			r.Own = who.Holds(route) && may(route, r.AssignedTo, "")
			for _, d := range who.Lent {
				if d.RouteID == route && d.Delegate == who.ID && d.ActiveAt(now) && may(route, r.AssignedTo, d.Delegator) {
					r.Lent = append(r.Lent, d)
				}
			}
			r.Reassign = (who.Admin || r.AssignedTo == "" && who.Holds(route)) && !it.Involves(who.ID)
		}
		out = append(out, r)
	}
	return out
}
