package lifecycle

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

func (a Actions) GrantApproval(ctx context.Context, in ports.GrantInput) (ports.ApproveResult, error) {
	if err := in.Validate(); err != nil {
		return ports.ApproveResult{}, err
	}
	if err := errors.Join(people("ApprovedBy", in.ApprovedBy), checkFor(in.For), asciiFields("TokenID", in.TokenID)); err != nil {
		return ports.ApproveResult{}, err
	}
	if !columns.ValidASCII(in.RouteID, 64) || in.TokenHash != "" && !columns.ValidHex64(in.TokenHash) {
		return ports.ApproveResult{}, invalid("malformed route id or token hash")
	}
	var res ports.ApproveResult
	it, err := a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.PendingApproval}, now: in.Now, expires: true, holds: true, fx: effects{fn: in.Effects},
		bound: func(it staging.Intent) error {
			if it.ActionHash != in.ActionHash || it.PolicyVersion != in.PolicyVersion || max(it.ApprovalRound, 1) != max(in.Round, 1) {
				return ports.ErrGrantMismatch
			}
			return nil
		},
		apply: func(s step) (staging.Intent, error) {
			res = ports.ApproveResult{}
			if !slices.Contains(s.before.RequiredRoutes, in.RouteID) {
				return staging.Intent{}, ports.ErrInvalidRoute
			}
			assigned, err := s.tx.Reassignments(ctx, in.TenantID, in.ActionID)
			if err != nil {
				return staging.Intent{}, err
			}
			if err := checkDelegation(ctx, s, in.ApprovedBy, in.For, in.RouteID); err != nil {
				return staging.Intent{}, err
			}
			if to := s.before.AssigneeOf(in.RouteID, assigned); to != "" && to != cmp.Or(in.For.Person, in.ApprovedBy) {
				return staging.Intent{}, ports.ErrReassigned
			}
			all, err := s.tx.Grants(ctx, in.TenantID, in.ActionID)
			if err != nil {
				return staging.Intent{}, err
			}
			grant := staging.ApprovalGrant{TenantID: in.TenantID, ActionID: in.ActionID, RouteID: in.RouteID, Round: max(in.Round, 1),
				ActionHash: in.ActionHash, PolicyVersion: in.PolicyVersion, ApprovedBy: in.ApprovedBy, OnBehalfOf: in.For.Person, DelegationID: in.For.DelegationID, TokenID: in.TokenID, TokenHash: in.TokenHash,
				ApprovedAt: s.now, ExpiresAt: utc(in.TokenExpires)}
			if err := checkGrant(s.before, all, grant, in.DistinctApprovers); err != nil {
				return staging.Intent{}, err
			}
			if err := s.tx.InsertGrant(ctx, grant); err != nil {
				return staging.Intent{}, err
			}
			res.Grant = grant
			granted := s.before.CurrentGrants(append(all, grant))
			for _, route := range s.before.RequiredRoutes {
				if !slices.ContainsFunc(granted, func(g staging.ApprovalGrant) bool { return g.RouteID == route }) {
					return next(s.before, staging.PendingApproval, "", "", s.now), nil
				}
			}
			res.FullyApproved = true
			it := permit(s.before, in.PermitUntil, s.now)
			it.ApprovedAt = &s.now
			return it, nil
		}})
	if err != nil {
		return ports.ApproveResult{Intent: it}, err
	}
	res.Intent = it
	return res, nil
}

// checkGrant decides whether a grant may join those that the action has.
func checkGrant(it staging.Intent, all []staging.ApprovalGrant, grant staging.ApprovalGrant, distinct bool) error {
	rules, err := rulesOf(it)
	if err != nil {
		return err
	}
	current := it.CurrentGrants(all)
	if staging.MemberRoute(grant.RouteID) {
		if grant.OnBehalfOf != "" || !rules.MemberReady(grant.RouteID, current) || !slices.Contains(rules.Routes[grant.RouteID].Member.Members, grant.ApprovedBy) {
			return ports.ErrMemberApproval
		}
		if rules.SelfApprovalForbidden(grant.RouteID) && it.Involves(grant.ApprovedBy) {
			return ports.ErrSelfApproval
		}
	}
	if (distinct || rules.DistinctApprovers) && slices.ContainsFunc(current, func(g staging.ApprovalGrant) bool {
		return g.RouteID != grant.RouteID && g.SharesPerson(grant)
	}) {
		return ports.ErrSameApprover
	}
	// The unique keys find a token that was used for another action. Asking here
	// first tells a repeated click from another person's grant.
	if slices.ContainsFunc(all, func(g staging.ApprovalGrant) bool {
		return grant.TokenID != "" && g.TokenID == grant.TokenID || grant.TokenHash != "" && g.TokenHash == grant.TokenHash
	}) {
		return ports.ErrTokenReused
	}
	if slices.ContainsFunc(current, func(g staging.ApprovalGrant) bool { return g.RouteID == grant.RouteID }) {
		return ports.ErrConflict
	}
	return nil
}

func (a Actions) DenyApproval(ctx context.Context, in ports.DenyInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	if err := checkFor(in.For); err != nil {
		return staging.Intent{}, err
	}
	reason := cmp.Or(strings.TrimSpace(in.Reason), ports.ReasonApprovalRejected)
	return a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.PendingApproval}, now: in.Now, expires: true, fx: effects{fn: in.Effects},
		apply: func(s step) (staging.Intent, error) {
			return next(s.before, staging.Rejected, "", reason, s.now), checkDelegation(ctx, s, in.DeniedBy, in.For, "")
		}})
}

func (a Actions) CancelIntent(ctx context.Context, in ports.CancelInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	return a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.PendingApproval, staging.Approved}, now: in.Now, expires: true, fx: effects{fn: in.Effects},
		apply: func(s step) (staging.Intent, error) {
			return next(s.before, staging.Rejected, "", ports.ReasonCallerCancelled, s.now), nil
		}})
}

func (a Actions) ReleaseQuarantine(ctx context.Context, in ports.QuarantineInput) (staging.Intent, error) {
	if err := in.ValidateRelease(); err != nil {
		return staging.Intent{}, err
	}
	return a.reviewQuarantine(ctx, in, func(s step) staging.Intent { return permit(s.before, in.PermitUntil, s.now) })
}

func (a Actions) CloseQuarantine(ctx context.Context, in ports.QuarantineInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	return a.reviewQuarantine(ctx, in, func(s step) staging.Intent {
		return next(s.before, staging.Rejected, staging.FailureManualReconciled, ports.ReasonQuarantineRejected, s.now)
	})
}

func (a Actions) reviewQuarantine(ctx context.Context, in ports.QuarantineInput, decide func(step) staging.Intent) (staging.Intent, error) {
	if err := people("ReviewedBy", in.ReviewedBy); err != nil {
		return staging.Intent{}, err
	}
	return a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.Quarantined}, now: in.Now, fx: effects{fn: in.Effects},
		apply: func(s step) (staging.Intent, error) {
			it := decide(s)
			it.QuarantineReviewedBy, it.QuarantineReviewedAt = in.ReviewedBy, &s.now
			it.QuarantineReviewReason = columns.ReviewReason(strings.TrimSpace(in.Reason))
			return it, nil
		}})
}

func (a Actions) ResolveManually(ctx context.Context, in ports.ResolveInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	if err := people("ResolvedBy", in.ResolvedBy); err != nil {
		return staging.Intent{}, err
	}
	return a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.Unknown}, now: in.Now, fx: effects{fn: in.Effects},
		apply: func(s step) (staging.Intent, error) {
			to, class := staging.State(in.Outcome), staging.FailureManualReconciled
			if in.Outcome == ports.ResolvedNotApplied {
				to, class = staging.Failed, staging.FailureNotApplied
				if gone, err := credentialExpired(ctx, s, in.CredentialTTL); err != nil {
					return staging.Intent{}, err
				} else if !gone {
					return staging.Intent{}, ports.ErrCredentialLive
				}
			}
			if err := staging.ValidateManualResolution(s.before.State, to); err != nil {
				return staging.Intent{}, err
			}
			it := next(s.before, to, class, in.Reason, s.now)
			it.ManualResolvedBy, it.ManualResolvedAt = in.ResolvedBy, &s.now
			it.ManualResolveEvidenceRef = columns.EvidenceRef(strings.TrimSpace(in.EvidenceRef))
			record(&it, ports.FactRecord{}, in.Result)
			return it, nil
		}})
}
