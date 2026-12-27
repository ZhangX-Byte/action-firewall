package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// maxDecideTries bounds how often a decision is repeated because the row changed
// between reading and writing. Every other approver may cause one repetition.
const maxDecideTries = 10

// decide reads an action and lets apply change it. If the row changed meanwhile
// it starts again, so apply checks its rules on exactly the row it changes.
func (s *Service) decide(ctx context.Context, tenantID, actionID string, apply func(current staging.Intent) (staging.Intent, error)) (staging.Intent, error) {
	for try := 1; ; try++ {
		current, err := s.store.GetIntent(ctx, tenantID, actionID)
		if err != nil {
			return staging.Intent{}, err
		}
		after, err := apply(current)
		var conflict *ports.ConflictError
		if try == maxDecideTries || !errors.As(err, &conflict) || conflict.CurrentVersion == current.Version {
			return after, err
		}
	}
}

// changedSince refuses a decision about something else than the action is now.
func changedSince(current staging.Intent) error {
	return &ports.ConflictError{Current: current.State, CurrentVersion: current.Version}
}

// ---------------------------------------------------------------------------
// Approval

// IssueApprovalToken signs a single-use approval token bound to the intent's
// action hash, policy version, round, route and expiration time.
func (s *Service) IssueApprovalToken(ctx context.Context, tenantID, actionID, routeID string) (string, error) {
	intent, err := s.store.GetIntent(ctx, tenantID, actionID)
	if err != nil {
		return "", err
	}
	return s.signRouteToken(intent, routeID)
}

func (s *Service) issueRouteTokens(intent staging.Intent) (map[string]string, error) {
	out := make(map[string]string, len(intent.RequiredRoutes))
	for _, route := range intent.RequiredRoutes {
		tok, err := s.signRouteToken(intent, route)
		if err != nil {
			return nil, err
		}
		out[route] = tok
	}
	return out, nil
}

func (s *Service) signRouteToken(intent staging.Intent, routeID string) (string, error) {
	tokenID, err := identity.RandomID("apr_")
	if err != nil {
		return "", err
	}
	return staging.IssueApprovalTokenWith(s.approvals, staging.ApprovalClaims{
		TokenID:       tokenID,
		TenantID:      intent.TenantID,
		ActionID:      intent.ActionID,
		RouteID:       routeID,
		ActionHash:    intent.ActionHash,
		PolicyVersion: intent.PolicyVersion,
		Round:         max(intent.ApprovalRound, 1),
		ExpiresAt:     intent.ExpiresAt,
	})
}

// ApprovalCallback is the input from an approval webhook or approval card.
type ApprovalCallback struct {
	TenantID   string
	ActionID   string
	ApprovedBy string
	// For is set if ApprovedBy uses the right of somebody else. The caller has checked that
	// this person still holds the route; the store checks the delegation.
	For   ports.ActingFor
	Token string
	// SeenRound is the approval round whose facts the approver has looked at, if
	// the client says so. An approval never counts in another round.
	SeenRound *uint32
}

// Approve validates the single-use token and records the approval grant. Once
// every route is granted the action is APPROVED, and a worker may take it.
func (s *Service) Approve(ctx context.Context, cb ApprovalCallback) (ports.ApproveResult, error) {
	now := s.clock()
	claims, err := staging.VerifyApprovalTokenWith(s.approvals, cb.Token, now)
	if err == nil && (claims.TenantID != cb.TenantID || claims.ActionID != cb.ActionID) {
		err = staging.ErrInvalidToken
	}
	fingerprint := func(ev audit.Event) audit.Event { return audit.WithTokenFingerprint(ev, claims.TokenID, cb.Token) }
	if err != nil {
		s.RefusedToken(ctx, cb, err)
		return ports.ApproveResult{}, err
	}
	var res ports.ApproveResult
	_, err = s.decide(ctx, cb.TenantID, cb.ActionID, func(current staging.Intent) (staging.Intent, error) {
		if seen := cb.SeenRound; seen != nil && (*seen != max(claims.Round, 1) || *seen != max(current.ApprovalRound, 1)) {
			res = ports.ApproveResult{Intent: current}
			return current, changedSince(current)
		}
		// Checked before anything is stored: a refused self-approval must not burn a
		// token that a teammate can still use.
		lent := cb.For != (ports.ActingFor{})
		if isRequester(current, cb.ApprovedBy) && (lent || s.ownApprovalForbidden(current, claims.RouteID)) || lent && isRequester(current, cb.For.Person) {
			res = ports.ApproveResult{Intent: current}
			return current, ErrSelfApprovalForbidden
		}
		reg, err := s.approvable(ctx, current)
		if err != nil {
			res = ports.ApproveResult{Intent: current}
			return current, err
		}
		j := s.journal(now)
		ref := ports.RefOf(current)
		ref.ActionHash, ref.PolicyVersion = claims.ActionHash, claims.PolicyVersion
		res, err = s.store.GrantApproval(ctx, ports.GrantInput{
			Ref: ref, RouteID: claims.RouteID, Round: claims.Round, ApprovedBy: cb.ApprovedBy, For: cb.For,
			TokenID: claims.TokenID, TokenHash: staging.TokenHash(cb.Token), TokenExpires: claims.ExpiresAt,
			PermitUntil: now.Add(s.executionWindow), Now: now, DistinctApprovers: reg.DistinctApprovers,
			Effects: j.effects(func(after staging.Intent) effect {
				return effect{events: []audit.Event{fingerprint(s.reviewed(after, "approval.granted", cb.ApprovedBy, now, onBehalf(map[string]any{
					"route_id": claims.RouteID, "round": max(claims.Round, 1), "fully_approved": after.State == staging.Approved,
				}, cb.For)))}}
			}),
		})
		s.committed(ctx, j, err)
		return res.Intent, err
	})
	if err != nil {
		if res.Intent.ActionID != "" || !errors.Is(err, ports.ErrNotFound) {
			ev := s.reviewed(res.Intent, "approval.rejected", cb.ApprovedBy, now, onBehalf(map[string]any{"route_id": claims.RouteID, "error": err.Error()}, cb.For))
			if errors.Is(err, ErrSelfApprovalForbidden) {
				ev.EventType, ev.Reason = "approval.self_approval_blocked", ErrSelfApprovalForbidden.Error()
				ev.Details = onBehalf(map[string]any{"route_id": claims.RouteID, "error_code": ErrSelfApprovalForbidden.Error()}, cb.For)
			}
			ev.TenantID, ev.ActionID, ev.PolicyVersion, ev.ActionHash = cb.TenantID, cb.ActionID, claims.PolicyVersion, claims.ActionHash
			s.note(ctx, fingerprint(ev))
		}
		return res, err
	}
	return res, nil
}

// RefusedToken records that the token of a callback was refused. A key id that nobody
// knows here is a warning, since a rotation in the wrong order looks like that.
func (s *Service) RefusedToken(ctx context.Context, cb ApprovalCallback, cause error) {
	if errors.Is(cause, staging.ErrUnknownKey) {
		slog.Warn("action-firewall refused an approval token; check that all processes know the secret with this key id",
			"tenant_id", cb.TenantID, "action_id", cb.ActionID, "error", cause)
	}
	if _, err := s.store.GetIntent(ctx, cb.TenantID, cb.ActionID); errors.Is(err, ports.ErrNotFound) {
		return
	}
	s.note(ctx, audit.WithTokenFingerprint(audit.Event{
		OccurredAt: s.clock(), EventType: "approval.invalid_token",
		TenantID: cb.TenantID, ActionID: cb.ActionID, ActorID: cb.ApprovedBy,
	}, "", cb.Token))
}

// approvable refuses an approval of an action that has to be evaluated again: it would
// not count, and people would be asked for it a second time. The action goes first then.
// The policy is that of now, not of the last poll.
func (s *Service) approvable(ctx context.Context, it staging.Intent) (ActionRegistration, error) {
	reg, known, err := s.fresh(ctx, it.ToolName)
	if err != nil || !known || it.State != staging.PendingApproval || reg.Engine.Accepts(it.PolicyVersion) {
		return reg, err
	}
	if err := s.store.RushReevaluation(ctx, it.TenantID, it.ActionID, it.PolicyVersion, s.clock()); err != nil {
		return reg, err
	}
	return reg, ErrPolicyChanged
}

// releasable lets only a process with the current version release an action of an older
// one: the recheck waives nothing then, and every other process has to leave it alone.
func (s *Service) releasable(ctx context.Context, it staging.Intent) error {
	reg, known, err := s.fresh(ctx, it.ToolName)
	if err != nil || !known || it.State != staging.Quarantined {
		return err
	}
	if _, err = s.mayReplace(ctx, reg, it.ToolName, it.PolicyVersion); errors.Is(err, ports.ErrVersionNotCurrent) || errors.Is(err, ports.ErrPolicyMoved) {
		return ErrPolicyChanged
	}
	return err
}

// ApproveAndExecute records an approval. Once every required route is satisfied
// it waits for the execution like Submit does.
func (s *Service) ApproveAndExecute(ctx context.Context, cb ApprovalCallback) (Submission, error) {
	defer s.running.begin()()
	waiter := s.waitFor(cb.TenantID, cb.ActionID)
	defer waiter.close()
	res, err := s.Approve(ctx, cb)
	if err != nil {
		return Submission{ActionID: cb.ActionID, Intent: res.Intent}, err
	}
	sub := Submission{ActionID: res.Intent.ActionID, IdempotencyKey: res.Intent.IdempotencyKey, Intent: res.Intent, ShadowMode: s.shadowMode}
	if !res.FullyApproved {
		return sub, nil
	}
	return s.finish(ctx, waiter, sub, s.syncWait)
}

// Reject marks a PENDING_APPROVAL intent as REJECTED.
func (s *Service) Reject(ctx context.Context, tenantID, actionID, rejectedBy, reason string) (staging.Intent, error) {
	return s.RejectFor(ctx, tenantID, actionID, rejectedBy, ports.ActingFor{}, reason)
}

// RejectFor is Reject by somebody who uses the right of another person.
func (s *Service) RejectFor(ctx context.Context, tenantID, actionID, rejectedBy string, lent ports.ActingFor, reason string) (staging.Intent, error) {
	return s.RejectAt(ctx, tenantID, actionID, rejectedBy, lent, reason, nil)
}

// RejectAt binds an authorization decision to the revision it examined.
// A concurrent grant may move the action to a different set of reviewers.
func (s *Service) RejectAt(ctx context.Context, tenantID, actionID, rejectedBy string, lent ports.ActingFor, reason string, version *uint64) (staging.Intent, error) {
	now := s.clock()
	return s.decide(ctx, tenantID, actionID, func(current staging.Intent) (staging.Intent, error) {
		if version != nil && current.Version != *version {
			return current, ports.ErrConflict
		}
		j := s.journal(now)
		after, err := s.store.DenyApproval(ctx, ports.DenyInput{Ref: ports.RefOf(current), DeniedBy: rejectedBy, For: lent, Reason: redact.Text(reason),
			Now: now, Effects: j.effects(s.closed("approval.denied", rejectedBy, now, func(staging.Intent) map[string]any { return onBehalf(nil, lent) }))})
		s.committed(ctx, j, err)
		return after, err
	})
}

// closed is the effect of a decision by a person that ends an action.
func (s *Service) closed(eventType, person string, now time.Time, details func(after staging.Intent) map[string]any) func(staging.Intent) effect {
	return func(after staging.Intent) effect {
		var d map[string]any
		if details != nil {
			d = details(after)
		}
		return effect{events: []audit.Event{s.reviewed(after, eventType, person, now, d)}, messages: s.resultMessage(after, now, nil, nil)}
	}
}

// ---------------------------------------------------------------------------
// Quarantine

// QuarantineReview is the decision of a person about a QUARANTINED action.
type QuarantineReview struct {
	TenantID   string
	ActionID   string
	Mode       string // "recheck" or "reject"
	ReviewedBy string
	Reason     string
	// SeenVersion is the version of the action that the reviewer has looked at, if
	// the client says so. An action may be quarantined again for another reason.
	SeenVersion *uint64
}

// ReleaseQuarantine handles manual disposition of a QUARANTINED intent:
//   - Mode "reject" closes it as REJECTED with failure_class = MANUAL_RECONCILED.
//   - Mode "recheck" permits it. A worker re-fetches authoritative facts and
//     re-evaluates all rules. Quarantine rules are waived ONLY for this intent's
//     bound action_hash + policy_version, so none if the policy has changed; any deny rule STILL rejects, and a
//     required approval is still asked for. The requester may close their own
//     action but never release it. It waits for the execution like Submit does.
func (s *Service) ReleaseQuarantine(ctx context.Context, r QuarantineReview) (Submission, error) {
	defer s.running.begin()()
	tenantID, actionID, mode, reviewedBy := r.TenantID, r.ActionID, r.Mode, r.ReviewedBy
	waiter := s.waitFor(tenantID, actionID)
	defer waiter.close()
	now := s.clock()
	// Not repeated after a conflict: whatever changed, the reviewer has not seen it.
	current, err := s.store.GetIntent(ctx, tenantID, actionID)
	if err != nil {
		return Submission{}, err
	}
	if mode != "reject" && mode != "recheck" {
		return Submission{ActionID: actionID, Intent: current}, fmt.Errorf("%w: quarantine disposition mode %q (expected reject or recheck)", ports.ErrInvalidInput, mode)
	}
	if r.SeenVersion != nil && *r.SeenVersion != current.Version {
		return Submission{ActionID: actionID, Intent: current}, changedSince(current)
	}
	release := mode == "recheck"
	if release && isRequester(current, reviewedBy) {
		ev := s.reviewed(current, "quarantine.self_review_blocked", reviewedBy, now, nil)
		ev.Reason = ErrSelfReviewForbidden.Error()
		s.note(ctx, ev)
		return Submission{ActionID: actionID, Intent: current}, ErrSelfReviewForbidden
	}
	if release {
		if err := s.releasable(ctx, current); err != nil {
			return Submission{ActionID: actionID, Intent: current}, err
		}
	}
	reason := redact.Text(r.Reason)
	j := s.journal(now)
	in := ports.QuarantineInput{Ref: ports.RefOf(current), ReviewedBy: reviewedBy, Reason: reason, Now: now,
		Effects: j.effects(func(after staging.Intent) effect {
			fx := effect{events: []audit.Event{s.reviewed(after, "quarantine.reviewed", reviewedBy, now, map[string]any{
				"mode": mode, "review_reason": reason, "failure_class": after.FailureClass,
			})}}
			if after.State != staging.Approved {
				fx.messages = s.resultMessage(after, now, nil, nil)
			}
			return fx
		})}
	var after staging.Intent
	if release {
		in.PermitUntil = now.Add(s.executionWindow)
		after, err = s.store.ReleaseQuarantine(ctx, in)
	} else {
		after, err = s.store.CloseQuarantine(ctx, in)
	}
	warning := s.committed(ctx, j, err)
	if err != nil {
		return Submission{ActionID: actionID, Intent: after}, err
	}
	sub := Submission{ActionID: after.ActionID, IdempotencyKey: after.IdempotencyKey, Intent: after, ShadowMode: s.shadowMode, AuditError: warning}
	if !release {
		return sub, nil
	}
	return s.finish(ctx, waiter, sub, s.syncWait)
}

// ---------------------------------------------------------------------------
// Unknown results

// ResolveUnknown records what a person found out about an UNKNOWN action, with a
// reference to the evidence (e.g. a bank receipt or a downstream query id). The
// requester may not do it: NOT_APPLIED would let them run the action again.
func (s *Service) ResolveUnknown(ctx context.Context, tenantID, actionID string, outcome ports.Resolution, resolvedBy, reason, evidenceRef string) (staging.Intent, error) {
	now := s.clock()
	reason = redact.Text(strings.TrimSpace(reason))
	evidenceRef = redact.Text(strings.TrimSpace(evidenceRef))
	// The reconciler may change the row at any time, but never what it means.
	return s.decide(ctx, tenantID, actionID, func(current staging.Intent) (staging.Intent, error) {
		if isRequester(current, resolvedBy) {
			ev := s.reviewed(current, "unknown.self_review_blocked", resolvedBy, now, nil)
			ev.Reason = ErrSelfReviewForbidden.Error()
			s.note(ctx, ev)
			return current, ErrSelfReviewForbidden
		}
		j := s.journal(now)
		after, err := s.store.ResolveManually(ctx, ports.ResolveInput{
			Ref: ports.RefOf(current), Outcome: outcome, ResolvedBy: resolvedBy, Reason: reason, EvidenceRef: evidenceRef,
			CredentialTTL: s.credentialTTL, Now: now,
			Effects: j.effects(s.closed("unknown.resolved", resolvedBy, now, func(after staging.Intent) map[string]any {
				return map[string]any{
					"failure_class": after.FailureClass,
					"outcome":       string(outcome),
					"reason":        reason,
					"evidence_ref":  after.ManualResolveEvidenceRef,
				}
			})),
		})
		s.committed(ctx, j, err)
		return after, err
	})
}

// ---------------------------------------------------------------------------
// Callers

// own reads an action of the caller. That somebody else's action exists is not
// disclosed. The row has only the id of the actor, and a user and a service may
// have the same one.
func (s *Service) own(ctx context.Context, b identity.Binding, actionID string) (staging.Intent, error) {
	if err := b.Validate(); err != nil {
		return staging.Intent{}, err
	}
	it, err := s.store.GetIntent(ctx, b.TenantID, actionID)
	if err != nil {
		return staging.Intent{}, err
	}
	var env envelope.ActionEnvelope
	if json.Unmarshal(it.ActionPayload, &env) != nil || it.ActorID != b.Actor.ID || env.TrustedContext.Actor.Type != b.Actor.Type {
		return staging.Intent{}, ports.ErrNotFound
	}
	return it, nil
}

// Status returns an action of the caller, which is the same tenant and actor.
// Any other action is ports.ErrNotFound.
func (s *Service) Status(ctx context.Context, b identity.Binding, actionID string) (Submission, error) {
	it, err := s.own(ctx, b, actionID)
	if err != nil {
		return Submission{}, err
	}
	return s.stored(it), nil
}

// Cancel withdraws an action of the caller that nobody works on yet:
// PENDING_APPROVAL or APPROVED. In any other state it is a conflict.
func (s *Service) Cancel(ctx context.Context, b identity.Binding, actionID string) (Submission, error) {
	if _, err := s.own(ctx, b, actionID); err != nil {
		return Submission{}, err
	}
	now := s.clock()
	after, err := s.decide(ctx, b.TenantID, actionID, func(current staging.Intent) (staging.Intent, error) {
		j := s.journal(now)
		after, err := s.store.CancelIntent(ctx, ports.CancelInput{Ref: ports.RefOf(current), Now: now,
			Effects: j.effects(s.closed("action.cancelled", b.Actor.ID, now, nil))})
		s.committed(ctx, j, err)
		return after, err
	})
	if after.ActionID == "" {
		return Submission{}, err
	}
	return s.stored(after), err
}

// ---------------------------------------------------------------------------
// Four eyes

// ownApprovalForbidden tells whether the requester may not approve a route. The rules
// that were stored with the action count and those of its bundle now, which the policy
// version does not cover: the stricter one wins.
func (s *Service) ownApprovalForbidden(it staging.Intent, routeID string) bool {
	reg, _ := s.tools.get(it.ToolName)
	return reg.forbidsOwnApproval() || selfApprovalForbidden(it, routeID)
}

// standing drops the grants that the approval settings of the tool would refuse now.
func (r ActionRegistration) standing(it staging.Intent, grants []staging.ApprovalGrant) []staging.ApprovalGrant {
	var out []staging.ApprovalGrant
	for _, g := range grants {
		own := (r.forbidsOwnApproval() || g.OnBehalfOf != "") && (isRequester(it, g.ApprovedBy) || isRequester(it, g.OnBehalfOf))
		again := r.DistinctApprovers && slices.ContainsFunc(out, g.SharesPerson)
		if !own && !again {
			out = append(out, g)
		}
	}
	return out
}

// selfApprovalForbidden reads the rules that were stored with the action. Rows
// before v0.4 have no rules, only the evaluation. Unreadable means forbidden.
func selfApprovalForbidden(it staging.Intent, routeID string) bool {
	if len(it.ApprovalRules) == 0 {
		return isSelfApprovalDisallowed(it.ResultPayload, routeID)
	}
	rules, _ := staging.ParseApprovalRules(it.ApprovalRules)
	return rules.SelfApprovalForbidden(routeID)
}

// isSelfApprovalDisallowed reads the restriction from the stored evaluation.
// Stores redact values under names such as "secret_ops", which turns the bool
// into a string, so anything but a readable "not restricted" means forbidden.
func isSelfApprovalDisallowed(resultPayload json.RawMessage, routeID string) bool {
	var stored struct {
		Decision   policy.Decision            `json:"decision"`
		Restricted map[string]json.RawMessage `json:"self_approval_disallowed"`
	}
	if err := json.Unmarshal(resultPayload, &stored); err != nil || stored.Decision == "" {
		return true
	}
	value, listed := stored.Restricted[routeID]
	return listed && string(value) != "false"
}

// isRequester reports whether id is the person an action was submitted by or
// on behalf of.
func isRequester(intent staging.Intent, id string) bool {
	return staging.SamePrincipal(id, intent.ActorID) || staging.SamePrincipal(id, intent.SubjectID)
}
