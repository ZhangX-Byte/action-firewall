package firewall

import (
	"encoding/json"
	"regexp"
	"slices"
	"time"

	"action-firewall/internal/policy"
	"action-firewall/internal/ports"
	"action-firewall/internal/staging"
)

// StatusToolName is the MCP tool that tells a caller about its own actions. No
// action may be registered under this name.
const StatusToolName = "get_action_status"

// ActionStatus is what a caller learns about its action (ADR 0001 section 9). It
// depends only on what is stored, so waiting and asking later give the same.
type ActionStatus struct {
	ActionID string          `json:"action_id"`
	State    staging.State   `json:"state"`
	Decision policy.Decision `json:"decision,omitempty"`
	Reason   string          `json:"reason_code,omitempty"`
	Replayed bool            `json:"replayed"`
	// Terminal is false for UNKNOWN and QUARANTINED: a query or a person can still
	// change them.
	Terminal       bool       `json:"terminal"`
	ApprovalRoutes []string   `json:"approval_routes,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	// Result is a json.RawMessage. As such it would get the schema of a byte array.
	Result       any       `json:"result,omitempty"`
	FailureClass string    `json:"failure_class,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func (s Submission) Status() ActionStatus {
	it := s.Intent
	eval, isEvaluation := storedEvaluation(it)
	out := ActionStatus{
		ActionID: it.ActionID, State: it.State, Decision: eval.Decision, Reason: reasonCode(it, eval, isEvaluation), Replayed: s.Replayed,
		ApprovalRoutes: it.RequiredRoutes, FailureClass: it.FailureClass, CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt,
	}
	switch it.State {
	case staging.Succeeded, staging.Failed, staging.Rejected, staging.Expired:
		out.Terminal = true
	case staging.PendingApproval, staging.Approved:
		out.ExpiresAt = &it.ExpiresAt
	}
	if !isEvaluation && executed(it) && len(it.ResultPayload) > 0 {
		out.Result = json.RawMessage(it.ResultPayload)
	}
	return out
}

// PublicFailureReason is the failure reason without what people wrote.
func (s Submission) PublicFailureReason() string {
	if s.Intent.FailureReason == "" {
		return ""
	}
	eval, isEvaluation := storedEvaluation(s.Intent)
	return reasonCode(s.Intent, eval, isEvaluation)
}

var validReason = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// reasonCode leaves out what people wrote: it is no code, and meant for
// colleagues of the reviewer.
func reasonCode(it staging.Intent, eval policy.Result, isEvaluation bool) string {
	switch {
	case it.State == staging.Succeeded || it.ManualResolvedBy != "":
		return ""
	case it.State == staging.Rejected && isEvaluation && eval.Decision == policy.Approve && it.FailureReason != ports.ReasonCallerCancelled:
		// Only a person rejects an action whose last evaluation asked for approval.
		return ports.ReasonApprovalRejected
	case it.FailureReason == "" && it.State != staging.Failed:
		return eval.Reason
	case validReason.MatchString(it.FailureReason):
		return it.FailureReason
	}
	return ""
}

// Reviews are the decisions that a person could make about an action now, as far
// as the state and the four-eyes rules are concerned. Roles are up to the caller.
type Reviews struct {
	Approve                    []string // routes
	Reject                     bool
	Release, Close             bool // a quarantined action
	Resolve, ResolveNotApplied bool
}

// OpenReviews says in advance what the engine would accept from a person. The
// engine checks again when the decision comes.
func (s *Service) OpenReviews(it staging.Intent, grants []staging.ApprovalGrant, attempts []ports.Attempt, person string) Reviews {
	now, requester := s.clock(), isRequester(it, person)
	switch it.State {
	case staging.PendingApproval:
		if !now.Before(it.ExpiresAt) {
			return Reviews{}
		}
		return Reviews{Approve: s.openRoutes(it, grants, person, requester), Reject: true}
	case staging.Quarantined:
		return Reviews{Release: !requester, Close: true}
	case staging.Unknown:
		return Reviews{Resolve: !requester, ResolveNotApplied: !requester && now.After(s.credentialEnd(it, attempts).Add(ports.CredentialSkew))}
	}
	return Reviews{}
}

func (s *Service) openRoutes(it staging.Intent, grants []staging.ApprovalGrant, person string, requester bool) []string {
	var rules staging.ApprovalRules
	if len(it.ApprovalRules) > 0 {
		var err error
		if rules, err = staging.ParseApprovalRules(it.ApprovalRules); err != nil {
			return nil
		}
	}
	current := it.CurrentGrants(grants)
	if (rules.DistinctApprovers || s.actions[it.ToolName].DistinctApprovers) && slices.ContainsFunc(current, func(g staging.ApprovalGrant) bool { return staging.SamePrincipal(g.ApprovedBy, person) }) {
		return nil
	}
	var open []string
	for _, route := range it.RequiredRoutes {
		granted := slices.ContainsFunc(current, func(g staging.ApprovalGrant) bool { return g.RouteID == route })
		if !granted && !(requester && s.ownApprovalForbidden(it, route)) {
			open = append(open, route)
		}
	}
	return open
}

// credentialEnd is when the downstream stops accepting the last request.
// Executions of v0.3 have no attempt.
func (s *Service) credentialEnd(it staging.Intent, attempts []ports.Attempt) time.Time {
	for _, a := range attempts {
		if a.AttemptID == it.ExecutionAttemptID {
			return a.CredentialExpiresAt
		}
	}
	return it.UpdatedAt.Add(s.credentialTTL)
}
