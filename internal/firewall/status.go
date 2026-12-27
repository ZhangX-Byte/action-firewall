package firewall

import (
	"encoding/json"
	"regexp"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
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
	// Keep its MCP schema an object. Some clients reject the equivalent
	// boolean schema "true" for an unconstrained result.
	Result       any       `json:"result,omitempty" jsonschema:"Redacted downstream result, when available."`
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
	Approve                    []string // routes, with the own right and unless reassigned; see RouteReviews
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
		var open []string
		for _, r := range s.RouteReviews(it, grants, nil, Reviewer{ID: person, MemberEligible: true, Holds: func(string) bool { return true }}) {
			if r.Own {
				open = append(open, r.RouteID)
			}
		}
		return Reviews{Approve: open, Reject: true}
	case staging.Quarantined:
		return Reviews{Release: !requester, Close: true}
	case staging.Unknown:
		return Reviews{Resolve: !requester, ResolveNotApplied: !requester && now.After(s.credentialEnd(it, attempts).Add(ports.CredentialSkew))}
	}
	return Reviews{}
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
