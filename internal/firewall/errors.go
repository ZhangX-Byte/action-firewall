package firewall

import (
	"errors"
	"log/slog"
	"slices"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

var (
	ErrUnknownTool           = errors.New("tool is not registered with the firewall")
	ErrSelfApprovalForbidden = errors.New("SELF_APPROVAL_FORBIDDEN")
	// ErrSelfReviewForbidden means the requester tried to release their own
	// quarantined action.
	ErrSelfReviewForbidden = errors.New("SELF_REVIEW_FORBIDDEN")
	// ErrRecheckFailed means the recheck could not reach a decision and the
	// action went back to QUARANTINED.
	ErrRecheckFailed = errors.New("recheck failed")
)

// InvalidActionError reports a mistake in the submitted action. Code is safe to
// return to the caller; Err may quote the input and must stay in the audit log.
type InvalidActionError struct {
	Code string
	Err  error
}

func (e *InvalidActionError) Error() string { return e.Code + ": " + e.Err.Error() }
func (e *InvalidActionError) Unwrap() error { return e.Err }

// ErrorKind tells a transport how to answer a failed submission.
type ErrorKind int

const (
	// ErrorInternal is the zero value: an error nobody classified is never
	// blamed on the caller and never shown to them.
	ErrorInternal ErrorKind = iota
	ErrorInvalid
	ErrorUnauthenticated
	ErrorUnknownTool
	ErrorConflict
)

// ClassifySubmitError maps an error returned by Submit to a kind and a code
// that is safe to return. Every transport uses it, so they cannot disagree.
func ClassifySubmitError(err error) (ErrorKind, string) {
	var invalid *InvalidActionError
	switch {
	case errors.As(err, &invalid):
		return ErrorInvalid, invalid.Code
	case errors.Is(err, identity.ErrUnauthenticated):
		return ErrorUnauthenticated, "unauthorized"
	case errors.Is(err, ErrUnknownTool):
		return ErrorUnknownTool, "unknown_tool"
	case errors.Is(err, ports.ErrConflict), errors.Is(err, ports.ErrReplay):
		return ErrorConflict, "conflict"
	case errors.Is(err, ports.ErrInvalidInput):
		return ErrorInvalid, "invalid_input"
	case errors.Is(err, ErrPolicyUnavailable):
		return ErrorInternal, "policy_unavailable"
	default:
		return ErrorInternal, "temporarily_unavailable"
	}
}

// NewTraceID returns an id that ties a response to its log line and audit events.
func NewTraceID() string {
	id, _ := identity.RandomID("trc_")
	return id
}

// LogInternalError records the cause of an ErrorInternal answer. Transports call
// it once, with the trace id they return in place of the cause.
func LogInternalError(operation, traceID string, err error) {
	slog.Error("action-firewall request failed", "operation", operation, "trace_id", traceID, "error", redact.Text(err.Error()))
}

// invalidActionCode names the part of an action that failed validation. It only
// labels an action that envelope.Validate already refused; it never accepts one.
func invalidActionCode(a envelope.UntrustedAction, def envelope.ActionDefinition) string {
	switch {
	case a.Tool != def.Tool:
		return "tool_version_mismatch"
	case a.Target.Type != def.TargetType || !envelope.ValidIdentifier(a.Target.ID):
		return "invalid_target"
	case len(a.IntentSummary) > envelope.MaxSummaryBytes || len(a.EvidenceRefs) > envelope.MaxEvidenceRefs:
		return "action_metadata_too_large"
	case slices.ContainsFunc(a.EvidenceRefs, func(ref string) bool { return !envelope.ValidIdentifier(ref) }):
		return "invalid_evidence_ref"
	}
	if _, err := def.Arguments.Normalize(a.Arguments); err != nil {
		return "invalid_arguments"
	}
	return "invalid_action"
}
