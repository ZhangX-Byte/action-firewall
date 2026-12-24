// Package staging contains the durable Action Intent state machine.
package staging

import (
	"errors"
	"strings"
)

type State string

const (
	Created         State = "CREATED"
	PendingApproval State = "PENDING_APPROVAL"
	Approved        State = "APPROVED"
	Rechecking      State = "RECHECKING"
	Executing       State = "EXECUTING"
	Succeeded       State = "SUCCEEDED"
	Failed          State = "FAILED"
	Expired         State = "EXPIRED"
	Rejected        State = "REJECTED"
	Quarantined     State = "QUARANTINED"
	Unknown         State = "UNKNOWN"
)

// Failure classes stored in action_intents.failure_class.
const (
	FailurePreExecution       = "PRE_EXECUTION"
	FailureDownstreamRejected = "DOWNSTREAM_REJECTED"
	FailureDownstreamTimeout  = "DOWNSTREAM_TIMEOUT"
	FailureDownstreamPending  = "DOWNSTREAM_PENDING"
	FailureManualReconciled   = "MANUAL_RECONCILED"
	// FailureNotApplied means that a sent action is known to have had no effect.
	FailureNotApplied = "NOT_APPLIED"
)

var (
	ErrInvalidTransition = errors.New("invalid intent state transition")
	ErrUnknownExecution  = errors.New("unknown execution cannot be retried automatically")
	ErrMissingEvidence   = errors.New("leaving UNKNOWN requires evidence")
)

var transitions = map[State]map[State]bool{
	Created:         {PendingApproval: true, Approved: true, Rejected: true, Quarantined: true, Expired: true},
	PendingApproval: {Approved: true, Rejected: true, Quarantined: true, Expired: true},
	Approved:        {Rechecking: true, Rejected: true, Expired: true},
	Rechecking:      {PendingApproval: true, Approved: true, Executing: true, Rejected: true, Quarantined: true, Expired: true},
	Executing:       {Succeeded: true, Failed: true, Unknown: true},
}

func CanTransition(from, to State) bool { return transitions[from][to] }

// ValidateTransition rejects automatic transitions out of UNKNOWN and any
// edge not present in the state machine.
func ValidateTransition(from, to State) error {
	if from == Unknown {
		return ErrUnknownExecution
	}
	if !CanTransition(from, to) {
		return ErrInvalidTransition
	}
	return nil
}

// ValidateReconciliation governs the automatic way out of UNKNOWN. The system
// must hold an answer of the downstream itself, from a read-only query or a late
// response, and evidenceRef must say which.
func ValidateReconciliation(from, to State, failureClass, evidenceRef string) error {
	if from != Unknown {
		return ErrInvalidTransition
	}
	switch {
	case to == Succeeded && failureClass == "":
	case to == Failed && (failureClass == FailureDownstreamRejected || failureClass == FailureNotApplied):
	default:
		return ErrInvalidTransition
	}
	if strings.TrimSpace(evidenceRef) == "" {
		return ErrMissingEvidence
	}
	return nil
}

// ValidateManualResolution governs the other way out of UNKNOWN: an operator
// reconciles the downstream result and records it as SUCCEEDED or FAILED.
func ValidateManualResolution(from, to State) error {
	if from != Unknown || (to != Succeeded && to != Failed) {
		return ErrInvalidTransition
	}
	return nil
}

// ValidateQuarantineReview governs manual disposition of a QUARANTINED intent:
// it may be explicitly closed as REJECTED or released to APPROVED, where a
// worker re-fetches the facts and re-evaluates (hard deny rules still apply).
// These edges are not in ValidateTransition: only a reviewer may take them.
func ValidateQuarantineReview(from, to State) error {
	if from != Quarantined {
		return ErrInvalidTransition
	}
	switch to {
	case Rejected, Approved:
		return nil
	}
	return ErrInvalidTransition
}

func IsTerminal(s State) bool {
	switch s {
	case Succeeded, Failed, Expired, Rejected, Quarantined, Unknown:
		return true
	}
	return false
}

func IsRetryable(s State) bool { return s != Unknown && !IsTerminal(s) }

// ReleasesIdempotencySlot reports whether an intent in this state no longer
// blocks a new intent with the same idempotency key. Only outcomes where the
// downstream action certainly did not happen release the slot.
func ReleasesIdempotencySlot(s State, failureClass string) bool {
	switch s {
	case Rejected, Expired:
		return true
	case Failed:
		return failureClass == FailurePreExecution || failureClass == FailureDownstreamRejected ||
			failureClass == FailureNotApplied
	}
	return false
}
