package ports

import (
	"errors"
	"fmt"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

var (
	ErrNotFound      = errors.New("intent not found")
	ErrConflict      = errors.New("intent state conflict")
	ErrReplay        = errors.New("nonce already used")
	ErrExpired       = errors.New("intent approval window has expired")
	ErrTokenReused   = errors.New("approval token already used")
	ErrInvalidRoute  = errors.New("approval route is not required for this intent")
	ErrGrantMismatch = errors.New("approval grant is not bound to the current action hash and policy version")
	ErrInvalidInput  = errors.New("invalid intent repository input")

	// ErrSameApprover means that the rules demand another person for each route.
	ErrSameApprover = errors.New("the same person already approved another route of this round")
	// ErrSlotLost means that the action does not hold its idempotency slot and
	// must not be sent.
	ErrSlotLost = errors.New("the action does not hold its idempotency slot")
	// ErrCredentialLive means that the downstream could still accept the request,
	// so nobody can say yet that it had no effect.
	ErrCredentialLive = errors.New("the execution credential may still be accepted")
)

// ConflictError reports the current state and version when a CAS update
// affected no rows (for example a second approver or a concurrent executor).
type ConflictError struct {
	Current        staging.State
	CurrentVersion uint64
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("intent state conflict: current state is %s", e.Current)
}

func (e *ConflictError) Is(target error) bool { return target == ErrConflict }
