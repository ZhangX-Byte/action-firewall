package ports

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Both mean that a callback of the core returned something a store must not
// commit. That is a bug of the core and never the fault of a caller.
var (
	ErrInvalidDecision = errors.New("invalid initial decision")
	ErrInvalidEffects  = errors.New("invalid effects")
)

// Effects are the rows committed together with a change of one action. If one of
// them cannot be written, the action does not change either.
type Effects struct {
	// WithWatchHistory optionally finalizes new alert matches after the store
	// reads previous hits under the intent lock. No callback may do I/O.
	WithWatchHistory func(map[string]bool) (Effects, error)
	// Audit events are appended to the chain of the action in this order. At least
	// one must carry the resulting state in Event.State.
	Audit []audit.Event
	// Outbox messages are delivered at least once after the commit.
	Outbox []OutboxMessage
	// Attempt changes the row of the action's ExecutionAttemptID. Each operation
	// says whether it needs, allows or refuses one.
	Attempt *AttemptChange

	// There are no usage changes here: the store derives them from the old and the
	// new state, see Store.
}

// EffectsFunc builds the effects of a change. It receives the row exactly as it
// will be committed, new state and version included, and is called once per
// changed row: an operation that also expires an overdue action calls it for
// that one as well, so it must look at after.State and after.ActionID.
//
// It runs inside the transaction, or under the lock of the memory store. It
// must not call the store or do I/O, and must be free of side effects, because a
// store may repeat a transaction. An error aborts the change and is returned
// wrapped.
type EffectsFunc func(after staging.Intent) (Effects, error)

// OutboxMessage is a message to deliver after the commit. The tenant and action
// are those of the changed row.
type OutboxMessage struct {
	ID        string // the event id receivers deduplicate by; random when empty
	Kind      string
	Payload   json.RawMessage // stored as is: never put secrets or approval tokens in it
	NotBefore time.Time       // zero means at once
}

// AttemptChange has exactly one field set.
type AttemptChange struct {
	Start  *AttemptStart
	Finish *AttemptFinish
	Query  *AttemptQuery
}

// AttemptStart inserts the row, created_at being the time of the operation.
type AttemptStart struct {
	WorkerID            string
	CredentialExpiresAt time.Time
}

// AttemptFinish records the answer. The store derives the outcome from the
// operation with OutcomeOf and sets finished_at to the time of the operation.
type AttemptFinish struct {
	SentAt time.Time       // when the request left; zero when it did not or nobody knows
	Detail json.RawMessage // redacted by the store
}

// AttemptQuery records one read-only query: query_count + 1, last_query_at and
// last_query_result.
type AttemptQuery struct {
	Result string // at most 32 ASCII characters
}

// AttemptOutcome is stored in execution_attempts.outcome. Empty means that no
// answer has arrived yet.
type AttemptOutcome string

const (
	AttemptSucceeded AttemptOutcome = "SUCCEEDED"
	AttemptRejected  AttemptOutcome = "REJECTED"
	AttemptNotSent   AttemptOutcome = "NOT_SENT"
	AttemptUnknown   AttemptOutcome = "UNKNOWN"
)

// OutcomeOf translates the result of an execution, and is false for anything
// that an execution cannot result in.
func OutcomeOf(to staging.State, failureClass string) (AttemptOutcome, bool) {
	switch {
	case to == staging.Succeeded && failureClass == "":
		return AttemptSucceeded, true
	case to == staging.Failed && failureClass == staging.FailureDownstreamRejected:
		return AttemptRejected, true
	case to == staging.Failed && failureClass == staging.FailurePreExecution:
		return AttemptNotSent, true
	case to == staging.Unknown && (failureClass == staging.FailureDownstreamTimeout || failureClass == staging.FailureDownstreamPending):
		return AttemptUnknown, true
	}
	return "", false
}

// AttemptRule says which attempt change belongs to an operation.
type AttemptRule int

const (
	NoAttemptChange AttemptRule = iota
	StartsAttempt               // Start is required
	FinishesAttempt             // Finish is required
	MayQueryAttempt             // Query is optional
)

// BuildEffects calls fn for a changed row and checks the answer. Stores must use
// it for every change, so that both refuse the same mistakes.
func BuildEffects(fn EffectsFunc, after staging.Intent, rule AttemptRule) (Effects, error) {
	if fn == nil {
		return Effects{}, fmt.Errorf("%w: no callback", ErrInvalidEffects)
	}
	fx, err := fn(after)
	if err != nil {
		return Effects{}, fmt.Errorf("build effects of %s: %w", after.State, err)
	}
	for _, ev := range fx.Audit {
		if ev.TenantID != after.TenantID || ev.ActionID != after.ActionID {
			return Effects{}, fmt.Errorf("%w: audit event %q belongs to another action", ErrInvalidEffects, ev.EventType)
		}
	}
	if !slices.ContainsFunc(fx.Audit, func(ev audit.Event) bool { return ev.State == string(after.State) }) {
		return Effects{}, fmt.Errorf("%w: no audit event for %s", ErrInvalidEffects, after.State)
	}
	for _, m := range fx.Outbox {
		if m.Kind == "" || !json.Valid(m.Payload) {
			return Effects{}, fmt.Errorf("%w: outbox message %q needs a kind and a JSON payload", ErrInvalidEffects, m.Kind)
		}
	}
	if err := fx.Attempt.check(after, rule); err != nil {
		return Effects{}, err
	}
	return fx, nil
}

func (c *AttemptChange) check(after staging.Intent, rule AttemptRule) error {
	if c == nil {
		if rule == StartsAttempt || rule == FinishesAttempt {
			return fmt.Errorf("%w: missing attempt change", ErrInvalidEffects)
		}
		return nil
	}
	want := map[AttemptRule]AttemptChange{
		StartsAttempt:   {Start: c.Start},
		FinishesAttempt: {Finish: c.Finish},
		MayQueryAttempt: {Query: c.Query},
	}[rule]
	if *c != want || want == (AttemptChange{}) {
		return fmt.Errorf("%w: attempt change does not fit the operation", ErrInvalidEffects)
	}
	// A query of an execution without an attempt is ignored later.
	if after.ExecutionAttemptID == "" && c.Query == nil {
		return fmt.Errorf("%w: the action has no attempt", ErrInvalidEffects)
	}
	if c.Start != nil && (c.Start.WorkerID == "" || c.Start.CredentialExpiresAt.IsZero()) {
		return fmt.Errorf("%w: attempt needs a worker and a credential expiry", ErrInvalidEffects)
	}
	if c.Query != nil && (c.Query.Result == "" || len(c.Query.Result) > 32) {
		return fmt.Errorf("%w: attempt query needs a short result", ErrInvalidEffects)
	}
	return nil
}
