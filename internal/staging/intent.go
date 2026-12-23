package staging

import (
	"encoding/json"
	"time"
)

// Intent mirrors one row of action_intents.
type Intent struct {
	TenantID       string
	ActionID       string
	ActorID        string
	SubjectID      string
	ToolName       string
	IdempotencyKey string
	NonceHash      string

	ActionHash    string
	PolicyVersion string

	State         State
	FailureClass  string
	FailureReason string

	ActionPayload  json.RawMessage
	RequiredRoutes []string
	ResultPayload  json.RawMessage

	FactSnapshotHash  string
	FactSourceVersion string
	FactSnapshot      json.RawMessage

	ExecutorID         string
	ExecutionAttemptID string

	ApprovedAt               *time.Time
	ExpiresAt                time.Time
	ManualResolvedBy         string
	ManualResolvedAt         *time.Time
	ManualResolveEvidenceRef string
	QuarantineReviewedBy     string
	QuarantineReviewReason   string
	QuarantineReviewedAt     *time.Time

	// ApprovalRules is raw, so that unreadable rules can be told from none. It is
	// empty for rows written before v0.4; see ParseApprovalRules.
	ApprovalRules json.RawMessage
	// ApprovalRound starts at 1 and grows whenever a recheck asks for approval
	// again. Only grants of the current round count; see CurrentGrants.
	ApprovalRound uint32
	// RoundStartedAt is when people were asked in the current round. It is nil if the
	// round was started before v0.6 part B, and for an action that never asked.
	RoundStartedAt *time.Time
	// EscalatedAt is when somebody was reminded of this round, nil if nobody was.
	EscalatedAt *time.Time
	// Reservations is what the submission saw and set aside. It never changes and is
	// empty for rows written by v0.3; see SeenCounters and SeenUsage.
	Reservations json.RawMessage

	// LeaseOwner and LeaseUntil say who works on a RECHECKING or EXECUTING action
	// and until when. Rows written by v0.3 have none.
	LeaseOwner string
	LeaseUntil *time.Time
	// NextRunAt is when a worker may pick the action up: to claim it in APPROVED,
	// to query the downstream in UNKNOWN. In APPROVED nil means now, in UNKNOWN
	// it means that only a person can resolve the action.
	NextRunAt *time.Time
	// ClaimCount counts claims since the action was last permitted.
	ClaimCount     uint32
	ReconcileCount uint32

	Version   uint64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// PolicyDecision is what the policy said about the action: allow, approve, quarantine or
// deny. It is an estimate that needs only State, FailureReason, RequiredRoutes and
// QuarantineReviewedBy, for a list that must not read the payloads.
func (it Intent) PolicyDecision() string {
	switch {
	case it.State == Quarantined || it.QuarantineReviewedBy != "":
		return "quarantine"
	case it.State == PendingApproval || len(it.RequiredRoutes) > 0:
		return "approve"
	case it.State == Rejected && it.FailureReason == "DUPLICATE_ACTION":
		return "none" // no rule was asked
	case it.State != Rejected || it.FailureReason == "SHADOW_ALLOW" || it.FailureReason == "EXECUTOR_UNAVAILABLE" || it.FailureReason == "CALLER_CANCELLED":
		return "allow"
	}
	return "deny"
}

// Reservations is stored in action_intents.reservations when an action is submitted.
type Reservations struct {
	// Counters are the values that the policy was told.
	Counters map[string]int64 `json:"counters,omitempty"`
	// Limits are the amounts in the usage ledger. Only an action that has taken its
	// idempotency slot has any. What became of them follows from the state of the
	// action, see ReservationOf.
	Limits []LimitReservation `json:"limits,omitempty"`
}

// SeenCounters returns the counters at the time of the submission. A recheck uses
// them again: they say what happened before the action, and a later submission must
// not count against an earlier one. ok is false if the row does not have all of them.
func (it Intent) SeenCounters(specs []CounterSpec) (counters map[string]int64, ok bool) {
	seen, err := ParseReservations(it.Reservations)
	if err != nil {
		return nil, false
	}
	counters = make(map[string]int64, len(specs))
	for _, spec := range specs {
		n, found := seen.Counters[spec.Name]
		if !found {
			return nil, false
		}
		counters[spec.Name] = n
	}
	return counters, true
}

// Dimension selects which principal a counter or a limit groups by. Counters know
// only actor and subject.
type Dimension string

const (
	DimensionActor   Dimension = "actor"
	DimensionSubject Dimension = "subject"
)

// CounterSpec is a predefined, whitelisted time-window count over
// action_intents. Policies reference counters by name only; they can never
// contribute SQL.
type CounterSpec struct {
	Name      string
	Dimension Dimension
	Window    time.Duration
}

var counterSpecs = map[string]CounterSpec{
	"actor_tool_10m":   {"actor_tool_10m", DimensionActor, 10 * time.Minute},
	"actor_tool_1h":    {"actor_tool_1h", DimensionActor, time.Hour},
	"actor_tool_24h":   {"actor_tool_24h", DimensionActor, 24 * time.Hour},
	"subject_tool_10m": {"subject_tool_10m", DimensionSubject, 10 * time.Minute},
	"subject_tool_1h":  {"subject_tool_1h", DimensionSubject, time.Hour},
	"subject_tool_24h": {"subject_tool_24h", DimensionSubject, 24 * time.Hour},
}

// LookupCounter returns the predefined counter with this name.
func LookupCounter(name string) (CounterSpec, bool) {
	spec, ok := counterSpecs[name]
	return spec, ok
}

// IsKnownCounter is suitable for envelope.LoadActionDefinition.
func IsKnownCounter(name string) bool {
	_, ok := counterSpecs[name]
	return ok
}

// InitialDecision is what the orchestrator decides inside the intent creation
// transaction, after the idempotency slot is locked and counters are read.
type InitialDecision struct {
	State          State
	FailureReason  string
	RequiredRoutes []string
	ResultPayload  json.RawMessage
	// ClaimSlot makes this intent the holder of the idempotency slot.
	ClaimSlot bool

	// PermitUntil is the end of the execution window of an APPROVED intent and
	// ApprovalRules its routing constraints. Used by ports.Store only.
	PermitUntil   time.Time
	ApprovalRules *ApprovalRules
}

// DecisionContext is passed to the orchestrator's decision callback.
type DecisionContext struct {
	// Holder is the intent currently holding the idempotency slot, if any.
	Holder *Intent
	// KeySeen is true when Holder still blocks a new execution.
	KeySeen  bool
	Counters map[string]int64
	// Usage is, by limit name, what earlier actions have reserved or settled in the
	// window, without the action itself. A sum beyond an int64 is reported as the
	// largest int64. It is nil if the submission has no limits.
	Usage map[string]int64
}
