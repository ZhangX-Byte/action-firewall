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

	Version   uint64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Dimension selects which principal a counter groups by.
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
	ExecutorID     string
	AttemptID      string
	// ClaimSlot makes this intent the holder of the idempotency slot.
	ClaimSlot bool
}

// DecisionContext is passed to the orchestrator's decision callback.
type DecisionContext struct {
	// Holder is the intent currently holding the idempotency slot, if any.
	Holder *Intent
	// KeySeen is true when Holder still blocks a new execution.
	KeySeen  bool
	Counters map[string]int64
}
