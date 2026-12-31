package ports

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
)

// AuditLog is the append-only record of every action. Appends of one action are
// serialized by the lock on its intent row. Where no intent exists, a store
// repeats an append that lost the race for a sequence number.
type AuditLog interface {
	// AppendAudit appends events that change no action, for example an invalid
	// submission or a refused token. All must belong to the same tenant and
	// action, whose intent need not exist. They are committed together. A used
	// event id is ErrInvalidInput.
	AppendAudit(ctx context.Context, events ...audit.Event) error

	// AuditChain returns up to limit records of one action after afterSeq, in
	// order, for display and for audit.VerifyChain. The limit of this and of
	// AuditHeads is 1 to MaxBatch, else ErrInvalidInput. It returns an
	// *audit.BreakError if a search column does not match its payload.
	AuditChain(ctx context.Context, tenantID, actionID string, afterSeq uint64, limit int) ([]audit.Record, error)

	// AuditHeads returns the ends of up to limit chains of all tenants, ordered by
	// tenant and action id, that come after the given one. Only the tenant and
	// action of after are used; the zero value starts at the beginning. It lets
	// "audit verify" visit every chain.
	AuditHeads(ctx context.Context, after audit.ChainHead, limit int) ([]audit.ChainHead, error)

	// SearchAudit returns one page of a tenant's events and the total number of
	// matches, newest first: by time, then action id, then sequence, all
	// descending. OldestSince selects events at or after that time in ascending
	// order on all three keys. Filters compare exactly, but only the first 128 characters. The limit defaults to 100 and is capped
	// at 1000. A missing TenantID is ErrInvalidInput.
	SearchAudit(context.Context, audit.Query) ([]audit.Event, int, error)

	// ExportAudit calls each for every match newest first, ignoring OldestSince. A
	// positive Limit is the maximum number of events, without a cap; Offset is
	// ignored. Events appended meanwhile may be missing, but none is repeated. No
	// lock is held while each runs, and its error ends the export.
	ExportAudit(ctx context.Context, q audit.Query, each func(audit.Event) error) error
}

// OutboxEvent is one row of outbox_events.
type OutboxEvent struct {
	ID        string
	TenantID  string
	ActionID  string
	Kind      string
	Payload   json.RawMessage
	Attempts  uint32 // deliveries started, this one included
	NextAt    time.Time
	CreatedAt time.Time
	LastError string
}

// Outbox hands out messages that Effects committed. Delivery is at least once.
type Outbox interface {
	// ClaimOutbox returns up to limit messages of one kind that are neither delivered
	// nor dead and whose next_at is not after now, oldest next_at first, skipping locked
	// rows. The limit is 1 to MaxBatch. It sets attempts + 1 and next_at = now +
	// lease: a message whose deliverer dies is due again.
	ClaimOutbox(ctx context.Context, kind string, now time.Time, lease time.Duration, limit int) ([]OutboxEvent, error)

	// MarkDelivered is final and may be repeated. It succeeds even if another
	// deliverer has claimed the message meanwhile, because it did arrive. A dead
	// message is ErrConflict, an unknown or removed one ErrNotFound.
	MarkDelivered(ctx context.Context, eventID string, now time.Time) error

	// RescheduleOutbox sets next_at after a failed delivery.
	RescheduleOutbox(ctx context.Context, f DeliveryFailure, nextAt time.Time) error

	// MarkDead gives up and appends the event to the chain of the action, in one
	// transaction. It locks the intent before the message. An event of another
	// action than the message is ErrInvalidInput.
	MarkDead(ctx context.Context, f DeliveryFailure, now time.Time, event audit.Event) error
}

// DeliveryFailure names a claim by event and Attempts. If the message was
// claimed again, delivered or declared dead since, the call is ErrConflict.
type DeliveryFailure struct {
	EventID  string
	Attempts uint32
	Error    string // redacted, at most 512 characters
}
