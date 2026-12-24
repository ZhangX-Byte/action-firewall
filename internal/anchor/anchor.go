// Package anchor closes the hourly anchors of the audit log, copies them to where an
// attacker on the database cannot change them, and verifies chains and anchors (ADR 0001
// section 11, "Audit anchors").
package anchor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/webhook"
)

// Store is what this package needs of ports.Store.
type Store interface {
	ports.AuditLog
	ports.Anchors
}

// copyGrace is how long the worker that has closed an anchor has the directory to itself.
// Two that write at the same time would only repeat a line.
const copyGrace = time.Minute

// Closer closes every hour that is over and brings the anchors to their sinks.
type Closer struct {
	Store   Store
	Dir     *Dir // may be nil
	Webhook bool // leave a message for Webhook in the transaction of each anchor
	Now     func() time.Time
}

// Close closes all missed hours in order. A failing directory holds up no anchor: it gets
// the missing lines later.
func (c Closer) Close(ctx context.Context) error {
	var outbox func(ports.Anchor) ([]ports.OutboxMessage, error)
	if c.Webhook {
		outbox = message
	}
	var failed error
	closed := 0
	for {
		a, more, err := c.Store.CloseAnchor(ctx, ports.CloseAnchorInput{Now: c.Now(), Outbox: outbox})
		if err != nil {
			failed = fmt.Errorf("close an audit anchor: %w", err)
		}
		if err != nil || !more {
			break
		}
		closed++
		slog.Info("action-firewall closed an audit anchor", "hour", a.Hour.Format(time.RFC3339), "chains", a.Chains, "root", a.Root)
	}
	if c.Dir == nil {
		return failed
	}
	until := c.Now()
	if closed == 0 {
		until = until.Add(-copyGrace)
	}
	if err := c.Dir.Sync(ctx, c.Store, until); err != nil {
		failed = errors.Join(failed, fmt.Errorf("copy the audit anchors: %w", err))
	}
	return failed
}

// ---------------------------------------------------------------------------
// The webhook

// Message is the kind of the outbox messages that carry an anchor.
const Message = "anchor"

const (
	sendTimeout  = 15 * time.Second
	storeTimeout = 10 * time.Second
	// The schedule of ADR 0001 section 8.
	maxAttempts = 12
	firstDelay  = 5 * time.Second
	maxDelay    = 15 * time.Minute
)

// Body is what the receiver gets, signed like every webhook.
type Body struct {
	EventID string `json:"event_id"`
	Type    string `json:"type"` // "audit.anchor"
	ports.Anchor
}

func message(a ports.Anchor) ([]ports.OutboxMessage, error) {
	payload, err := json.Marshal(a)
	return []ports.OutboxMessage{{Kind: Message, Payload: payload}}, err
}

// Webhook delivers claimed messages of the kind Message.
type Webhook struct {
	Outbox ports.Outbox
	To     interface {
		Send(ctx context.Context, eventID string, body []byte) error
	}
	KeyID string // of the secret that signs, for the log
	Now   func() time.Time
	Told  func(result string) // counts sent, retry and dead; may be nil
}

// Deliver sends one message and records what became of it. If that fails it is sent again
// after its lease.
func (w Webhook) Deliver(ctx context.Context, m ports.OutboxEvent) error {
	told := func(result string) {
		if w.Told != nil {
			w.Told(result)
		}
	}
	sending, cancel := context.WithTimeout(ctx, sendTimeout)
	failure := w.send(sending, m)
	cancel()
	ctx, cancel = context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	now := w.Now()
	if failure == nil {
		told("sent")
		return w.Outbox.MarkDelivered(ctx, m.ID, now)
	}
	reason := "delivery_failed" // another error may contain the address
	var coded *webhook.Error
	if errors.As(failure, &coded) {
		reason = coded.Reason
	}
	f := ports.DeliveryFailure{EventID: m.ID, Attempts: m.Attempts, Error: reason}
	var err error
	if !webhook.IsPermanent(failure) && m.Attempts < maxAttempts {
		delay := min(firstDelay<<min(max(m.Attempts, 1)-1, 16), maxDelay)
		told("retry")
		err = w.Outbox.RescheduleOutbox(ctx, f, now.Add(delay))
	} else if err = w.Outbox.MarkDead(ctx, f, now, audit.Event{
		OccurredAt: now, EventType: "notification.failed", TenantID: release.AuditTenant, ActionID: ports.AnchorAudit, Reason: reason,
		Details: map[string]any{"kind": Message, "attempts": m.Attempts, "status": reason},
	}); err == nil {
		told("dead")
		slog.Error("action-firewall gives up a message that its receiver has not accepted", "kind", Message, "event_id", m.ID, "attempts", m.Attempts, "reason", reason, "key_id", w.KeyID)
	}
	if errors.Is(err, ports.ErrConflict) {
		return nil // another deliverer was faster
	}
	return err
}

func (w Webhook) send(ctx context.Context, m ports.OutboxEvent) error {
	body := Body{EventID: m.ID, Type: "audit.anchor"}
	if json.Unmarshal(m.Payload, &body.Anchor) != nil {
		return &webhook.Error{Reason: "unreadable_payload", Permanent: true}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return &webhook.Error{Reason: "unreadable_payload", Permanent: true}
	}
	return w.To.Send(ctx, m.ID, raw)
}
