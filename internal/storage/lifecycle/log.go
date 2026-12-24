package lifecycle

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

// checkEvent checks what audit.Seal does not know: the columns.
func checkEvent(ev audit.Event) error {
	if !columns.ValidUTF8ID(ev.TenantID) || !columns.ValidASCIIID(ev.ActionID) || ev.EventID != "" && !columns.ValidASCIIID(ev.EventID) || !columns.ValidASCII(ev.EventType, 64) {
		return fmt.Errorf("audit event %q has a malformed tenant, action, event id or type", ev.EventType)
	}
	return nil
}

// appendEvents continues the chain of one action.
func appendEvents(ctx context.Context, tx Tx, events []audit.Event) error {
	if len(events) == 0 {
		return nil
	}
	head, err := tx.AuditHead(ctx, events[0].TenantID, events[0].ActionID)
	if err != nil {
		return err
	}
	for _, ev := range events {
		r, err := audit.Seal(head, ev)
		if err != nil {
			return err
		}
		if err := tx.InsertAudit(ctx, r, ev); err != nil {
			return err
		}
		head = r.Head()
	}
	return nil
}

func (a Actions) AppendAudit(ctx context.Context, events ...audit.Event) error {
	if len(events) == 0 {
		return invalid("no audit events")
	}
	first := events[0]
	for _, ev := range events {
		if ev.TenantID != first.TenantID || ev.ActionID != first.ActionID {
			return invalid("audit events of more than one action")
		}
		if err := checkEvent(ev); err != nil {
			return fmt.Errorf("%w: %w", ports.ErrInvalidInput, err)
		}
	}
	return a.DB.InTx(ctx, func(tx Tx) error {
		if err := lockAction(ctx, tx, first.TenantID, first.ActionID); err != nil {
			return err
		}
		if err := appendEvents(ctx, tx, events); err != nil {
			return takenInput(err)
		}
		return nil
	})
}

func takenInput(err error) error {
	if errors.Is(err, ErrTaken) {
		return fmt.Errorf("%w: %w", ports.ErrInvalidInput, err)
	}
	return err
}

// lockAction serializes appends to the chain of an action, which may be unknown.
func lockAction(ctx context.Context, tx Tx, tenantID, actionID string) error {
	if _, err := tx.Intent(ctx, tenantID, actionID, true); err != nil && !errors.Is(err, ports.ErrNotFound) {
		return err
	}
	return nil
}

func post(ctx context.Context, tx Tx, it staging.Intent, m ports.OutboxMessage, now time.Time) error {
	if m.ID == "" {
		m.ID = "msg_" + strings.ToLower(rand.Text())
	}
	if !columns.ValidASCIIID(m.ID) || !columns.ValidASCII(m.Kind, 64) || !utf8.Valid(m.Payload) {
		return fmt.Errorf("%w: outbox message %q has a malformed id, kind or payload", ports.ErrInvalidEffects, m.Kind)
	}
	at := now
	if !m.NotBefore.IsZero() {
		at = utc(m.NotBefore)
	}
	return tx.InsertMessage(ctx, Message{OutboxEvent: ports.OutboxEvent{ID: m.ID, TenantID: it.TenantID, ActionID: it.ActionID,
		Kind: m.Kind, Payload: m.Payload, NextAt: at, CreatedAt: now}})
}

func (a Actions) ClaimOutbox(ctx context.Context, kind string, now time.Time, lease time.Duration, limit int) ([]ports.OutboxEvent, error) {
	if kind == "" || now.IsZero() || lease <= 0 || limit <= 0 || limit > ports.MaxBatch {
		return nil, invalid("a claim needs a kind, a time, a lease and a limit up to %d", ports.MaxBatch)
	}
	now = utc(now)
	var out []ports.OutboxEvent
	err := a.DB.InTx(ctx, func(tx Tx) error {
		out = nil
		due, err := tx.DueMessages(ctx, kind, now, limit)
		if err != nil {
			return err
		}
		for _, m := range due {
			m.Attempts++
			m.NextAt = utc(now.Add(lease))
			if err := tx.UpdateMessage(ctx, m); err != nil {
				return err
			}
			out = append(out, m.OutboxEvent)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (a Actions) MarkDelivered(ctx context.Context, eventID string, now time.Time) error {
	if eventID == "" || now.IsZero() {
		return invalid("an event id and a time are required")
	}
	return a.DB.InTx(ctx, func(tx Tx) error {
		m, err := tx.Message(ctx, eventID, true)
		switch {
		case err != nil:
			return err
		case m.DeadAt != nil:
			return fmt.Errorf("%w: message %s was given up", ports.ErrConflict, eventID)
		case m.DeliveredAt != nil:
			return nil
		}
		m.DeliveredAt = timePtr(now)
		return tx.UpdateMessage(ctx, m)
	})
}

// claimed returns the message if the failure belongs to its latest claim.
func claimed(ctx context.Context, tx Tx, f ports.DeliveryFailure, lock bool) (Message, error) {
	m, err := tx.Message(ctx, f.EventID, lock)
	if err != nil {
		return Message{}, err
	}
	if m.DeliveredAt != nil || m.DeadAt != nil || m.Attempts != f.Attempts {
		return Message{}, fmt.Errorf("%w: attempt %d of message %s is outdated", ports.ErrConflict, f.Attempts, f.EventID)
	}
	m.LastError = columns.LastError(f.Error)
	return m, nil
}

func (a Actions) RescheduleOutbox(ctx context.Context, f ports.DeliveryFailure, nextAt time.Time) error {
	if f.EventID == "" || nextAt.IsZero() {
		return invalid("an event id and the next time are required")
	}
	return a.DB.InTx(ctx, func(tx Tx) error {
		m, err := claimed(ctx, tx, f, true)
		if err != nil {
			return err
		}
		m.NextAt = utc(nextAt)
		return tx.UpdateMessage(ctx, m)
	})
}

func (a Actions) MarkDead(ctx context.Context, f ports.DeliveryFailure, now time.Time, event audit.Event) error {
	if f.EventID == "" || now.IsZero() {
		return invalid("an event id and a time are required")
	}
	if err := checkEvent(event); err != nil {
		return fmt.Errorf("%w: %w", ports.ErrInvalidInput, err)
	}
	return a.DB.InTx(ctx, func(tx Tx) error {
		// The message comes last in the lock order, so it is read twice.
		m, err := claimed(ctx, tx, f, false)
		if err != nil {
			return err
		}
		if m.TenantID != event.TenantID || m.ActionID != event.ActionID {
			return invalid("the audit event belongs to another action than the message")
		}
		if err := lockAction(ctx, tx, m.TenantID, m.ActionID); err != nil {
			return err
		}
		if err := appendEvents(ctx, tx, []audit.Event{event}); err != nil {
			return takenInput(err)
		}
		if m, err = claimed(ctx, tx, f, true); err != nil {
			return err
		}
		m.DeadAt = timePtr(now)
		return tx.UpdateMessage(ctx, m)
	})
}
