package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
)

func (t tx) CreateSlot(ctx context.Context, tenantID, key string, now time.Time) error {
	if _, err := t.ExecContext(ctx, `
INSERT INTO idempotency_slots (tenant_id, idempotency_key, current_action_id, generation, created_at, updated_at)
VALUES (?, ?, NULL, 0, ?, ?)
ON DUPLICATE KEY UPDATE tenant_id = tenant_id`, tenantID, key, now, now); err != nil {
		return fmt.Errorf("create idempotency slot: %w", err)
	}
	return nil
}

func (t tx) LockSlot(ctx context.Context, tenantID, key string) (lifecycle.Slot, error) {
	var holder, keyID sql.NullString
	err := t.QueryRowContext(ctx, `
SELECT current_action_id, key_id FROM idempotency_slots WHERE tenant_id = ? AND idempotency_key = ? FOR UPDATE`, tenantID, key).Scan(&holder, &keyID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return lifecycle.Slot{}, fmt.Errorf("lock idempotency slot: %w", err)
	}
	return lifecycle.Slot{ActionID: holder.String, KeyID: keyID.String}, nil
}

func (t tx) SetSlot(ctx context.Context, tenantID, key string, to lifecycle.Slot, now time.Time) error {
	return t.one(ctx, "claim idempotency slot", `
UPDATE idempotency_slots SET current_action_id = ?, key_id = ?, generation = generation + 1, updated_at = ?
WHERE tenant_id = ? AND idempotency_key = ?`, to.ActionID, nullString(to.KeyID), now, tenantID, key)
}

// MarkSlot does not count rows: the slot may have the id already.
func (t tx) MarkSlot(ctx context.Context, tenantID, key, keyID string) error {
	if _, err := t.ExecContext(ctx, `
UPDATE idempotency_slots SET key_id = ? WHERE tenant_id = ? AND idempotency_key = ?`, keyID, tenantID, key); err != nil {
		return fmt.Errorf("mark idempotency slot: %w", err)
	}
	return nil
}

const (
	slotKeyIDsQuery = `SELECT DISTINCT key_id FROM idempotency_slots WHERE key_id IS NOT NULL ORDER BY key_id`

	slotsQuery = `SELECT tenant_id, idempotency_key, key_id, current_action_id, updated_at FROM idempotency_slots FORCE INDEX (ix_slots_key)
WHERE current_action_id IS NOT NULL AND `
	slotsAfter  = ` AND updated_at >= ? AND (updated_at > ? OR tenant_id > ? OR tenant_id = ? AND idempotency_key > ?)`
	slotsOldest = ` ORDER BY updated_at, tenant_id, idempotency_key LIMIT ?`
	slotsNewest = ` ORDER BY updated_at DESC, tenant_id DESC, idempotency_key DESC LIMIT ?`
)

func (s *Store) SlotKeyIDs(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, slotKeyIDsQuery)
	if err != nil {
		return nil, fmt.Errorf("list slot key ids: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("list slot key ids: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func slotsPage(f ports.SlotFilter) (string, []any) {
	query, args := slotsQuery+`key_id IS NULL`, []any{}
	if f.KeyID != "" {
		query, args = slotsQuery+`key_id = ?`, append(args, f.KeyID)
	}
	if f.Newest {
		return query + slotsNewest, append(args, f.Limit)
	}
	if a := f.After; a != nil {
		at := utc(a.UpdatedAt)
		query, args = query+slotsAfter, append(args, at, at, a.TenantID, a.TenantID, a.Key)
	}
	return query + slotsOldest, append(args, f.Limit)
}

func (s *Store) ListSlots(ctx context.Context, f ports.SlotFilter) ([]ports.Slot, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	if !inASCII(f.KeyID) || f.After != nil && !inASCII(f.After.Key) {
		return nil, nil
	}
	query, args := slotsPage(f)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list slots: %w", err)
	}
	defer rows.Close()
	var out []ports.Slot
	for rows.Next() {
		var slot ports.Slot
		var keyID sql.NullString
		if err := rows.Scan(&slot.TenantID, &slot.Key, &keyID, &slot.ActionID, &slot.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan slot: %w", err)
		}
		slot.KeyID = keyID.String
		out = append(out, slot)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("list slots: %w", err)
	}
	return out, s.addHolders(ctx, out)
}

func (s *Store) addHolders(ctx context.Context, slots []ports.Slot) error {
	ids := make([]ports.IntentID, len(slots))
	for i, slot := range slots {
		ids[i] = ports.IntentID{TenantID: slot.TenantID, ActionID: slot.ActionID}
	}
	holders, err := s.GetIntents(ctx, ids)
	if err != nil {
		return fmt.Errorf("read slot holders: %w", err)
	}
	byID := map[ports.IntentID]*staging.Intent{}
	for i, it := range holders {
		byID[ports.IntentID{TenantID: it.TenantID, ActionID: it.ActionID}] = &holders[i]
	}
	for i, id := range ids {
		slots[i].Holder = byID[id]
	}
	return nil
}
