package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

func replays(holder staging.Intent, actionHash, actorID string) bool {
	return holder.ActionHash == actionHash && holder.ActorID == actorID
}

func (a Actions) FindReplay(ctx context.Context, q ports.ReplayQuery) (staging.Intent, bool, error) {
	if err := q.Validate(); err != nil {
		return staging.Intent{}, false, err
	}
	for _, key := range []string{q.IdempotencyKey, q.PreviousKey} {
		if key == "" {
			continue
		}
		holder, held, err := a.DB.SlotHolder(ctx, q.TenantID, key, "")
		if err != nil {
			return staging.Intent{}, false, err
		}
		if held && replays(*holder, q.ActionHash, q.ActorID) && !(waiting(*holder) && overdue(*holder, utc(q.Now))) {
			return *holder, true, nil
		}
	}
	return staging.Intent{}, false, nil
}

func (a Actions) StageIntent(ctx context.Context, in ports.StageInput) (ports.StageResult, error) {
	if err := in.Validate(); err != nil {
		return ports.StageResult{}, err
	}
	if err := columns.CheckIntent(in.Intent); err != nil {
		return ports.StageResult{}, err
	}
	facts := ports.FactRecord{SnapshotHash: in.Intent.FactSnapshotHash, SourceVersion: in.Intent.FactSourceVersion, Snapshot: in.Intent.FactSnapshot}
	if err := errors.Join(checkFacts(facts), checkSlotKeys(in.Previous)); err != nil {
		return ports.StageResult{}, err
	}
	var res ports.StageResult
	err := a.DB.InTx(ctx, func(tx Tx) (err error) {
		res, err = stage(ctx, tx, in)
		return err
	})
	if err != nil {
		return ports.StageResult{}, err
	}
	return res, nil
}

func stage(ctx context.Context, tx Tx, in ports.StageInput) (ports.StageResult, error) {
	var none ports.StageResult
	it, now := in.Intent, utc(in.Now)
	if err := (decidedBy{seq: in.PolicySeq}).check(ctx, tx, it.ToolName, now); err != nil {
		return none, err
	}
	slots := []lockedSlot{{key: it.IdempotencyKey, create: true}}
	if in.Previous.Key != "" {
		slots = append(slots, lockedSlot{key: in.Previous.Key, create: true})
	}
	if err := lockSlots(ctx, tx, it.TenantID, slots, now); err != nil {
		return none, err
	}
	l := &ledger{tx: tx, now: now}
	holders, expired, err := lockHolders(ctx, l, it.TenantID, slots, in)
	if err != nil {
		return none, err
	}
	var dc staging.DecisionContext
	dc.Holder, dc.KeySeen = holderOf(holders, it)
	if dc.KeySeen && replays(*dc.Holder, it.ActionHash, it.ActorID) {
		return ports.StageResult{Intent: *dc.Holder, Replayed: true, Context: dc}, nil
	}
	if dc.Counters, err = tx.CountIntents(ctx, in.Counters, it.TenantID, it.ActorID, it.SubjectID, it.ToolName, now, ""); err != nil {
		return none, err
	}
	dc.Usage = l.told(it, in.Limits)
	d, err := in.Decide(dc)
	if err != nil {
		return none, err
	}
	if err := ports.CheckDecision(d, dc.KeySeen, it.ExpiresAt, now); err != nil {
		return none, err
	}
	seen := staging.Reservations{Counters: dc.Counters}
	if d.ClaimSlot {
		if seen.Limits, err = in.Reserved(dc.Usage); err != nil {
			return none, err
		}
		if err := l.reserve(ctx, it, seen.Limits); err != nil {
			return none, err
		}
	}
	row, err := initialRow(it, d, seen, in)
	if err != nil {
		return none, err
	}
	if err := tx.InsertIntent(ctx, row); err != nil {
		return none, err
	}
	if d.ClaimSlot {
		for _, s := range slots {
			if err := tx.SetSlot(ctx, it.TenantID, s.key, Slot{ActionID: it.ActionID, KeyID: in.KeyID}, now); err != nil {
				return none, err
			}
		}
	}
	stored, err := announce(ctx, tx, row, now, effects{fn: in.Effects})
	if err != nil {
		return none, err
	}
	return ports.StageResult{Intent: stored, Expired: expired, Context: dc}, nil
}

// lockHolders locks the usage rows of the submission and the holders of the slots, and
// expires those that are overdue. The holders have the order of the slots.
func lockHolders(ctx context.Context, l *ledger, tenantID string, slots []lockedSlot, in ports.StageInput) (holders, expired []staging.Intent, err error) {
	var ids []string
	for _, s := range slots {
		if s.ActionID != "" && !slices.Contains(ids, s.ActionID) {
			ids = append(ids, s.ActionID)
		}
	}
	var held []ports.UsageKey
	for _, id := range ids { // which release their reservations if they are overdue
		holder, err := l.tx.Intent(ctx, tenantID, id, false)
		if err != nil {
			return nil, nil, fmt.Errorf("read the slot holder %s: %w", id, err)
		}
		held = append(held, ports.UsageKeysOf(holder)...)
	}
	if err := l.lock(ctx, in.UsageKeys(), held); err != nil {
		return nil, nil, err
	}
	locked := map[string]staging.Intent{}
	inOrder := slices.Sorted(slices.Values(ids))
	for _, id := range inOrder {
		if locked[id], err = l.tx.Intent(ctx, tenantID, id, true); err != nil {
			return nil, nil, fmt.Errorf("lock the slot holder %s: %w", id, err)
		}
	}
	for _, id := range inOrder {
		if holder := locked[id]; waiting(holder) && overdue(holder, l.now) {
			if holder, err = update(ctx, l, holder, expire(holder, l.now), effects{fn: in.Effects}); err != nil {
				return nil, nil, err
			}
			locked[id], expired = holder, append(expired, holder)
		}
	}
	for _, id := range ids {
		holders = append(holders, locked[id])
	}
	return holders, expired, nil
}

// holderOf chooses the holder that a new action meets, and says whether it blocks. The
// first one is that of the current key, if this has one.
func holderOf(holders []staging.Intent, it staging.Intent) (*staging.Intent, bool) {
	var first *staging.Intent
	for i, h := range holders {
		if staging.ReleasesIdempotencySlot(h.State, h.FailureClass) {
			continue
		}
		if replays(h, it.ActionHash, it.ActorID) {
			return &holders[i], true
		}
		if first == nil {
			first = &holders[i]
		}
	}
	if first != nil || len(holders) == 0 {
		return first, first != nil
	}
	return &holders[0], false
}

// initialRow copies only what a submitter may set.
func initialRow(it staging.Intent, d staging.InitialDecision, seen staging.Reservations, in ports.StageInput) (staging.Intent, error) {
	now := utc(in.Now)
	row := staging.Intent{
		TenantID: it.TenantID, ActionID: it.ActionID, ActorID: it.ActorID, SubjectID: it.SubjectID, ToolName: it.ToolName,
		IdempotencyKey: it.IdempotencyKey, NonceHash: it.NonceHash, ActionHash: it.ActionHash, PolicyVersion: it.PolicyVersion,
		ActionPayload: it.ActionPayload, FactSnapshotHash: it.FactSnapshotHash, FactSourceVersion: it.FactSourceVersion,
		FactSnapshot: columns.FactSnapshot(it.FactSnapshot), ResultPayload: columns.JSON(d.ResultPayload),
		State: d.State, FailureReason: columns.FailureReason(d.FailureReason), RequiredRoutes: d.RequiredRoutes,
		ExpiresAt: utc(it.ExpiresAt), ApprovalRound: 1, CreatedAt: now, UpdatedAt: now,
	}
	if d.State == staging.Approved {
		row = permit(row, d.PermitUntil, now)
		row.Version = 0
	}
	if d.State == staging.PendingApproval {
		startRound(&row, now)
	}
	if len(seen.Counters)+len(seen.Limits) > 0 {
		var err error
		if row.Reservations, err = json.Marshal(seen); err != nil {
			return staging.Intent{}, err
		}
	}
	if d.ApprovalRules != nil {
		var err error
		if row.ApprovalRules, err = json.Marshal(d.ApprovalRules); err != nil {
			return staging.Intent{}, errors.Join(ports.ErrInvalidDecision, err)
		}
	}
	return row, nil
}
