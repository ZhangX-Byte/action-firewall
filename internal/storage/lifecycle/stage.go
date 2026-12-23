package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"action-firewall/internal/ports"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/columns"
)

func replays(holder staging.Intent, actionHash, actorID string) bool {
	return holder.ActionHash == actionHash && holder.ActorID == actorID
}

func (a Actions) FindReplay(ctx context.Context, q ports.ReplayQuery) (staging.Intent, bool, error) {
	if err := q.Validate(); err != nil {
		return staging.Intent{}, false, err
	}
	holder, held, err := a.DB.SlotHolder(ctx, q.TenantID, q.IdempotencyKey, "")
	if err != nil || !held || !replays(*holder, q.ActionHash, q.ActorID) || waiting(*holder) && overdue(*holder, utc(q.Now)) {
		return staging.Intent{}, false, err
	}
	return *holder, true, nil
}

func (a Actions) StageIntent(ctx context.Context, in ports.StageInput) (ports.StageResult, error) {
	if err := in.Validate(); err != nil {
		return ports.StageResult{}, err
	}
	if err := columns.CheckIntent(in.Intent); err != nil {
		return ports.StageResult{}, err
	}
	facts := ports.FactRecord{SnapshotHash: in.Intent.FactSnapshotHash, SourceVersion: in.Intent.FactSourceVersion, Snapshot: in.Intent.FactSnapshot}
	if err := checkFacts(facts); err != nil {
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
	if err := tx.CreateSlot(ctx, it.TenantID, it.IdempotencyKey, now); err != nil {
		return none, err
	}
	holderID, err := tx.LockSlot(ctx, it.TenantID, it.IdempotencyKey)
	if err != nil {
		return none, err
	}
	var dc staging.DecisionContext
	var expired *staging.Intent
	if holderID != "" {
		holder, err := tx.Intent(ctx, it.TenantID, holderID, true)
		if err != nil {
			return none, fmt.Errorf("lock the slot holder %s: %w", holderID, err)
		}
		if waiting(holder) && overdue(holder, now) {
			if holder, err = update(ctx, tx, expire(holder, now), now, effects{fn: in.Effects}); err != nil {
				return none, err
			}
			row := holder
			expired = &row
		}
		dc.Holder, dc.KeySeen = &holder, !staging.ReleasesIdempotencySlot(holder.State, holder.FailureClass)
		if dc.KeySeen && replays(holder, it.ActionHash, it.ActorID) {
			return ports.StageResult{Intent: holder, Replayed: true, Context: dc}, nil
		}
	}
	if dc.Counters, err = tx.CountIntents(ctx, in.Counters, it.TenantID, it.ActorID, it.SubjectID, it.ToolName, now, ""); err != nil {
		return none, err
	}
	d, err := in.Decide(dc)
	if err != nil {
		return none, err
	}
	if err := ports.CheckDecision(d, dc.KeySeen, it.ExpiresAt, now); err != nil {
		return none, err
	}
	row, err := initialRow(it, d, dc.Counters, in)
	if err != nil {
		return none, err
	}
	if err := tx.InsertIntent(ctx, row); err != nil {
		return none, err
	}
	if d.ClaimSlot {
		if err := tx.SetSlot(ctx, it.TenantID, it.IdempotencyKey, it.ActionID, now); err != nil {
			return none, err
		}
	}
	stored, err := announce(ctx, tx, row, now, effects{fn: in.Effects})
	if err != nil {
		return none, err
	}
	return ports.StageResult{Intent: stored, Expired: expired, Context: dc}, nil
}

// initialRow copies only what a submitter may set.
func initialRow(it staging.Intent, d staging.InitialDecision, counters map[string]int64, in ports.StageInput) (staging.Intent, error) {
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
	if len(counters) > 0 {
		var err error
		if row.Reservations, err = json.Marshal(staging.Reservations{Counters: counters}); err != nil {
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
