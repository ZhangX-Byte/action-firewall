package lifecycle

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

func (a Actions) ClaimNext(ctx context.Context, in ports.ClaimInput) ([]staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	if err := asciiFields("WorkerID", in.WorkerID); err != nil {
		return nil, err
	}
	now := utc(in.Now)
	return a.batch(ctx, Due{Kind: Claimable, Now: now}, in.Limit, in.Effects, func(it staging.Intent) staging.Intent {
		return claim(it, in.WorkerID, in.Lease, now)
	})
}

func (a Actions) ClaimIntent(ctx context.Context, in ports.ClaimIntentInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	if err := asciiFields("WorkerID", in.WorkerID); err != nil {
		return staging.Intent{}, err
	}
	return a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.Approved}, now: in.Now, expires: true, holds: true, fx: effects{fn: in.Effects},
		apply: func(s step) (staging.Intent, error) { return claim(s.before, in.WorkerID, in.Lease, s.now), nil }})
}

func claim(it staging.Intent, workerID string, lease time.Duration, now time.Time) staging.Intent {
	it = next(it, staging.Rechecking, "", "", now)
	it.LeaseOwner, it.LeaseUntil = workerID, timePtr(now.Add(lease))
	it.ClaimCount++
	return it
}

func checkFacts(f ports.FactRecord) error {
	if f.SnapshotHash != "" && !columns.ValidHex64(f.SnapshotHash) {
		return invalid("fact snapshot hash must be 64 hex characters")
	}
	if !utf8.ValidString(f.SourceVersion) || utf8.RuneCountInString(f.SourceVersion) > 256 {
		return invalid("fact source version must be UTF-8 and at most 256 characters long")
	}
	return nil
}

// record keeps the evidence of a decision.
func record(it *staging.Intent, facts ports.FactRecord, result json.RawMessage) {
	it.FactSnapshotHash = cmp.Or(facts.SnapshotHash, it.FactSnapshotHash)
	it.FactSourceVersion = cmp.Or(facts.SourceVersion, it.FactSourceVersion)
	if len(facts.Snapshot) > 0 {
		it.FactSnapshot = columns.FactSnapshot(facts.Snapshot)
	}
	if len(result) > 0 {
		it.ResultPayload = columns.JSON(result)
	}
}

// setRules replaces the approval rules unless rules is nil.
func setRules(it *staging.Intent, rules *staging.ApprovalRules) (err error) {
	if rules != nil {
		it.ApprovalRules, err = json.Marshal(rules)
	}
	return err
}

func (a Actions) FinishRecheck(ctx context.Context, in ports.FinishRecheckInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	if err := errors.Join(checkFacts(in.Facts), checkVersion(in.NewVersion)); err != nil {
		return staging.Intent{}, err
	}
	return a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.Rechecking}, now: in.Now, holds: holds(in.To, in.FailureClass), fx: effects{fn: in.Effects},
		policy: &decidedBy{in.PolicySeq, in.NewVersion},
		apply: func(s step) (staging.Intent, error) {
			it := next(s.before, in.To, in.FailureClass, in.FailureReason, s.now)
			it.PolicyVersion = cmp.Or(in.NewVersion, it.PolicyVersion)
			record(&it, in.Facts, in.Evaluation)
			if err := setRules(&it, in.ApprovalRules); err != nil {
				return it, err
			}
			if in.To == staging.PendingApproval {
				it.ApprovalRound = max(it.ApprovalRound, 1) + 1
				it.RequiredRoutes, it.ExpiresAt = in.RequiredRoutes, utc(in.ExpiresAt)
				startRound(&it, s.now)
			}
			return it, nil
		}})
}

func (a Actions) BeginExecution(ctx context.Context, in ports.BeginInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	if err := errors.Join(checkFacts(in.Facts), checkVersion(in.NewVersion), checkSlotKeys(in.Slots...)); err != nil {
		return staging.Intent{}, err
	}
	if err := asciiFields("WorkerID", in.WorkerID, "ExecutorID", in.ExecutorID); err != nil {
		return staging.Intent{}, err
	}
	if !columns.ValidASCIIID(in.AttemptID) {
		return staging.Intent{}, invalid("malformed attempt id")
	}
	return a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.Rechecking}, now: in.Now, expires: true, holds: true,
		fx:     effects{fn: in.Effects, rule: ports.StartsAttempt},
		policy: &decidedBy{in.PolicySeq, in.NewVersion},
		slots:  func(it staging.Intent) ([]lockedSlot, error) { return slotsToExecute(it, in.Slots) },
		apply: func(s step) (staging.Intent, error) {
			if err := s.holdSlots(ctx); err != nil {
				return staging.Intent{}, err
			}
			it := next(s.before, staging.Executing, "", "", s.now)
			it.PolicyVersion = cmp.Or(in.NewVersion, it.PolicyVersion)
			record(&it, in.Facts, in.Evaluation)
			it.ExecutorID, it.ExecutionAttemptID = in.ExecutorID, in.AttemptID
			it.LeaseOwner, it.LeaseUntil = in.WorkerID, timePtr(s.now.Add(in.Lease))
			return it, nil
		}})
}

// finish describes the attempt change of an answer. Validate has checked that the
// outcome exists.
func finish(in ports.SettleInput, late bool) effects {
	outcome, _ := ports.OutcomeOf(in.To, in.FailureClass)
	return effects{fn: in.Effects, rule: ports.FinishesAttempt, outcome: outcome, late: late}
}

func (a Actions) SettleExecution(ctx context.Context, in ports.SettleInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	return a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.Executing}, now: in.Now, holds: holds(in.To, in.FailureClass), fx: finish(in, false),
		apply: func(s step) (staging.Intent, error) {
			if s.before.ExecutionAttemptID != in.AttemptID {
				return staging.Intent{}, ports.ErrConflict
			}
			it := next(s.before, in.To, in.FailureClass, in.FailureReason, s.now)
			it.NextRunAt = timePtr(in.NextRunAt)
			record(&it, ports.FactRecord{}, in.Result)
			return it, nil
		}})
}

func (a Actions) RecordLateResult(ctx context.Context, in ports.SettleInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	now, fx := utc(in.Now), finish(in, true)
	var row staging.Intent
	err := a.DB.InTx(ctx, func(tx Tx) error {
		row = staging.Intent{}
		l := &ledger{tx: tx, now: now}
		it, err := tx.Intent(ctx, in.TenantID, in.ActionID, false)
		if err != nil {
			return err
		}
		if !holds(in.To, in.FailureClass) {
			if err := l.lock(ctx, nil, ports.UsageKeysOf(it)); err != nil {
				return err
			}
		}
		if it, err = tx.Intent(ctx, in.TenantID, in.ActionID, true); err != nil {
			return err
		}
		attempt, err := tx.Attempt(ctx, in.TenantID, in.AttemptID)
		if err != nil {
			return err
		}
		if attempt == nil || attempt.ActionID != it.ActionID {
			return fmt.Errorf("%w: attempt %s", ports.ErrNotFound, in.AttemptID)
		}
		if attempt.Outcome != "" || it.ActionHash != in.ActionHash || it.PolicyVersion != in.PolicyVersion {
			row = it
			return conflict(it)
		}
		evidence := ports.LateResultEvidence + in.AttemptID
		definite := fx.outcome == ports.AttemptSucceeded || fx.outcome == ports.AttemptRejected
		if !definite || staging.ValidateReconciliation(it.State, in.To, in.FailureClass, evidence) != nil {
			row, err = announce(ctx, tx, it, now, fx)
			return err
		}
		after := next(it, in.To, in.FailureClass, in.FailureReason, now)
		after.ManualResolveEvidenceRef = evidence
		record(&after, ports.FactRecord{}, in.Result)
		row, err = update(ctx, l, it, after, fx)
		return err
	})
	return conflictOnly(row, err)
}

func (a Actions) ClaimReconciliations(ctx context.Context, in ports.ReconcileClaim) ([]ports.Reconciliation, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	now := utc(in.Now)
	var out []ports.Reconciliation
	err := a.DB.InTx(ctx, func(tx Tx) error {
		out = nil
		rows, err := tx.DueIntents(ctx, Due{Kind: Queryable, Now: now}, in.Limit)
		if err != nil {
			return err
		}
		for _, it := range rows {
			it.Version++
			it.ReconcileCount++
			it.UpdatedAt, it.NextRunAt = now, timePtr(now.Add(in.Lease))
			if err := tx.UpdateIntent(ctx, it); err != nil {
				return err
			}
			attempt, err := tx.Attempt(ctx, it.TenantID, it.ExecutionAttemptID)
			if err != nil {
				return err
			}
			out = append(out, ports.Reconciliation{Intent: it, Attempt: attempt})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// credentialExpired says whether the downstream refuses the request of the
// action by now. legacyTTL is used for an execution of v0.3; zero means unknown.
func credentialExpired(ctx context.Context, s step, legacyTTL time.Duration) (bool, error) {
	attempt, err := s.tx.Attempt(ctx, s.before.TenantID, s.before.ExecutionAttemptID)
	switch {
	case err != nil:
		return false, err
	case attempt != nil:
		return s.now.After(attempt.CredentialExpiresAt.Add(ports.CredentialSkew)), nil
	}
	return legacyTTL > 0 && s.now.After(s.before.UpdatedAt.Add(legacyTTL+ports.CredentialSkew)), nil
}

func (a Actions) SettleReconciliation(ctx context.Context, in ports.ReconcileInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	return a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.Unknown}, now: in.Now,
		fx: effects{fn: in.Effects, rule: ports.MayQueryAttempt},
		apply: func(s step) (staging.Intent, error) {
			if in.FailureClass == staging.FailureNotApplied {
				if gone, err := credentialExpired(ctx, s, 0); err != nil {
					return staging.Intent{}, err
				} else if !gone {
					return staging.Intent{}, ports.ErrCredentialLive
				}
			}
			it := next(s.before, in.To, in.FailureClass, in.FailureReason, s.now)
			it.ManualResolveEvidenceRef = columns.EvidenceRef(in.EvidenceRef)
			record(&it, ports.FactRecord{}, in.Result)
			return it, nil
		}})
}

func (a Actions) DeferReconciliation(ctx context.Context, in ports.DeferInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	return a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.Unknown}, now: in.Now, holds: true,
		fx: effects{fn: in.Effects, rule: ports.MayQueryAttempt},
		apply: func(s step) (staging.Intent, error) {
			it := next(s.before, staging.Unknown, s.before.FailureClass, s.before.FailureReason, s.now)
			it.NextRunAt = timePtr(in.NextRunAt)
			if in.Unasked {
				it.ReconcileCount = max(it.ReconcileCount, 1) - 1
			}
			return it, nil
		}})
}

func (a Actions) ExpireOverdue(ctx context.Context, in ports.SweepInput) ([]staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	now := utc(in.Now)
	done, err := a.batch(ctx, Due{Kind: Overdue, Now: now}, in.Limit, in.Effects, func(it staging.Intent) staging.Intent { return expire(it, now) })
	if len(done) == in.Limit {
		return done, err
	}
	more, moreErr := a.expireReserved(ctx, now, in.Limit-len(done), in.Effects)
	return append(done, more...), errors.Join(err, moreErr)
}

// expireReserved is for overdue actions with reservations. It finds them, lets go of
// them, and changes each one in a transaction that locks the usage rows first. If
// another sweeper has found the same ones, change notices that an action is not
// waiting any more before it locks anything.
func (a Actions) expireReserved(ctx context.Context, now time.Time, limit int, fn ports.EffectsFunc) ([]staging.Intent, error) {
	var found []staging.Intent
	if err := a.DB.InTx(ctx, func(tx Tx) (err error) {
		found, err = tx.DueIntents(ctx, Due{Kind: Overdue, Now: now, Reserved: true}, limit)
		return err
	}); err != nil {
		return nil, err
	}
	var done []staging.Intent
	var failed []error
	for _, it := range found {
		row, err := a.change(ctx, change{ref: ports.RefOf(it), from: []staging.State{staging.PendingApproval, staging.Approved}, now: now, expires: true,
			fx: effects{fn: fn}, apply: func(step) (staging.Intent, error) { return staging.Intent{}, ports.ErrConflict }})
		switch {
		case errors.Is(err, ports.ErrExpired):
			done = append(done, row)
		case !errors.Is(err, ports.ErrConflict): // which means that it is not due any more
			failed = append(failed, fmt.Errorf("%s/%s: %w", it.TenantID, it.ActionID, err))
		}
		if ctx.Err() != nil {
			break
		}
	}
	return done, errors.Join(failed...)
}

func (a Actions) ReleaseExpiredLeases(ctx context.Context, in ports.LeaseSweepInput) ([]staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	now := utc(in.Now)
	due := Due{Kind: LeaseExpired, Now: now, LegacyRecheck: now.Add(-ports.DefaultRecheckLease), LegacyExecution: utc(now.Add(-in.LegacyExecutionLease))}
	return a.batch(ctx, due, in.Limit, in.Effects, func(it staging.Intent) staging.Intent {
		switch {
		case it.State == staging.Executing:
			it = next(it, staging.Unknown, staging.FailureDownstreamTimeout, ports.ReasonExecutionLeaseExpired, now)
			delay, _ := ports.ReconcileDelay(0)
			it.NextRunAt = timePtr(now.Add(delay))
		case it.ClaimCount >= ports.MaxClaims:
			it = next(it, staging.Quarantined, staging.FailurePreExecution, ports.ReasonRecheckAttemptsExhausted, now)
		default:
			// Not a fresh permit: the deadline and the claims stay.
			it = next(it, staging.Approved, "", "", now)
			it.NextRunAt = &now
		}
		return it
	})
}
