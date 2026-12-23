package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"action-firewall/internal/staging"
)

const (
	// DefaultSweepLimit is the batch size of a sweep called with limit <= 0.
	DefaultSweepLimit = 100
	// ReasonExecutionInterrupted is the failure_reason of an execution that
	// stopped reporting, for example because its process was killed.
	ReasonExecutionInterrupted = "EXECUTION_INTERRUPTED"

	// RecheckGrace is how long a claimed recheck is left alone after its
	// approval window has passed. It must exceed the time a recheck may take.
	RecheckGrace = time.Minute

	// sweepTenantChunk bounds the number of index ranges in one statement.
	sweepTenantChunk = 500
)

// ExpireDueAll expires overdue approval-stage intents of every tenant, at most
// limit of them. Unlike ExpireDue it leaves a recheck alone that may still be
// running: a quarantine is often released after expires_at.
//
// Replicas may call it at the same time: rows locked by another transaction are
// skipped, not waited for. A result below limit means that nothing else was due
// and unlocked.
func (s *Store) ExpireDueAll(ctx context.Context, ts time.Time, limit int) (int64, error) {
	t := now(ts)
	var expired int64
	err := s.sweep(ctx, limit, `state IN ('PENDING_APPROVAL', 'APPROVED', 'RECHECKING') AND expires_at <= ?
AND (state <> 'RECHECKING' OR updated_at <= ?)`, []any{t, t.Add(-RecheckGrace)},
		func(tx *sql.Tx, it staging.Intent) error {
			it, err := expireIfDue(ctx, tx, it, t)
			if err == nil && it.State == staging.Expired {
				expired++
			}
			return err
		})
	if err != nil {
		return 0, fmt.Errorf("expire due intents: %w", err)
	}
	return expired, nil
}

// MarkStaleExecutionsUnknown moves at most limit EXECUTING intents of any
// tenant that were last updated before staleBefore to UNKNOWN and returns them.
// The downstream may have applied the action, so the idempotency slot stays
// held. An executor that reports later loses the version check.
func (s *Store) MarkStaleExecutionsUnknown(ctx context.Context, staleBefore, ts time.Time, limit int) ([]staging.Intent, error) {
	if staleBefore.IsZero() {
		return nil, fmt.Errorf("%w: missing staleBefore", ErrInvalidInput)
	}
	t := now(ts)
	var interrupted []staging.Intent
	err := s.sweep(ctx, limit, "state = 'EXECUTING' AND updated_at < ?", []any{utc(staleBefore)},
		func(tx *sql.Tx, it staging.Intent) error {
			res, err := tx.ExecContext(ctx, `
UPDATE action_intents SET state = 'UNKNOWN', failure_class = ?, failure_reason = ?, version = version + 1, updated_at = ?
WHERE tenant_id = ? AND action_id = ? AND state = 'EXECUTING' AND version = ? AND action_hash = ? AND policy_version = ?`,
				staging.FailureDownstreamTimeout, ReasonExecutionInterrupted, t,
				it.TenantID, it.ActionID, it.Version, it.ActionHash, it.PolicyVersion)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return err
			}
			updated, err := getIntent(ctx, tx, it.TenantID, it.ActionID, false)
			if err != nil {
				return err
			}
			interrupted = append(interrupted, updated)
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("interrupt stale executions: %w", err)
	}
	return interrupted, nil
}

// sweep locks up to limit intents that match cond, which starts with the state
// column and takes condArgs, and calls change for each inside one
// transaction. change receives only the identity, state, version, hashes and
// deadline, and must update through a CAS.
func (s *Store) sweep(ctx context.Context, limit int, cond string, condArgs []any, change func(*sql.Tx, staging.Intent) error) error {
	if s == nil || s.db == nil {
		return errors.New("nil MySQL store")
	}
	if limit <= 0 {
		limit = DefaultSweepLimit
	}
	tenants, err := s.tenantIDs(ctx)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		for chunk := range slices.Chunk(tenants, sweepTenantChunk) {
			batch, err := lockForSweep(ctx, tx, chunk, cond, condArgs, limit)
			if err != nil {
				return err
			}
			for _, it := range batch {
				if err := change(tx, it); err != nil && !errors.Is(err, ErrConflict) {
					return err
				}
			}
			if limit -= len(batch); limit == 0 {
				return nil
			}
		}
		return nil
	})
}

// tenantIDs lists every tenant. ix_intents_state starts with tenant_id and no
// index starts with state, so naming the tenants is what turns a sweep into
// index ranges; the DISTINCT itself is one index dive per tenant.
func (s *Store) tenantIDs(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT tenant_id FROM action_intents`)
	if err != nil {
		return nil, fmt.Errorf("list tenants: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func lockForSweep(ctx context.Context, tx *sql.Tx, tenants []string, cond string, condArgs []any, limit int) ([]staging.Intent, error) {
	args := make([]any, 0, len(tenants)+len(condArgs)+1)
	for _, id := range tenants {
		args = append(args, id)
	}
	args = append(append(args, condArgs...), limit)
	// No ORDER BY: it would sort, and InnoDB would lock every matching row
	// instead of stopping at limit. The index already yields the earliest
	// deadline of a tenant and state first.
	rows, err := tx.QueryContext(ctx, `
SELECT tenant_id, action_id, state, version, action_hash, policy_version, expires_at
FROM action_intents FORCE INDEX (ix_intents_state)
WHERE tenant_id IN (?`+strings.Repeat(", ?", len(tenants)-1)+`) AND `+cond+`
LIMIT ? FOR UPDATE SKIP LOCKED`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []staging.Intent
	for rows.Next() {
		var it staging.Intent
		if err := rows.Scan(&it.TenantID, &it.ActionID, &it.State, &it.Version, &it.ActionHash, &it.PolicyVersion,
			&it.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}
