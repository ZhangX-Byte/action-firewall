package memory

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
)

// ExpireDueAll expires at most limit intents of any tenant whose approval
// window has passed. A recheck gets mysql.RecheckGrace to finish first.
func (s *Store) ExpireDueAll(_ context.Context, ts time.Time, limit int) (int64, error) {
	t := now(ts)
	s.mu.Lock()
	defer s.mu.Unlock()
	due := s.sweepLocked(limit, func(it staging.Intent) bool {
		switch it.State {
		case staging.PendingApproval, staging.Approved:
			return !t.Before(it.ExpiresAt)
		case staging.Rechecking:
			return !t.Before(it.ExpiresAt) && !t.Before(it.UpdatedAt.Add(mysql.RecheckGrace))
		}
		return false
	})
	for _, it := range due {
		s.expireIfDueLocked(it, t)
	}
	return int64(len(due)), nil
}

// MarkStaleExecutionsUnknown moves at most limit EXECUTING intents of any
// tenant that were last updated before staleBefore to UNKNOWN and returns them.
func (s *Store) MarkStaleExecutionsUnknown(_ context.Context, staleBefore, ts time.Time, limit int) ([]staging.Intent, error) {
	if staleBefore.IsZero() {
		return nil, fmt.Errorf("%w: missing staleBefore", mysql.ErrInvalidInput)
	}
	t, before := now(ts), utc(staleBefore)
	s.mu.Lock()
	defer s.mu.Unlock()
	stale := s.sweepLocked(limit, func(it staging.Intent) bool {
		return it.State == staging.Executing && it.UpdatedAt.Before(before)
	})
	for i, it := range stale {
		it.State = staging.Unknown
		it.FailureClass = staging.FailureDownstreamTimeout
		it.FailureReason = mysql.ReasonExecutionInterrupted
		it.Version++
		it.UpdatedAt = t
		s.intents[pairKey(it.TenantID, it.ActionID)] = cloneIntent(it)
		stale[i] = it
	}
	return stale, nil
}

// sweepLocked returns copies of up to limit matching intents, in the order of
// the index that MySQL scans.
func (s *Store) sweepLocked(limit int, match func(staging.Intent) bool) []staging.Intent {
	if limit <= 0 {
		limit = mysql.DefaultSweepLimit
	}
	var out []staging.Intent
	for _, it := range s.intents {
		if match(it) {
			out = append(out, cloneIntent(it))
		}
	}
	slices.SortFunc(out, func(a, b staging.Intent) int {
		return cmp.Or(cmp.Compare(a.TenantID, b.TenantID), cmp.Compare(a.State, b.State),
			a.ExpiresAt.Compare(b.ExpiresAt), cmp.Compare(a.ActionID, b.ActionID))
	})
	return out[:min(limit, len(out))]
}
