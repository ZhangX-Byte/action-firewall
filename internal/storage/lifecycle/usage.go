package lifecycle

import (
	"context"
	"slices"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// ledger holds the usage rows that a transaction has locked, with the sums they
// have by now.
type ledger struct {
	tx   Tx
	now  time.Time
	rows []usageRow
}

type usageRow struct {
	ports.Usage
	missing bool
}

func (l *ledger) row(key ports.UsageKey) *usageRow {
	i := slices.IndexFunc(l.rows, func(r usageRow) bool { return r.Compare(key) == 0 })
	if i < 0 {
		return nil
	}
	return &l.rows[i]
}

// lock takes the rows that are not locked yet, in lock order. Those of create are
// created if they are missing.
func (l *ledger) lock(ctx context.Context, create, others []ports.UsageKey) error {
	for _, key := range ports.LockOrder(create, others) {
		if l.row(key) != nil {
			continue
		}
		u, found, err := l.tx.LockUsage(ctx, key)
		if err == nil && !found && slices.ContainsFunc(create, func(k ports.UsageKey) bool { return k.Compare(key) == 0 }) {
			if err = l.tx.CreateUsage(ctx, key, l.now); err == nil {
				u, found, err = l.tx.LockUsage(ctx, key)
			}
		}
		if err != nil {
			return err
		}
		u.UsageKey = key
		l.rows = append(l.rows, usageRow{Usage: u, missing: !found})
	}
	return nil
}

func (l *ledger) set(ctx context.Context, row *usageRow, u ports.Usage) error {
	u.UpdatedAt = l.now
	row.Usage = u
	return l.tx.UpdateUsage(ctx, u)
}

// told returns the sums for the policy, nil without limits.
func (l *ledger) told(it staging.Intent, limits []staging.LimitReservation) map[string]int64 {
	if len(limits) == 0 {
		return nil
	}
	usage := make(map[string]int64, len(limits))
	for _, r := range limits {
		usage[r.Name] = l.row(ports.UsageKeyOf(it, r)).Sum()
	}
	return usage
}

// reserve adds the amounts of a new action. Its rows are locked.
func (l *ledger) reserve(ctx context.Context, it staging.Intent, limits []staging.LimitReservation) error {
	for _, r := range limits {
		row := l.row(ports.UsageKeyOf(it, r))
		if err := l.set(ctx, row, row.Reserve(r.Amount)); err != nil {
			return err
		}
	}
	return nil
}

// move settles or releases what an action has reserved if its change calls for it.
// Every changed row goes through here. The rows should be locked before the intent
// is; one that is not is locked now, which is as safe but may end in a deadlock.
func (l *ledger) move(ctx context.Context, before, after staging.Intent) error {
	from, to := staging.ReservationOf(before.State, before.FailureClass), staging.ReservationOf(after.State, after.FailureClass)
	if from == to {
		return nil
	}
	if err := l.lock(ctx, nil, ports.UsageKeysOf(before)); err != nil {
		return err
	}
	seen, _ := staging.ParseReservations(before.Reservations) // unreadable means none
	for _, r := range seen.Limits {
		row := l.row(ports.UsageKeyOf(before, r))
		u := row.Change(from, to, r.Amount)
		if row.missing || u == row.Usage {
			continue
		}
		if err := l.set(ctx, row, u); err != nil {
			return err
		}
	}
	return nil
}

// holds says whether an action in this state keeps its reservations as they are.
func holds(to staging.State, failureClass string) bool {
	return staging.ReservationOf(to, failureClass) == staging.ReservationHeld
}
