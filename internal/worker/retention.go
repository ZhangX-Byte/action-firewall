package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
)

const (
	// A batch is small enough to hold its locks for moments only, and the pause lets others
	// have the database in between.
	purgeBatch = 500
	purgePause = 100 * time.Millisecond
	// maxPurgeBatches ends a round. What is left waits for the next one.
	maxPurgeBatches = 200
)

// Retention removes delivered messages after a while and usage windows that nobody needs any
// more (ADR 0001 section 11). It has to be the Run of a Job.
type Retention struct {
	Store ports.Retention
	// Outbox is how long a delivered message stays.
	Outbox time.Duration
	Now    func() time.Time
}

func (r Retention) Run(ctx context.Context) error {
	messages, err := r.purge(ctx, func(now time.Time) (int, error) {
		return r.Store.PurgeOutbox(ctx, ports.PurgeOutboxInput{DeliveredBefore: now.Add(-r.Outbox), Limit: purgeBatch})
	})
	if err != nil {
		err = fmt.Errorf("remove delivered messages: %w", err)
	}
	windows, failed := r.purge(ctx, func(now time.Time) (int, error) {
		return r.Store.PurgeUsage(ctx, ports.PurgeUsageInput{Now: now, Limit: purgeBatch})
	})
	if failed != nil {
		err = errors.Join(err, fmt.Errorf("remove ended usage windows: %w", failed))
	}
	if messages+windows > 0 {
		slog.Info("action-firewall removed old rows", "messages", messages, "usage_windows", windows)
	}
	return err
}

func (r Retention) purge(ctx context.Context, batch func(time.Time) (int, error)) (total int, err error) {
	for range maxPurgeBatches {
		n, err := batch(r.Now())
		total += n
		if err != nil || n < purgeBatch {
			return total, err
		}
		select {
		case <-ctx.Done():
			return total, ctx.Err()
		case <-time.After(purgePause):
		}
	}
	return total, nil
}
