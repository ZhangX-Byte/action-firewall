package anchor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

const (
	verifyEvery = 24 * time.Hour
	// resumeAfter is the wait after a verification that did not get to its end, for example
	// because its worker was stopped.
	resumeAfter = 10 * time.Minute
	verifyLease = 6 * time.Hour
	// verifyBudget leaves time to store the result before somebody else may start.
	verifyBudget = verifyLease - 15*time.Minute

	maxReported = 50 // breaks in the log; the number is always complete

	// rereadDays is how many runs it takes to read the events of all older hours once more,
	// and rereadLeast how many hours a run reads at least.
	rereadDays  = 30
	rereadLeast = 24
)

// Verifier verifies, for all workers together, once a day what is new since the last time,
// all anchors, and a part of the older events, so that each of them is read about once a month.
//
// The next run starts after the last hour without a break. So a run that was interrupted is
// continued, and a changed event is found again every day: nobody can miss it because one
// result has replaced the other.
type Verifier struct {
	Store Store
	Owner string // another one for each process
	Now   func() time.Time
}

func (v Verifier) Run(ctx context.Context) error {
	last, verified, err := v.Store.LastVerification(ctx)
	if err != nil {
		return err
	}
	if _, found, err := v.Store.LatestAnchor(ctx); err != nil || !found && !verified {
		return err // there is nothing to verify yet
	}
	every := verifyEvery
	if verified && !last.Complete {
		every = resumeAfter
	}
	started := v.Now()
	claimed, err := v.Store.ClaimVerification(ctx, ports.VerificationClaim{Owner: v.Owner, Every: every, Lease: verifyLease, Now: started})
	if err != nil || !claimed {
		return err
	}

	first := ""
	c := &Checker{Store: v.Store}
	c.Found = func(detail string) {
		if first == "" {
			first = detail
		}
		if c.Breaks <= maxReported {
			slog.Error("action-firewall found a broken audit log", "detail", redact.Text(detail))
		}
	}
	result := ports.Verification{StartedAt: started, Through: last.Through, Rechecked: last.Rechecked, Reread: last.Reread}
	limited, cancel := context.WithTimeout(ctx, verifyBudget)
	failure := c.daily(limited, last, &result)
	cancel()

	result.Anchors, result.Chains, result.Events, result.Breaks = c.Anchors, c.Chains, c.Events, c.Breaks
	result.Complete, result.Detail = failure == nil, first
	result.FinishedAt = v.Now()
	if result.FinishedAt.Before(started) {
		result.FinishedAt = started // the clock was set back
	}
	if failure != nil && result.Detail == "" {
		result.Detail = failure.Error()
	}
	storing, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer cancel()
	if err := v.Store.FinishVerification(storing, v.Owner, result); err != nil {
		return fmt.Errorf("store the result of the audit verification: %w", err)
	}
	slog.Info("action-firewall has verified the audit log", "anchors", c.Anchors, "chains", c.Chains, "events", c.Events, "breaks", c.Breaks, "complete", result.Complete)
	if failure != nil && !errors.Is(ctx.Err(), context.Canceled) {
		return fmt.Errorf("verify the audit log: %w", failure)
	}
	return nil // or interrupted by a shutdown, which is no failure
}

// daily moves the hours of the result past everything that is verified and good.
func (c *Checker) daily(ctx context.Context, last ports.Verification, result *ports.Verification) error {
	latest, found, err := c.latest(ctx, last)
	if err != nil || !found {
		return err
	}
	since := last.Through
	if since.Before(latest.Hour) {
		err := c.walk(ctx, since, latest.Hour, always, func(hour time.Time) {
			if c.Breaks == 0 {
				result.Through = hour
			}
		})
		if err != nil || since.IsZero() {
			return err
		}
	}

	// What a former run has verified already.
	old, before := minTime(since, latest.Hour), c.Breaks
	from, to, err := c.reread(ctx, last.Reread, old)
	if err != nil {
		return err
	}
	again := func(hour time.Time) bool { return hour.After(from) && !hour.After(to) }
	if !last.Reread.Equal(from) {
		result.Reread = from
	}
	err = c.walk(ctx, last.Rechecked, old, again, func(hour time.Time) {
		if c.Breaks != before {
			return
		}
		result.Rechecked = hour
		if again(hour) {
			result.Reread = hour
		}
	})
	if err == nil {
		result.Rechecked = time.Time{}
	}
	return err
}

func always(time.Time) bool { return true }

// reread says after which hour, up to which one, the events are read once more.
func (c *Checker) reread(ctx context.Context, last, old time.Time) (from, to time.Time, err error) {
	if last.Before(old) {
		from = last
	} // else it has come round
	first, err := c.Store.ListAnchors(ctx, time.Time{}, 1)
	if err != nil || len(first) == 0 {
		return from, from, err
	}
	hours := old.Sub(first[0].Hour)/time.Hour/rereadDays + 1
	if start := first[0].Hour.Add(-time.Hour); from.Before(start) {
		from = start
	}
	return from, from.Add(max(hours, rereadLeast) * time.Hour), nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
