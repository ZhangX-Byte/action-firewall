package anchor

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
)

// Checker recomputes audit chains and anchors. It reads page by page, so its memory does
// not grow with the log, and it goes on after a break: an investigation needs all of them.
// It may run next to live traffic. Every error it returns means that it could not check.
type Checker struct {
	Store Store
	// Found is told of every break.
	Found func(detail string)

	Anchors, Chains, Events, Breaks uint64
}

func (c *Checker) broken(format string, args ...any) {
	c.Breaks++
	if c.Found != nil {
		c.Found(fmt.Sprintf(format, args...))
	}
}

// VerifyChain verifies the events of the chain of head that come after it, up to the seq
// through, or all if that is 0. It returns the last good head, next to an error that is
// audit.ErrBrokenChain or says that the events could not be read.
func VerifyChain(ctx context.Context, log ports.AuditLog, head audit.ChainHead, through uint64) (audit.ChainHead, error) {
	for {
		limit := ports.MaxBatch
		if through > 0 {
			if head.Seq >= through {
				return head, nil
			}
			limit = int(min(uint64(limit), through-head.Seq))
		}
		records, err := log.AuditChain(ctx, head.TenantID, head.ActionID, head.Seq, limit)
		if err != nil {
			return head, err
		}
		if head, err = audit.VerifyChain(head, records); err != nil || len(records) < limit {
			return head, err
		}
	}
}

// All checks the first anchor to the latest one. The chains themselves are not read again.
func (c *Checker) All(ctx context.Context) error {
	last, _, err := c.Store.LastVerification(ctx)
	if err != nil {
		return err
	}
	latest, found, err := c.latest(ctx, last)
	if err != nil || !found {
		return err
	}
	return c.walk(ctx, time.Time{}, latest.Hour, nil, nil)
}

// latest also notices that anchors are gone that a former verification has seen.
func (c *Checker) latest(ctx context.Context, last ports.Verification) (ports.Anchor, bool, error) {
	latest, found, err := c.Store.LatestAnchor(ctx)
	if err != nil {
		return latest, found, err
	}
	switch {
	case !found && !last.Through.IsZero():
		c.broken("all audit anchors are gone; the last verification has seen those up to hour %s", stamp(last.Through))
	case found && last.Through.After(latest.Hour):
		c.broken("the audit anchors after hour %s are gone; the last verification has seen those up to hour %s", stamp(latest.Hour), stamp(last.Through))
	}
	return latest, found, nil
}

// walk checks the anchors after one hour up to another one. For the hours that events names it
// also verifies what was new in their chains. It calls done after each hour.
func (c *Checker) walk(ctx context.Context, after, to time.Time, events func(hour time.Time) bool, done func(hour time.Time)) error {
	var previous ports.Anchor // of after; without a root if it is gone
	if after.IsZero() {
		previous.Root = audit.ZeroHash
	} else {
		at, err := c.Store.ListAnchors(ctx, after.Add(-time.Second), 1)
		if err != nil {
			return err
		}
		if len(at) > 0 && at[0].Hour.Equal(after) {
			previous = at[0]
		} else {
			c.broken("the audit anchor of hour %s is gone", stamp(after))
		}
	}
	for {
		page, err := c.Store.ListAnchors(ctx, after, ports.MaxBatch)
		if err != nil {
			return err
		}
		for _, a := range page {
			if a.Hour.After(to) {
				return nil
			}
			next := previous.Hour.Add(time.Hour)
			switch {
			case !previous.Hour.IsZero() && !a.Hour.Equal(next):
				c.broken("the audit anchors from hour %s to %s are gone", stamp(next), stamp(a.Hour.Add(-time.Hour)))
			case previous.Hour.IsZero() && after.IsZero() && a.PreviousRoot != audit.ZeroHash:
				c.broken("the audit anchors before hour %s are gone", stamp(a.Hour))
			case previous.Root != "" && a.PreviousRoot != previous.Root:
				c.broken("the audit anchor of hour %s does not continue the one before it", stamp(a.Hour))
			}
			if err := c.anchor(ctx, a, events != nil && events(a.Hour)); err != nil {
				return err
			}
			if done != nil {
				done(a.Hour)
			}
			previous, after = a, a.Hour
		}
		if len(page) < ports.MaxBatch {
			return nil
		}
	}
}

// anchor checks one of them against its lines, and the lines against the chains.
func (c *Checker) anchor(ctx context.Context, a ports.Anchor, chains bool) error {
	c.Anchors++
	h := ports.NewAnchorHash(a.PreviousRoot, a.Hour)
	var lines, events uint64
	for after := (audit.ChainHead{}); ; {
		page, err := c.Store.AnchoredChains(ctx, a.Hour, after, ports.MaxBatch)
		if err != nil {
			return err
		}
		for _, line := range page {
			h.Add(line.ChainHead)
			lines++
			events += line.Events
			if line.Stored != line.Hash {
				if err := c.missing(ctx, line); err != nil {
					return err
				}
			}
			if chains {
				if err := c.news(ctx, line); err != nil {
					return err
				}
			}
			after = line.ChainHead
		}
		if len(page) < ports.MaxBatch {
			break
		}
	}
	if h.Root() != a.Root || lines != a.Chains || events != a.Events {
		c.broken("the audit anchor of hour %s does not fit to its chains: one of them was changed", stamp(a.Hour))
	}
	return nil
}

func (c *Checker) missing(ctx context.Context, line ports.AnchoredChain) error {
	chain, hour := line.TenantID+"/"+line.ActionID, stamp(line.Hour)
	if line.Stored != "" {
		c.broken("%s was written anew: event %d is not the one of the anchor of hour %s", chain, line.Seq, hour)
		return nil
	}
	left, err := c.Store.AuditChain(ctx, line.TenantID, line.ActionID, 0, 1)
	if err != nil && !errors.Is(err, audit.ErrBrokenChain) {
		return err
	}
	if len(left) == 0 && err == nil {
		c.broken("%s is gone: it had %d events in the anchor of hour %s", chain, line.Seq, hour)
	} else {
		c.broken("%s was cut: event %d of the anchor of hour %s is gone", chain, line.Seq, hour)
	}
	return nil
}

// news verifies the events that no earlier anchor has seen. Those before them were verified
// with an earlier anchor.
func (c *Checker) news(ctx context.Context, line ports.AnchoredChain) error {
	c.Chains++
	head := audit.ChainHead{TenantID: line.TenantID, ActionID: line.ActionID}
	if known := line.Seq - min(line.Events, line.Seq); known > 0 {
		before, err := c.Store.AuditChain(ctx, line.TenantID, line.ActionID, known-1, 1)
		if err != nil && !errors.Is(err, audit.ErrBrokenChain) {
			return err
		}
		if len(before) == 1 && before[0].Seq == known {
			head = before[0].Head()
		} // else from the start, which says what is wrong
	}
	from := head.Seq
	end, err := VerifyChain(ctx, c.Store, head, line.Seq)
	c.Events += end.Seq - from
	if errors.Is(err, audit.ErrBrokenChain) {
		c.broken("%v", err)
		return nil
	}
	return err
}

// ---------------------------------------------------------------------------
// The copy

// copyLag is how many of the latest anchors a copy may lack: it is written after them.
const copyLag = 2 * time.Hour

// Compare checks the anchors against their copy. missing says which of them the copy lacks,
// so that nobody could compare them; it is empty if there are none.
func (c *Checker) Compare(ctx context.Context, d *Dir) (compared uint64, missing string, err error) {
	days, err := d.days()
	if err != nil {
		return 0, "", err
	}
	// The file is always read before the database: a line is written after its anchor was
	// committed, so an anchor that is not found now is really gone.
	for _, day := range days {
		file, err := d.read(day)
		if err != nil {
			return compared, "", err
		}
		for _, p := range file.problems {
			c.broken("the copy is damaged: %s", p)
		}
		start, _ := time.Parse(dayFormat, day)
		stored := map[time.Time]ports.Anchor{}
		page, err := c.Store.ListAnchors(ctx, start.Add(-time.Second), 24)
		if err != nil {
			return compared, "", err
		}
		for _, a := range page {
			stored[a.Hour.UTC()] = a
		}
		for hour := start; hour.Before(start.AddDate(0, 0, 1)); hour = hour.Add(time.Hour) {
			copied, isCopied := file.anchors[hour]
			a, isStored := stored[hour]
			switch {
			case !isCopied:
			case !isStored:
				c.broken("the audit anchor of hour %s is gone: only the copy has it", stamp(hour))
			case !same(a, copied):
				c.broken("the audit anchor of hour %s was changed: the copy has another one", stamp(hour))
			default:
				compared++
			}
		}
	}

	latest, found, err := c.Store.LatestAnchor(ctx)
	if err != nil || !found {
		return compared, "", err
	}
	var lacks uint64
	var first, last time.Time
	var file dayCopy
	for day, after := "", (time.Time{}); ; {
		page, err := c.Store.ListAnchors(ctx, after, ports.MaxBatch)
		if err != nil {
			return compared, "", err
		}
		for _, a := range page {
			if d2 := a.Hour.UTC().Format(dayFormat); d2 != day {
				if file, err = d.read(d2); err != nil {
					return compared, "", err
				}
				day = d2
			}
			if _, isCopied := file.anchors[a.Hour.UTC()]; !isCopied && !a.Hour.After(latest.Hour.Add(-copyLag)) {
				if lacks++; lacks == 1 {
					first = a.Hour
				}
				last = a.Hour
			}
			after = a.Hour
		}
		if len(page) < ports.MaxBatch {
			break
		}
	}
	if lacks > 0 {
		missing = fmt.Sprintf("the copy lacks %d anchors from hour %s to %s", lacks, stamp(first), stamp(last))
	}
	return compared, missing, nil
}
