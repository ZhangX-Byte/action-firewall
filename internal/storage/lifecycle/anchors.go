package lifecycle

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

// Jobs of audit_jobs. VerificationOf reads the second one.
const (
	anchorJob       = "anchors"
	VerificationJob = "verification"
)

// Job is one row of audit_jobs.
type Job struct {
	Name       string
	Owner      string
	LeaseUntil *time.Time
	FinishedAt *time.Time
	Result     json.RawMessage
}

// lockJob is false if somebody else has the row and wait is not set.
func lockJob(ctx context.Context, tx Tx, name string, wait bool) (Job, bool, error) {
	if err := tx.CreateJob(ctx, name); err != nil {
		return Job{}, false, err
	}
	return tx.LockJob(ctx, name, wait)
}

func (a Actions) CloseAnchor(ctx context.Context, in ports.CloseAnchorInput) (ports.Anchor, bool, error) {
	if err := in.Validate(); err != nil {
		return ports.Anchor{}, false, err
	}
	now := utc(in.Now)
	var done ports.Anchor
	closed := false
	err := a.DB.InTx(ctx, func(tx Tx) error {
		done, closed = ports.Anchor{}, false
		if _, free, err := lockJob(ctx, tx, anchorJob, false); err != nil || !free {
			return err
		}
		last, found, err := tx.LatestAnchor(ctx)
		if err != nil {
			return err
		}
		// The start of the latest hour that has been over for long enough.
		hour, from := now.Add(-ports.AnchorDelay).Truncate(time.Hour).Add(-time.Hour), time.Time{}
		if found {
			if !last.Hour.Before(hour) {
				return nil
			}
			hour = last.Hour.Add(time.Hour)
			from = hour.Add(-ports.AnchorLookback)
		}
		an := ports.Anchor{Hour: hour, PreviousRoot: cmp.Or(last.Root, audit.ZeroHash), ClosedAt: now}
		h := ports.NewAnchorHash(an.PreviousRoot, hour)
		if err := tx.AnchorChains(ctx, hour, from, hour.Add(time.Hour), func(c ports.AnchoredChain) {
			an.Chains++
			an.Events += c.Events
			h.Add(c.ChainHead)
		}); err != nil {
			return err
		}
		an.Root = h.Root()
		if err := tx.InsertAnchor(ctx, an); err != nil {
			return err
		}
		if in.Outbox != nil {
			messages, err := in.Outbox(an)
			if err != nil {
				return fmt.Errorf("build the messages of an anchor: %w", err)
			}
			for _, m := range messages {
				if m.Kind == "" || !json.Valid(m.Payload) {
					return fmt.Errorf("%w: outbox message %q needs a kind and a JSON payload", ports.ErrInvalidEffects, m.Kind)
				}
				if err := post(ctx, tx, staging.Intent{TenantID: release.AuditTenant, ActionID: ports.AnchorAudit}, m, now); err != nil {
					return takenEffect(err)
				}
			}
		}
		done, closed = an, true
		return nil
	})
	if err != nil {
		return ports.Anchor{}, false, err
	}
	return done, closed, nil
}

func (a Actions) ClaimVerification(ctx context.Context, in ports.VerificationClaim) (bool, error) {
	if err := in.Validate(); err != nil {
		return false, err
	}
	if err := asciiFields("Owner", in.Owner); err != nil {
		return false, err
	}
	claimed, now := false, utc(in.Now)
	err := a.DB.InTx(ctx, func(tx Tx) error {
		claimed = false
		job, free, err := lockJob(ctx, tx, VerificationJob, false)
		if err != nil || !free || job.LeaseUntil != nil && job.LeaseUntil.After(now) || job.FinishedAt != nil && job.FinishedAt.After(now.Add(-in.Every)) {
			return err
		}
		job.Owner, job.LeaseUntil = in.Owner, timePtr(now.Add(in.Lease))
		claimed = true
		return tx.UpdateJob(ctx, job)
	})
	return claimed && err == nil, err
}

func (a Actions) FinishVerification(ctx context.Context, owner string, v ports.Verification) error {
	if err := v.Validate(); err != nil {
		return err
	}
	v.StartedAt, v.FinishedAt, v.Through = utc(v.StartedAt), utc(v.FinishedAt), utc(v.Through)
	v.Rechecked, v.Reread = utc(v.Rechecked), utc(v.Reread)
	v.Detail = columns.Reason(v.Detail)
	result, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return a.DB.InTx(ctx, func(tx Tx) error {
		job, _, err := lockJob(ctx, tx, VerificationJob, true)
		if err != nil {
			return err
		}
		if owner == "" || job.Owner != owner || job.LeaseUntil == nil {
			return fmt.Errorf("%w: %q does not verify any more", ports.ErrConflict, owner)
		}
		job.Owner, job.LeaseUntil, job.FinishedAt, job.Result = "", nil, &v.FinishedAt, result
		return tx.UpdateJob(ctx, job)
	})
}

// VerificationOf decodes the result of a finished verification.
func VerificationOf(job Job) (v ports.Verification, finished bool, err error) {
	if job.FinishedAt == nil {
		return v, false, nil
	}
	if err := json.Unmarshal(job.Result, &v); err != nil {
		return v, false, fmt.Errorf("read the last verification: %w", err)
	}
	return v, true, nil
}
