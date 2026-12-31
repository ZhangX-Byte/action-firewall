package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

// lockHead locks the head of a tool, which is created if it is missing.
func lockHead(ctx context.Context, tx Tx, tool string, lock HeadLock, now time.Time) (release.Head, error) {
	h, found, err := tx.PolicyHead(ctx, tool, lock)
	if err != nil || found {
		return h, err
	}
	if err := tx.CreatePolicyHead(ctx, tool, now); err != nil {
		return release.Head{}, err
	}
	h, _, err = tx.PolicyHead(ctx, tool, lock)
	return h, err
}

func moved(h release.Head) error { return &ports.PolicyMovedError{ToolName: h.ToolName, Seq: h.Seq} }

// decidedBy names the policy that has made a decision.
type decidedBy struct {
	seq     uint64
	version string // the new one of an action whose version was outdated
}

// check locks the head, so that no other policy is activated until the decision is
// stored, and compares it.
func (d decidedBy) check(ctx context.Context, tx Tx, tool string, now time.Time) error {
	h, err := lockHead(ctx, tx, tool, ForDecision, now)
	if err != nil {
		return err
	}
	if h.Seq != d.seq {
		return moved(h)
	}
	if d.version == "" {
		return nil
	}
	current, err := tx.CurrentVersion(ctx, tool, false)
	if err == nil && current.Version != d.version {
		err = fmt.Errorf("%w: %s, which is at %q", ports.ErrVersionNotCurrent, d.version, current.Version)
	}
	return err
}

// checkVersion accepts an empty version.
func checkVersion(version string) error {
	if version != "" && !columns.ValidASCIIID(version) {
		return invalid("malformed policy version")
	}
	return nil
}

func checkTool(tool string) error {
	// The audit chain of the tool needs a valid action id.
	if !columns.ValidASCIIID(tool) || !columns.ValidASCIIID(release.AuditAction(tool)) {
		return invalid("malformed tool name")
	}
	return nil
}

// checkPolicyChange checks what all changes of policies have in common.
func checkPolicyChange(tool, releaseID, by string) error {
	switch {
	case releaseID != "" && !columns.ValidASCIIID(releaseID):
		return invalid("malformed release id")
	case !columns.ValidPerson(by):
		return invalid("a person has at most 128 characters")
	}
	return checkTool(tool)
}

// changePolicy runs fn with the head of the tool locked for a change and commits the
// events that describe what fn has done.
func (a Actions) changePolicy(ctx context.Context, tool string, at time.Time, fn func(Tx, *ports.PolicyChange) error, describe ports.PolicyAuditFunc) (ports.PolicyChange, error) {
	var c ports.PolicyChange
	err := a.DB.InPolicyTx(ctx, func(tx Tx) (err error) {
		c = ports.PolicyChange{}
		if c.Head, err = lockHead(ctx, tx, tool, ForChange, utc(at)); err != nil {
			return err
		}
		current, err := tx.CurrentVersion(ctx, tool, true)
		if err != nil {
			return err
		}
		c.Head.Current, c.Head.CurrentSince, c.Head.Beat = current.Version, current.Since, current.Beat
		if err := fn(tx, &c); err != nil || describe == nil {
			return err
		}
		events, err := ports.BuildPolicyAudit(describe, c)
		if err != nil {
			return err
		}
		return logEvents(ctx, tx, events)
	})
	return c, err
}

func (a Actions) SetCurrentVersion(ctx context.Context, in ports.CurrentVersionInput) (release.Head, bool, error) {
	if err := in.Validate(); err != nil {
		return release.Head{}, false, err
	}
	if err := errors.Join(checkTool(in.ToolName), checkVersion(in.Version)); err != nil {
		return release.Head{}, false, err
	}
	changed := false
	c, err := a.changePolicy(ctx, in.ToolName, in.Now, func(tx Tx, c *ports.PolicyChange) error {
		if changed = false; c.Head.Seq != in.PolicySeq {
			return moved(c.Head)
		}
		seen := ports.SignOfLife{Version: c.Head.Current, Beat: c.Head.Beat}
		if in.Stale != nil && *in.Stale != seen {
			return nil
		}
		if c.Head.Current == in.Version {
			c.Head.Beat++
			_, err := tx.RenewVersion(ctx, in.ToolName, seen)
			return err
		}
		since := utc(in.Now)
		if !since.After(c.Head.CurrentSince) {
			since = c.Head.CurrentSince.Add(time.Microsecond)
		}
		changed = true
		if err := tx.SetCurrentVersion(ctx, in.ToolName, in.Version, since); err != nil {
			return err
		}
		current, err := tx.CurrentVersion(ctx, in.ToolName, true)
		c.Head.Current, c.Head.CurrentSince, c.Head.Beat = current.Version, current.Since, current.Beat
		return err
	}, nil)
	if err != nil {
		return release.Head{}, false, err
	}
	return c.Head, changed, nil
}

func (a Actions) RenewCurrentVersion(ctx context.Context, tool string, seen ports.SignOfLife) (renewed bool, err error) {
	if err := errors.Join(checkTool(tool), checkVersion(seen.Version)); err != nil {
		return false, err
	}
	err = a.DB.InTx(ctx, func(tx Tx) (err error) {
		renewed, err = tx.RenewVersion(ctx, tool, seen)
		return err
	})
	return renewed && err == nil, err
}

func (a Actions) CreateRelease(ctx context.Context, in ports.CreateReleaseInput) (release.Release, error) {
	if err := in.Validate(); err != nil {
		return release.Release{}, err
	}
	if err := checkPolicyChange(in.ToolName, in.ReleaseID, in.Author); err != nil {
		return release.Release{}, err
	}
	if !utf8.ValidString(in.Policy) {
		return release.Release{}, invalid("the policy is not UTF-8")
	}
	r, err := release.New(in.ToolName, in.ReleaseID, in.Policy, in.Author, in.Now)
	if err != nil {
		return release.Release{}, err
	}
	if _, err := a.changePolicy(ctx, in.ToolName, in.Now, func(tx Tx, c *ports.PolicyChange) error {
		if h := in.ExpectedHead; h != nil && (c.Head.Seq != h.Seq || c.Head.Current != "" && c.Head.Current != h.Current) {
			return moved(c.Head)
		}
		c.Release = &r
		return tx.InsertRelease(ctx, r)
	}, in.Audit); err != nil {
		return release.Release{}, err
	}
	return r, nil
}

// updateRelease stores the outcome of release.Apply.
func updateRelease(ctx context.Context, tx Tx, r release.Release) error {
	if r.ReportHash != "" && !(columns.ValidASCII(r.PolicyVersion, 128) && columns.ValidHex64(r.Base)) {
		return invalid("the report has a malformed policy version or base")
	}
	return tx.UpdateRelease(ctx, r)
}

func (a Actions) ChangeRelease(ctx context.Context, in ports.ChangeReleaseInput) (release.Release, error) {
	if err := in.Validate(); err != nil {
		return release.Release{}, err
	}
	if err := checkPolicyChange(in.ToolName, in.ReleaseID, in.Change.By); err != nil {
		return release.Release{}, err
	}
	var r release.Release
	_, err := a.changePolicy(ctx, in.ToolName, in.Now, func(tx Tx, c *ports.PolicyChange) (err error) {
		if r, err = tx.Release(ctx, in.ToolName, in.ReleaseID); err != nil {
			return err
		}
		if r.Revision != in.Revision {
			return &ports.ReleaseConflictError{Current: r.State, Revision: r.Revision}
		}
		if r, err = release.Apply(r, in.Change, in.Now); err != nil {
			return err
		}
		c.Release = &r
		return updateRelease(ctx, tx, r)
	}, in.Audit)
	var outdated *ports.ReleaseConflictError
	if err != nil && !errors.As(err, &outdated) {
		return release.Release{}, err
	}
	return r, err
}

func (a Actions) ActivateRelease(ctx context.Context, in ports.ActivateInput) (ports.Activated, error) {
	if err := in.Validate(); err != nil {
		return ports.Activated{}, err
	}
	if err := checkPolicyChange(in.ToolName, in.ReleaseID, in.By); err != nil {
		return ports.Activated{}, err
	}
	reason := strings.TrimSpace(in.Reason)
	if !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > release.MaxReason {
		return ports.Activated{}, invalid("a reason has at most %d characters", release.MaxReason)
	}
	var activation release.Activation
	c, err := a.changePolicy(ctx, in.ToolName, in.Now, func(tx Tx, c *ports.PolicyChange) error {
		if c.Head.Seq != in.Replaces {
			return moved(c.Head)
		}
		apply := func(id string, do release.Action) (*release.Release, error) {
			r, err := tx.Release(ctx, in.ToolName, id)
			if err != nil {
				return nil, err
			}
			r, err = release.Apply(r, release.Change{Do: do, By: in.By, Reason: reason, Process: in.Process}, in.Now)
			return &r, err
		}
		var err error
		switch {
		case in.ReleaseID != "":
			if c.Release, err = apply(in.ReleaseID, release.Activate); err != nil {
				return err
			}
		case c.Head.ReleaseID == "":
			return fmt.Errorf("%w: the policy files are in use already", release.ErrTransition)
		case reason == "":
			return fmt.Errorf("%w to go back to the policy files", release.ErrReasonRequired)
		}
		if c.Head.ReleaseID != "" {
			if c.Retired, err = apply(c.Head.ReleaseID, release.Retire); err != nil {
				return err
			}
		}
		// The former release goes first: a tool has only one in ACTIVE.
		for _, r := range []*release.Release{c.Retired, c.Release} {
			if r != nil {
				if err := updateRelease(ctx, tx, *r); err != nil {
					return err
				}
			}
		}
		at := utc(in.Now)
		c.Head.Seq, c.Head.ReleaseID, c.Head.UpdatedAt = in.Replaces+1, in.ReleaseID, at
		activation = release.Activation{ToolName: in.ToolName, Seq: c.Head.Seq, ReleaseID: in.ReleaseID, By: in.By, Reason: reason, At: at}
		if err := tx.InsertActivation(ctx, activation); err != nil {
			return err
		}
		return tx.UpdatePolicyHead(ctx, c.Head)
	}, in.Audit)
	if err != nil {
		return ports.Activated{}, err
	}
	return ports.Activated{PolicyChange: c, Activation: activation}, nil
}

func (a Actions) AddShadowCounts(ctx context.Context, counts []ports.ShadowCount) error {
	for _, c := range counts {
		if err := c.Validate(); err != nil {
			return err
		}
		if !columns.ValidASCIIID(c.ToolName) || !columns.ValidASCIIID(c.ReleaseID) {
			return invalid("malformed tool name or release id")
		}
	}
	if len(counts) == 0 {
		return nil
	}
	counts = slices.Clone(counts)
	slices.SortStableFunc(counts, ports.ShadowCount.Compare)
	return a.DB.InTx(ctx, func(tx Tx) error {
		for _, c := range counts {
			if err := tx.AddShadowCount(ctx, c); err != nil {
				return err
			}
		}
		return nil
	})
}
