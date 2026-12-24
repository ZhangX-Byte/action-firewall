// Package release is the life of a policy text on its way to production (ADR 0001
// section 11, "Policy releases"). It knows neither storage nor HTTP: a store reads a
// release, asks Apply what a change makes of it, and writes the answer.
package release

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

type State string

const (
	Draft     State = "DRAFT"
	Validated State = "VALIDATED"
	Shadow    State = "SHADOW"
	Approved  State = "APPROVED"
	Active    State = "ACTIVE"
	Retired   State = "RETIRED"
	Rejected  State = "REJECTED"
)

// Action is what somebody does with a release.
type Action string

const (
	Validate Action = "validate"
	Watch    Action = "shadow"
	Approve  Action = "approve"
	Reject   Action = "reject"
	Activate Action = "activate"
	Retire   Action = "retire"
)

var transitions = map[State]map[Action]State{
	Draft:     {Validate: Validated, Reject: Rejected},
	Validated: {Validate: Validated, Watch: Shadow, Approve: Approved, Reject: Rejected},
	// A shadow may run for longer than a validation is good for.
	Shadow: {Validate: Shadow, Approve: Approved, Reject: Rejected},
	// People approved one report. Another one needs another approval.
	Approved: {Validate: Validated, Activate: Active, Reject: Rejected},
	Active:   {Retire: Retired},
	Retired:  {Activate: Active},
}

// Next is the only place that knows which transitions exist.
func Next(from State, do Action) (State, error) {
	if to, ok := transitions[from][do]; ok {
		return to, nil
	}
	return "", &TransitionError{From: from, Do: do}
}

const (
	// ValidationMaxAge is how old a validation may be at the approval.
	ValidationMaxAge = 24 * time.Hour
	// A validation chooses among the latest MaxRecent actions of the ReplayWindow, see
	// Sample. It replays them for at most ReplayBudget.
	MaxReplayed  = 2000
	MaxRecent    = 20_000
	ReplayWindow = 7 * 24 * time.Hour
	ReplayBudget = 30 * time.Second
	// SampledEach is how many places each former decision keeps in a sample.
	SampledEach = 500
	// MaxExamples is how many changes of a kind a report describes.
	MaxExamples = 100
	// MaxReason is the length of a reason in characters.
	MaxReason = 512
)

// AuditTenant holds the audit chains of policies. No caller can have this name.
const AuditTenant = "~installation"

// AuditAction is the action id of the audit chain of a tool.
func AuditAction(tool string) string { return "policy:" + tool }

var (
	ErrTransition = errors.New("the state of the release does not allow this")
	ErrInvalid    = errors.New("invalid change of a release")
	// ErrSameAuthor means that the author may not approve the release.
	ErrSameAuthor     = errors.New("a release needs an approver other than its author")
	ErrReasonRequired = errors.New("a reason is required")
	// ErrNotAcknowledged means that the report has findings which the approver has not
	// acknowledged by naming its hash, or that it is another report by now.
	ErrNotAcknowledged = errors.New("the findings of the validation report are not acknowledged")
	// ErrOutdated means that the report no longer describes what would happen: it is
	// too old, or definition, limits, inspection or the active policy have changed.
	ErrOutdated = errors.New("the validation is outdated")
)

type TransitionError struct {
	From State
	Do   Action
}

func (e *TransitionError) Error() string {
	return fmt.Sprintf("cannot %s a release in state %s", e.Do, e.From)
}

func (e *TransitionError) Is(target error) bool { return target == ErrTransition }

// Release is one row of policy_releases.
type Release struct {
	ToolName string
	ID       string
	// Revision grows with every change.
	Revision uint64
	State    State
	Policy   string // the text never changes

	// Report is what Report.Encode made of the latest validation. The three before it
	// repeat parts of it. All are empty in a DRAFT.
	PolicyVersion string
	Base          string
	ReportHash    string
	Report        string

	Author string
	// Reviewer is who approved or rejected.
	Reviewer     string
	ReviewReason string

	CreatedAt   time.Time
	ValidatedAt *time.Time
	ShadowSince *time.Time
	ReviewedAt  *time.Time
	UpdatedAt   time.Time
}

// Head says which policy a tool uses. The zero values are those of a tool for which
// nothing was ever activated.
type Head struct {
	ToolName string
	// Seq is that of the latest activation, 0 before the first one.
	Seq       uint64
	ReleaseID string // empty: the policy file
	UpdatedAt time.Time

	// Current is the policy version that evaluates waiting actions again, empty until
	// a process has announced one.
	Current      string
	CurrentSince time.Time
	// Beat is the sign of life of the processes with that version: it changes while
	// one of them runs.
	Beat uint64
}

// Activation is one row of policy_activations.
type Activation struct {
	ToolName  string
	Seq       uint64
	ReleaseID string // empty: back to the policy file
	By        string
	Reason    string
	At        time.Time
}

// Process is what the process that is asked would use the release with.
type Process struct {
	// Base is the one of the deployed definition, limits and inspection.
	Base string
	// ActiveVersion is the policy version in use now.
	ActiveVersion string
}

// Change is what a person asks for.
type Change struct {
	Do     Action
	By     string
	Reason string
	// Report is for Validate only. Apply sets its time.
	Report *Report
	// Process is for Approve and Activate.
	Process Process
	// Acknowledged is the ReportHash that an approver has seen. It is required if
	// Report.Findings has any, and may never be that of another report.
	Acknowledged string
}

// New returns a DRAFT.
func New(tool, id, policy, author string, now time.Time) (Release, error) {
	if tool == "" || id == "" || strings.TrimSpace(policy) == "" || strings.TrimSpace(author) == "" || now.IsZero() {
		return Release{}, fmt.Errorf("%w: a tool, an id, a text, an author and a time are required", ErrInvalid)
	}
	now = utc(now)
	return Release{ToolName: tool, ID: id, State: Draft, Policy: policy, Author: author, CreatedAt: now, UpdatedAt: now}, nil
}

func utc(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

// Apply returns the release after a change, or why it is refused. It changes nothing
// itself. That a tool has at most one release in SHADOW and in ACTIVE is for the
// store to check.
func Apply(r Release, c Change, now time.Time) (Release, error) {
	to, err := Next(r.State, c.Do)
	if err != nil {
		return Release{}, err
	}
	reason := strings.TrimSpace(c.Reason)
	switch {
	case now.IsZero() || strings.TrimSpace(c.By) == "":
		return Release{}, fmt.Errorf("%w: a person and a time are required", ErrInvalid)
	case !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > MaxReason:
		return Release{}, fmt.Errorf("%w: a reason has at most %d characters", ErrInvalid, MaxReason)
	case (c.Do == Validate) != (c.Report != nil):
		return Release{}, fmt.Errorf("%w: a report belongs to a validation", ErrInvalid)
	}
	now = utc(now)
	from := r.State
	r.State, r.UpdatedAt = to, now
	r.Revision++
	switch c.Do {
	case Validate:
		report := *c.Report
		report.At = now
		text, hash, err := report.Encode()
		if err != nil {
			return Release{}, err
		}
		r.PolicyVersion, r.Base, r.Report, r.ReportHash, r.ValidatedAt = report.PolicyVersion, report.Base, text, hash, &now
		r.Reviewer, r.ReviewReason, r.ReviewedAt = "", "", nil
	case Watch:
		r.ShadowSince = &now
	case Approve:
		if staging.SamePrincipal(r.Author, c.By) {
			return Release{}, ErrSameAuthor
		}
		if from == Validated && reason == "" {
			return Release{}, fmt.Errorf("%w to approve a release that was not in shadow", ErrReasonRequired)
		}
		if r.ValidatedAt == nil || now.Sub(*r.ValidatedAt) >= ValidationMaxAge {
			return Release{}, fmt.Errorf("%w: it is older than %s", ErrOutdated, ValidationMaxAge)
		}
		report, err := r.fits(c.Process)
		if err != nil {
			return Release{}, err
		}
		if c.Acknowledged != r.ReportHash && (c.Acknowledged != "" || len(report.Findings()) > 0) {
			return Release{}, ErrNotAcknowledged
		}
		r.Reviewer, r.ReviewReason, r.ReviewedAt = c.By, reason, &now
	case Reject:
		if reason == "" {
			return Release{}, fmt.Errorf("%w to reject a release", ErrReasonRequired)
		}
		r.Reviewer, r.ReviewReason, r.ReviewedAt = c.By, reason, &now
	case Activate:
		if from == Approved {
			if _, err := r.fits(c.Process); err != nil {
				return Release{}, err
			}
			break
		}
		// A rollback. Its report compared it with a policy of long ago.
		if reason == "" {
			return Release{}, fmt.Errorf("%w to go back to a release", ErrReasonRequired)
		}
		if c.Process.Base == "" || r.Base != c.Process.Base {
			return Release{}, fmt.Errorf("%w: definition, limits or inspection have changed", ErrOutdated)
		}
	}
	return r, nil
}

// fits returns the report if it is about the process that is asked.
func (r Release) fits(p Process) (Report, error) {
	report, err := ParseReport(r.Report)
	if err != nil {
		return Report{}, err
	}
	switch {
	case p.Base == "" || report.Base != p.Base:
		return Report{}, fmt.Errorf("%w: definition, limits or inspection have changed", ErrOutdated)
	case report.ActiveVersion != p.ActiveVersion:
		return Report{}, fmt.Errorf("%w: it compares with another policy than the active one", ErrOutdated)
	}
	return report, nil
}
