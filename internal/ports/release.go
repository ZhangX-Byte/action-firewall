package ports

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Governance is what v0.6 adds to Store (ADR 0001 section 11). The rules for every
// method of Store hold here, too.
type Governance interface {
	PolicyReleases
	Reevaluator
	SlotKeeper
}

var (
	ErrReleaseNotFound = errors.New("policy release not found")
	// ErrShadowTaken means that another release of the tool is in SHADOW.
	ErrShadowTaken = errors.New("another release of this tool is in shadow")
	// ErrPolicyMoved is what a PolicyMovedError matches.
	ErrPolicyMoved = errors.New("another policy was activated")
	// ErrVersionNotCurrent means that a process tried to evaluate a waiting action
	// again under a version that is not the current one of the tool.
	ErrVersionNotCurrent = errors.New("the policy version is not the current one")
	// ErrPolicyBusy means that a change of a policy gave up, because somebody else kept
	// the head of the tool locked. Nothing was stored. It may be tried again.
	ErrPolicyBusy = errors.New("the policy is locked")
)

// PolicyMovedError means that a decision was made with another policy than the one
// that the tool uses by now. Nothing was stored. The caller loads the head and
// evaluates again.
type PolicyMovedError struct {
	ToolName string
	Seq      uint64 // of the head
}

func (e *PolicyMovedError) Error() string {
	return fmt.Sprintf("another policy was activated for %s, which is at %d", e.ToolName, e.Seq)
}

func (e *PolicyMovedError) Is(target error) bool { return target == ErrPolicyMoved }

// ReleaseConflictError reports a release that somebody else has changed.
type ReleaseConflictError struct {
	Current  release.State
	Revision uint64
}

func (e *ReleaseConflictError) Error() string {
	return fmt.Sprintf("the release was changed: it is %s in revision %d", e.Current, e.Revision)
}

func (e *ReleaseConflictError) Is(target error) bool { return target == ErrConflict }

// PolicyReleases stores policy texts and which of them a tool uses.
//
// Every method that changes something first takes the row of policy_heads FOR UPDATE.
// If the row is missing it is created with seq 0, in the same transaction. That lock
// is the only one that protects policy_releases, policy_activations,
// policy_versions and the audit chain release.AuditAction(tool) of
// release.AuditTenant. See "Lock order" of Store. AddShadowCounts and
// RenewCurrentVersion are the exceptions.
//
// Every decision about the tool queues behind such a method, even while it waits
// itself. So it waits for at most PolicyLockWait for each lock and is ErrPolicyBusy
// then.
//
// The events that Audit returns are committed with the change.
type PolicyReleases interface {
	// PolicyHeads returns the heads of these tools in the same order, without locks.
	// A tool without a row has seq 0 and no release. Processes poll it.
	PolicyHeads(ctx context.Context, tools []string) ([]release.Head, error)

	// SetCurrentVersion makes Version the current one of the tool. If it already is,
	// it only gives a sign of life and changed is false. Otherwise its current_since
	// becomes Now, or 1 microsecond after the latest one of the tool if that is not
	// before Now: a clock that is behind must not make the call go unnoticed. If the
	// head is not at PolicySeq it is a *PolicyMovedError, so that a slow process cannot
	// bring back the version of an earlier activation.
	//
	// With Stale it does this only if the current version still has that sign of life.
	// Otherwise nothing changes and changed is false. So of several processes that take
	// a dead version over one wins, and none if the version was alive after all.
	SetCurrentVersion(context.Context, CurrentVersionInput) (head release.Head, changed bool, err error)
	// RenewCurrentVersion gives a sign of life for a version if the last one is still
	// the one that the caller has seen, and says whether it did. It locks nothing but the
	// row of that version for a moment, and never the head.
	RenewCurrentVersion(ctx context.Context, tool string, seen SignOfLife) (bool, error)

	// CreateRelease stores release.New. A used id is ErrConflict.
	CreateRelease(context.Context, CreateReleaseInput) (release.Release, error)

	// ChangeRelease stores what release.Apply makes of the change, whose errors it
	// returns: a validation, a shadow, an approval or a rejection. Activate and Retire
	// are ErrInvalidInput. Checked in this order: the release exists
	// (ErrReleaseNotFound), Revision (*ReleaseConflictError, next to the current
	// release), Apply, no other release of the tool in SHADOW (ErrShadowTaken).
	ChangeRelease(context.Context, ChangeReleaseInput) (release.Release, error)

	// ActivateRelease makes the tool use a release, or the policy files if ReleaseID
	// is empty. In one transaction it checks that the head is at Replaces (else
	// *PolicyMovedError), retires the active release, if there is one, activates the
	// new one, both with release.Apply, adds the activation with seq Replaces + 1 and
	// moves the head.
	//
	// A release that is active already is a release.ErrTransition, and so are the
	// files if they are in use. Going back to them needs a reason
	// (release.ErrReasonRequired). It leaves the current version as it is: a process
	// calls SetCurrentVersion once it has compiled the policy.
	ActivateRelease(context.Context, ActivateInput) (Activated, error)

	GetRelease(ctx context.Context, tool, id string) (release.Release, error) // or ErrReleaseNotFound
	// ListReleases returns one page, newest first by creation, then id, both
	// descending, and the total number of matches. Policy and Report are empty. The
	// limit defaults to 50 and is capped at 200.
	ListReleases(context.Context, ReleaseFilter) ([]release.Release, int64, error)
	// ListActivations returns up to limit activations, latest first.
	ListActivations(ctx context.Context, tool string, limit int) ([]release.Activation, error)

	// RecentDecisions returns the newest actions of a tool, of all tenants, with the
	// decision on their submission: by created_at, tenant and action id, all
	// descending. A validation chooses among them what it replays.
	RecentDecisions(context.Context, RecentFilter) ([]RecentDecision, error)
	// GetIntents returns up to MaxBatch actions in the order of ids. One that does not
	// exist is left out.
	GetIntents(ctx context.Context, ids []IntentID) ([]staging.Intent, error)

	// AddShadowCounts adds to the rows of policy_shadow_stats, in primary-key order.
	// It takes no other lock and does not ask whether the release exists.
	AddShadowCounts(ctx context.Context, counts []ShadowCount) error
	// ShadowCounts returns the rows of a release in primary-key order.
	ShadowCounts(ctx context.Context, tool, releaseID string) ([]ShadowCount, error)
}

// PolicyChange is what a transaction has done.
type PolicyChange struct {
	Head    release.Head
	Release *release.Release // the one that the caller named; nil for the files
	Retired *release.Release // the one that it replaced
}

// PolicyAuditFunc returns the events of a change. Like an EffectsFunc it runs inside
// the transaction, may run more than once and must not call the store.
type PolicyAuditFunc func(PolicyChange) ([]audit.Event, error)

// BuildPolicyAudit calls fn and checks the answer: at least one event, and all of
// them in the chain of the tool.
func BuildPolicyAudit(fn PolicyAuditFunc, c PolicyChange) ([]audit.Event, error) {
	events, err := fn(c)
	if err != nil {
		return nil, fmt.Errorf("build the audit events of a policy change: %w", err)
	}
	if len(events) == 0 || slices.ContainsFunc(events, func(ev audit.Event) bool {
		return ev.TenantID != release.AuditTenant || ev.ActionID != release.AuditAction(c.Head.ToolName)
	}) {
		return nil, fmt.Errorf("%w: a policy change needs events in the chain of its tool", ErrInvalidEffects)
	}
	return events, nil
}

type CurrentVersionInput struct {
	ToolName  string
	PolicySeq uint64 // of the activation that the process has loaded
	Version   string
	Stale     *SignOfLife // what is taken over, nil for an announcement
	Now       time.Time
}

// SignOfLife is what a process has seen of the current version, see release.Head.
type SignOfLife struct {
	Version string
	Beat    uint64
}

// PolicyLockWait is how long a change of a policy waits for a lock.
const PolicyLockWait = 3 * time.Second

type CreateReleaseInput struct {
	// Optional for legacy clients. Checked under the same head lock as the insert.
	ExpectedHead *release.Head
	ToolName     string
	ReleaseID    string
	Policy       string // must compile, which is for the caller to check
	Author       string
	Now          time.Time
	Audit        PolicyAuditFunc
}

type ChangeReleaseInput struct {
	ToolName  string
	ReleaseID string
	Revision  uint64 // that the caller has seen
	Change    release.Change
	Now       time.Time
	Audit     PolicyAuditFunc
}

type ActivateInput struct {
	ToolName  string
	ReleaseID string // empty: the policy files
	Replaces  uint64 // the seq that the caller has seen
	By        string
	Reason    string
	Process   release.Process // not for the files
	Now       time.Time
	Audit     PolicyAuditFunc
}

type Activated struct {
	PolicyChange
	Activation release.Activation
}

type ReleaseFilter struct {
	TenantID string // Exclude other tenants' local gates.
	ToolName string // empty: every tool
	State    release.State
	Limit    int
	Offset   int
}

type RecentFilter struct {
	TenantID string // empty only for installation-wide release validation
	ToolName string
	Since    time.Time // created_at is not before it
	Limit    int       // 1 to MaxRecent
}

// MaxRecent bounds RecentDecisions, whose rows are small.
const MaxRecent = release.MaxRecent

type IntentID struct{ TenantID, ActionID string }

type RecentDecision struct {
	IntentID
	Decision string // see staging.Intent.PolicyDecision
}

// ShadowCount is one row of policy_shadow_stats.
type ShadowCount struct {
	ToolName, ReleaseID string
	Hour                time.Time // a full hour in UTC
	Active, Shadow      string    // decisions
	Evaluations         uint64
}

// Compare is the primary-key order.
func (c ShadowCount) Compare(o ShadowCount) int {
	return cmp.Or(strings.Compare(c.ToolName, o.ToolName), strings.Compare(c.ReleaseID, o.ReleaseID), c.Hour.Compare(o.Hour),
		strings.Compare(c.Active, o.Active), strings.Compare(c.Shadow, o.Shadow))
}

// ---------------------------------------------------------------------------
// Waiting actions with an outdated policy version

// ReevaluationDelay is the wait before an action is taken again whose evaluation did
// not succeed. It grows with the time since the current version became the current one
// (release.Head.CurrentSince), so no attempts have to be counted.
func ReevaluationDelay(current time.Duration) time.Duration {
	return min(max(current/2, 30*time.Second), 10*time.Minute)
}

// Reevaluator evaluates PENDING_APPROVAL actions again after a policy change. For
// APPROVED ones this happens in their recheck: FinishRecheck and BeginExecution store
// NewVersion.
type Reevaluator interface {
	// ClaimOutdated returns up to Limit PENDING_APPROVAL actions of a tool whose
	// policy_version is none of Accepted, whose expires_at is after Now and whose
	// next_run_at is NULL or not after Now. It sets their next_run_at to RetryAt.
	// That is all: version and updated_at stay, so that nobody who is deciding on the
	// action gets a conflict, and there are no effects. The answer is stored with
	// ReevaluateIntent. If it never comes, the action is due again at RetryAt.
	//
	// Actions with a next_run_at come first, those without afterwards. Each time it goes
	// through the outdated versions in byte order and takes the actions of one from the
	// oldest next_run_at or created_at on. Rows locked by others are skipped. It must not read
	// actions with an accepted version, see the index ix_intents_policy.
	ClaimOutdated(context.Context, OutdatedInput) ([]staging.Intent, error)

	// ReevaluateIntent stores the new decision on a PENDING_APPROVAL action, with
	// policy_version = NewVersion:
	//
	//   - PENDING_APPROVAL: approval_round + 1, new required_routes and approval_rules.
	//     expires_at stays: the action does not enter the state, and a series of policy
	//     changes must not keep it waiting forever.
	//   - APPROVED: permitted until PermitUntil, see Store. approval_rules are replaced,
	//     required_routes become empty.
	//   - QUARANTINED: new approval_rules.
	//   - REJECTED: releases the reservations.
	//
	// Evaluation and Facts are stored as in FinishRecheck. The overdue rule applies.
	// Counters and reservations stay those of the submission.
	//
	// The head has to be at PolicySeq (*PolicyMovedError) and NewVersion has to be
	// the current one of the tool (ErrVersionNotCurrent). Both are checked before Ref and
	// before the overdue rule, and change nothing.
	ReevaluateIntent(context.Context, ReevaluateInput) (staging.Intent, error)

	// RushReevaluation sets next_run_at of a PENDING_APPROVAL action to Now if it
	// still has PolicyVersion, so that ClaimOutdated takes it before all that were
	// never tried. Like there nothing else changes. An action that is something else
	// by now is no error.
	RushReevaluation(ctx context.Context, tenantID, actionID, policyVersion string, now time.Time) error

	// ReturnClaim moves RECHECKING back to APPROVED for a worker that may not decide,
	// because its policy version is not the current one or its policy cannot be
	// loaded. next_run_at becomes NextRunAt and claim_count goes down by 1, since
	// nothing has failed. expires_at stays, so the action cannot wait for longer than
	// its window. It does not look at the head.
	ReturnClaim(context.Context, ReturnClaimInput) (staging.Intent, error)
}

type OutdatedInput struct {
	ToolName string
	Accepted []string // versions that policy.Engine.Accepts; at least one
	RetryAt  time.Time
	Limit    int
	Now      time.Time
}

type ReevaluateInput struct {
	Ref                   // with the outdated policy version
	PolicySeq      uint64 // of the engine that evaluated
	NewVersion     string // of the engine, not the one of Ref
	To             staging.State
	FailureReason  string // required for QUARANTINED and REJECTED
	Evaluation     json.RawMessage
	RequiredRoutes []string               // PENDING_APPROVAL only
	ApprovalRules  *staging.ApprovalRules // required unless REJECTED
	PermitUntil    time.Time              // APPROVED only
	Facts          FactRecord
	Now            time.Time
	Effects        EffectsFunc
}

type ReturnClaimInput struct {
	Ref
	NextRunAt time.Time
	Now       time.Time
	Effects   EffectsFunc
}

// ---------------------------------------------------------------------------
// Idempotency slots and the rotation of their secret

// SlotKey is an idempotency key with the id of the secret that gives it (keys.ID).
type SlotKey struct {
	Key   string
	KeyID string
}

// SlotKeeper moves slots from one idempotency secret to the next.
//
// key_id of a slot names the newest secret with which its holder can be found, which
// need not be the one that gives its own key. A process with two secrets takes both
// slots and marks both with the current one. A process with one secret marks its slot
// with that. So a slot with the id of an old secret is one whose holder the new
// secret alone would miss. NULL means that the slot was last taken before v0.6.
//
// After a second rotation nobody has the secret any more that gives the key of the
// oldest slot of an action. The secret in key_id still leads to the holder.
//
// Nobody writes a slot when it is released: whether a slot blocks follows from the
// state of its holder (staging.ReleasesIdempotencySlot). If an action has two slots
// both are released by the same change, and there is no second row to remember.
type SlotKeeper interface {
	// SlotKeyIDs returns the different key_id values, sorted, without NULL. It reads
	// one index entry per value.
	SlotKeyIDs(context.Context) ([]string, error)
	// ListSlots returns one page of the slots with a holder and this key id.
	ListSlots(context.Context, SlotFilter) ([]Slot, error)
	// RekeySlots makes the holders of up to MaxBatch slots findable with the secret
	// KeyID. The outcomes are in the order of Slots. Each slot has a transaction of its
	// own; after an error the outcomes of those before it are returned, too. It may
	// run next to live traffic and be repeated.
	//
	// It locks From, Via and To in key order and reads the holders without a lock,
	// because a released action never blocks again. Then:
	//
	//  1. From has another holder than ActionID: RekeyMoved, nothing changes.
	//  2. The holder does not block any more: From gets the new key_id, To is not
	//     touched. RekeyDone.
	//  3. To is empty, or Via is set and neither its slot nor that of To has this
	//     holder: RekeyNoKey, nothing changes.
	//  4. To has another holder that blocks or that is missing: RekeyConflict, nothing
	//     changes. Two actions exist where one should.
	//  5. Otherwise To points at the action, created if missing, generation + 1,
	//     updated_at = Now, and all slots of the action among the three get the new
	//     key_id. RekeyDone.
	//
	// updated_at of From never changes, so a page after it stays valid.
	RekeySlots(context.Context, RekeyInput) ([]RekeyOutcome, error)
}

// SlotFilter selects a page of slots, ordered by updated_at, tenant and key.
type SlotFilter struct {
	KeyID string // empty: slots without one
	// After is the last slot of the page before it. Only UpdatedAt, TenantID and Key
	// are used.
	After *Slot
	// Newest turns the order around. After must be nil then.
	Newest bool
	Limit  int // 1 to MaxBatch
}

type Slot struct {
	TenantID  string
	Key       string
	KeyID     string
	ActionID  string
	UpdatedAt time.Time
	Holder    *staging.Intent // nil if the action does not exist any more
}

type RekeyInput struct {
	Slots []Rekey
	KeyID string // of the current secret
	Now   time.Time
}

type Rekey struct {
	TenantID string
	From     string // the key of the slot
	ActionID string // its holder as ListSlots returned it
	To       string // what the current secret gives; empty if nobody can tell
	// Via is what the previous secret gives, and set if neither secret gives From. Then
	// To is a guess until a slot shows that one of the two finds the holder.
	Via string
}

type RekeyOutcome string

const (
	RekeyDone     RekeyOutcome = "DONE"
	RekeyMoved    RekeyOutcome = "MOVED"
	RekeyNoKey    RekeyOutcome = "NO_KEY"
	RekeyConflict RekeyOutcome = "CONFLICT"
)
