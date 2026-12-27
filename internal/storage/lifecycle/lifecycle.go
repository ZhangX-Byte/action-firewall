// Package lifecycle implements every change that ports.Store describes, once for
// all stores. A store supplies a transaction and the row operations of Tx; what is
// checked, in which order rows are locked and which values they get is decided
// here.
package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

// DB is what Actions needs from a store.
type DB interface {
	// SlotHolder is the one of ports.Reader.
	SlotHolder(ctx context.Context, tenantID, key, selfActionID string) (*staging.Intent, bool, error)
	// InTx commits what fn did if it returns nil, and nothing otherwise. It may run
	// fn again after a deadlock, so fn must start by resetting its results.
	InTx(ctx context.Context, fn func(Tx) error) error
	// InPolicyTx is InTx for a transaction that locks a head for a change. It waits for
	// no lock longer than ports.PolicyLockWait and is ports.ErrPolicyBusy then.
	InPolicyTx(ctx context.Context, fn func(Tx) error) error
}

// Tx are the row operations of one transaction at READ COMMITTED. Rows it returns
// belong to the caller. Methods with a lock parameter hold the lock until the
// transaction ends.
type Tx interface {
	WatchHistory(context.Context, string, string) (map[string]bool, error)
	PutCatalog(context.Context, ports.CatalogEntry) error
	// Savepoint undoes what fn did if it fails, and returns its error as rowErr. A
	// failure of the transaction itself is err; nothing may follow it.
	Savepoint(ctx context.Context, fn func() error) (rowErr, err error)

	// PolicyHead locks the head of a tool and returns it without the current version.
	// If it is missing found is false and nothing is locked.
	PolicyHead(ctx context.Context, tool string, lock HeadLock) (h release.Head, found bool, err error)
	CreatePolicyHead(ctx context.Context, tool string, now time.Time) error // nothing if it exists
	UpdatePolicyHead(ctx context.Context, h release.Head) error
	// CurrentVersion is empty if no process has announced one. The head has to be
	// locked. Only with lock is the sign of life the latest one.
	CurrentVersion(ctx context.Context, tool string, lock bool) (Current, error)
	// SetCurrentVersion gives a sign of life, too.
	SetCurrentVersion(ctx context.Context, tool, version string, since time.Time) error
	RenewVersion(ctx context.Context, tool string, seen ports.SignOfLife) (bool, error)
	Release(ctx context.Context, tool, id string) (release.Release, error) // or ports.ErrReleaseNotFound
	InsertRelease(ctx context.Context, r release.Release) error            // or ports.ErrConflict
	UpdateRelease(ctx context.Context, r release.Release) error            // or ports.ErrShadowTaken
	InsertActivation(ctx context.Context, a release.Activation) error
	AddShadowCount(ctx context.Context, c ports.ShadowCount) error

	CreateSlot(ctx context.Context, tenantID, key string, now time.Time) error // nothing if it exists
	LockSlot(ctx context.Context, tenantID, key string) (Slot, error)          // the zero value if it is missing
	SetSlot(ctx context.Context, tenantID, key string, to Slot, now time.Time) error
	// MarkSlot changes nothing but the key id.
	MarkSlot(ctx context.Context, tenantID, key, keyID string) error

	LockUsage(ctx context.Context, key ports.UsageKey) (u ports.Usage, found bool, err error)
	CreateUsage(ctx context.Context, key ports.UsageKey, now time.Time) error // nothing if it exists
	UpdateUsage(ctx context.Context, u ports.Usage) error

	Intent(ctx context.Context, tenantID, actionID string, lock bool) (staging.Intent, error) // or ports.ErrNotFound
	// DueIntents locks up to limit rows and skips those locked by others.
	DueIntents(ctx context.Context, due Due, limit int) ([]staging.Intent, error)
	InsertIntent(ctx context.Context, it staging.Intent) error // or ports.ErrConflict, ports.ErrReplay
	UpdateIntent(ctx context.Context, it staging.Intent) error // from version it.Version - 1
	// SetNextRun changes nothing but next_run_at, not even the version.
	SetNextRun(ctx context.Context, tenantID, actionID string, at time.Time) error
	CountIntents(ctx context.Context, specs []staging.CounterSpec, tenantID, actorID, subjectID, tool string,
		ts time.Time, excludeActionID string) (map[string]int64, error)

	Grants(ctx context.Context, tenantID, actionID string) ([]staging.ApprovalGrant, error)
	InsertGrant(ctx context.Context, g staging.ApprovalGrant) error // or ports.ErrTokenReused

	Reassignments(ctx context.Context, tenantID, actionID string) ([]staging.Reassignment, error)
	PutReassignment(ctx context.Context, r staging.Reassignment) error                             // replaces the one of the same round
	Delegation(ctx context.Context, tenantID, id string, lock RowLock) (staging.Delegation, error) // or ports.ErrDelegationInvalid
	InsertDelegation(ctx context.Context, d staging.Delegation) error                              // or ports.ErrConflict
	EndDelegation(ctx context.Context, d staging.Delegation) error
	// SetEscalated changes nothing but escalated_at, not even the version.
	SetEscalated(ctx context.Context, tenantID, actionID string, at time.Time) error

	Attempt(ctx context.Context, tenantID, attemptID string) (*ports.Attempt, error) // nil if missing
	InsertAttempt(ctx context.Context, a ports.Attempt) error                        // or ErrTaken
	UpdateAttempt(ctx context.Context, a ports.Attempt) error

	AuditHead(ctx context.Context, tenantID, actionID string) (audit.ChainHead, error)
	// InsertAudit adds the row of a sealed event, or returns ErrTaken for a used
	// event id.
	InsertAudit(ctx context.Context, r audit.Record, ev audit.Event) error

	Message(ctx context.Context, eventID string, lock bool) (Message, error) // or ports.ErrNotFound
	DueMessages(ctx context.Context, kind string, now time.Time, limit int) ([]Message, error)
	InsertMessage(ctx context.Context, m Message) error // or ErrTaken
	UpdateMessage(ctx context.Context, m Message) error

	CreateJob(ctx context.Context, name string) error // nothing if it exists
	// LockJob is false if somebody else has the row and wait is not set.
	LockJob(ctx context.Context, name string, wait bool) (Job, bool, error)
	UpdateJob(ctx context.Context, j Job) error
	LatestAnchor(ctx context.Context) (ports.Anchor, bool, error)
	InsertAnchor(ctx context.Context, a ports.Anchor) error
	// AnchorChains stores the lines of an anchor and gives them to each in the order of
	// tenant and action: the last event that occurred in [from, to) of every chain, if it
	// comes after the last anchored one. Each must not use the transaction.
	AnchorChains(ctx context.Context, hour, from, to time.Time, each func(ports.AnchoredChain)) error

	// Both skip locked rows and return the number of deleted ones.
	PurgeMessages(ctx context.Context, deliveredBefore time.Time, limit int) (int, error)
	// PurgeUsage deletes windows that started before the time and have nothing reserved.
	PurgeUsage(ctx context.Context, startedBefore time.Time, limit int) (int, error)

	// Watch alerts, channel deliveries and tenant Watch releases (migration 010).
	InsertAlertIfAbsent(ctx context.Context, a ports.ActionAlert) (alertID string, inserted bool, err error)
	LockAlert(ctx context.Context, tenantID, alertID string) (ports.ActionAlert, error)
	UpdateAlertStatus(ctx context.Context, tenantID, alertID string, status ports.AlertNotifyStatus, notifiedAt *time.Time, updatedAt time.Time) error
	InsertAlertDeliveryIfAbsent(ctx context.Context, d ports.AlertDelivery) error
	AlertDeliveriesByOutbox(ctx context.Context, outboxEventID string) ([]ports.AlertDelivery, error)
	AlertDeliveriesByAlert(ctx context.Context, tenantID, alertID string) ([]ports.AlertDelivery, error)
	UpdateAlertDelivery(ctx context.Context, d ports.AlertDelivery) error

	WatchHead(ctx context.Context, tenantID, toolName string, lock bool) (ports.WatchHead, bool, error)
	UpsertWatchHead(ctx context.Context, h ports.WatchHead) error
	RetireActiveWatchRelease(ctx context.Context, tenantID, toolName string, now time.Time) error
	InsertWatchRelease(ctx context.Context, r ports.WatchRelease) error
	InsertWatchActivation(ctx context.Context, a ports.WatchActivation) error
}

// ErrTaken means that the id of a new row is in use.
var ErrTaken = errors.New("id is already used")

// HeadLock is how a transaction locks the head of a tool.
type HeadLock int

const (
	// ForDecision lets other decisions go on and holds up a change of the policy.
	ForDecision HeadLock = iota
	ForChange
)

// RowLock is how a transaction locks a row that approvals share.
type RowLock int

const (
	ShareLock RowLock = iota
	WriteLock
)

// Current is the current policy version of a tool.
type Current struct {
	ports.SignOfLife
	Since time.Time
}

// Slot is what an idempotency slot says about its holder.
type Slot struct {
	ActionID string // empty: free
	KeyID    string
}

// Due names the rows that a batch method works on.
type Due struct {
	Kind DueKind
	Now  time.Time
	// Reserved chooses, for Overdue, between the rows with and those without limits
	// in their reservations.
	Reserved bool
	// LegacyRecheck and LegacyExecution are, for LeaseExpired, the latest
	// updated_at of a row without a lease.
	LegacyRecheck, LegacyExecution time.Time
	// ToolName and Accepted are for Outdated, see ports.OutdatedInput.
	ToolName string
	Accepted []string
	// WaitingSince and ToolName are for Escalatable, see ports.EscalateInput.
	WaitingSince time.Time
}

type DueKind int

const (
	// Claimable are APPROVED rows inside their window, oldest next_run_at first.
	Claimable DueKind = iota
	// Overdue are PENDING_APPROVAL and APPROVED rows after their deadline.
	Overdue
	// LeaseExpired are RECHECKING and EXECUTING rows that nobody works on.
	LeaseExpired
	// Queryable are UNKNOWN rows to ask the downstream about, oldest first.
	Queryable
	// Outdated are PENDING_APPROVAL rows of a tool inside their deadline whose policy
	// version is not accepted, in the order of ports.Reevaluator.ClaimOutdated.
	Outdated
	// Escalatable are PENDING_APPROVAL rows of a tool inside their deadline whose round
	// has lasted long enough and was not escalated, oldest round first after those whose
	// round has no time.
	Escalatable
)

// Message is one row of outbox_events.
type Message struct {
	ports.OutboxEvent
	DeliveredAt, DeadAt *time.Time
}

// Actions implements the parts of ports.Store that change something.
type Actions struct{ DB DB }

func utc(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

// timePtr returns nil for the zero time.
func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = utc(t)
	return &t
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ports.ErrInvalidInput, fmt.Sprintf(format, args...))
}

// asciiFields checks name, value pairs that go to ascii columns of 128 characters.
func asciiFields(pairs ...string) error {
	for i := 0; i < len(pairs); i += 2 {
		if !columns.ValidASCII(pairs[i+1], 128) {
			return invalid("%s must be ASCII and at most 128 characters long", pairs[i])
		}
	}
	return nil
}

func conflict(it staging.Intent) error {
	return &ports.ConflictError{Current: it.State, CurrentVersion: it.Version}
}

// next is the row after a change that sets nothing else.
func next(it staging.Intent, to staging.State, failureClass, failureReason string, now time.Time) staging.Intent {
	it.State, it.FailureClass, it.FailureReason = to, failureClass, columns.FailureReason(failureReason)
	it.LeaseOwner, it.LeaseUntil, it.NextRunAt = "", nil, nil
	it.Version++
	it.UpdatedAt = now
	return it
}

// permit is the row after a person or the policy allowed the action.
func permit(it staging.Intent, until, now time.Time) staging.Intent {
	it = next(it, staging.Approved, "", "", now)
	it.ExpiresAt, it.NextRunAt, it.ClaimCount = utc(until), &now, 0
	return it
}

func expire(it staging.Intent, now time.Time) staging.Intent {
	reason := ports.ReasonExecutionWindowExpired
	if it.State == staging.PendingApproval {
		reason = ports.ReasonApprovalExpired
	}
	return next(it, staging.Expired, "", reason, now)
}

func overdue(it staging.Intent, now time.Time) bool { return !it.ExpiresAt.After(now) }

// waiting says whether nobody works on the action, so that its deadline applies.
func waiting(it staging.Intent) bool {
	return it.State == staging.PendingApproval || it.State == staging.Approved
}

// effects describes what is written next to a row.
type effects struct {
	fn   ports.EffectsFunc
	rule ports.AttemptRule
	// outcome and late complete an AttemptFinish.
	outcome ports.AttemptOutcome
	late    bool
}

// update stores the changed row together with what the change does to the usage
// ledger and with its effects.
func update(ctx context.Context, l *ledger, before, after staging.Intent, fx effects) (staging.Intent, error) {
	if err := l.move(ctx, before, after); err != nil {
		return staging.Intent{}, err
	}
	if err := l.tx.UpdateIntent(ctx, after); err != nil {
		return staging.Intent{}, err
	}
	return announce(ctx, l.tx, after, l.now, fx)
}

// announce writes the effects of a change whose row is stored. It reads the row
// back, so that the callback and the caller see it as the store keeps it.
func announce(ctx context.Context, tx Tx, after staging.Intent, now time.Time, spec effects) (staging.Intent, error) {
	stored, err := tx.Intent(ctx, after.TenantID, after.ActionID, false)
	if err != nil {
		return staging.Intent{}, err
	}
	fx, err := ports.BuildEffects(spec.fn, stored, spec.rule)
	if err != nil {
		return staging.Intent{}, err
	}
	if finalize := fx.WithWatchHistory; finalize != nil {
		seen, readErr := tx.WatchHistory(ctx, stored.TenantID, stored.ActionID)
		// Never abort the business decision on an alert history read error.
		if readErr == nil {
			fx, err = ports.BuildEffects(func(staging.Intent) (ports.Effects, error) { return finalize(seen) }, stored, spec.rule)
			if err != nil {
				return staging.Intent{}, err
			}
		}
	}
	for _, ev := range fx.Audit {
		if err := checkEvent(ev); err != nil {
			return staging.Intent{}, fmt.Errorf("%w: %w", ports.ErrInvalidEffects, err)
		}
	}
	if fx.Attempt != nil {
		if err := changeAttempt(ctx, tx, stored, now, *fx.Attempt, spec); err != nil {
			return staging.Intent{}, err
		}
	}
	if err := appendEvents(ctx, tx, fx.Audit); err != nil {
		return staging.Intent{}, takenEffect(err)
	}
	for _, m := range fx.Outbox {
		if err := post(ctx, tx, stored, m, now); err != nil {
			return staging.Intent{}, takenEffect(err)
		}
	}
	return stored, nil
}

func takenEffect(err error) error {
	if errors.Is(err, ErrTaken) {
		return fmt.Errorf("%w: %w", ports.ErrInvalidEffects, err)
	}
	return err
}

func changeAttempt(ctx context.Context, tx Tx, it staging.Intent, now time.Time, c ports.AttemptChange, spec effects) error {
	if c.Start != nil {
		if !columns.ValidASCII(c.Start.WorkerID, 128) {
			return fmt.Errorf("%w: worker id must be ASCII", ports.ErrInvalidEffects)
		}
		err := tx.InsertAttempt(ctx, ports.Attempt{TenantID: it.TenantID, AttemptID: it.ExecutionAttemptID, ActionID: it.ActionID,
			WorkerID: c.Start.WorkerID, CreatedAt: now, CredentialExpiresAt: utc(c.Start.CredentialExpiresAt)})
		if errors.Is(err, ErrTaken) {
			return invalid("attempt %s: %v", it.ExecutionAttemptID, err)
		}
		return err
	}
	a, err := tx.Attempt(ctx, it.TenantID, it.ExecutionAttemptID)
	if err != nil {
		return err
	}
	switch {
	case c.Query != nil && a == nil:
		return nil // executed by v0.3
	case a == nil:
		return fmt.Errorf("%w: attempt %s", ports.ErrNotFound, it.ExecutionAttemptID)
	case c.Query != nil:
		if !columns.ValidASCII(c.Query.Result, 32) {
			return fmt.Errorf("%w: query result must be ASCII", ports.ErrInvalidEffects)
		}
		a.QueryCount++
		a.LastQueryAt, a.LastQueryResult = &now, c.Query.Result
	default:
		a.SentAt, a.FinishedAt, a.OutcomeDetail = timePtr(c.Finish.SentAt), &now, columns.JSON(c.Finish.Detail)
		a.Outcome, a.Late = spec.outcome, spec.late
	}
	return tx.UpdateAttempt(ctx, *a)
}

// step is the state of a change after all common checks.
type step struct {
	tx     Tx
	now    time.Time
	before staging.Intent
	slots  []lockedSlot // if the change locks them
}

// change is a change of one action by a caller that has seen it.
type change struct {
	ref     ports.Ref
	from    []staging.State
	now     time.Time
	fx      effects
	expires bool // the overdue rule applies
	// policy is, for the decision of a policy, the one that made it.
	policy *decidedBy
	// slots returns the slots to lock.
	slots func(staging.Intent) ([]lockedSlot, error)
	// holds means that the reservations stay as they are, unless the action is
	// overdue. Then their rows, for which submissions wait, need no lock.
	holds bool
	// bound replaces the answer to a Ref with another hash or policy version.
	bound func(staging.Intent) error
	// apply returns the new row, or ports.ErrConflict to report the current one.
	apply func(step) (staging.Intent, error)
}

func (a Actions) change(ctx context.Context, c change) (staging.Intent, error) {
	now := utc(c.now)
	var row staging.Intent
	var expired bool
	err := a.DB.InTx(ctx, func(tx Tx) error {
		row, expired = staging.Intent{}, false
		s, l := step{tx: tx, now: now}, &ledger{tx: tx, now: now}
		// The head, the slots and the usage rows are locked before the action. Which
		// ones they are never changes, so it may be read without a lock.
		it, err := tx.Intent(ctx, c.ref.TenantID, c.ref.ActionID, false)
		if err != nil {
			return err
		}
		if !slices.Contains(c.from, it.State) {
			row = it
			return conflict(it)
		}
		if c.policy != nil {
			if err := c.policy.check(ctx, tx, it.ToolName, now); err != nil {
				return err
			}
		}
		if c.slots != nil {
			if s.slots, err = c.slots(it); err != nil {
				return err
			}
			if err := lockSlots(ctx, tx, it.TenantID, s.slots, now); err != nil {
				return err
			}
		}
		if !c.holds || c.expires && overdue(it, now) {
			if err := l.lock(ctx, nil, ports.UsageKeysOf(it)); err != nil {
				return err
			}
		}
		if it, err = tx.Intent(ctx, c.ref.TenantID, c.ref.ActionID, true); err != nil {
			return err
		}
		s.before = it
		if !slices.Contains(c.from, it.State) {
			row = it
			return conflict(it)
		}
		if c.expires && overdue(it, now) {
			expired = true
			row, err = update(ctx, l, it, expire(it, now), effects{fn: c.fx.fn})
			return err
		}
		if c.bound != nil {
			if err := c.bound(it); err != nil {
				return err
			}
		}
		if ports.RefOf(it) != c.ref {
			row = it
			return conflict(it)
		}
		after, err := c.apply(s)
		if errors.Is(err, ports.ErrConflict) {
			row = it
			return conflict(it)
		}
		if err != nil {
			return err
		}
		row, err = update(ctx, l, it, after, c.fx)
		return err
	})
	if err == nil && expired {
		return row, ports.ErrExpired
	}
	return conflictOnly(row, err)
}

// conflictOnly drops the row of a failed change, unless it explains a conflict. If
// the commit failed it may not be what is stored.
func conflictOnly(row staging.Intent, err error) (staging.Intent, error) {
	if err != nil && !errors.Is(err, ports.ErrConflict) {
		return staging.Intent{}, err
	}
	return row, err
}

// batch changes every row that is due. A row that fails is skipped. The change must
// not touch reservations: their rows come before the intents in the lock order.
func (a Actions) batch(ctx context.Context, due Due, limit int, fn ports.EffectsFunc, change func(staging.Intent) staging.Intent) ([]staging.Intent, error) {
	return a.each(ctx, due, limit, func(tx Tx, it staging.Intent) (staging.Intent, error) {
		return update(ctx, &ledger{tx: tx, now: due.Now}, it, change(it), effects{fn: fn})
	})
}

// each runs fn, which returns the row as it is stored, for every row that is due.
func (a Actions) each(ctx context.Context, due Due, limit int, fn func(Tx, staging.Intent) (staging.Intent, error)) ([]staging.Intent, error) {
	var done []staging.Intent
	var failed []error
	err := a.DB.InTx(ctx, func(tx Tx) error {
		done, failed = nil, nil
		rows, err := tx.DueIntents(ctx, due, limit)
		if err != nil {
			return err
		}
		for _, it := range rows {
			var stored staging.Intent
			rowErr, err := tx.Savepoint(ctx, func() (err error) {
				stored, err = fn(tx, it)
				return err
			})
			if err != nil {
				return err
			}
			if rowErr != nil {
				failed = append(failed, fmt.Errorf("%s/%s: %w", it.TenantID, it.ActionID, rowErr))
				continue
			}
			done = append(done, stored)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return done, errors.Join(failed...)
}
