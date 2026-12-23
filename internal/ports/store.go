// Package ports owns the persistence contract of the action firewall: every
// input, result and error that crosses the border between the core and a store.
// ADR 0001 describes the rules; the comments here give their exact form.
package ports

import (
	"context"
	"encoding/json"
	"time"

	"action-firewall/internal/staging"
)

const (
	// DefaultExecutionWindow is how long a permitted action may wait for a worker.
	DefaultExecutionWindow = 5 * time.Minute
	// DefaultRecheckLease is the lease of a claim. It also applies, counted from
	// updated_at, to RECHECKING rows without a lease, which v0.3 left behind.
	DefaultRecheckLease = 30 * time.Second
	// ExecutionLeaseMargin is added to the executor timeout for the lease of an
	// execution. It covers the storing of the result.
	ExecutionLeaseMargin = 20 * time.Second
	// MaxClaims is how many claims may expire before a person has to look.
	MaxClaims = 5
	// CredentialSkew is added to the expiry of a credential before "not applied"
	// is believed: the downstream clock may be behind.
	CredentialSkew = 30 * time.Second
	// MaxReconcileQueries is how often the downstream is asked for a result.
	MaxReconcileQueries = 10
	// MaxBatch limits every batch operation.
	MaxBatch = 1000
)

// Values of failure_reason that stores set themselves.
const (
	ReasonApprovalExpired          = "APPROVAL_EXPIRED"
	ReasonExecutionWindowExpired   = "EXECUTION_WINDOW_EXPIRED"
	ReasonExecutionLeaseExpired    = "EXECUTION_LEASE_EXPIRED"
	ReasonRecheckAttemptsExhausted = "RECHECK_ATTEMPTS_EXHAUSTED"
	ReasonApprovalRejected         = "APPROVAL_REJECTED"
	ReasonQuarantineRejected       = "QUARANTINE_REJECTED"
	ReasonCallerCancelled          = "CALLER_CANCELLED"
)

// LateResultEvidence precedes the attempt id in the evidence reference of an
// action that a late result resolved.
const LateResultEvidence = "late_result:"

// ReconcileDelay is the wait before the next query after the given number of
// queries, and false once the budget is used up.
func ReconcileDelay(queries uint32) (time.Duration, bool) {
	if queries >= MaxReconcileQueries {
		return 0, false
	}
	delays := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute}
	return delays[min(int(queries), len(delays)-1)], true
}

// Store is the persistence contract. A store implements all of it; callers
// should ask for the smallest role they need.
//
// Rules for every method that changes an action:
//
//   - The input is checked with its Validate method first, then against the
//     columns: ids of workers, executors, attempts, approvers, reviewers and
//     resolvers are ASCII of at most 128 characters. A bad input returns
//     ErrInvalidInput and changes nothing.
//   - Everything happens in one transaction at READ COMMITTED: the row, its
//     grants and slot, and the Effects built by BuildEffects. Any error, also one
//     from the callback or from audit.Seal, leaves no trace. A store repeats the
//     transaction after a deadlock, so callbacks may run more than once. It does
//     not repeat a failed COMMIT: nobody knows its outcome, so such a call may
//     have succeeded although it returned an error.
//   - A used event or message id in Effects is ErrInvalidEffects.
//   - The row changes only if its state is one the method accepts and Ref still
//     matches. Otherwise the current row is returned next to a *ConflictError.
//     An unknown action is ErrNotFound.
//   - A change adds 1 to version and sets updated_at to Now. It overwrites
//     failure_class and failure_reason, with NULL unless the method says
//     otherwise, so they always describe the current state. It clears
//     lease_owner, lease_until and next_run_at unless the method sets them.
//     All other columns keep their value unless the method names them.
//   - Whenever an action is permitted (it enters APPROVED other than by
//     ReleaseExpiredLeases), expires_at becomes PermitUntil, next_run_at becomes
//     Now and claim_count becomes 0.
//   - Overdue rule: StageIntent (for the slot holder), GrantApproval,
//     DenyApproval, CancelIntent, ClaimIntent and BeginExecution do not act on an action whose
//     expires_at is not after Now. They commit it as EXPIRED like ExpireOverdue
//     does, with its own effects. All but StageIntent then return the expired row
//     next to ErrExpired; this comes before the check of Ref.
//   - Usage rule: if the action has reservations (staging.Reservations.Limits), a
//     change also moves their amounts in the usage ledger, in the same transaction.
//     The store derives this from the old and the new state with
//     staging.ReservationOf and Usage.Change: settled when the action becomes
//     SUCCEEDED, released exactly when it releases its slot, untouched otherwise.
//     updated_at of a row that changes becomes Now. It goes for every method,
//     sweeps, late results and the overdue rule included, and neither a caller nor
//     Effects can influence it. The reservations column itself never changes. A
//     ledger row that is missing is not created and is no error, and unreadable
//     reservations count as none: neither may hold up an action.
//   - Stores never read a clock. Now is required, in UTC, and is truncated to
//     microseconds.
//   - Free text and JSON are redacted and cut by the columns package. JSON that
//     a column cannot hold (nested deeper than 100, numbers beyond a double)
//     becomes a marker, so that no answer of a downstream can block a result.
//     approval_rules and action_payload are the exceptions: they are stored as
//     given, because redaction would change what is approved and executed. An
//     action_payload that no column can hold is ErrInvalidInput.
//
// Lock order, for every transaction: idempotency slots in key order, usage rows
// in primary-key order, intent row, approval_grants, execution_attempts,
// audit_events, outbox_events. A method that starts from an action therefore
// reads the immutable idempotency key and UsageKeysOf(intent) without a lock, locks
// the slot if it needs it, then those usage rows, and only then the intent, whose
// state it checks again. Usage rows are taken in the order of LockOrder. A change
// that can neither settle nor release a reservation need not lock them.
//
// Batch methods lock intents with SKIP LOCKED and never wait for one while they
// hold another. They take at most Limit rows. Each row stands alone: one that fails
// is rolled back to a savepoint and skipped, the others are committed. The changed
// rows are returned next to the joined errors. ExpireOverdue is the only one that
// releases reservations. Actions that have some come after the others. They are
// found first, skipping locked ones, and let go again. Then each is changed in a
// transaction of its own, in the order above, if it is still due by then. Such an
// action may be committed although the call returns an error, and is then among the
// returned rows.
type Store interface {
	Reader
	UsageReader
	AttemptReader
	Stager
	Worker
	Reconciler
	Reviewer
	Sweeper
	AuditLog
	Outbox
}

// Ref binds a change to the row it was decided on.
type Ref struct {
	TenantID, ActionID string
	Version            uint64
	ActionHash         string
	PolicyVersion      string
}

func RefOf(it staging.Intent) Ref {
	return Ref{TenantID: it.TenantID, ActionID: it.ActionID, Version: it.Version, ActionHash: it.ActionHash, PolicyVersion: it.PolicyVersion}
}

// FactRecord is the evidence a decision was based on. Empty fields leave their
// column unchanged.
type FactRecord struct {
	SnapshotHash  string
	SourceVersion string
	Snapshot      json.RawMessage // redacted, and replaced by a marker above 16 KiB
}

// ---------------------------------------------------------------------------
// Submission

// Stager stores new actions.
type Stager interface {
	// FindReplay is the cheap check before any fact is fetched. It returns the
	// slot holder if StageIntent would replay it, without taking locks. An overdue
	// holder is no replay. StageIntent decides again under the lock.
	FindReplay(context.Context, ReplayQuery) (staging.Intent, bool, error)

	// StageIntent stores a new action in the state its Decide callback chooses:
	//
	//  1. Create the slot row if missing and lock it. Lock the usage rows UsageKeys
	//     and UsageKeysOf(holder) in one LockOrder; those of UsageKeys are created if
	//     missing. Then lock the holder. An overdue holder expires (see Store) and no
	//     longer holds the slot. Only PENDING_APPROVAL and APPROVED can be overdue: a
	//     running recheck is a replay until its worker or its lease ends it. The slot
	//     is held while the holder is not ReleasesIdempotencySlot. A slot whose holder
	//     is missing is an error, since that action may have been executed.
	//  2. If the slot is held by an action with the same action_hash and actor_id,
	//     it is a replay: Decide and Effects are not called, nothing is written
	//     (no sum changes, at most empty usage rows remain), and the holder is
	//     returned as it is, whatever its state or policy version. The nonce is not
	//     checked.
	//  3. Read the counters, and the sums of Limits after the overdue holder has
	//     released its own, and call Decide with holder, KeySeen, counters and
	//     usage. Like Effects it runs under locks and must not call the store.
	//  4. Insert the row with version 0 and approval_round 1. If ClaimSlot is set,
	//     point the slot at it, add the amounts of Limits to reserved and store
	//     Reserved(usage) in reservations, next to the counters. Otherwise nothing is
	//     reserved and reservations has no limits. Write the effects.
	//
	// Usage rows stay locked until the end, so submissions that share a principal of
	// a limit or of a counter take turns: each is told what the one before it did.
	//
	// Decide may choose APPROVED (needs PermitUntil after Now, which becomes
	// expires_at), PENDING_APPROVAL (needs required routes and Intent.ExpiresAt
	// after Now), QUARANTINED or REJECTED. The first three need ClaimSlot and
	// ApprovalRules and are impossible while the slot is held; REJECTED must not
	// claim. CheckDecision enforces this with ErrInvalidDecision. An action already
	// executing cannot be staged.
	//
	// ErrReplay means that another action used the nonce, ErrConflict that the
	// action id exists.
	StageIntent(context.Context, StageInput) (StageResult, error)
}

type ReplayQuery struct {
	TenantID       string
	IdempotencyKey string
	ActionHash     string
	ActorID        string
	Now            time.Time
}

type StageInput struct {
	// Intent carries identity, hashes, payload, facts and, as ExpiresAt, the
	// approval deadline. State and all lifecycle fields are ignored.
	Intent   staging.Intent
	Counters []staging.CounterSpec
	// Limits is what the action reserves if it takes its slot, one entry for each
	// limit of the tool, built by staging.Limit.Reservation at Now. Before is
	// ignored. Names are unique.
	Limits  []staging.LimitReservation
	Now     time.Time
	Decide  func(staging.DecisionContext) (staging.InitialDecision, error)
	Effects EffectsFunc
}

type StageResult struct {
	Intent   staging.Intent
	Replayed bool
	// Expired is the overdue holder if this call expired it. A try that was rolled
	// back may have called Effects for a holder that this call did not change.
	Expired *staging.Intent
	// Context is what Decide saw. A replay sets only Holder and KeySeen.
	Context staging.DecisionContext
}

// ---------------------------------------------------------------------------
// Execution

// Worker takes a permitted action through recheck and execution.
//
// Leases are never renewed. A recheck that takes longer than its lease may lose
// the action to another worker; its next call then fails on Ref, and nothing was
// sent. A worker must not claim more than it can process at once.
type Worker interface {
	// ClaimNext moves up to Limit actions from APPROVED to RECHECKING: those with
	// expires_at after Now and next_run_at NULL or not after Now, oldest
	// next_run_at first. It sets lease_owner, lease_until = Now + Lease and
	// claim_count + 1. Rows locked by others are skipped, so no two workers get
	// the same one. Overdue rows are left to ExpireOverdue.
	ClaimNext(context.Context, ClaimInput) ([]staging.Intent, error)

	// ClaimIntent claims one APPROVED action like ClaimNext does, but without
	// looking at next_run_at. It is for a caller that executes at once what it has
	// just permitted (inline mode).
	ClaimIntent(context.Context, ClaimIntentInput) (staging.Intent, error)

	// FinishRecheck ends a recheck that does not execute. RECHECKING becomes
	// PENDING_APPROVAL (approval_round + 1, new required_routes, approval_rules and
	// expires_at), QUARANTINED (new approval_rules) or REJECTED. A non-empty
	// Evaluation replaces result_payload.
	FinishRecheck(context.Context, FinishRecheckInput) (staging.Intent, error)

	// BeginExecution commits RECHECKING -> EXECUTING. Only after it returned
	// without an error may the action be sent, and only once. It sets executor_id,
	// execution_attempt_id, lease_owner = WorkerID, lease_until = Now + Lease and
	// result_payload = Evaluation, and inserts the attempt (Attempt.Start is
	// required). It verifies under the slot lock that the action holds its
	// idempotency slot; if not, ErrSlotLost, and nothing changes. A used AttemptID
	// is ErrInvalidInput.
	BeginExecution(context.Context, BeginInput) (staging.Intent, error)

	// SettleExecution stores the answer: EXECUTING -> SUCCEEDED, FAILED with
	// PRE_EXECUTION or DOWNSTREAM_REJECTED, or UNKNOWN with a DOWNSTREAM_* class
	// and next_run_at = NextRunAt. Attempt.Finish is required. A non-empty Result
	// replaces result_payload.
	//
	// A caller that repeats the call after a lost answer gets a conflict with its
	// own write; it must recognize that before it calls RecordLateResult.
	SettleExecution(context.Context, SettleInput) (staging.Intent, error)

	// RecordLateResult takes the input whose SettleExecution lost against the
	// sweeper. It ignores Ref.Version and NextRunAt.
	//
	// The attempt row gets its outcome and late = true (Attempt.Finish is
	// required). If the action is UNKNOWN and the outcome is AttemptSucceeded or
	// AttemptRejected, the same transaction resolves it to To with FailureClass,
	// FailureReason and Result, and the evidence LateResultEvidence + AttemptID.
	// In every other case the action stays exactly as it is, version included, and
	// Effects receives the unchanged row.
	//
	// An attempt that already has an outcome is a conflict; an attempt that does
	// not belong to the action is ErrNotFound.
	RecordLateResult(context.Context, SettleInput) (staging.Intent, error)
}

type ClaimInput struct {
	WorkerID string
	Lease    time.Duration
	Limit    int
	Now      time.Time
	Effects  EffectsFunc
}

type ClaimIntentInput struct {
	Ref
	WorkerID string
	Lease    time.Duration
	Now      time.Time
	Effects  EffectsFunc
}

type FinishRecheckInput struct {
	Ref
	To             staging.State
	FailureClass   string // only PRE_EXECUTION, for a recheck that failed
	FailureReason  string // required unless PENDING_APPROVAL
	Evaluation     json.RawMessage
	RequiredRoutes []string               // PENDING_APPROVAL only
	ExpiresAt      time.Time              // PENDING_APPROVAL only: the new approval deadline
	ApprovalRules  *staging.ApprovalRules // nil keeps the stored rules; required for PENDING_APPROVAL
	Facts          FactRecord
	Now            time.Time
	Effects        EffectsFunc
}

type BeginInput struct {
	Ref
	WorkerID   string
	ExecutorID string
	AttemptID  string
	Lease      time.Duration // executor timeout + ExecutionLeaseMargin
	Evaluation json.RawMessage
	Facts      FactRecord
	Now        time.Time
	Effects    EffectsFunc
}

type SettleInput struct {
	Ref
	AttemptID     string
	To            staging.State
	FailureClass  string
	FailureReason string // required unless SUCCEEDED
	Result        json.RawMessage
	NextRunAt     time.Time // UNKNOWN only: first query; zero leaves the action to a person
	Now           time.Time
	Effects       EffectsFunc
}

// Attempt is one row of execution_attempts. Executions of v0.3 have none.
type Attempt struct {
	TenantID            string
	AttemptID           string
	ActionID            string
	WorkerID            string
	CreatedAt           time.Time
	CredentialExpiresAt time.Time
	SentAt              *time.Time
	FinishedAt          *time.Time
	Outcome             AttemptOutcome
	OutcomeDetail       json.RawMessage
	Late                bool
	QueryCount          uint32
	LastQueryAt         *time.Time
	LastQueryResult     string
}

type AttemptReader interface {
	// ListAttempts returns the attempts of an action, oldest first.
	ListAttempts(ctx context.Context, tenantID, actionID string) ([]Attempt, error)
}

// ---------------------------------------------------------------------------
// Reconciliation

// Reconciler lets the system leave UNKNOWN with evidence from the downstream.
type Reconciler interface {
	// ClaimReconciliations returns up to Limit UNKNOWN actions whose next_run_at is
	// not after Now, oldest first, skipping locked rows. It sets reconcile_count
	// + 1, next_run_at = Now + Lease, updated_at = Now and version + 1, so that the
	// answer of an earlier claimer conflicts. The state does not change, and there
	// are no effects. If the claimer dies, the action is due again after the lease;
	// reconcile_count may then pass MaxReconcileQueries: defer without asking.
	ClaimReconciliations(context.Context, ReconcileClaim) ([]Reconciliation, error)

	// SettleReconciliation moves UNKNOWN to SUCCEEDED, FAILED/DOWNSTREAM_REJECTED
	// or FAILED/NOT_APPLIED, checked by staging.ValidateReconciliation. The
	// evidence goes to manual_resolve_evidence_ref while manual_resolved_by stays
	// NULL, which tells it from a manual resolution.
	//
	// NOT_APPLIED needs an attempt row and Now after its credential_expires_at +
	// CredentialSkew, else ErrCredentialLive: the request may still land. That the
	// downstream verifies credentials at all is for the caller to know.
	SettleReconciliation(context.Context, ReconcileInput) (staging.Intent, error)

	// DeferReconciliation keeps the action UNKNOWN with its failure class and
	// reason, and sets next_run_at. A zero NextRunAt ends automatic queries.
	//
	// Attempt.Query is optional here and in SettleReconciliation. It is ignored
	// for an action of v0.3, which has no attempt row.
	DeferReconciliation(context.Context, DeferInput) (staging.Intent, error)
}

type ReconcileClaim struct {
	Lease time.Duration
	Limit int
	Now   time.Time
}

type Reconciliation struct {
	Intent  staging.Intent
	Attempt *Attempt // nil for an execution of v0.3
}

type ReconcileInput struct {
	Ref
	To            staging.State
	FailureClass  string
	FailureReason string // required for FAILED
	EvidenceRef   string
	Result        json.RawMessage
	Now           time.Time
	Effects       EffectsFunc
}

type DeferInput struct {
	Ref
	NextRunAt time.Time
	Now       time.Time
	Effects   EffectsFunc
}

// ---------------------------------------------------------------------------
// People

// Reviewer records decisions of people. Stores do not check who may decide,
// with one exception: distinct approvers. Everything else, self-approval above
// all, is checked by the caller on the row that Ref names.
type Reviewer interface {
	// GrantApproval adds one grant for the current round to a PENDING_APPROVAL
	// action. Once every required route has a grant selected by
	// Intent.CurrentGrants, the action is permitted: APPROVED, approved_at = Now.
	// Until then it stays PENDING_APPROVAL with version + 1.
	//
	// Checked in this order: state, then hash, policy version and Round
	// (ErrGrantMismatch), then Ref.Version, then RouteID (ErrInvalidRoute). If
	// approval_rules or the input demand distinct approvers, another grant of the round by the
	// same staging.SamePrincipal is ErrSameApprover. Rules that are stored but
	// unreadable are staging.ErrUnreadableRules; no rules means none. A used token
	// is ErrTokenReused, a route already granted in this round a conflict. No
	// error consumes the token.
	GrantApproval(context.Context, GrantInput) (ApproveResult, error)

	// DenyApproval moves PENDING_APPROVAL to REJECTED with Reason, or
	// APPROVAL_REJECTED when it is empty.
	DenyApproval(context.Context, DenyInput) (staging.Intent, error)

	// CancelIntent moves PENDING_APPROVAL or APPROVED to REJECTED with
	// CALLER_CANCELLED.
	CancelIntent(context.Context, CancelInput) (staging.Intent, error)

	// ReleaseQuarantine moves QUARANTINED to APPROVED. It keeps approval_rules,
	// whose quarantine rules the recheck then waives, and records the review.
	ReleaseQuarantine(context.Context, QuarantineInput) (staging.Intent, error)

	// CloseQuarantine moves QUARANTINED to REJECTED with MANUAL_RECONCILED and
	// QUARANTINE_REJECTED, and records the review.
	CloseQuarantine(context.Context, QuarantineInput) (staging.Intent, error)

	// ResolveManually moves UNKNOWN to the state of Outcome and stores who, when
	// and on what evidence. SUCCEEDED and FAILED get MANUAL_RECONCILED and keep
	// the slot. NOT_APPLIED becomes FAILED/NOT_APPLIED and releases it. It is
	// ErrCredentialLive until the credential of the last attempt has expired for
	// CredentialSkew; without an attempt row, until updated_at + CredentialTTL +
	// CredentialSkew.
	ResolveManually(context.Context, ResolveInput) (staging.Intent, error)
}

type GrantInput struct {
	Ref
	RouteID      string
	Round        uint32 // of the token; 0 means 1
	ApprovedBy   string
	TokenID      string
	TokenHash    string
	TokenExpires time.Time // must be after Now, else staging.ErrInvalidToken
	// DistinctApprovers demands them even if the stored approval_rules do not.
	DistinctApprovers bool
	PermitUntil       time.Time
	Now               time.Time
	Effects           EffectsFunc
}

// ApproveResult tells whether every required route is now satisfied, in which
// case the action is APPROVED.
type ApproveResult struct {
	Intent        staging.Intent
	Grant         staging.ApprovalGrant
	FullyApproved bool
}

type DenyInput struct {
	Ref
	DeniedBy string
	Reason   string
	Now      time.Time
	Effects  EffectsFunc
}

type CancelInput struct {
	Ref
	Now     time.Time
	Effects EffectsFunc
}

type QuarantineInput struct {
	Ref
	ReviewedBy  string
	Reason      string
	PermitUntil time.Time // ReleaseQuarantine only
	Now         time.Time
	Effects     EffectsFunc
}

// Resolution is what a person found out about an UNKNOWN action.
type Resolution string

const (
	ResolvedSucceeded  Resolution = "SUCCEEDED"
	ResolvedFailed     Resolution = "FAILED"
	ResolvedNotApplied Resolution = "NOT_APPLIED"
)

type ResolveInput struct {
	Ref
	Outcome     Resolution
	ResolvedBy  string
	Reason      string
	EvidenceRef string
	Result      json.RawMessage
	// CredentialTTL is the configured lifetime of credentials. It is only used for
	// executions of v0.3.
	CredentialTTL time.Duration
	Now           time.Time
	Effects       EffectsFunc
}

// ---------------------------------------------------------------------------
// Deadlines

// Sweeper acts on every tenant when a deadline has passed. Replicas may sweep at
// the same time. A full batch means that more may be due.
type Sweeper interface {
	// ExpireOverdue moves PENDING_APPROVAL (APPROVAL_EXPIRED) and APPROVED
	// (EXECUTION_WINDOW_EXPIRED) actions with expires_at not after Now to EXPIRED.
	// It leaves RECHECKING to ReleaseExpiredLeases. Reservations are released, see
	// Store.
	ExpireOverdue(context.Context, SweepInput) ([]staging.Intent, error)

	// ReleaseExpiredLeases acts on rows with lease_until not after Now. A row
	// without a lease counts from updated_at, with DefaultRecheckLease or
	// LegacyExecutionLease.
	//
	//   - RECHECKING below MaxClaims: APPROVED, next_run_at = Now. expires_at and
	//     claim_count stay, so a crash loop cannot extend the window.
	//   - RECHECKING otherwise: QUARANTINED with PRE_EXECUTION and
	//     RECHECK_ATTEMPTS_EXHAUSTED.
	//   - EXECUTING: UNKNOWN with DOWNSTREAM_TIMEOUT and EXECUTION_LEASE_EXPIRED,
	//     next_run_at = Now + ReconcileDelay(0). The attempt keeps an empty
	//     outcome, which leaves room for a late result.
	ReleaseExpiredLeases(context.Context, LeaseSweepInput) ([]staging.Intent, error)
}

type SweepInput struct {
	Limit   int
	Now     time.Time
	Effects EffectsFunc
}

type LeaseSweepInput struct {
	SweepInput
	LegacyExecutionLease time.Duration // executor timeout + ExecutionLeaseMargin
}
