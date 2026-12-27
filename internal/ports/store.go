// Package ports owns the persistence contract of the action firewall: every
// input, result and error that crosses the border between the core and a store.
// ADR 0001 describes the rules; the comments here give their exact form.
package ports

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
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
//     columns: ids of workers, executors and attempts are ASCII of at most 128
//     characters. Those of approvers, reviewers and resolvers are UTF-8 of at most
//     128 characters without control characters. A bad input returns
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
//   - Whenever a round of approvals starts, round_started_at becomes Now and
//     escalated_at NULL.
//   - Overdue rule: StageIntent (for the slot holder), GrantApproval, ReassignRoute,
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
// Lock order, for every transaction:
//
//  1. the row of policy_heads of the tool, and under it policy_versions,
//     policy_releases and policy_activations
//  2. idempotency_slots in key order (one tenant, keys compared by bytes)
//  3. usage_ledger rows in the order of LockOrder
//  4. the intent row
//  5. approval_reassignments, 6. the row of approval_delegations (shared for an
//     approval, exclusive for its end), 7. approval_grants, 8. execution_attempts,
//  9. audit_events, 10. outbox_events
//
// RenewCurrentVersion is alone with one row of policy_versions and takes no other lock.
// CloseAnchor and the verification take their row of audit_jobs first and no intent.
// PurgeOutbox and PurgeUsage are alone with rows of one table and wait for none.
//
// Those that store a decision of a policy (StageIntent, FinishRecheck, BeginExecution
// and ReevaluateIntent) lock the head FOR SHARE, those of PolicyReleases FOR UPDATE.
// All others do not touch it. So an activation waits for the decisions that are being
// stored, and every later one is compared with the new seq. A missing row is created
// with seq 0 and locked then, because a lock on nothing holds nobody up. It must not be
// created without looking first: an INSERT locks an existing row exclusively, and all
// submissions of a tool would take turns.
//
// A method that starts from an action reads what never changes without a lock: the tool,
// the idempotency key and UsageKeysOf(intent). It locks the head and the slots if it
// needs them, then those usage rows, and only then the intent, whose state it checks
// again. A change that can neither settle nor release a reservation need not lock
// usage rows. StageIntent is the only one that may wait for a second intent, if two
// slots have different holders. It takes them in the order of their action ids. No
// other transaction holds one intent and waits for another.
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
	Catalog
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
	Governance
	ApprovalOperations
	Anchors
	Retention
	WatchStore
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
	//  0. Lock the head and compare it with PolicySeq (*PolicyMovedError).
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
	// With a Previous key there are two slots, created and locked in key order, and
	// everything above goes for both. The slot is held if either is. The holder is the
	// one that blocks. If both do, which only a wrong order of a rotation can cause, it
	// is the one that makes this a replay, else that of Intent.IdempotencyKey. If neither
	// does, Decide gets the one of Intent.IdempotencyKey, or else the other one. An
	// action that claims takes both slots, and both get KeyID.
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
	// PreviousKey is StageInput.Previous.Key.
	PreviousKey string
}

type StageInput struct {
	// Intent carries identity, hashes, payload, facts and, as ExpiresAt, the
	// approval deadline. State and all lifecycle fields are ignored.
	Intent   staging.Intent
	Counters []staging.CounterSpec
	// Limits is what the action reserves if it takes its slot, one entry for each
	// limit of the tool, built by staging.Limit.Reservation at Now. Before is
	// ignored. Names are unique.
	Limits []staging.LimitReservation
	// PolicySeq is release.Head.Seq of the policy that Decide evaluates.
	PolicySeq uint64
	// KeyID names the secret that made Intent.IdempotencyKey. It is stored with the
	// slot, NULL when empty.
	KeyID string
	// Previous is what the previous secret gives for the same action. It is empty in a
	// process with one secret. Otherwise KeyID is required.
	Previous SlotKey
	Now      time.Time
	Decide   func(staging.DecisionContext) (staging.InitialDecision, error)
	Effects  EffectsFunc
}

type StageResult struct {
	Intent   staging.Intent
	Replayed bool
	// Expired are the overdue holders that this call expired, at most one per slot. A
	// try that was rolled back may have called Effects for a holder that this call did
	// not change.
	Expired []staging.Intent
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
	//
	// The head has to be at PolicySeq (*PolicyMovedError). With a NewVersion, which has
	// to be the current one of the tool (ErrVersionNotCurrent), policy_version changes
	// to it. Both are checked before Ref and before the overdue rule, and change nothing.
	FinishRecheck(context.Context, FinishRecheckInput) (staging.Intent, error)

	// BeginExecution commits RECHECKING -> EXECUTING. Only after it returned
	// without an error may the action be sent, and only once. It sets executor_id,
	// execution_attempt_id, lease_owner = WorkerID, lease_until = Now + Lease and
	// result_payload = Evaluation, and inserts the attempt (Attempt.Start is
	// required). It verifies under the slot lock that the action holds its
	// idempotency slot; if not, ErrSlotLost, and nothing changes. A used AttemptID
	// is ErrInvalidInput.
	//
	// PolicySeq and NewVersion are checked and stored as in FinishRecheck. Events of the
	// attempt then have the new version.
	//
	// Slots are the keys that both secrets of the process give for this action. Then
	// both slots are locked in key order. The one of the stored idempotency key has to
	// point at the action. The other one may point at it, too. If another action blocks
	// it that is ErrSlotLost, and if its holder is missing an error. Otherwise it is
	// free, and the action takes it, created if missing. Both get the KeyID of Slots[0].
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
	PolicySeq      uint64 // of the engine of this recheck
	NewVersion     string // of that engine if it does not accept Ref.PolicyVersion, else empty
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
	PolicySeq  uint64 // as in FinishRecheckInput
	NewVersion string // as in FinishRecheckInput
	// Slots is empty in a process with one secret. With two it has both keys, that of
	// the current secret first, and one of them is the stored idempotency key. If
	// neither is, because the definition has changed, it is empty as well.
	Slots   []SlotKey
	Now     time.Time
	Effects EffectsFunc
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
	// With Unasked the claim does not count: reconcile_count goes down by 1.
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
	Unasked   bool // the claimer could ask nobody, but another process may be able to
	Now       time.Time
	Effects   EffectsFunc
}

// ---------------------------------------------------------------------------
// People

// Reviewer records decisions of people. Stores do not check who may decide, with
// these exceptions: distinct approvers, reassigned routes and everything about a
// delegation. The rest, such as the approval of an own action, is checked by the
// caller on the row that Ref names.
type Reviewer interface {
	// GrantApproval adds one grant for the current round to a PENDING_APPROVAL
	// action. Once every required route has a grant selected by
	// Intent.CurrentGrants, the action is permitted: APPROVED, approved_at = Now.
	// Until then it stays PENDING_APPROVAL with version + 1.
	//
	// Checked in this order: state, then hash, policy version and Round
	// (ErrGrantMismatch), then Ref.Version, then RouteID (ErrInvalidRoute).
	// A named approval requires the exact member in the current step, with
	// all previous steps granted in this round (ErrMemberApproval). If
	// approval_rules or the input demand distinct approvers, another grant of the round that
	// shares a person with this one (ApprovalGrant.SharesPerson) is ErrSameApprover. Rules that are stored but
	// unreadable are staging.ErrUnreadableRules; no rules means none. A used token
	// is ErrTokenReused, a route already granted in this round a conflict. No
	// error consumes the token.
	//
	// If For is set, before the rules: the delegation exists for exactly these two people and
	// this route (ErrDelegationInvalid), is active at Now (ErrDelegationEnded), and
	// neither of the two is the requester, whatever the rules say (ErrSelfApproval).
	// If the route is reassigned, the one whose right is used has to be the assignee
	// (ErrReassigned). The grant names both people and the delegation.
	GrantApproval(context.Context, GrantInput) (ApproveResult, error)

	// DenyApproval moves PENDING_APPROVAL to REJECTED with Reason, or
	// APPROVAL_REJECTED when it is empty. If For is set, the delegation is checked as in
	// GrantApproval, for any required route. A reassignment does not matter: whoever may
	// reject can always stop an action.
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
	For          ActingFor // if ApprovedBy uses the right of somebody else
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
	For      ActingFor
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
