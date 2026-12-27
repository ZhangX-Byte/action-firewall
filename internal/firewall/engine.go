package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

const (
	defaultExecutionTimeout = 30 * time.Second
	// recheckTimeout bounds the fact refresh and re-evaluation of a claimed action.
	// It ends before the lease, so that the outcome can still be stored.
	recheckTimeout = ports.DefaultRecheckLease - 5*time.Second

	writeBackTimeout  = 10 * time.Second
	writeBackAttempts = 4
	writeBackBackoff  = 200 * time.Millisecond

	// maxStartDelay is how much of the execution lease may pass before the action
	// is sent. The rest of ports.ExecutionLeaseMargin is for storing the result.
	maxStartDelay = ports.ExecutionLeaseMargin - writeBackTimeout
)

// errElsewhere means that this process does not have the tool of an action, but another one may.
var errElsewhere = errors.New("the tool is not deployed in this process")

// Claim takes up to limit permitted actions for this process. Each has to be
// passed to Process at once: leases are short and never renewed. Actions that
// were claimed are returned even next to an error.
func (s *Service) Claim(ctx context.Context, limit int) ([]staging.Intent, error) {
	now := s.clock()
	j := s.journal(now)
	claimed, err := s.store.ClaimNext(ctx, ports.ClaimInput{WorkerID: s.workerID, Lease: ports.DefaultRecheckLease,
		Limit: limit, Now: now, Effects: j.effects(s.claimEffect(now))})
	s.committedRows(ctx, j, claimed)
	return claimed, err
}

func (s *Service) claimEffect(now time.Time) func(staging.Intent) effect {
	return func(after staging.Intent) effect {
		return effect{events: []audit.Event{s.event(after, "action.claimed", now, map[string]any{
			"worker_id": after.LeaseOwner, "claim": after.ClaimCount,
		})}}
	}
}

// processNow is inline mode: it claims the action that this call has just
// permitted and processes it.
func (s *Service) processNow(ctx context.Context, it staging.Intent) (Submission, error) {
	ctx, cancel := detached(ctx, 0)
	defer cancel()
	now := s.clock()
	j := s.journal(now)
	claimed, err := s.store.ClaimIntent(ctx, ports.ClaimIntentInput{Ref: ports.RefOf(it), WorkerID: s.workerID,
		Lease: ports.DefaultRecheckLease, Now: now, Effects: j.effects(s.claimEffect(now))})
	s.committed(ctx, j, err)
	if err != nil {
		return s.overtaken(it, claimed, err)
	}
	return s.Process(ctx, claimed)
}

// overtaken handles a change that was refused because the action expired or
// somebody else changed it. That is no error: the submission tells its state.
func (s *Service) overtaken(it, current staging.Intent, err error) (Submission, error) {
	if current.ActionID != "" && (errors.Is(err, ports.ErrExpired) || errors.Is(err, ports.ErrConflict)) {
		return s.stored(current), nil
	}
	return s.stored(it), err
}

// Process takes a claimed action through recheck and execution and returns its
// new state. An error means that the outcome is not stored, in which case the
// lease recovers the action, or ErrRecheckFailed. It ignores that ctx ends: a
// caller that leaves must not strand the action halfway.
func (s *Service) Process(ctx context.Context, it staging.Intent) (sub Submission, err error) {
	defer s.running.begin()()
	defer func() { s.waiters.publish(it, sub, err) }()
	recheckCtx, cancel := detached(ctx, recheckTimeout)
	defer cancel()
	var known factSheet
	for try := 1; ; try++ {
		sub, err = s.processOnce(ctx, recheckCtx, it, &known)
		switch {
		case errors.Is(err, ErrPolicyUnavailable), errors.Is(err, ports.ErrVersionNotCurrent), errors.Is(err, errElsewhere):
			return s.giveBack(ctx, it, err)
		case !errors.Is(err, ports.ErrPolicyMoved):
			return sub, err
		case try == maxPolicyTries || recheckCtx.Err() != nil:
			return s.giveBack(ctx, it, err)
		}
		if _, err := s.load(recheckCtx, it.ToolName); err != nil {
			return s.giveBack(ctx, it, err)
		}
	}
}

// giveBack leaves a claimed action to a process that may decide about it. Nothing has
// failed: it stays permitted until its window ends.
func (s *Service) giveBack(ctx context.Context, it staging.Intent, cause error) (Submission, error) {
	ctx, cancel := detached(ctx, writeBackTimeout)
	defer cancel()
	now := s.clock()
	reason := "POLICY_UNAVAILABLE"
	switch {
	case errors.Is(cause, ports.ErrVersionNotCurrent), errors.Is(cause, ports.ErrPolicyMoved):
		reason = "POLICY_CHANGED"
	case errors.Is(cause, errElsewhere):
		reason = "UNKNOWN_TOOL"
	}
	j := s.journal(now)
	after, err := s.store.ReturnClaim(ctx, ports.ReturnClaimInput{Ref: ports.RefOf(it), NextRunAt: now.Add(returnDelay), Now: now,
		Effects: j.effects(func(after staging.Intent) effect {
			ev := s.event(after, "action.claim_returned", now, map[string]any{"worker_id": s.workerID})
			ev.Reason = reason
			return effect{events: []audit.Event{ev}}
		})})
	s.committed(ctx, j, err)
	if err != nil {
		return s.overtaken(it, after, err)
	}
	return s.stored(after), nil
}

// processOnce is Process under the policy that the tool has now. After an error that
// is about the policy nothing has changed.
func (s *Service) processOnce(ctx, recheckCtx context.Context, it staging.Intent, known *factSheet) (Submission, error) {
	reg, registered, err := s.usable(recheckCtx, it.ToolName)
	if err != nil {
		return s.stored(it), err
	}
	outdated := false
	if registered {
		if outdated, err = s.mayReplace(recheckCtx, reg, it.ToolName, it.PolicyVersion); err != nil {
			return s.stored(it), err
		}
	} else if heads, err := s.store.PolicyHeads(recheckCtx, []string{it.ToolName}); err != nil {
		return s.stored(it), err
	} else if s.queued && s.elsewhere(heads[0]) {
		return s.stored(it), errElsewhere
	} else {
		reg.seq = heads[0].Seq // no policy decides, so any will do
	}
	r, failure := s.recheck(recheckCtx, it, reg, registered, outdated, known)

	storeCtx, cancel := detached(ctx, writeBackTimeout)
	defer cancel()
	switch {
	case failure != nil:
		return s.recheckFailed(storeCtx, it, r, failure)
	case r.eval.Decision != policy.Allow || s.shadowMode || r.reg.Executor == nil:
		return s.refuse(storeCtx, it, r)
	}
	run, err := s.begin(storeCtx, it, r)
	switch {
	case errors.Is(err, ports.ErrSlotLost):
		r.eval.Decision, r.eval.Reason = policy.Deny, "IDEMPOTENCY_SLOT_LOST"
		return s.refuse(storeCtx, it, r)
	case err != nil:
		// Also after a failed commit, whose outcome nobody knows: nothing may be
		// sent. If it did commit, its lease ends in UNKNOWN.
		return s.overtaken(it, run.it, err)
	}
	s.offer(r.reg, r.asked)
	return s.execute(ctx, run, r)
}

// ---------------------------------------------------------------------------
// Recheck

// recheck is the fresh evaluation of a claimed action.
type recheck struct {
	reg       ActionRegistration
	env       envelope.ActionEnvelope
	eval      policy.Result
	facts     ports.FactRecord
	approvers []string // everybody who permitted the action
	waived    []string // quarantine rules that a reviewer lifted
	details   map[string]any
	// outdated means that the action was permitted under another policy. Then what
	// people have decided does not count, and the action gets the version of reg.
	outdated bool
	asked    shadowJob
}

// recheckFailure means that no decision was reached.
type recheckFailure struct {
	reason string
	err    error
}

// newVersion is what the store has to write, see ports.FinishRecheckInput.
func (r recheck) newVersion() string {
	if !r.outdated {
		return ""
	}
	return r.reg.Engine.Version()
}

func (s *Service) recheck(ctx context.Context, it staging.Intent, reg ActionRegistration, registered, outdated bool, known *factSheet) (recheck, *recheckFailure) {
	r := recheck{reg: reg, outdated: outdated}
	fail := func(reason string, err error) (recheck, *recheckFailure) { return r, &recheckFailure{reason, err} }
	if !registered {
		return fail("RECHECK_UNKNOWN_TOOL", ErrUnknownTool)
	}
	if err := json.Unmarshal(it.ActionPayload, &r.env); err != nil {
		return fail("RECHECK_ENVELOPE_ERROR", err)
	}
	if tc := r.env.TrustedContext; !r.reg.permits(it.TenantID, tc.Agent, tc.Actor) {
		// Before anything is asked or sent on behalf of this caller.
		r.eval = r.versioned(it, policy.Result{Decision: policy.Deny, PolicyVersion: r.reg.Engine.Version(), Reason: "ACCESS_REVOKED", Matched: []string{}})
		r.details = map[string]any{"shadow": s.shadowMode, "shadow_mode": s.shadowMode, "would_decide": string(r.eval.Decision)}
		return r, nil
	}
	snap, factMap, err := s.factsOf(ctx, r.reg, r.env, it.ActionHash, known)
	if err != nil {
		return fail("RECHECK_FACT_PROVIDER_ERROR", err)
	}
	r.facts = ports.FactRecord{SnapshotHash: snap.SnapshotHash, SourceVersion: snap.SourceVersion, Snapshot: encodeFacts(snap)}
	specs, err := resolveCounters(r.reg.Engine.Definition().Counters)
	if err != nil {
		return fail("RECHECK_COUNTER_CONFIG_ERROR", err)
	}
	counters, seen := it.SeenCounters(specs)
	if !seen { // submitted to v0.3
		counters, err = readAgain(ctx, func() (map[string]int64, error) {
			return s.store.CountIntents(ctx, specs, it.TenantID, it.ActorID, it.SubjectID, it.ToolName, s.clock(), it.ActionID)
		})
		if err != nil {
			return fail("RECHECK_COUNTER_QUERY_ERROR", err)
		}
	}
	blockedByOther, err := readAgain(ctx, func() (bool, error) {
		return s.blockedByOther(ctx, it, r.env, r.reg.Engine.Definition())
	})
	if err != nil {
		return fail("RECHECK_IDEMPOTENCY_ERROR", err)
	}
	stored, err := readAgain(ctx, func() ([]staging.ApprovalGrant, error) { return s.store.ListGrants(ctx, it.TenantID, it.ActionID) })
	if err != nil {
		return fail("RECHECK_GRANT_QUERY_ERROR", err)
	}
	current := it.CurrentGrants(stored)
	given := len(current)
	if r.outdated {
		current = nil // people saw other rules
	}
	for _, g := range current {
		r.approvers = append(r.approvers, g.ApprovedBy)
	}
	current = r.reg.standing(it, current)
	var grants []policy.ApprovalGrant
	for _, g := range current {
		grants = append(grants, policy.ApprovalGrant{RouteID: g.RouteID, ActionHash: g.ActionHash, PolicyVersion: g.PolicyVersion})
	}
	if it.QuarantineReviewedBy != "" && !r.outdated {
		r.approvers = append(r.approvers, it.QuarantineReviewedBy)
		r.waived = waivedRules(it)
	}

	start := time.Now()
	// Without the sums of the submission the engine denies.
	limits := r.reg.Engine.Limits()
	usage, fits := it.SeenUsage(limits)
	in := policy.EvaluationInput{Envelope: r.env, Facts: factMap, Counters: counters, IdempotencyKeySeen: &blockedByOther, Usage: usage}
	r.asked = shadowJob{tool: it.ToolName, in: in, hash: it.ActionHash, grants: grants, waived: r.waived}
	if invalid := r.invalidated(it, given, fits || len(limits) == 0); invalid != "" {
		r.eval = policy.Result{Decision: policy.Deny, PolicyVersion: r.reg.Engine.Version(), Reason: invalid, Matched: []string{}}
	} else {
		r.eval = r.evaluate(ctx, it, in, grants)
		if !blockedByOther {
			r.asked.active = r.eval.Decision
		}
	}
	if r.eval.Decision == policy.Approve && len(grants) > 0 {
		// A new round starts. Grants of this one will not count in it, so it has to
		// ask for every route, not only for the missing ones.
		r.eval = r.evaluate(ctx, it, in, nil)
	}
	if blockedByOther {
		r.eval = denyDuplicate(r.eval)
	}
	r.eval = r.versioned(it, r.reg.restrict(r.eval))
	if len(r.approvers) > 0 || r.outdated { // a direct permit was already counted when it was given
		s.recordEval(it.TenantID, r.eval.Decision, time.Since(start))
	}
	r.details = map[string]any{
		"approvers":    r.approvers,
		"counters":     counters,
		"hits":         r.eval.Hits,
		"fact_source":  snap.SourceVersion,
		"shadow":       s.shadowMode,
		"shadow_mode":  s.shadowMode,
		"would_decide": string(r.eval.Decision),
	}
	if void := given - len(current); void > 0 {
		r.details["void_approvals"] = void
	}
	return r, nil
}

// versioned keeps the version an action was submitted with, if the engine accepts it.
// Its grants and the stored evaluation are recognized by it.
func (r recheck) versioned(it staging.Intent, eval policy.Result) policy.Result {
	if r.reg.Engine.Accepts(it.PolicyVersion) {
		eval.PolicyVersion = it.PolicyVersion
	}
	return eval
}

// explain adds the limits and the inspection of the recheck to its audit event.
func (r recheck) explain(after staging.Intent) map[string]any {
	reserved, _ := staging.ParseReservations(after.Reservations)
	explain(r.details, r.reg, reserved.Limits, r.eval, after)
	return r.details
}

// invalidated says why an action with an outdated version cannot even be evaluated
// again, or nothing. Otherwise the engine finds out what is wrong with a permit.
func (r recheck) invalidated(it staging.Intent, grants int, usageFits bool) string {
	hash, err := r.env.ActionHash()
	switch {
	case !r.outdated:
		return ""
	case err == nil && hash == it.ActionHash && usageFits:
		return ""
	case err == nil && hash == it.ActionHash:
		return "PERMIT_INVALIDATED" // reserved under limits that do not exist any more
	case it.QuarantineReviewedBy != "":
		return "QUARANTINE_RELEASE_INVALIDATED"
	case grants > 0:
		return "APPROVAL_INVALIDATED"
	}
	return "PERMIT_INVALIDATED"
}

// evaluate binds the evaluation to the action and the policy version that were
// permitted. For an outdated version there is nothing to bind it to.
func (r recheck) evaluate(ctx context.Context, it staging.Intent, in policy.EvaluationInput, grants []policy.ApprovalGrant) policy.Result {
	engine := r.reg.Engine
	if r.outdated {
		return engine.Evaluate(ctx, in)
	}
	if it.QuarantineReviewedBy != "" {
		return engine.RecheckAfterQuarantineRelease(ctx, in, it.ActionHash, it.PolicyVersion, grants, r.waived)
	}
	if len(grants) > 0 {
		return engine.Recheck(ctx, in, grants)
	}
	if hash, err := in.Envelope.ActionHash(); err != nil || hash != it.ActionHash || !engine.Accepts(it.PolicyVersion) {
		return policy.Result{Decision: policy.Deny, PolicyVersion: engine.Version(), Reason: "PERMIT_INVALIDATED", Matched: []string{}}
	}
	return engine.Evaluate(ctx, in)
}

// waivedRules are the quarantine rules that a reviewer saw and released. Rows of
// v0.3 have them in the stored evaluation. Unreadable rules waive nothing.
func waivedRules(it staging.Intent) []string {
	if len(it.ApprovalRules) == 0 {
		var eval policy.Result
		_ = json.Unmarshal(it.ResultPayload, &eval)
		return quarantineRuleIDs(eval, nil)
	}
	rules, _ := staging.ParseApprovalRules(it.ApprovalRules)
	return rules.QuarantineRuleIDs
}

// quarantineRuleIDs adds the quarantine rules that matched to those given.
func quarantineRuleIDs(eval policy.Result, known []string) []string {
	out := slices.Clone(known)
	for _, h := range eval.Hits {
		if h.Decision == policy.Quarantine && h.RuleID != "" && !slices.Contains(out, h.RuleID) {
			out = append(out, h.RuleID)
		}
	}
	return out
}

// refuse stores a recheck that does not lead to an execution.
func (s *Service) refuse(ctx context.Context, it staging.Intent, r recheck) (Submission, error) {
	now := s.clock()
	encoded, err := json.Marshal(r.eval)
	if err != nil {
		return s.recheckFailed(ctx, it, r, &recheckFailure{"RECHECK_ENCODE_ERROR", err})
	}
	in := ports.FinishRecheckInput{Ref: ports.RefOf(it), To: staging.Rejected, FailureReason: nonEmpty(r.eval.Reason, "DENIED"),
		Evaluation: encoded, Facts: r.facts, PolicySeq: r.reg.seq, NewVersion: r.newVersion(), Now: now}
	eventType := "recheck.denied"
	switch {
	case r.eval.Decision == policy.Allow && s.shadowMode:
		in.FailureReason, eventType, r.details["executed"] = "SHADOW_ALLOW", "recheck.shadow_skipped", false
	case r.eval.Decision == policy.Allow:
		in.FailureReason, eventType = "EXECUTOR_UNAVAILABLE", "recheck.executor_unavailable"
	case r.eval.Decision == policy.Quarantine:
		in.To, eventType = staging.Quarantined, "recheck.quarantined"
		in.ApprovalRules = rulesFor(r.reg, r.eval, r.waived)
	case r.eval.Decision == policy.Approve:
		in.To, in.FailureReason, eventType = staging.PendingApproval, "", "recheck.reapproval_required"
		in.RequiredRoutes, in.ExpiresAt = r.eval.ApprovalRoutes, now.Add(s.approvalTTL(r.reg))
		in.ApprovalRules = rulesFor(r.reg, r.eval, r.waived)
	}
	j := s.journal(now)
	in.Effects = j.effects(func(after staging.Intent) effect {
		fx := effect{recheck: &r, events: append(s.reevaluated(it, after, r, now), withEvaluation(s.event(after, eventType, now, r.explain(after)), r.eval))}
		if after.State == staging.PendingApproval {
			fx.messages = s.approvalMessage(after)
		} else {
			fx.messages = s.resultMessage(after, now, r.approvers, nil)
		}
		messages, events := s.channelMessages(after, r.eval, now)
		fx.messages, fx.events = append(fx.messages, messages...), append(fx.events, events...)
		return fx
	})
	after, err := s.store.FinishRecheck(ctx, in)
	warning := s.committed(ctx, j, err)
	if err != nil {
		return s.overtaken(it, after, err)
	}
	s.offer(r.reg, r.asked)
	return Submission{
		ActionID: after.ActionID, IdempotencyKey: after.IdempotencyKey, Envelope: r.env, Intent: after, Evaluation: r.eval,
		ShadowMode: s.shadowMode, AuditError: warning, Message: s.decisionMessage(after.State, r.eval.Decision),
	}, nil
}

// recheckFailed closes a recheck that reached no decision. A person has to look:
// unsure means no.
func (s *Service) recheckFailed(ctx context.Context, it staging.Intent, r recheck, failure *recheckFailure) (Submission, error) {
	now := s.clock()
	j := s.journal(now)
	after, err := s.store.FinishRecheck(ctx, ports.FinishRecheckInput{
		Ref: ports.RefOf(it), To: staging.Quarantined, FailureClass: staging.FailurePreExecution, FailureReason: failure.reason, PolicySeq: r.reg.seq, Now: now,
		Effects: j.effects(func(after staging.Intent) effect {
			return effect{
				events: []audit.Event{s.event(after, "recheck.quarantined_on_error", now, map[string]any{
					"failure_class": after.FailureClass, "error": failure.err.Error(),
				})},
				messages: s.resultMessage(after, now, r.approvers, nil),
			}
		}),
	})
	warning := s.committed(ctx, j, err)
	if errors.Is(err, ports.ErrConflict) {
		return s.overtaken(it, after, err)
	}
	if err != nil {
		return s.stored(it), fmt.Errorf("%s (%v); quarantine fallback failed: %w", failure.reason, failure.err, err)
	}
	return Submission{
		ActionID: after.ActionID, IdempotencyKey: after.IdempotencyKey, Envelope: r.env, Intent: after,
		ShadowMode: s.shadowMode, AuditError: warning,
	}, fmt.Errorf("%w: %s: %w", ErrRecheckFailed, failure.reason, failure.err)
}

// ---------------------------------------------------------------------------
// Execution

// execution is an action that is committed as EXECUTING.
type execution struct {
	it                staging.Intent
	startedAt         time.Time
	credentialExpires time.Time
	begun             *journal
}

func (s *Service) begin(ctx context.Context, it staging.Intent, r recheck) (execution, error) {
	encoded, err := json.Marshal(r.eval)
	if err != nil {
		return execution{}, err
	}
	attemptID, err := identity.RandomID("att_")
	if err != nil {
		return execution{}, err
	}
	slots, err := s.slotsOf(it, r.env, r.reg.Engine.Definition())
	if err != nil {
		return execution{}, err
	}
	now := s.clock()
	run := execution{startedAt: now, credentialExpires: now.Add(s.credentialTTL), begun: s.journal(now)}
	run.it, err = s.store.BeginExecution(ctx, ports.BeginInput{
		Ref: ports.RefOf(it), WorkerID: s.workerID, ExecutorID: s.executorID, AttemptID: attemptID,
		Lease: s.timeoutOf(r.reg) + ports.ExecutionLeaseMargin, Evaluation: encoded, Facts: r.facts, Now: now,
		PolicySeq: r.reg.seq, NewVersion: r.newVersion(), Slots: slots,
		Effects: run.begun.effects(func(after staging.Intent) effect {
			return effect{
				recheck: &r, events: append(s.reevaluated(it, after, r, now), withEvaluation(s.event(after, "recheck.allowed", now, r.explain(after)), r.eval)),
				attempt: &ports.AttemptChange{Start: &ports.AttemptStart{WorkerID: s.workerID, CredentialExpiresAt: run.credentialExpires}},
			}
		}),
	})
	if err != nil {
		s.committed(ctx, run.begun, err)
	}
	return run, err
}

// execute sends an action that is committed as EXECUTING and stores the answer.
func (s *Service) execute(ctx context.Context, run execution, r recheck) (Submission, error) {
	began := time.Now()
	outcome, sentAt := s.callDownstream(ctx, run, r)
	s.meter.Executed(run.it.ToolName, outcome.State, outcome.Sent(), time.Since(began))
	// Only now: a slow copy of the audit log must not delay the execution.
	warning := s.committed(ctx, run.begun, nil)
	after, settleWarning, err := s.settle(ctx, run, r, outcome, sentAt)
	if err != nil {
		return s.stored(run.it), err
	}
	sub := Submission{
		ActionID: after.ActionID, IdempotencyKey: after.IdempotencyKey, Envelope: r.env, Intent: after, Evaluation: r.eval,
		ShadowMode: s.shadowMode, Executed: outcome.Sent(), AuditError: nonEmpty(warning, settleWarning),
	}
	if after.State == outcome.State {
		sub.ExecutionResult = outcome.Result
	}
	return sub, nil
}

func (s *Service) credentialScope(it staging.Intent, env envelope.ActionEnvelope, expires time.Time) executor.CredentialScope {
	return executor.CredentialScope{
		TenantID:   it.TenantID,
		ActionID:   it.ActionID,
		AttemptID:  it.ExecutionAttemptID,
		Tool:       it.ToolName,
		Target:     env.Action.Target,
		ActionHash: it.ActionHash,
		ExpiresAt:  expires,
	}
}

// callDownstream sends the action at most once. sentAt is zero if it did not.
func (s *Service) callDownstream(ctx context.Context, run execution, r recheck) (outcome executor.Outcome, sentAt time.Time) {
	notSent := func(reason string) (executor.Outcome, time.Time) {
		return executor.Outcome{State: staging.Failed, FailureClass: staging.FailurePreExecution, FailureReason: reason}, time.Time{}
	}
	cred, keyID, err := executor.IssueCredentialWith(s.credentialsOf(r.reg), s.credentialScope(run.it, r.env, run.credentialExpires))
	if err != nil {
		return notSent("CREDENTIAL_UNAVAILABLE")
	}
	// The commit may have been slow. Nothing was sent yet, so stop here if the
	// downstream would refuse the credential or the lease could end first.
	now := s.clock()
	if !now.Before(run.credentialExpires) {
		return notSent("CREDENTIAL_EXPIRED")
	}
	if now.Sub(run.startedAt) > maxStartDelay {
		return notSent("EXECUTION_START_DELAYED")
	}
	ctx, cancel := detached(ctx, s.timeoutOf(r.reg))
	defer cancel()
	if s.askFirst {
		if doubt := s.askBeforeSending(ctx, run, r); doubt != nil {
			return *doubt, time.Time{}
		}
	}
	outcome = executor.Run(ctx, r.reg.Executor, executor.Request{
		Envelope:          r.env,
		ActionHash:        run.it.ActionHash,
		IdempotencyKey:    run.it.IdempotencyKey,
		FactSourceVersion: run.it.FactSourceVersion,
		AttemptID:         run.it.ExecutionAttemptID,
		Credential:        cred,
		CredentialKeyID:   keyID,
	})
	if !outcome.Sent() {
		now = time.Time{}
	}
	return outcome, now
}

// settle moves an action out of EXECUTING. The effect may already exist, so the
// write ignores the caller and survives short database problems. If the lease
// ended meanwhile, the answer is stored as a late result.
func (s *Service) settle(ctx context.Context, run execution, r recheck, outcome executor.Outcome, sentAt time.Time) (staging.Intent, string, error) {
	now := s.clock()
	details := func() map[string]any {
		return map[string]any{
			"approvers":           r.approvers,
			"executor_id":         run.it.ExecutorID,
			"attempt_id":          run.it.ExecutionAttemptID,
			"execution_scope":     s.credentialScope(run.it, r.env, run.credentialExpires),
			"fact_source_version": run.it.FactSourceVersion,
			"failure_class":       outcome.FailureClass,
			"outcome":             string(outcome.State),
		}
	}
	// announce tells the outside about the state that an answer led to.
	announce := func(after staging.Intent) (messages []message, events []audit.Event) {
		messages, events = s.channelMessages(after, r.eval, now)
		var result json.RawMessage
		if len(outcome.Result) > 0 {
			result = after.ResultPayload // in the form that any store can keep
		}
		return append(messages, s.resultMessage(after, now, r.approvers, result)...), events
	}
	finish := &ports.AttemptChange{Finish: &ports.AttemptFinish{SentAt: sentAt, Detail: outcome.Result}}
	in := ports.SettleInput{Ref: ports.RefOf(run.it), AttemptID: run.it.ExecutionAttemptID, To: outcome.State,
		FailureClass: outcome.FailureClass, FailureReason: outcome.FailureReason, Result: outcome.Result, Now: now}
	if _, asks := r.reg.Executor.(executor.Querier); asks && outcome.State == staging.Unknown {
		delay, _ := ports.ReconcileDelay(0)
		in.NextRunAt = now.Add(delay)
	}
	j := s.journal(now)
	in.Effects = j.effects(func(after staging.Intent) effect {
		eventType := "action.executed"
		if after.FailureClass == staging.FailurePreExecution {
			eventType = "action.not_sent"
		}
		fx := effect{events: []audit.Event{s.event(after, eventType, now, details())}, attempt: finish}
		messages, events := announce(after)
		fx.messages, fx.events = messages, append(fx.events, events...)
		return fx
	})
	after, err := writeBack(ctx, func(ctx context.Context) (staging.Intent, error) { return s.store.SettleExecution(ctx, in) },
		func(current staging.Intent) bool {
			return current.Version == run.it.Version+1 && current.State == outcome.State &&
				current.ExecutionAttemptID == run.it.ExecutionAttemptID && current.FailureReason == outcome.FailureReason
		})
	if err == nil {
		return after, s.committed(ctx, j, nil), nil
	}

	if errors.Is(err, ports.ErrConflict) {
		// Somebody else settled the row, usually the sweeper. A definite answer still
		// resolves UNKNOWN; in any case it is kept as evidence.
		j = s.journal(now)
		in.NextRunAt = time.Time{}
		in.Effects = j.effects(func(after staging.Intent) effect {
			d := details()
			d["result"] = string(outcome.Result)
			fx := effect{events: []audit.Event{s.event(after, "action.late_result", now, d)}, attempt: finish}
			if after.ManualResolveEvidenceRef == ports.LateResultEvidence+in.AttemptID {
				messages, events := announce(after)
				fx.messages, fx.events = messages, append(fx.events, events...)
			}
			return fx
		})
		known := false
		after, err = writeBack(ctx, func(ctx context.Context) (staging.Intent, error) { return s.store.RecordLateResult(ctx, in) },
			func(staging.Intent) bool { known = true; return true })
		if err == nil || known {
			return after, s.committed(ctx, j, nil), nil
		}
		if errors.Is(err, ports.ErrConflict) {
			// The attempt already has an outcome, and the first one counts.
			slog.Warn("action-firewall dropped a second answer of an attempt", "tenant_id", run.it.TenantID, "action_id", run.it.ActionID,
				"attempt_id", in.AttemptID, "outcome", string(outcome.State))
			return after, "", nil
		}
	}

	// The answer did not reach the store. This event is the only evidence left for
	// whoever has to resolve the action.
	d := details()
	d["result"], d["error"] = string(outcome.Result), err.Error()
	s.note(ctx, s.event(run.it, "action.result_not_stored", now, d))
	slog.Error("action-firewall could not store the result of an execution", "tenant_id", run.it.TenantID, "action_id", run.it.ActionID,
		"attempt_id", in.AttemptID, "outcome", string(outcome.State), "error", err)
	return staging.Intent{}, "", err
}

// writeBack repeats a write that must not get lost. own recognizes the row of an
// earlier try that did commit and whose answer was lost.
func writeBack(ctx context.Context, write func(context.Context) (staging.Intent, error), own func(staging.Intent) bool) (staging.Intent, error) {
	ctx, cancel := detached(ctx, writeBackTimeout)
	defer cancel()
	backoff := writeBackBackoff
	for attempt := 1; ; attempt++ {
		// One hanging connection must not use up the time of every retry.
		tryCtx, cancelTry := context.WithTimeout(ctx, writeBackTimeout/3)
		current, err := write(tryCtx)
		cancelTry()
		switch {
		case err == nil:
			return current, nil
		case attempt > 1 && errors.Is(err, ports.ErrConflict) && own(current):
			return current, nil
		case attempt == writeBackAttempts || !isTransient(err):
			return current, err
		}
		select {
		case <-ctx.Done():
			return staging.Intent{}, err
		case <-time.After(backoff):
			backoff *= 3
		}
	}
}

// readAgain repeats a read during a recheck like writeBack repeats a write. A short
// failure of the database must not send every action in recheck to a person.
func readAgain[T any](ctx context.Context, read func() (T, error)) (T, error) {
	backoff := writeBackBackoff
	for attempt := 1; ; attempt++ {
		out, err := read()
		if err == nil || attempt == writeBackAttempts || !isTransient(err) {
			return out, err
		}
		select {
		case <-ctx.Done():
			return out, err
		case <-time.After(backoff):
			backoff *= 3
		}
	}
}

// isTransient is a deny list: an unknown database error is worth another try,
// because the CAS makes repeating a write harmless.
func isTransient(err error) bool {
	for _, permanent := range []error{
		ports.ErrConflict, ports.ErrNotFound, ports.ErrInvalidInput, ports.ErrInvalidEffects, ports.ErrPolicyMoved, ports.ErrVersionNotCurrent, audit.ErrSensitiveField,
		staging.ErrInvalidTransition, staging.ErrUnknownExecution,
	} {
		if errors.Is(err, permanent) {
			return false
		}
	}
	return true
}
