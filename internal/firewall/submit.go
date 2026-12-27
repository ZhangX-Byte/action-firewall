package firewall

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
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	watchpkg "github.com/ZhangX-Byte/action-firewall/internal/watch"
)

// SubmitRequest combines transport-authenticated identity with untrusted
// action input.
type SubmitRequest struct {
	Binding   identity.Binding
	Action    envelope.UntrustedAction
	RequestID string
	ActionID  string
	// Wait replaces Config.SyncWait for this call if it is not nil.
	Wait *time.Duration
}

type Submission struct {
	ActionID       string                  `json:"action_id"`
	IdempotencyKey string                  `json:"idempotency_key"`
	Envelope       envelope.ActionEnvelope `json:"envelope"`
	Intent         staging.Intent          `json:"intent"`
	Evaluation     policy.Result           `json:"evaluation"`
	ShadowMode     bool                    `json:"shadow_mode"`
	// Executed is true if the action was, or may have been, sent downstream.
	Executed        bool            `json:"executed"`
	ExecutionResult json.RawMessage `json:"execution_result,omitempty"`
	Message         string          `json:"message,omitempty"`
	// AuditError is set if the copy of the audit log misses an event of this call.
	AuditError string `json:"audit_error,omitempty"`
	// Replayed means that the same actor had already submitted exactly this
	// action. The submission describes the original and changed nothing.
	Replayed bool `json:"replayed"`
	// IdempotencyConflict means that another action holds the idempotency slot, so
	// this one was rejected.
	IdempotencyConflict bool `json:"idempotency_conflict,omitempty"`
}

const (
	messagePending = "Action staged for human approval. Inform the user to wait for confirmation and do not retry."
	messageRunning = "The action is permitted and still being processed. Do not submit it again; ask for its status later."
	messageReplay  = "This action was already submitted. This is its current state; nothing was submitted again."
)

// Running reports whether the action is permitted and has no result yet.
func (s Submission) Running() bool { return running(s.Intent.State) }

func running(st staging.State) bool {
	return st == staging.Approved || st == staging.Rechecking || st == staging.Executing
}

// executed reports whether the action was, or may have been, sent.
func executed(it staging.Intent) bool {
	switch it.State {
	case staging.Succeeded, staging.Unknown:
		return true
	case staging.Failed:
		return it.FailureClass != staging.FailurePreExecution
	}
	return false
}

// request is a valid submission before anything outside was asked.
type request struct {
	reg      ActionRegistration
	env      envelope.ActionEnvelope
	slots    []ports.SlotKey // see slotKeys
	hash     string
	args     map[string]any // normalized
	payload  json.RawMessage
	counters []staging.CounterSpec
}

// Submit validates, evaluates and stages an action. It never calls the
// downstream itself. An action that needs approval returns immediately as
// PENDING_APPROVAL. For a permitted one it waits until the action is processed:
// in inline mode by this call, in queued mode by a worker and at most for the
// configured time, after which the submission may still be Running.
func (s *Service) Submit(ctx context.Context, in SubmitRequest) (Submission, error) {
	defer s.running.begin()()
	req, err := s.validate(ctx, in)
	if err != nil {
		return Submission{}, err
	}
	tc := req.env.TrustedContext
	wait := s.syncWait
	if in.Wait != nil {
		wait = *in.Wait
	}

	holder, replay, err := s.store.FindReplay(ctx, ports.ReplayQuery{TenantID: tc.TenantID, IdempotencyKey: req.slots[0].Key,
		PreviousKey: req.previous().Key, ActionHash: req.hash, ActorID: tc.Actor.ID, Now: s.clock()})
	if err != nil {
		return Submission{}, err
	}
	if replay {
		s.meter.Submitted(holder.ToolName, "replayed")
		return s.replay(ctx, holder, wait), nil
	}
	// An activation between the evaluation and the commit is noticed by the store.
	var known factSheet
	for try := 1; ; try++ {
		if req.reg, _, err = s.usable(ctx, req.env.Action.Tool.Name); err != nil {
			return Submission{}, err
		}
		sub, err := s.stage(ctx, req, &known, wait)
		if try == maxPolicyTries || !errors.Is(err, ports.ErrPolicyMoved) {
			return sub, err
		}
		if _, err := s.load(ctx, req.env.Action.Tool.Name); err != nil {
			return Submission{}, err
		}
	}
}

// previous is empty in a process with one secret.
func (r request) previous() ports.SlotKey {
	if len(r.slots) < 2 {
		return ports.SlotKey{}
	}
	return r.slots[1]
}

// stage evaluates a submission under the policy of req.reg and stores it.
func (s *Service) stage(ctx context.Context, req request, known *factSheet, wait time.Duration) (Submission, error) {
	tc := req.env.TrustedContext
	snap, factMap, factErr := s.factsOf(ctx, req.reg, req.env, req.hash, known)
	// Taken after the facts, which may be slow: every deadline counts from here.
	now := s.clock()
	limits, err := reservations(req.reg, req.env, req.args, now)
	if err != nil {
		return Submission{}, err
	}
	var eval policy.Result
	var watchRes watchpkg.Result
	var watchOnline bool
	var asked policy.EvaluationInput
	var seen staging.DecisionContext
	var evalTime time.Duration
	factsAvailable := factErr == nil && (len(req.reg.Engine.Definition().Facts.Requested) == 0 || snap.SourceVersion != "")
	j := s.journal(now)
	waiter := s.waitFor(tc.TenantID, req.env.ActionID)
	defer waiter.close()
	res, err := s.store.StageIntent(ctx, ports.StageInput{
		Intent: staging.Intent{
			TenantID:          tc.TenantID,
			ActionID:          req.env.ActionID,
			ActorID:           tc.Actor.ID,
			SubjectID:         principalID(tc.Subject),
			ToolName:          req.env.Action.Tool.Name,
			IdempotencyKey:    req.slots[0].Key,
			NonceHash:         req.env.NonceHash(),
			ActionHash:        req.hash,
			PolicyVersion:     req.reg.Engine.Version(),
			ActionPayload:     req.payload,
			FactSnapshotHash:  snap.SnapshotHash,
			FactSourceVersion: snap.SourceVersion,
			FactSnapshot:      encodeFacts(snap),
			ExpiresAt:         now.Add(s.approvalTTL(req.reg)),
		},
		Counters:  req.counters,
		Limits:    limits,
		PolicySeq: req.reg.seq,
		KeyID:     req.slots[0].KeyID,
		Previous:  req.previous(),
		Now:       now,
		Decide: func(dc staging.DecisionContext) (staging.InitialDecision, error) {
			seen = dc
			start := time.Now()
			asked = policy.EvaluationInput{
				Envelope: req.env, Facts: factMap, Counters: dc.Counters, IdempotencyKeySeen: &dc.KeySeen, Usage: dc.Usage}
			eval = req.reg.restrict(req.reg.Engine.Evaluate(ctx, asked))
			if dc.KeySeen {
				eval = denyDuplicate(eval)
			}
			evalTime = time.Since(start)
			var watchFacts map[string]any
			if factsAvailable {
				watchFacts = factMap
			}
			initial, err := s.initialDecision(req.reg, eval, now)
			if err != nil {
				return initial, err
			}
			watchEngine, fromRelease := s.activeWatchFor(tc.TenantID, req.reg)
			watchOnline = fromRelease
			watchRes = s.evaluateWatches(ctx, watchEngine, watchpkg.EvaluationInput{State: string(initial.State),
				Envelope:           req.env,
				Arguments:          req.args,
				Facts:              watchFacts,
				FactsAvailable:     factsAvailable,
				Counters:           dc.Counters,
				IdempotencyKeySeen: dc.KeySeen,
				Usage:              dc.Usage,
				Inspection:         eval.Inspection,
			})
			return initial, nil
		},
		Effects: j.effects(func(after staging.Intent) effect {
			details := map[string]any{
				"idempotency_key":  req.slots[0].Key,
				"idempotency_seen": seen.KeySeen,
				"counters":         seen.Counters,
				"hits":             eval.Hits,
				"shadow":           s.shadowMode,
				"shadow_mode":      s.shadowMode,
				"would_decide":     string(eval.Decision),
				"executed":         false,
				"approval_routes":  eval.ApprovalRoutes,
				"fact_source":      snap.SourceVersion,
			}
			if factErr != nil {
				details["fact_error"] = factErr.Error()
			}
			addWatchAuditDetails(details, watchRes, watchOnline)
			matMsg, hasWatches := s.watchMaterializeMessage(after, req.env, eval, watchRes, watchOnline, now)
			if hasWatches {
				details["watch_dispatch"] = matMsg.watchMat.Dispatch
			}
			told := slices.Clone(limits)
			for i := range told {
				told[i].Before = seen.Usage[told[i].Name]
			}
			explain(details, req.reg, told, eval, after)
			fx := effect{
				events:      []audit.Event{withEvaluation(s.event(after, "action.evaluated", now, details), eval)},
				watchErrors: slices.Clone(watchRes.Errors),
			}
			if after.State == staging.PendingApproval {
				fx.messages = s.approvalMessage(after)
			}
			if after.State != staging.Approved { // else told once the action was executed
				messages, events := s.channelMessages(after, eval, now)
				fx.messages, fx.events = append(fx.messages, messages...), append(fx.events, events...)
			}
			if hasWatches {
				fx.messages = append(fx.messages, matMsg)
			}
			return fx
		}),
	})
	if err != nil {
		return Submission{}, err
	}
	if res.Replayed {
		// The same action was submitted while the facts were fetched.
		s.meter.Submitted(res.Intent.ToolName, "replayed")
		return s.replay(ctx, res.Intent, wait), nil
	}
	s.recordEval(tc.TenantID, eval.Decision, evalTime)
	if !res.Context.KeySeen {
		s.offer(req.reg, shadowJob{tool: req.env.Action.Tool.Name, in: asked, hash: req.hash, active: eval.Decision})
	}
	written := append(res.Expired, res.Intent)
	sub := Submission{
		ActionID: res.Intent.ActionID, IdempotencyKey: req.slots[0].Key,
		Envelope: req.env, Intent: res.Intent, Evaluation: eval,
		ShadowMode: s.shadowMode, IdempotencyConflict: res.Context.KeySeen,
		AuditError: s.committedRows(ctx, j, written),
	}
	sub.Message = s.decisionMessage(res.Intent.State, eval.Decision)
	if res.Intent.State != staging.Approved {
		return sub, nil
	}
	done, err := s.finish(ctx, waiter, sub, wait)
	if errors.Is(err, ErrRecheckFailed) {
		err = nil // the action is stored as QUARANTINED, which says it all
	}
	return done, err
}

func (s *Service) decisionMessage(state staging.State, decision policy.Decision) string {
	switch {
	case s.shadowMode && decision == policy.Allow:
		return "Shadow mode active: policy would ALLOW this action; downstream write was NOT executed."
	case s.shadowMode && state == staging.PendingApproval:
		return "Shadow mode active: policy would REQUIRE APPROVAL; downstream write will NOT execute."
	case s.shadowMode:
		return fmt.Sprintf("Shadow mode active: policy would %s this action; downstream write was NOT executed.", strings.ToUpper(string(decision)))
	case state == staging.PendingApproval:
		return messagePending
	}
	return ""
}

// validate builds the envelope of a submission and refuses a malformed one.
func (s *Service) validate(ctx context.Context, in SubmitRequest) (request, error) {
	if err := in.Binding.Validate(); err != nil {
		return request{}, err
	}
	reg, err := s.Authorize(ctx, in.Binding, in.Action.Tool.Name, in.ActionID)
	if err != nil {
		return request{}, err
	}
	def := reg.Engine.Definition()
	in.Action.Tool.Version = cmp.Or(in.Action.Tool.Version, def.Tool.Version)
	in.Action.IntentSummary = redact.Text(in.Action.IntentSummary)
	now := s.clock()
	tc, err := identity.NewTrustedContext(in.Binding, now, s.requestTTL)
	if err != nil {
		return request{}, err
	}
	for id, prefix := range map[*string]string{&in.RequestID: "req_", &in.ActionID: "act_"} {
		if *id == "" {
			if *id, err = identity.RandomID(prefix); err != nil {
				return request{}, err
			}
		}
	}
	env := envelope.ActionEnvelope{
		ContractVersion: envelope.ContractVersion,
		RequestID:       in.RequestID,
		ActionID:        in.ActionID,
		TrustedContext:  tc,
		Action:          in.Action,
	}
	if err := env.Validate(def, now); err != nil {
		s.note(ctx, audit.Event{
			OccurredAt: now, EventType: "action.invalid", TenantID: tc.TenantID, ActionID: env.ActionID,
			ActorID: tc.Actor.ID, SubjectID: principalID(tc.Subject), AgentID: principalID(tc.Agent), TraceID: tc.TraceID,
			Tool: env.Action.Tool.Name, Decision: string(policy.Deny), Reason: "INVALID_ACTION", PolicyVersion: reg.Engine.Version(),
			Details: map[string]any{"error": err.Error()},
		})
		return request{}, &InvalidActionError{Code: invalidActionCode(env.Action, def), Err: err}
	}
	args, err := def.Arguments.Normalize(env.Action.Arguments)
	if err != nil {
		return request{}, &InvalidActionError{Code: "invalid_arguments", Err: err}
	}
	if env.Action.Arguments, err = json.Marshal(args); err != nil {
		return request{}, err
	}
	if def.Idempotency.Scope == envelope.ScopeSubject && tc.Subject == nil {
		return request{}, &InvalidActionError{Code: "subject_required", Err: errors.New("idempotency scope requires a trusted subject")}
	}
	if _, err := reservations(reg, env, args, now); err != nil {
		return request{}, err // before anybody is asked for facts
	}
	req := request{reg: reg, args: args}
	if req.slots, err = s.slotKeys(env, def); err != nil {
		return request{}, err
	}
	env.TrustedContext.IdempotencyKey = req.slots[0].Key
	if req.hash, err = env.ActionHash(); err != nil {
		return request{}, err
	}
	if req.payload, err = json.Marshal(env); err != nil {
		return request{}, err
	}
	req.env = env
	req.counters, err = resolveCounters(def.Counters)
	return req, err
}

// initialDecision maps the policy decision to the state an action starts in.
func (s *Service) initialDecision(reg ActionRegistration, eval policy.Result, now time.Time) (staging.InitialDecision, error) {
	encoded, err := json.Marshal(eval)
	if err != nil {
		return staging.InitialDecision{}, err
	}
	rules := rulesFor(reg, eval, nil)
	switch {
	case eval.Decision == policy.Allow && s.shadowMode:
		return staging.InitialDecision{State: staging.Rejected, FailureReason: "SHADOW_ALLOW", ResultPayload: encoded}, nil
	case eval.Decision == policy.Allow && reg.Executor == nil:
		return staging.InitialDecision{State: staging.Rejected, FailureReason: "EXECUTOR_UNAVAILABLE", ResultPayload: encoded}, nil
	case eval.Decision == policy.Allow:
		return staging.InitialDecision{State: staging.Approved, PermitUntil: now.Add(s.executionWindow),
			ResultPayload: encoded, ApprovalRules: rules, ClaimSlot: true}, nil
	case eval.Decision == policy.Approve:
		return staging.InitialDecision{State: staging.PendingApproval, RequiredRoutes: eval.ApprovalRoutes,
			ResultPayload: encoded, ApprovalRules: rules, ClaimSlot: true}, nil
	case eval.Decision == policy.Quarantine:
		return staging.InitialDecision{State: staging.Quarantined, FailureReason: nonEmpty(eval.Reason, "QUARANTINED"),
			ResultPayload: encoded, ApprovalRules: rules, ClaimSlot: true}, nil
	}
	return staging.InitialDecision{State: staging.Rejected, FailureReason: nonEmpty(eval.Reason, "DENIED"), ResultPayload: encoded}, nil
}

// rulesFor are the constraints of the reviews that follow an evaluation, which has been
// through restrict. waived are the quarantine rules a reviewer has already lifted for
// this action.
func rulesFor(reg ActionRegistration, eval policy.Result, waived []string) *staging.ApprovalRules {
	rules := &staging.ApprovalRules{Routes: map[string]staging.RouteRule{}, DistinctApprovers: reg.DistinctApprovers,
		QuarantineRuleIDs: quarantineRuleIDs(eval, waived)}
	for _, route := range eval.ApprovalRoutes {
		rules.Routes[route] = staging.RouteRule{Member: reg.Engine.MemberSlot(route), DisallowSelfApproval: eval.SelfApprovalDisallowed[route]}
	}
	return rules
}

func denyDuplicate(eval policy.Result) policy.Result {
	if eval.Decision != policy.Deny {
		eval.Decision, eval.Reason = policy.Deny, "DUPLICATE_ACTION"
		eval.ApprovalRoutes, eval.SelfApprovalDisallowed, eval.NotifyChannels = nil, nil, nil
	}
	return eval
}

// replay describes the action that was already submitted. It must not have any
// side effect.
func (s *Service) replay(ctx context.Context, holder staging.Intent, wait time.Duration) Submission {
	sub := s.stored(holder)
	if s.queued && sub.Running() {
		waiter := s.waitFor(holder.TenantID, holder.ActionID)
		defer waiter.close()
		sub, _ = s.await(ctx, waiter, sub, wait)
	}
	sub.Replayed = true
	sub.Message = messageReplay
	switch {
	case sub.Running():
		sub.Message += " " + messageRunning
	case sub.Intent.State == staging.PendingApproval:
		sub.Message += " " + messagePending
	}
	return sub
}

// stored describes an action by what the store knows about it.
func (s *Service) stored(it staging.Intent) Submission {
	sub := Submission{ActionID: it.ActionID, IdempotencyKey: it.IdempotencyKey, Intent: it, ShadowMode: s.shadowMode, Executed: executed(it)}
	_ = json.Unmarshal(it.ActionPayload, &sub.Envelope)
	var isEvaluation bool
	if sub.Evaluation, isEvaluation = storedEvaluation(it); !isEvaluation && sub.Executed {
		sub.ExecutionResult = it.ResultPayload
	}
	if sub.Running() {
		sub.Message = messageRunning
	}
	return sub
}

// storedEvaluation reads the evaluation that a row keeps until an answer of the
// downstream replaces it. Then the decision follows from the state, and ok is
// false.
func storedEvaluation(it staging.Intent) (eval policy.Result, ok bool) {
	err := json.Unmarshal(it.ResultPayload, &eval)
	var redacted *json.UnmarshalTypeError
	if errors.As(err, &redacted) {
		// Stores redact the restriction of a route such as "secret_ops". Everything
		// else was read, and what is unreadable counts as forbidden.
		err = nil
		for route := range eval.SelfApprovalDisallowed {
			eval.SelfApprovalDisallowed[route] = isSelfApprovalDisallowed(it.ResultPayload, route)
		}
	}
	if err == nil && eval.PolicyVersion == it.PolicyVersion {
		switch eval.Decision {
		case policy.Allow, policy.Approve, policy.Quarantine, policy.Deny:
			return eval, true
		}
	}
	eval = policy.Result{PolicyVersion: it.PolicyVersion, Decision: policy.Allow, Matched: []string{}}
	switch it.State {
	case staging.PendingApproval:
		eval.Decision, eval.ApprovalRoutes = policy.Approve, it.RequiredRoutes
	case staging.Quarantined:
		eval.Decision, eval.Reason = policy.Quarantine, it.FailureReason
	case staging.Rejected, staging.Expired:
		eval.Decision, eval.Reason = policy.Deny, it.FailureReason
	}
	return eval, false
}

func (s *Service) approvalTTL(reg ActionRegistration) time.Duration {
	return positiveOr(reg.Engine.Definition().ApprovalTTL, s.defaultApprovalTTL)
}

// factSheet keeps the facts of one action while it is evaluated again.
type factSheet struct{ snap *facts.Snapshot }

// factsOf returns the facts of an action. Those that are known already are used again
// unless they are too old by now: another policy asks for the same ones, because the
// definition is no part of a release.
func (s *Service) factsOf(ctx context.Context, reg ActionRegistration, env envelope.ActionEnvelope, actionHash string, known *factSheet) (facts.Snapshot, map[string]any, error) {
	requested := reg.Engine.Definition().Facts.Requested
	// Whatever the inspector refuses is denied without facts. The provider may run the
	// text it gets, for example to count the rows that a statement would change.
	if len(requested) == 0 || reg.Engine.RefusesArguments(env.Action.Arguments) {
		return facts.Snapshot{}, map[string]any{}, nil
	}
	q := facts.Query{
		TenantID:       env.TrustedContext.TenantID,
		Target:         env.Action.Target,
		RequestedFacts: append([]string(nil), requested...),
		ActionID:       env.ActionID,
		ActionHash:     actionHash,
		Tool:           env.Action.Tool,
		Arguments:      env.Action.Arguments,
	}
	rules := facts.Rules{MaxAge: s.factMaxAgeOf(reg), MaxSkew: 5 * time.Second, RequireAll: true}
	if known.snap != nil {
		if snap, err := facts.Verify(q, *known.snap, s.clock(), rules); err == nil {
			return snap, snap.Facts, nil
		}
	}
	snap, err := facts.Fetch(ctx, reg.Facts, q)
	if err != nil {
		return facts.Snapshot{}, nil, err
	}
	snap, err = facts.Verify(q, snap, s.clock(), rules)
	if err != nil {
		return facts.Snapshot{}, nil, err
	}
	if snap.Facts, err = facts.Normalize(snap.Facts); err != nil {
		return facts.Snapshot{}, nil, err
	}
	keep := snap
	keep.SnapshotHash = "" // it covers the facts as the provider wrote them
	known.snap = &keep
	return snap, snap.Facts, nil
}

// encodeFacts leaves redaction and size limits to the store.
func encodeFacts(snap facts.Snapshot) json.RawMessage {
	if len(snap.Facts) == 0 {
		return nil
	}
	raw, err := json.Marshal(snap.Facts)
	if err != nil {
		return nil
	}
	return raw
}
