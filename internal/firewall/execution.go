package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
)

const (
	defaultExecutionTimeout = 30 * time.Second
	// recheckTimeout bounds the fact refresh and re-evaluation of a claimed action.
	recheckTimeout = 30 * time.Second

	writeBackTimeout  = 10 * time.Second
	writeBackAttempts = 4
	writeBackBackoff  = 200 * time.Millisecond

	// staleGrace is added to the execution budget before the sweeper may call an
	// execution dead. maxStartDelay is the part of it a slow start may use up;
	// the rest absorbs clock differences between replicas.
	staleGrace    = 30 * time.Second
	maxStartDelay = 10 * time.Second
)

// detached returns a context that outlives the caller, with its own deadline.
// A caller that disconnects only stops waiting; it never stops committed work.
func detached(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), timeout)
}

// ExecutionBudget is the longest time an execution may take from the downstream
// call until its result is stored. Servers size their timeouts from it.
func (s *Service) ExecutionBudget() time.Duration { return s.executionTimeout + writeBackTimeout }

// Drain waits until no submission, approval or review is running. The HTTP
// server cannot do this alone: an MCP request ends when its client leaves, while
// the execution it started goes on.
func (s *Service) Drain(ctx context.Context) error { return s.running.wait(ctx) }

type inflight struct {
	mu   sync.Mutex
	n    int
	idle chan struct{} // set while somebody waits, closed when n reaches zero
}

func (f *inflight) begin() (end func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.n--
		if f.n == 0 && f.idle != nil {
			close(f.idle)
			f.idle = nil
		}
	}
}

func (f *inflight) wait(ctx context.Context) error {
	f.mu.Lock()
	if f.n == 0 {
		f.mu.Unlock()
		return nil
	}
	if f.idle == nil {
		f.idle = make(chan struct{})
	}
	idle := f.idle
	f.mu.Unlock()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// runExecutor calls the downstream for an intent already committed as EXECUTING
// and stores the result. claimedAt is the time stored with that commit.
func (s *Service) runExecutor(ctx context.Context, reg ActionRegistration, intent staging.Intent,
	env envelope.ActionEnvelope, approvers []string, claimedAt time.Time) (staging.Intent, json.RawMessage, string, error) {
	if s.shadowMode {
		return staging.Intent{}, nil, "", errors.New("refusing to invoke downstream executor in shadow mode")
	}
	scope := executor.CredentialScope{
		TenantID:   intent.TenantID,
		ActionID:   intent.ActionID,
		AttemptID:  intent.ExecutionAttemptID,
		Tool:       intent.ToolName,
		Target:     env.Action.Target,
		ActionHash: intent.ActionHash,
		ExpiresAt:  s.now().UTC().Add(s.credentialTTL),
	}
	outcome := s.callDownstream(ctx, reg, intent, env, scope, claimedAt)
	doneTs := s.now().UTC()
	finalIntent, err := s.settleExecution(ctx, intent, outcome, doneTs)

	event := audit.Event{
		OccurredAt:    doneTs,
		EventType:     "action.executed",
		TenantID:      intent.TenantID,
		ActionID:      intent.ActionID,
		ActorID:       env.TrustedContext.Actor.ID,
		SubjectID:     principalID(env.TrustedContext.Subject),
		AgentID:       principalID(env.TrustedContext.Agent),
		TraceID:       env.TrustedContext.TraceID,
		Tool:          intent.ToolName,
		State:         string(outcome.State),
		Reason:        outcome.FailureReason,
		PolicyVersion: intent.PolicyVersion,
		ActionHash:    intent.ActionHash,
		FactHash:      intent.FactSnapshotHash,
		Details: map[string]any{
			"approvers":           approvers,
			"executor_id":         intent.ExecutorID,
			"attempt_id":          intent.ExecutionAttemptID,
			"execution_scope":     scope,
			"fact_source_version": intent.FactSourceVersion,
			"failure_class":       outcome.FailureClass,
		},
	}
	if err != nil {
		// The answer did not reach the row, so the log is the only evidence left
		// for whoever has to resolve the intent.
		event.EventType = "action.result_not_stored"
		event.Details["result"] = string(outcome.Result)
		late := errors.Is(err, mysql.ErrConflict)
		if late {
			event.EventType = "action.late_result"
			event.Details["stored_state"] = string(finalIntent.State)
		}
		auditWarn := s.appendNonBlockingAudit(event)
		if late && finalIntent.ActionID != "" {
			// The row was settled by somebody else. It wins; report it as it is.
			return finalIntent, nil, auditWarn, nil
		}
		return staging.Intent{}, nil, "", err
	}
	if finalIntent.FailureClass == staging.FailurePreExecution {
		event.EventType = "action.not_sent"
	}
	auditWarn := s.appendNonBlockingAudit(event)
	notifyCtx, cancel := detached(ctx, writeBackTimeout)
	defer cancel()
	s.notify(notifyCtx, finalIntent, env, approvers, outcome.Result, doneTs)
	return finalIntent, outcome.Result, auditWarn, nil
}

// callDownstream sends the action at most once.
func (s *Service) callDownstream(ctx context.Context, reg ActionRegistration, intent staging.Intent,
	env envelope.ActionEnvelope, scope executor.CredentialScope, claimedAt time.Time) executor.Outcome {
	notSent := func(reason string) executor.Outcome {
		return executor.Outcome{State: staging.Failed, FailureClass: staging.FailurePreExecution, FailureReason: reason}
	}
	// A start delayed by locks or a slow disk would still be running when the
	// sweeper declares it dead. Nothing was sent yet, so stop here.
	if s.now().Sub(claimedAt) > maxStartDelay {
		return notSent("EXECUTION_START_DELAYED")
	}
	cred, err := executor.IssueCredential(s.credentialSecret, scope)
	if err != nil {
		return notSent("CREDENTIAL_UNAVAILABLE")
	}
	callCtx, cancel := detached(ctx, s.executionTimeout)
	defer cancel()
	return executor.Run(callCtx, reg.Executor, executor.Request{
		Envelope:          env,
		ActionHash:        intent.ActionHash,
		IdempotencyKey:    intent.IdempotencyKey,
		FactSourceVersion: intent.FactSourceVersion,
		AttemptID:         intent.ExecutionAttemptID,
		Credential:        cred,
	})
}

// settleExecution moves an intent out of EXECUTING. The downstream effect may
// already exist, so the write ignores the caller and survives short database
// problems. A lost CAS is final: somebody else settled the row.
func (s *Service) settleExecution(ctx context.Context, intent staging.Intent, outcome executor.Outcome,
	ts time.Time) (staging.Intent, error) {
	in := mysql.TransitionInput{
		TenantID:        intent.TenantID,
		ActionID:        intent.ActionID,
		From:            staging.Executing,
		To:              outcome.State,
		ExpectedVersion: intent.Version,
		ActionHash:      intent.ActionHash,
		PolicyVersion:   intent.PolicyVersion,
		FailureClass:    outcome.FailureClass,
		FailureReason:   outcome.FailureReason,
		Result:          outcome.Result,
		Now:             ts,
	}
	ctx, cancel := detached(ctx, writeBackTimeout)
	defer cancel()
	backoff := writeBackBackoff
	for attempt := 1; ; attempt++ {
		// One hanging connection must not use up the time of every retry.
		tryCtx, cancelTry := context.WithTimeout(ctx, writeBackTimeout/3)
		current, err := s.store.Transition(tryCtx, in)
		cancelTry()
		switch {
		case err == nil:
			return current, nil
		case attempt > 1 && errors.Is(err, mysql.ErrConflict) && isOwnWrite(current, intent, outcome):
			// An earlier attempt committed and only its answer was lost.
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

func isOwnWrite(current, intent staging.Intent, outcome executor.Outcome) bool {
	return current.Version == intent.Version+1 && current.State == outcome.State &&
		current.ExecutionAttemptID == intent.ExecutionAttemptID && current.FailureReason == outcome.FailureReason
}

// isTransient is a deny list: an unknown database error is worth another try,
// because the CAS makes repeating the write harmless.
func isTransient(err error) bool {
	for _, permanent := range []error{
		mysql.ErrConflict, mysql.ErrNotFound, mysql.ErrInvalidInput,
		staging.ErrInvalidTransition, staging.ErrUnknownExecution,
	} {
		if errors.Is(err, permanent) {
			return false
		}
	}
	return true
}

// abortUnsent closes an EXECUTING intent whose decision could not be audited.
func (s *Service) abortUnsent(ctx context.Context, intent staging.Intent, reason string) {
	if _, err := s.settleExecution(ctx, intent, executor.Outcome{
		State: staging.Failed, FailureClass: staging.FailurePreExecution, FailureReason: reason,
	}, s.now().UTC()); err != nil {
		slog.Error("action-firewall could not close an unsent execution; the sweeper will mark it UNKNOWN",
			"tenant_id", intent.TenantID, "action_id", intent.ActionID, "reason", reason, "error", err)
	}
}
