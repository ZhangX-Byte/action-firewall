package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

const (
	queryTimeout = 15 * time.Second
	// The lease outlives a query and the storing of its answer.
	reconcileLease = 45 * time.Second

	// queryEvidence precedes the attempt id in the evidence of an answered query.
	queryEvidence = "query:"

	// queryGrace is how long after an execution a process that cannot ask leaves that to
	// others. While processes are replaced, the older ones do not know a new query endpoint.
	queryGrace = 10 * time.Minute
	// maxUnasked is the longest wait of an action about which nobody could be asked.
	maxUnasked = time.Hour
)

// ClaimReconciliations takes up to limit actions with an unknown result that are
// due for a query. Each has to be passed to Reconcile at once.
func (s *Service) ClaimReconciliations(ctx context.Context, limit int) ([]ports.Reconciliation, error) {
	return s.store.ClaimReconciliations(ctx, ports.ReconcileClaim{Lease: reconcileLease, Limit: limit, Now: s.clock()})
}

// Reconcile asks the downstream what became of an execution. Only the answers of
// ADR 0001 section 4 resolve the action. Otherwise it waits for the next query
// and, once those are used up, for a person. It never sends the action again.
func (s *Service) Reconcile(ctx context.Context, r ports.Reconciliation) error {
	defer s.running.begin()()
	it := r.Intent
	if it.ReconcileCount > ports.MaxReconcileQueries {
		// Earlier claimers died before they could say so.
		return s.giveUpQueries(ctx, it, "QUERY_BUDGET_EXHAUSTED")
	}
	now := s.clock()
	age := maxUnasked // nobody knows when v0.3 has sent it
	if r.Attempt != nil {
		age = now.Sub(r.Attempt.CreatedAt)
	}
	later := now.Add(min(max(age/2, 30*time.Second), maxUnasked))
	reg, known := s.tools.get(it.ToolName)
	if !known {
		return s.leaveQuery(ctx, it, "UNKNOWN_TOOL", later)
	}
	querier, ok := reg.Executor.(executor.Querier)
	switch {
	case !ok && age < queryGrace:
		return s.leaveQuery(ctx, it, "QUERY_UNSUPPORTED", later)
	case !ok:
		return s.giveUpQueries(ctx, it, "QUERY_UNSUPPORTED")
	}

	var env envelope.ActionEnvelope
	_ = json.Unmarshal(it.ActionPayload, &env)
	asked := s.clock()
	scope := s.credentialScope(it, env, asked.Add(s.credentialTTL))
	scope.Purpose = executor.PurposeQuery
	cred, keyID, err := executor.IssueCredentialWith(s.credentialsOf(reg), scope)
	if err != nil {
		return s.leaveQuery(ctx, it, "CREDENTIAL_UNAVAILABLE", later)
	}
	queryCtx, cancel := detached(ctx, queryTimeout)
	answer := executor.RunQuery(queryCtx, querier, executor.QueryRequest{
		TenantID: it.TenantID, ActionID: it.ActionID, AttemptID: it.ExecutionAttemptID,
		IdempotencyKey: it.IdempotencyKey, ActionHash: it.ActionHash, Credential: cred, CredentialKeyID: keyID,
	})
	cancel()

	switch answer.Status {
	case executor.QueryApplied:
		return s.reconciled(ctx, it, answer, staging.Succeeded, "", "")
	case executor.QueryRejected:
		return s.reconciled(ctx, it, answer, staging.Failed, staging.FailureDownstreamRejected, "DOWNSTREAM_REJECTED")
	case executor.QueryNotApplied:
		// It stays true only if the original request can no longer land. The time
		// before the query counts: the answer may be that old.
		if answer.VerifiesCredential && r.Attempt != nil && asked.After(r.Attempt.CredentialExpiresAt.Add(ports.CredentialSkew)) {
			return s.reconciled(ctx, it, answer, staging.Failed, staging.FailureNotApplied, "DOWNSTREAM_NOT_APPLIED")
		}
		answer.Reason = "REQUEST_MAY_STILL_LAND"
	}
	in := ports.DeferInput{Ref: ports.RefOf(it)}
	if delay, left := ports.ReconcileDelay(it.ReconcileCount); left {
		in.NextRunAt = s.clock().Add(delay)
	}
	return s.postpone(ctx, it, in, answer, queried(answer))
}

// leaveQuery is for an action about which this process can ask nobody. It stays due, and the
// claim does not count: the bundle may come back, or another process may have it.
func (s *Service) leaveQuery(ctx context.Context, it staging.Intent, reason string, next time.Time) error {
	return s.postpone(ctx, it, ports.DeferInput{Ref: ports.RefOf(it), NextRunAt: next, Unasked: true}, executor.QueryResult{Reason: reason}, nil)
}

// giveUpQueries leaves the action to a person.
func (s *Service) giveUpQueries(ctx context.Context, it staging.Intent, reason string) error {
	return s.postpone(ctx, it, ports.DeferInput{Ref: ports.RefOf(it)}, executor.QueryResult{Reason: reason}, nil)
}

func queried(answer executor.QueryResult) *ports.AttemptChange {
	return &ports.AttemptChange{Query: &ports.AttemptQuery{Result: string(answer.Status)}}
}

func (s *Service) reconciled(ctx context.Context, it staging.Intent, answer executor.QueryResult, to staging.State, class, reason string) error {
	now := s.clock()
	j := s.journal(now)
	in := ports.ReconcileInput{
		Ref: ports.RefOf(it), To: to, FailureClass: class, FailureReason: reason,
		EvidenceRef: queryEvidence + it.ExecutionAttemptID, Result: answer.Detail, Now: now,
		Effects: j.effects(func(after staging.Intent) effect {
			var result json.RawMessage
			if len(answer.Detail) > 0 {
				result = after.ResultPayload
			}
			return effect{
				events: []audit.Event{s.event(after, "action.reconciled", now, map[string]any{
					"query_result": string(answer.Status), "queries": after.ReconcileCount, "attempt_id": after.ExecutionAttemptID,
					"evidence_ref": after.ManualResolveEvidenceRef, "failure_class": after.FailureClass,
				})},
				messages: s.resultMessage(after, now, nil, result),
				attempt:  queried(answer),
			}
		}),
	}
	_, err := writeBack(ctx, func(ctx context.Context) (staging.Intent, error) { return s.store.SettleReconciliation(ctx, in) },
		func(staging.Intent) bool { return true })
	return s.reconcileStored(ctx, it, j, err)
}

// postpone leaves the action UNKNOWN until the next query, or to a person.
func (s *Service) postpone(ctx context.Context, it staging.Intent, in ports.DeferInput, answer executor.QueryResult, query *ports.AttemptChange) error {
	now := s.clock()
	in.Now = now
	j := s.journal(now)
	in.Effects = j.effects(func(after staging.Intent) effect {
		eventType := "action.reconcile_deferred"
		details := map[string]any{"query_result": string(answer.Status), "query_reason": answer.Reason,
			"queries": after.ReconcileCount, "attempt_id": after.ExecutionAttemptID}
		if after.NextRunAt == nil {
			eventType = "action.reconcile_exhausted"
		} else {
			details["next_query_at"] = after.NextRunAt.Format(time.RFC3339)
		}
		return effect{events: []audit.Event{s.event(after, eventType, now, details)}, attempt: query}
	})
	_, err := writeBack(ctx, func(ctx context.Context) (staging.Intent, error) { return s.store.DeferReconciliation(ctx, in) },
		func(staging.Intent) bool { return true })
	return s.reconcileStored(ctx, it, j, err)
}

// reconcileStored passes a stored step on. A conflict means that a person or a
// late result was faster. After any other error the action is due again.
func (s *Service) reconcileStored(ctx context.Context, it staging.Intent, j *journal, err error) error {
	if err = ignoreConflict(err); err != nil {
		return fmt.Errorf("reconcile %s/%s: %w", it.TenantID, it.ActionID, err)
	}
	s.committed(ctx, j, nil)
	return nil
}
