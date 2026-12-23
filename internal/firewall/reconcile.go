package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/ports"
	"action-firewall/internal/staging"
)

const (
	queryTimeout = 15 * time.Second
	// The lease outlives a query and the storing of its answer.
	reconcileLease = 45 * time.Second

	// queryEvidence precedes the attempt id in the evidence of an answered query.
	queryEvidence = "query:"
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
		return s.postpone(ctx, it, executor.QueryResult{Reason: "QUERY_BUDGET_EXHAUSTED"}, false, true)
	}
	reg, known := s.tools.get(it.ToolName)
	if !known {
		return s.postpone(ctx, it, executor.QueryResult{Reason: "UNKNOWN_TOOL"}, false, false)
	}
	querier, ok := reg.Executor.(executor.Querier)
	if !ok {
		return s.postpone(ctx, it, executor.QueryResult{Reason: "QUERY_UNSUPPORTED"}, false, true)
	}

	var env envelope.ActionEnvelope
	_ = json.Unmarshal(it.ActionPayload, &env)
	asked := s.clock()
	scope := s.credentialScope(it, env, asked.Add(s.credentialTTL))
	scope.Purpose = executor.PurposeQuery
	cred, keyID, err := executor.IssueCredentialWith(s.credentialsOf(reg), scope)
	if err != nil {
		return s.postpone(ctx, it, executor.QueryResult{Reason: "CREDENTIAL_UNAVAILABLE"}, false, false)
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
	return s.postpone(ctx, it, answer, true, false)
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
func (s *Service) postpone(ctx context.Context, it staging.Intent, answer executor.QueryResult, asked, giveUp bool) error {
	now := s.clock()
	in := ports.DeferInput{Ref: ports.RefOf(it), Now: now}
	if delay, left := ports.ReconcileDelay(it.ReconcileCount); left && !giveUp {
		in.NextRunAt = now.Add(delay)
	}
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
		fx := effect{events: []audit.Event{s.event(after, eventType, now, details)}}
		if asked {
			fx.attempt = queried(answer)
		}
		return fx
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
