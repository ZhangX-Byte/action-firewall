package firewall

import (
	"context"
	"encoding/json"

	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// askBeforeSending returns nil if the downstream says that the idempotency key had no
// effect. Otherwise the action is UNKNOWN, although this process has sent nothing: an
// execution that the database has forgotten may be the reason for the answer.
func (s *Service) askBeforeSending(ctx context.Context, run execution, r recheck) *executor.Outcome {
	doubt := func(answer executor.QueryResult) *executor.Outcome {
		detail, _ := json.Marshal(map[string]any{"asked_first": answer.Status, "reason": answer.Reason, "detail": answer.Detail})
		return &executor.Outcome{State: staging.Unknown, FailureClass: staging.FailureDownstreamTimeout,
			FailureReason: "ASKED_FIRST_" + string(answer.Status), Result: detail}
	}
	querier, ok := r.reg.Executor.(executor.Querier)
	if !ok {
		return doubt(executor.QueryResult{Status: executor.QueryIndeterminate, Reason: "QUERY_UNSUPPORTED"})
	}
	scope := s.credentialScope(run.it, r.env, run.credentialExpires)
	scope.Purpose = executor.PurposeQuery
	cred, keyID, err := executor.IssueCredentialWith(s.credentialsOf(r.reg), scope)
	if err != nil {
		return doubt(executor.QueryResult{Status: executor.QueryIndeterminate, Reason: "CREDENTIAL_UNAVAILABLE"})
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	answer := executor.RunQuery(ctx, querier, executor.QueryRequest{
		TenantID: run.it.TenantID, ActionID: run.it.ActionID, AttemptID: run.it.ExecutionAttemptID,
		IdempotencyKey: run.it.IdempotencyKey, ActionHash: run.it.ActionHash, Credential: cred, CredentialKeyID: keyID,
	})
	if answer.Status == executor.QueryNotApplied {
		return nil
	}
	return doubt(answer)
}
