package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"runtime/debug"

	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

// ProtocolV2 adds a read-only query to the execution protocol. The execution
// request itself is the same as before.
const ProtocolV2 = "exec/v2"

// QueryStatus is what a downstream says about an earlier execution.
type QueryStatus string

const (
	QueryApplied       QueryStatus = "APPLIED"
	QueryNotApplied    QueryStatus = "NOT_APPLIED"
	QueryRejected      QueryStatus = "REJECTED"
	QueryInProgress    QueryStatus = "IN_PROGRESS"
	QueryIndeterminate QueryStatus = "INDETERMINATE" // also stands for every failed query
)

// QueryRequest asks for the result of one execution attempt.
type QueryRequest struct {
	TenantID, ActionID, AttemptID string
	IdempotencyKey, ActionHash    string
	Credential                    string // issued with PurposeQuery
	CredentialKeyID               string // as in Request
}

type QueryResult struct {
	Status QueryStatus
	// Reason is a safe code that says why no clear answer was received.
	Reason string
	// Detail is evidence from the downstream. RunQuery redacts it.
	Detail json.RawMessage
	// VerifiesCredential means that the downstream refuses expired credentials.
	// Only then does QueryNotApplied stay true once the credential of the
	// execution has expired; otherwise the request may still land.
	VerifiesCredential bool
}

// Querier is implemented by executors that can ask the downstream, without any
// effect, what became of an execution. Use RunQuery to call it.
type Querier interface {
	Query(context.Context, QueryRequest) (QueryResult, error)
}

// RunQuery asks once. Errors, panics and unknown values are QueryIndeterminate.
func RunQuery(ctx context.Context, q Querier, req QueryRequest) QueryResult {
	if q == nil {
		return indeterminate("QUERY_UNSUPPORTED")
	}
	res, err := query(ctx, q, req)
	res.Detail = redact.JSON(res.Detail)
	if err != nil {
		res.Status = QueryIndeterminate
		if res.Reason == "" {
			res.Reason = "QUERY_FAILED"
		}
	}
	switch res.Status {
	case QueryApplied, QueryNotApplied, QueryRejected, QueryInProgress, QueryIndeterminate:
	default:
		res.Status, res.Reason = QueryIndeterminate, "UNKNOWN_RESULT"
	}
	return res
}

func query(ctx context.Context, q Querier, req QueryRequest) (res QueryResult, err error) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("action-firewall execution query panicked", "tenant_id", req.TenantID, "action_id", req.ActionID,
				"panic", redact.Text(fmt.Sprint(p)), "stack", string(debug.Stack()))
			res, err = indeterminate("QUERY_PANICKED"), errors.New("execution query panicked")
		}
	}()
	return q.Query(ctx, req)
}

func indeterminate(reason string) QueryResult {
	return QueryResult{Status: QueryIndeterminate, Reason: reason}
}

// HTTPQueryExecutor is an HTTPExecutor whose downstream speaks exec/v2.
type HTTPQueryExecutor struct {
	HTTPExecutor
	QueryEndpoint string
	// VerifiesCredential is the operator's statement that the downstream checks
	// the expiry of credentials. See QueryResult.
	VerifiesCredential bool
}

// HTTPQueryBody is the JSON body sent to the query endpoint.
type HTTPQueryBody struct {
	Protocol       string `json:"protocol"`
	TenantID       string `json:"tenant_id"`
	ActionID       string `json:"action_id"`
	AttemptID      string `json:"attempt_id"`
	IdempotencyKey string `json:"idempotency_key"`
	ActionHash     string `json:"action_hash"`
}

// HTTPQueryAnswer is the only body a query endpoint may return, with HTTP 200.
// It has to repeat the idempotency key; anything else belongs into Detail.
type HTTPQueryAnswer struct {
	Protocol       string          `json:"protocol"`
	IdempotencyKey string          `json:"idempotency_key"`
	Result         QueryStatus     `json:"result"`
	Detail         json.RawMessage `json:"detail,omitempty"`
}

func (h HTTPQueryExecutor) Query(ctx context.Context, r QueryRequest) (QueryResult, error) {
	fail := func(reason string, err error) (QueryResult, error) {
		return QueryResult{Status: QueryIndeterminate, Reason: reason, VerifiesCredential: h.VerifiesCredential}, err
	}
	if r.TenantID == "" || r.ActionID == "" || r.AttemptID == "" || r.IdempotencyKey == "" || r.ActionHash == "" {
		return fail("INCOMPLETE_QUERY", errors.New("execution query is incomplete"))
	}
	body, err := json.Marshal(HTTPQueryBody{
		Protocol: ProtocolV2, TenantID: r.TenantID, ActionID: r.ActionID, AttemptID: r.AttemptID,
		IdempotencyKey: r.IdempotencyKey, ActionHash: r.ActionHash,
	})
	if err != nil {
		return fail("", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.QueryEndpoint, bytes.NewReader(body))
	if err != nil {
		return fail("", err)
	}
	req.Header.Set("Content-Type", "application/json")
	setCredential(req.Header, r.Credential, r.CredentialKeyID)
	client := h.client(ctx)
	res, err := client.Do(req)
	if err != nil {
		return fail("", err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized {
		warnRefused(r.TenantID, r.ActionID, r.CredentialKeyID)
	}
	if res.StatusCode != http.StatusOK {
		return fail(fmt.Sprintf("HTTP_%d", res.StatusCode), nil)
	}
	limit := h.maxBytes()
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return fail("", err)
	}
	if int64(len(data)) > limit {
		return fail("ANSWER_TOO_LARGE", nil)
	}
	var answer HTTPQueryAnswer
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&answer); err != nil {
		return fail("MALFORMED_ANSWER", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fail("MALFORMED_ANSWER", errors.New("trailing data in the answer to an execution query"))
	}
	if answer.Protocol != ProtocolV2 {
		return fail("PROTOCOL_MISMATCH", nil)
	}
	if answer.IdempotencyKey != r.IdempotencyKey {
		return fail("ECHO_MISMATCH", nil)
	}
	return QueryResult{Status: answer.Result, Detail: answer.Detail, VerifiesCredential: h.VerifiesCredential}, nil
}
