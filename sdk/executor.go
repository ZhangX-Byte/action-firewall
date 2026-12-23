package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const execProtocol = "exec/v2"

const (
	reasonStale   = "version_conflict"
	reasonExpired = "credential_expired"
	finishTimeout = 10 * time.Second
)

// ErrVersionConflict is a refusal, like Refuse: the target is not in the state of
// Execution.FactVersion any more. The gateway reports it as DOWNSTREAM_VERSION_CONFLICT.
var ErrVersionConflict error = &refusal{reasonStale}

type refusal struct{ reason string }

func (r *refusal) Error() string { return "refused: " + r.reason }

// Refuse makes the error with which Executor.Execute says that nothing has happened and
// nothing will. The caller sees the reason, and may submit the action again. Every other
// error means that nobody knows.
func Refuse(reason string) error {
	reason = strings.ToValidUTF8(strings.TrimSpace(reason), "")
	if len(reason) > 200 {
		reason = reason[:200]
		for !utf8.ValidString(reason) {
			reason = reason[:len(reason)-1]
		}
	}
	if reason == "" {
		reason = "refused"
	}
	return &refusal{reason}
}

// Execution is one permitted action.
type Execution struct {
	TenantID       string
	ActionID       string
	AttemptID      string
	IdempotencyKey string
	ActionHash     string
	Tool           Tool
	Target         Target
	Arguments      json.RawMessage // a JSON object, checked by the gateway
	ActorID        string          // who has submitted it
	// FactVersion is the Facts.Version that the action was permitted with, or empty for a
	// tool without facts. A service that can should refuse with ErrVersionConflict if the
	// target has changed since.
	FactVersion string
}

// Executor receives permitted actions and answers the gateway in exec/v2. It checks the
// credential, also its expiry, so executor.verifies_credential may be true in the bundle.
type Executor struct {
	Keys   *Keys
	Ledger Ledger
	// Execute applies an action. It is called at most once per attempt, and never for a key
	// that was applied or may have been. The result is stored and becomes the result of the
	// action; it has to be marshalable and at most 48 KiB, or the caller gets none.
	//
	// The errors of Refuse and ErrVersionConflict mean that nothing has happened. After any
	// other error or a panic the record stays InProgress and the key blocked: the service
	// has to find out what happened and correct the record, or a person has to resolve the
	// action in the console.
	//
	// The context does not end when the gateway hangs up, but when the credential expires.
	// Later nothing may be applied.
	Execute func(context.Context, Execution) (result any, err error)
	Now     func() time.Time // time.Now if nil
	Logger  *slog.Logger     // slog.Default() if nil
}

type executionBody struct {
	TenantID       string          `json:"tenant_id"`
	ActionID       string          `json:"action_id"`
	AttemptID      string          `json:"attempt_id"`
	IdempotencyKey string          `json:"idempotency_key"`
	ActionHash     string          `json:"action_hash"`
	Tool           Tool            `json:"tool"`
	Target         Target          `json:"target"`
	Arguments      json.RawMessage `json:"arguments"`
	ActorID        string          `json:"actor_id"`
}

// receipt is the answer to an execution. The result is inside, because the gateway would
// read fields such as "code" or "error" next to the status as a failure.
type receipt struct {
	Status string          `json:"status"`
	Error  string          `json:"error,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

type queryBody struct {
	Protocol       string `json:"protocol"`
	TenantID       string `json:"tenant_id"`
	ActionID       string `json:"action_id"`
	AttemptID      string `json:"attempt_id"`
	IdempotencyKey string `json:"idempotency_key"`
	ActionHash     string `json:"action_hash"`
}

type queryAnswer struct {
	Protocol       string          `json:"protocol"`
	IdempotencyKey string          `json:"idempotency_key"`
	Result         string          `json:"result"`
	Detail         json.RawMessage `json:"detail,omitempty"`
}

// Handlers returns those for executor.endpoint and executor.query_endpoint of the bundle.
func (e Executor) Handlers() (execute, query http.Handler, err error) {
	if e.Keys == nil || e.Ledger == nil || e.Execute == nil {
		return nil, nil, errors.New("an executor needs keys, a ledger and an execute function")
	}
	e.Now, e.Logger = clock(e.Now), logger(e.Logger)
	return http.HandlerFunc(e.execute), http.HandlerFunc(e.query), nil
}

// authorize answers itself if the signature is wrong. An expired credential is up to the
// caller.
func (e Executor) authorize(w http.ResponseWriter, r *http.Request, purpose string) (cred Credential, expired, ok bool) {
	if !onlyPOST(w, r) {
		return cred, false, false
	}
	cred, err := e.Keys.verify(r.Header, purpose, e.Now())
	if err != nil && !errors.Is(err, ErrCredentialExpired) {
		e.Logger.WarnContext(r.Context(), "refused a request without a valid credential", "known_key_ids", e.Keys.IDs())
		writeError(w, http.StatusUnauthorized, "invalid_credential")
		return cred, false, false
	}
	return cred, err != nil, true
}

func (e Executor) execute(w http.ResponseWriter, r *http.Request) {
	cred, expired, ok := e.authorize(w, r, "")
	if !ok {
		return
	}
	var body executionBody
	if !readJSON(w, r, &body) {
		return
	}
	if body.TenantID != cred.TenantID || body.ActionID != cred.ActionID || body.AttemptID != cred.AttemptID ||
		body.ActionHash != cred.ActionHash || body.Tool.Name != cred.Tool || body.Target != cred.Target {
		writeError(w, http.StatusForbidden, "credential_of_another_action")
		return
	}
	if body.IdempotencyKey == "" || r.Header.Get("Idempotency-Key") != body.IdempotencyKey {
		writeError(w, http.StatusBadRequest, "idempotency_key_missing_or_different")
		return
	}
	rec := Record{TenantID: body.TenantID, IdempotencyKey: body.IdempotencyKey, AttemptID: body.AttemptID, ActionID: body.ActionID,
		ActionHash: body.ActionHash, ExpiresAt: cred.ExpiresAt, State: InProgress}
	log := e.Logger.With("action_id", rec.ActionID, "attempt_id", rec.AttemptID)
	unavailable := func(err error) {
		log.ErrorContext(r.Context(), "the ledger failed", "error", err)
		writeError(w, http.StatusServiceUnavailable, "ledger_unavailable")
	}
	if expired {
		// A refusal means that nothing has happened, so look first.
		old, found, err := e.Ledger.Find(r.Context(), rec.TenantID, rec.IdempotencyKey)
		switch {
		case err != nil:
			unavailable(err)
		case found && old.ActionHash == rec.ActionHash && (old.State == Applied || old.AttemptID == rec.AttemptID):
			repeat(w, old)
		default:
			writeError(w, http.StatusForbidden, reasonExpired)
		}
		return
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), cred.ExpiresAt.Sub(e.Now()))
	defer cancel()
	current, begun, err := e.Ledger.Begin(ctx, rec)
	switch {
	case err != nil:
		unavailable(err)
		return
	case !begun && current.ActionHash != rec.ActionHash:
		// This action was not applied and never will be under this key.
		writeError(w, http.StatusConflict, "idempotency_key_of_another_action")
		return
	case !begun:
		repeat(w, current)
		return
	}
	// Begin may have waited. An action that is applied after the expiry could already
	// count as not applied, and be submitted again.
	var result any
	if e.Now().Before(rec.ExpiresAt) {
		result, err = e.Execute(ctx, Execution{TenantID: body.TenantID, ActionID: body.ActionID, AttemptID: body.AttemptID,
			IdempotencyKey: body.IdempotencyKey, ActionHash: body.ActionHash, Tool: body.Tool, Target: body.Target,
			Arguments: body.Arguments, ActorID: body.ActorID, FactVersion: r.Header.Get("If-Match")})
	} else {
		err = &refusal{reasonExpired}
	}
	var refused *refusal
	switch {
	case err == nil:
		rec.State = Applied
		if rec.Detail, err = marshal(result); err != nil || len(rec.Detail) > maxDetailBytes {
			log.ErrorContext(ctx, "the action was applied, but its result is no JSON or too large and is left out", "error", err)
			rec.Detail = nil
		} else if string(rec.Detail) == "null" {
			rec.Detail = nil
		}
	case errors.As(err, &refused):
		rec.State, rec.Reason = Refused, refused.reason
	default:
		log.ErrorContext(ctx, "nobody knows whether the action was applied; its record stays IN_PROGRESS", "error", err)
		writeError(w, http.StatusInternalServerError, "unknown_result")
		return
	}
	if err := e.finish(context.WithoutCancel(ctx), rec); err != nil {
		// The answer is true all the same.
		log.ErrorContext(ctx, "the result could not be recorded; the record stays IN_PROGRESS", "state", rec.State, "error", err)
	}
	repeat(w, rec)
}

func (e Executor) finish(ctx context.Context, rec Record) (err error) {
	ctx, cancel := context.WithTimeout(ctx, finishTimeout)
	defer cancel()
	for pause := 50 * time.Millisecond; ; pause *= 4 {
		if err = e.Ledger.Finish(ctx, rec); err == nil || pause > time.Second {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(pause):
		}
	}
}

// repeat answers with what the record says, the first time like every other time.
func repeat(w http.ResponseWriter, r Record) {
	switch {
	case r.State == Applied:
		writeJSON(w, http.StatusOK, receipt{Status: "SUCCEEDED", Result: r.Detail})
	case r.State == Refused && r.Reason == reasonStale:
		writeError(w, http.StatusConflict, r.Reason)
	case r.State == Refused && r.Reason == reasonExpired:
		writeError(w, http.StatusForbidden, r.Reason)
	case r.State == Refused:
		// With this status the gateway keeps the reason. Of a 4xx it keeps nothing.
		writeJSON(w, http.StatusOK, receipt{Status: "REJECTED", Error: r.Reason})
	default:
		writeJSON(w, http.StatusAccepted, receipt{Status: "PROCESSING"})
	}
}

func (e Executor) query(w http.ResponseWriter, r *http.Request) {
	cred, expired, ok := e.authorize(w, r, queryPurpose)
	if !ok {
		return
	}
	if expired {
		writeError(w, http.StatusForbidden, reasonExpired)
		return
	}
	var body queryBody
	if !readJSON(w, r, &body) {
		return
	}
	if body.Protocol != execProtocol || body.IdempotencyKey == "" {
		writeError(w, http.StatusBadRequest, "the_protocol_is_not_"+execProtocol)
		return
	}
	if body.TenantID != cred.TenantID || body.ActionID != cred.ActionID || body.AttemptID != cred.AttemptID || body.ActionHash != cred.ActionHash {
		writeError(w, http.StatusForbidden, "credential_of_another_action")
		return
	}
	rec, found, err := e.Ledger.Find(r.Context(), body.TenantID, body.IdempotencyKey)
	if err != nil {
		e.Logger.ErrorContext(r.Context(), "the ledger failed", "action_id", body.ActionID, "error", err)
		writeError(w, http.StatusServiceUnavailable, "ledger_unavailable")
		return
	}
	answer := queryAnswer{Protocol: execProtocol, IdempotencyKey: body.IdempotencyKey}
	answer.Result, answer.Detail = became(rec, found, body)
	writeJSON(w, http.StatusOK, answer)
}

func became(rec Record, found bool, q queryBody) (result string, detail json.RawMessage) {
	same := rec.ActionHash == q.ActionHash
	switch {
	case !found:
		return "NOT_APPLIED", nil
	case rec.State == Applied && same:
		return "APPLIED", rec.Detail
	case rec.State == Refused && same && rec.AttemptID == q.AttemptID:
		detail, _ = marshal(map[string]string{"reason": rec.Reason})
		return "REJECTED", detail
	case rec.State == Refused: // of another attempt, which does not block this one
		return "NOT_APPLIED", nil
	case rec.State == InProgress && same && rec.AttemptID == q.AttemptID:
		return "IN_PROGRESS", nil
	default:
		return "INDETERMINATE", nil
	}
}
