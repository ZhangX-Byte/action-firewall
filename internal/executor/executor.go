// Package executor defines the generic downstream execution contract and
// classifies outcomes. Business executors live outside the kernel and are
// registered per action definition.
package executor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"action-firewall/internal/envelope"
	"action-firewall/internal/redact"
	"action-firewall/internal/staging"
)

var (
	// ErrUnknownResult signals that the downstream may or may not have applied
	// the action. The intent enters UNKNOWN and is never retried automatically.
	ErrUnknownResult = errors.New("downstream result is unknown")
	// ErrPendingResult wraps ErrUnknownResult when the downstream accepts an
	// action asynchronously (e.g., HTTP 202 or status=PROCESSING/PENDING/ACCEPTED).
	// The intent enters UNKNOWN with failure_class=DOWNSTREAM_PENDING and is
	// never retried automatically.
	ErrPendingResult = fmt.Errorf("%w: downstream pending", ErrUnknownResult)
	// ErrAmbiguousResult wraps ErrUnknownResult when a 2xx response cannot be
	// positively confirmed as succeeded or rejected.
	ErrAmbiguousResult = fmt.Errorf("%w: ambiguous response", ErrUnknownResult)
	// ErrRejected signals a definite downstream refusal (nothing applied).
	ErrRejected = errors.New("downstream rejected the action")
	// ErrVersionConflict wraps ErrRejected when downstream rejects an If-Match
	// precondition with 409 Conflict.
	ErrVersionConflict = fmt.Errorf("%w: version conflict", ErrRejected)
	// ErrNotSent proves that nothing left this process. The intent fails as
	// PRE_EXECUTION and may be submitted again. An executor that is not sure must
	// not return it.
	ErrNotSent = errors.New("action was not sent")
	// ErrUnreachable wraps ErrNotSent when no connection could be established.
	ErrUnreachable = fmt.Errorf("%w: downstream unreachable", ErrNotSent)
)

// responseError carries a redacted downstream JSON payload alongside a
// classified execution error so Run can preserve diagnostic context safely.
type responseError struct {
	err  error
	body json.RawMessage
}

func (e *responseError) Error() string { return e.err.Error() }
func (e *responseError) Unwrap() error { return e.err }

// Request is what the firewall hands to a registered executor after the
// final policy check. Credential is a one-time, short-lived token scoped to
// tenant, action and target.
type Request struct {
	Envelope          envelope.ActionEnvelope
	ActionHash        string
	IdempotencyKey    string
	FactSourceVersion string
	AttemptID         string
	Credential        string
}

// Executor performs the approved business action downstream.
type Executor interface {
	Execute(context.Context, Request) (json.RawMessage, error)
}

type Outcome struct {
	State         staging.State
	FailureClass  string
	FailureReason string
	Result        json.RawMessage
}

// Sent is false only if it is certain that nothing left this process.
func (o Outcome) Sent() bool {
	return o.State != staging.Failed || o.FailureClass != staging.FailurePreExecution
}

// Definite reports whether the downstream itself said that the action succeeded
// or was refused. Such a result is evidence even when it arrives late.
func (o Outcome) Definite() bool {
	return o.State == staging.Succeeded || (o.State == staging.Failed && o.FailureClass == staging.FailureDownstreamRejected)
}

func notSent(reason string) Outcome {
	return Outcome{State: staging.Failed, FailureClass: staging.FailurePreExecution, FailureReason: reason}
}

// Run executes and classifies the outcome. Timeouts, async 202/pending, and
// ambiguous 2xx bodies become UNKNOWN (never auto-retried); definite refusals
// (HTTP 4xx, 409, or business failure JSON) become FAILED/DOWNSTREAM_REJECTED;
// only proof that nothing was sent becomes FAILED/PRE_EXECUTION.
func Run(ctx context.Context, ex Executor, req Request) Outcome {
	if ex == nil {
		return notSent("EXECUTOR_UNAVAILABLE")
	}
	if ctx.Err() != nil {
		return notSent("EXECUTION_DEADLINE_PASSED")
	}
	result, err := execute(ctx, ex, req)
	if err == nil {
		if len(result) == 0 || !json.Valid(result) {
			result = json.RawMessage(`{}`)
		}
		return Outcome{State: staging.Succeeded, Result: redact.JSON(result)}
	}
	if errors.Is(err, ErrNotSent) && !errors.Is(err, ErrUnknownResult) {
		if errors.Is(err, ErrUnreachable) {
			return notSent("DOWNSTREAM_UNREACHABLE")
		}
		return notSent("REQUEST_NOT_SENT")
	}
	var resErr *responseError
	var errBody json.RawMessage
	if errors.As(err, &resErr) && len(resErr.body) > 0 {
		errBody = redact.JSON(resErr.body)
	}
	if errors.Is(err, ErrVersionConflict) {
		return Outcome{State: staging.Failed, FailureClass: staging.FailureDownstreamRejected, FailureReason: "DOWNSTREAM_VERSION_CONFLICT", Result: errBody}
	}
	if errors.Is(err, ErrRejected) {
		return Outcome{State: staging.Failed, FailureClass: staging.FailureDownstreamRejected, FailureReason: "DOWNSTREAM_REJECTED", Result: errBody}
	}
	if errors.Is(err, ErrPendingResult) {
		return Outcome{State: staging.Unknown, FailureClass: staging.FailureDownstreamPending, FailureReason: "DOWNSTREAM_PENDING", Result: errBody}
	}
	if errors.Is(err, ErrAmbiguousResult) {
		return Outcome{State: staging.Unknown, FailureClass: staging.FailureDownstreamTimeout, FailureReason: "DOWNSTREAM_AMBIGUOUS", Result: errBody}
	}
	if uncertain(err) {
		return Outcome{State: staging.Unknown, FailureClass: staging.FailureDownstreamTimeout, FailureReason: "DOWNSTREAM_TIMEOUT", Result: errBody}
	}
	// Errors we cannot classify are treated as ambiguous: never assume the
	// side effect did not happen.
	return Outcome{State: staging.Unknown, FailureClass: staging.FailureDownstreamTimeout, FailureReason: "DOWNSTREAM_AMBIGUOUS", Result: errBody}
}

// execute turns a panic into an unclassified error. The request may already be
// out, so the result is unknown, and it still has to be stored.
func execute(ctx context.Context, ex Executor, req Request) (result json.RawMessage, err error) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("action-firewall executor panicked", "tenant_id", req.Envelope.TrustedContext.TenantID,
				"action_id", req.Envelope.ActionID, "panic", redact.Text(fmt.Sprint(p)), "stack", string(debug.Stack()))
			result, err = nil, fmt.Errorf("%w: executor panicked", ErrAmbiguousResult)
		}
	}()
	return ex.Execute(ctx, req)
}

func uncertain(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrUnknownResult) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// HTTPExecutor calls a customer-registered downstream endpoint with the
// normalized action, an Idempotency-Key header and the scoped credential.
//
// Every call opens a new connection: one that was kept alive and died meanwhile
// would make the result needlessly unknown. For this the transport is copied, so
// limits it counts across calls, such as MaxConnsPerHost, have no effect. A
// Transport of another type than *http.Transport is used as it is, and a failed
// dial of it cannot be told from a lost answer.
type HTTPExecutor struct {
	Endpoint string
	Client   *http.Client
	MaxBytes int64
}

// HTTPRequestBody is the JSON body sent to registered endpoints.
type HTTPRequestBody struct {
	TenantID       string             `json:"tenant_id"`
	ActionID       string             `json:"action_id"`
	AttemptID      string             `json:"attempt_id"`
	IdempotencyKey string             `json:"idempotency_key"`
	ActionHash     string             `json:"action_hash"`
	Tool           envelope.ToolRef   `json:"tool"`
	Target         envelope.TargetRef `json:"target"`
	Arguments      json.RawMessage    `json:"arguments"`
	ActorID        string             `json:"actor_id"`
}

func (h HTTPExecutor) Execute(ctx context.Context, r Request) (json.RawMessage, error) {
	body, err := json.Marshal(HTTPRequestBody{
		TenantID: r.Envelope.TrustedContext.TenantID, ActionID: r.Envelope.ActionID, AttemptID: r.AttemptID,
		IdempotencyKey: r.IdempotencyKey, ActionHash: r.ActionHash, Tool: r.Envelope.Action.Tool,
		Target: r.Envelope.Action.Target, Arguments: r.Envelope.Action.Arguments, ActorID: r.Envelope.TrustedContext.Actor.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotSent, err)
	}
	client := h.client(ctx)
	conn := &connTrace{opaque: true}
	if _, ok := client.Transport.(*http.Transport); ok && runtime.GOOS != "js" { // there, fetch replaces the transport
		conn.opaque = false
	}
	req, err := http.NewRequestWithContext(conn.attach(ctx), http.MethodPost, h.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotSent, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", r.IdempotencyKey)
	req.Header.Set("Authorization", "Bearer "+r.Credential)
	if r.FactSourceVersion != "" {
		req.Header.Set("If-Match", r.FactSourceVersion)
	}
	// Because of the Idempotency-Key header, net/http would repeat the request
	// after a lost connection. Without GetBody it cannot: the downstream may
	// already have acted, and only a person may decide to send it again.
	req.GetBody = nil

	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", conn.classify(), err)
	}
	defer res.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(res.Body, h.maxBytes()))
	switch {
	case res.StatusCode == http.StatusAccepted:
		// HTTP 202 Accepted means the downstream accepted the request for async
		// processing; it MUST NEVER be assumed SUCCEEDED or auto-retried.
		return nil, &responseError{
			err:  fmt.Errorf("%w: HTTP 202 Accepted", ErrPendingResult),
			body: validJSONOrNil(data),
		}
	case res.StatusCode == http.StatusOK || res.StatusCode == http.StatusCreated:
		if readErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnknownResult, readErr)
		}
		return classifyHTTP2xxBody(data)
	case res.StatusCode >= 200 && res.StatusCode < 300:
		// Other 2xx codes (e.g., 204 No Content) provide no positive business
		// confirmation; fail conservatively into UNKNOWN for manual verification.
		return nil, &responseError{
			err:  fmt.Errorf("%w: HTTP %d lacks structured confirmation", ErrAmbiguousResult, res.StatusCode),
			body: validJSONOrNil(data),
		}
	case res.StatusCode >= 300 && res.StatusCode < 400:
		return nil, fmt.Errorf("%w: HTTP %d redirect not followed", ErrAmbiguousResult, res.StatusCode)
	case res.StatusCode == http.StatusConflict:
		return nil, fmt.Errorf("%w: HTTP 409", ErrVersionConflict)
	case res.StatusCode >= 400 && res.StatusCode < 500 && res.StatusCode != http.StatusRequestTimeout:
		return nil, fmt.Errorf("%w: HTTP %d", ErrRejected, res.StatusCode)
	default:
		return nil, fmt.Errorf("%w: HTTP %d", ErrUnknownResult, res.StatusCode)
	}
}

func (h HTTPExecutor) maxBytes() int64 {
	if h.MaxBytes <= 0 {
		return 64 << 10
	}
	return h.MaxBytes
}

// client returns a private client for one call.
func (h HTTPExecutor) client(ctx context.Context) http.Client {
	var client http.Client
	if h.Client != nil {
		client = *h.Client
	}
	if _, bounded := ctx.Deadline(); !bounded && client.Timeout <= 0 {
		client.Timeout = 10 * time.Second
	}
	// The endpoint was registered, a redirect target was not: following one could
	// repeat the action elsewhere and show the credential to another host.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if client.Transport == nil {
		client.Transport = http.DefaultTransport
	}
	if t, ok := client.Transport.(*http.Transport); ok {
		t = t.Clone()
		t.DisableKeepAlives = true
		client.Transport = t
	}
	return client
}

// connTrace follows one call on its way to a connection. The hooks may run in
// other goroutines and even after the call.
type connTrace struct {
	asked, connected atomic.Bool
	opaque           bool // the transport does not promise to call the hooks
}

func (c *connTrace) attach(ctx context.Context) context.Context {
	connected := func() { c.connected.Store(true) }
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { c.asked.Store(true) },
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				connected()
			}
		},
		TLSHandshakeStart: connected,
		GotConn:           func(httptrace.GotConnInfo) { connected() },
	})
}

// classify says what a call that failed without an answer means. From the moment
// a connection exists, even one to a proxy, nobody knows how far the request got.
func (c *connTrace) classify() error {
	switch {
	case c.opaque || c.connected.Load():
		return ErrUnknownResult
	case c.asked.Load():
		return ErrUnreachable
	default:
		return ErrNotSent
	}
}

func validJSONOrNil(data []byte) json.RawMessage {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && json.Valid(trimmed) {
		return append(json.RawMessage(nil), trimmed...)
	}
	return nil
}

// classifyHTTP2xxBody inspects a 200/201 JSON response object to prevent blind
// trust in HTTP 2xx:
//   - Explicit business failure markers (ok=false, non-empty error/error_code,
//     non-zero code, or status=FAILED/REJECTED) -> ErrRejected (FAILED).
//   - Async status (PROCESSING/PENDING/ACCEPTED) -> ErrPendingResult (UNKNOWN).
//   - Explicit success (status=SUCCEEDED/COMPLETED without failure markers) -> SUCCEEDED.
//   - Malformed, empty, non-object, or unrecognized status -> ErrAmbiguousResult (UNKNOWN).
func classifyHTTP2xxBody(data []byte) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty 2xx response body", ErrAmbiguousResult)
	}
	if !json.Valid(trimmed) {
		return nil, fmt.Errorf("%w: 2xx body is not valid JSON", ErrAmbiguousResult)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, fmt.Errorf("%w: 2xx body is not a JSON object", ErrAmbiguousResult)
	}
	raw := append(json.RawMessage(nil), trimmed...)

	// 1. Check explicit business-failure indicators first.
	if hasBusinessFailure(obj) {
		return nil, &responseError{
			err:  fmt.Errorf("%w: downstream 2xx response reported business failure", ErrRejected),
			body: raw,
		}
	}

	// 2. Evaluate explicit status field.
	statusRaw, hasStatus := obj["status"]
	if !hasStatus {
		return nil, &responseError{
			err:  fmt.Errorf("%w: downstream 2xx response missing status field", ErrAmbiguousResult),
			body: raw,
		}
	}
	statusStr, ok := statusRaw.(string)
	if !ok {
		return nil, &responseError{
			err:  fmt.Errorf("%w: downstream 2xx status field is not a string", ErrAmbiguousResult),
			body: raw,
		}
	}
	switch strings.ToUpper(strings.TrimSpace(statusStr)) {
	case "SUCCEEDED", "COMPLETED":
		return raw, nil
	case "PROCESSING", "PENDING", "ACCEPTED":
		return nil, &responseError{
			err:  fmt.Errorf("%w: downstream status %s", ErrPendingResult, strings.ToUpper(strings.TrimSpace(statusStr))),
			body: raw,
		}
	case "FAILED", "REJECTED":
		return nil, &responseError{
			err:  fmt.Errorf("%w: downstream status %s", ErrRejected, strings.ToUpper(strings.TrimSpace(statusStr))),
			body: raw,
		}
	default:
		return nil, &responseError{
			err:  fmt.Errorf("%w: unrecognized downstream status %q", ErrAmbiguousResult, statusStr),
			body: raw,
		}
	}
}

func hasBusinessFailure(obj map[string]any) bool {
	if v, exists := obj["ok"]; exists {
		if b, isBool := v.(bool); isBool && !b {
			return true
		}
	}
	for _, field := range []string{"error", "error_code"} {
		if v, exists := obj[field]; exists && v != nil {
			switch tv := v.(type) {
			case string:
				s := strings.TrimSpace(tv)
				if s != "" && s != "0" {
					return true
				}
			case bool:
				if tv {
					return true
				}
			case json.Number:
				if f, err := tv.Float64(); err != nil || f != 0 {
					return true
				}
			default:
				// Non-null error object/array signals a business error.
				return true
			}
		}
	}
	if v, exists := obj["code"]; exists && v != nil {
		switch tv := v.(type) {
		case json.Number:
			if i, err := tv.Int64(); err == nil {
				if i != 0 {
					return true
				}
			} else if f, err := tv.Float64(); err != nil || f != 0 {
				return true
			}
		case string:
			upper := strings.ToUpper(strings.TrimSpace(tv))
			switch upper {
			case "", "0", "00", "0000", "OK", "SUCCESS", "SUCCEEDED":
			default:
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// One-time execution credentials

// Purposes of a credential.
const (
	PurposeExecute = "" // as in every credential before v0.4
	PurposeQuery   = "query"
)

// CredentialScope binds a credential to exactly one action attempt.
type CredentialScope struct {
	TenantID   string             `json:"tenant_id"`
	ActionID   string             `json:"action_id"`
	AttemptID  string             `json:"attempt_id"`
	Tool       string             `json:"tool"`
	Target     envelope.TargetRef `json:"target"`
	ActionHash string             `json:"action_hash"`
	ExpiresAt  time.Time          `json:"exp"`
	Purpose    string             `json:"purpose,omitempty"`
}

var ErrInvalidCredential = errors.New("invalid execution credential")

func IssueCredential(secret []byte, scope CredentialScope) (string, error) {
	if len(secret) < 32 {
		return "", errors.New("credential HMAC key must have at least 32 bytes")
	}
	if scope.Purpose != PurposeExecute && scope.Purpose != PurposeQuery {
		return "", fmt.Errorf("unknown credential purpose %q", scope.Purpose)
	}
	body, err := json.Marshal(scope)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(body)
	return payload + "." + credentialMAC(secret, scope.Purpose, payload), nil
}

// credentialMAC signs a query credential differently, so that downstreams which
// do not know about purposes refuse it too.
func credentialMAC(secret []byte, purpose, payload string) string {
	mac := hmac.New(sha256.New, secret)
	if purpose != PurposeExecute {
		_, _ = mac.Write([]byte("action-firewall/credential/" + purpose + "\x00"))
	}
	_, _ = mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyCredential is used by downstream services to check scope and TTL before
// they act. It never accepts a query credential.
func VerifyCredential(secret []byte, credential string, now time.Time) (CredentialScope, error) {
	return verifyCredential(secret, credential, PurposeExecute, now)
}

// VerifyQueryCredential is the counterpart for the query endpoint. It never
// accepts a credential that authorizes an execution.
func VerifyQueryCredential(secret []byte, credential string, now time.Time) (CredentialScope, error) {
	return verifyCredential(secret, credential, PurposeQuery, now)
}

func verifyCredential(secret []byte, credential, purpose string, now time.Time) (CredentialScope, error) {
	payload, signature, ok := strings.Cut(strings.TrimPrefix(credential, "Bearer "), ".")
	if !ok || len(secret) < 32 {
		return CredentialScope{}, ErrInvalidCredential
	}
	if !hmac.Equal([]byte(signature), []byte(credentialMAC(secret, purpose, payload))) {
		return CredentialScope{}, ErrInvalidCredential
	}
	body, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return CredentialScope{}, ErrInvalidCredential
	}
	var scope CredentialScope
	if err := json.Unmarshal(body, &scope); err != nil || scope.Purpose != purpose || !now.Before(scope.ExpiresAt) {
		return CredentialScope{}, ErrInvalidCredential
	}
	return scope, nil
}
