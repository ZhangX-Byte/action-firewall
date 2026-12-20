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
	"net"
	"net/http"
	"strings"
	"time"

	"action-firewall/internal/envelope"
	"action-firewall/internal/redact"
	"action-firewall/internal/staging"
)

var (
	// ErrUnknownResult signals that the downstream may or may not have applied
	// the action. The intent enters UNKNOWN and is never retried automatically.
	ErrUnknownResult = errors.New("downstream result is unknown")
	// ErrRejected signals a definite downstream refusal (nothing applied).
	ErrRejected = errors.New("downstream rejected the action")
	// ErrVersionConflict wraps ErrRejected when downstream rejects an If-Match
	// precondition with 409 Conflict.
	ErrVersionConflict = fmt.Errorf("%w: version conflict", ErrRejected)
)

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

// Run executes and classifies the outcome. Timeouts and ambiguous failures
// become UNKNOWN; definite refusals become FAILED/DOWNSTREAM_REJECTED.
func Run(ctx context.Context, ex Executor, req Request) Outcome {
	if ex == nil {
		return Outcome{State: staging.Failed, FailureClass: staging.FailurePreExecution, FailureReason: "EXECUTOR_UNAVAILABLE"}
	}
	result, err := ex.Execute(ctx, req)
	if err == nil {
		if len(result) == 0 || !json.Valid(result) {
			result = json.RawMessage(`{}`)
		}
		return Outcome{State: staging.Succeeded, Result: redact.JSON(result)}
	}
	if errors.Is(err, ErrVersionConflict) {
		return Outcome{State: staging.Failed, FailureClass: staging.FailureDownstreamRejected, FailureReason: "DOWNSTREAM_VERSION_CONFLICT"}
	}
	if errors.Is(err, ErrRejected) {
		return Outcome{State: staging.Failed, FailureClass: staging.FailureDownstreamRejected, FailureReason: "DOWNSTREAM_REJECTED"}
	}
	if uncertain(err) {
		return Outcome{State: staging.Unknown, FailureClass: staging.FailureDownstreamTimeout, FailureReason: "DOWNSTREAM_TIMEOUT"}
	}
	// Errors we cannot classify are treated as ambiguous: never assume the
	// side effect did not happen.
	return Outcome{State: staging.Unknown, FailureClass: staging.FailureDownstreamTimeout, FailureReason: "DOWNSTREAM_AMBIGUOUS"}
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
		return nil, fmt.Errorf("%w: %v", ErrRejected, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRejected, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", r.IdempotencyKey)
	req.Header.Set("Authorization", "Bearer "+r.Credential)
	if r.FactSourceVersion != "" {
		req.Header.Set("If-Match", r.FactSourceVersion)
	}
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnknownResult, err)
	}
	defer res.Body.Close()
	limit := h.MaxBytes
	if limit <= 0 {
		limit = 64 << 10
	}
	data, readErr := io.ReadAll(io.LimitReader(res.Body, limit))
	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		if readErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnknownResult, readErr)
		}
		return data, nil
	case res.StatusCode == http.StatusConflict:
		return nil, fmt.Errorf("%w: HTTP 409", ErrVersionConflict)
	case res.StatusCode >= 400 && res.StatusCode < 500 && res.StatusCode != http.StatusRequestTimeout:
		return nil, fmt.Errorf("%w: HTTP %d", ErrRejected, res.StatusCode)
	default:
		return nil, fmt.Errorf("%w: HTTP %d", ErrUnknownResult, res.StatusCode)
	}
}

// ---------------------------------------------------------------------------
// One-time execution credentials

// CredentialScope binds a credential to exactly one action attempt.
type CredentialScope struct {
	TenantID   string             `json:"tenant_id"`
	ActionID   string             `json:"action_id"`
	AttemptID  string             `json:"attempt_id"`
	Tool       string             `json:"tool"`
	Target     envelope.TargetRef `json:"target"`
	ActionHash string             `json:"action_hash"`
	ExpiresAt  time.Time          `json:"exp"`
}

var ErrInvalidCredential = errors.New("invalid execution credential")

func IssueCredential(secret []byte, scope CredentialScope) (string, error) {
	if len(secret) < 32 {
		return "", errors.New("credential HMAC key must have at least 32 bytes")
	}
	body, err := json.Marshal(scope)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(body)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// VerifyCredential is used by downstream services to check scope and TTL.
func VerifyCredential(secret []byte, credential string, now time.Time) (CredentialScope, error) {
	payload, signature, ok := strings.Cut(strings.TrimPrefix(credential, "Bearer "), ".")
	if !ok || len(secret) < 32 {
		return CredentialScope{}, ErrInvalidCredential
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(payload))
	if !hmac.Equal([]byte(signature), []byte(base64.RawURLEncoding.EncodeToString(mac.Sum(nil)))) {
		return CredentialScope{}, ErrInvalidCredential
	}
	body, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return CredentialScope{}, ErrInvalidCredential
	}
	var scope CredentialScope
	if err := json.Unmarshal(body, &scope); err != nil || !now.Before(scope.ExpiresAt) {
		return CredentialScope{}, ErrInvalidCredential
	}
	return scope, nil
}
