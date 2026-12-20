// Package audit writes append-only, token-safe JSONL audit events. Each event
// carries a SHA-256 hash of its own canonical JSON (hash chains are a later
// hardening step).
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"action-firewall/internal/redact"
)

const approvalTokenHashDomain = "action-firewall/approval-token/v1\x00"

var ErrSensitiveField = errors.New("audit details contain a forbidden sensitive field")

type Event struct {
	EventID       string         `json:"event_id,omitempty"`
	OccurredAt    time.Time      `json:"occurred_at"`
	EventType     string         `json:"event_type"`
	TenantID      string         `json:"tenant_id"`
	ActionID      string         `json:"action_id"`
	ActorID       string         `json:"actor_id,omitempty"`
	SubjectID     string         `json:"subject_id,omitempty"`
	AgentID       string         `json:"agent_id,omitempty"`
	TraceID       string         `json:"trace_id,omitempty"`
	Tool          string         `json:"tool,omitempty"`
	State         string         `json:"state,omitempty"`
	Decision      string         `json:"decision,omitempty"`
	Reason        string         `json:"reason_code,omitempty"`
	MatchedRules  []string       `json:"matched_rules,omitempty"`
	TokenID       string         `json:"token_id,omitempty"`
	TokenHash     string         `json:"token_hash,omitempty"`
	PolicyVersion string         `json:"policy_version,omitempty"`
	ActionHash    string         `json:"action_hash,omitempty"`
	FactHash      string         `json:"fact_snapshot_hash,omitempty"`
	Details       map[string]any `json:"details,omitempty"`
	EventHash     string         `json:"event_hash,omitempty"`
}

// Sink receives audit events. Implementations must be append-only.
type Sink interface {
	Append(Event) error
}

func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(approvalTokenHashDomain + token))
	return hex.EncodeToString(sum[:])
}

// WithTokenFingerprint records a token id or, if absent, a token hash. Raw
// tokens never enter the audit log.
func WithTokenFingerprint(event Event, tokenID, token string) Event {
	event.TokenID = tokenID
	if event.TokenID == "" && token != "" {
		event.TokenHash = TokenHash(token)
	}
	return event
}

type Writer struct {
	mu   sync.Mutex
	out  io.Writer
	sync func() error
	now  func() time.Time
}

func New(out io.Writer) *Writer { return &Writer{out: out, now: time.Now} }

func NewFile(path string) (*Writer, func() error, error) {
	if path == "" {
		return nil, nil, errors.New("audit path is empty")
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return &Writer{out: file, sync: file.Sync, now: time.Now}, file.Close, nil
}

func (w *Writer) Append(event Event) error {
	if w == nil || w.out == nil {
		return errors.New("nil audit writer")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if event.OccurredAt.IsZero() {
		event.OccurredAt = w.now().UTC()
	}
	canonical, hash, err := canonicalizeAndHash(event)
	if err != nil {
		return err
	}
	canonical.EventHash = hash
	data, err := json.Marshal(canonical)
	if err != nil {
		return err
	}
	if _, err := w.out.Write(append(data, '\n')); err != nil {
		return err
	}
	if w.sync != nil {
		return w.sync()
	}
	return nil
}

func canonicalizeAndHash(event Event) (Event, string, error) {
	event.EventHash = ""
	raw, err := json.Marshal(event)
	if err != nil {
		return Event{}, "", err
	}
	var canonical Event
	if err := json.Unmarshal(raw, &canonical); err != nil {
		return Event{}, "", err
	}
	if err := inspectDetails(canonical.Details); err != nil {
		return Event{}, "", err
	}
	canonical.Reason = redact.Text(canonical.Reason)
	if cleaned, ok := redactTextValues(canonical.Details).(map[string]any); ok {
		canonical.Details = cleaned
	}
	canonicalBytes, err := json.Marshal(canonical)
	if err != nil {
		return Event{}, "", err
	}
	sum := sha256.Sum256(canonicalBytes)
	return canonical, hex.EncodeToString(sum[:]), nil
}

func inspectDetails(value any) error {
	switch v := value.(type) {
	case map[string]any:
		for k, nested := range v {
			if redact.IsSensitiveKey(k) {
				return fmt.Errorf("%w: %q", ErrSensitiveField, k)
			}
			if err := inspectDetails(nested); err != nil {
				return err
			}
		}
	case []any:
		for _, nested := range v {
			if err := inspectDetails(nested); err != nil {
				return err
			}
		}
	}
	return nil
}

func redactTextValues(value any) any {
	switch v := value.(type) {
	case string:
		return redact.Text(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, nested := range v {
			out[k] = redactTextValues(nested)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, nested := range v {
			out[i] = redactTextValues(nested)
		}
		return out
	default:
		return v
	}
}

// VerifyHash recomputes an event's hash over its canonical JSON representation.
func VerifyHash(event Event) bool {
	want := event.EventHash
	if want == "" {
		return false
	}
	_, got, err := canonicalizeAndHash(event)
	return err == nil && got == want
}

// Memory is an in-process sink useful for tests and replay.
type Memory struct {
	mu     sync.Mutex
	events []Event
	Fail   error
}

func (m *Memory) Append(e Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return m.Fail
	}
	canonical, hash, err := canonicalizeAndHash(e)
	if err != nil {
		return err
	}
	canonical.EventHash = hash
	m.events = append(m.events, canonical)
	return nil
}

func (m *Memory) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.events...)
}
