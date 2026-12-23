package sdk

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"
)

const (
	maxMessageBytes  = 1 << 20
	messageTolerance = 5 * time.Minute
)

// ErrInvalidMessage means that a webhook message is not from the gateway, or that it is
// older than five minutes and may be a repetition by somebody else.
var ErrInvalidMessage = errors.New("invalid webhook message")

// Message is a webhook message whose signature was checked. The gateway delivers at least
// once: the same EventID may come again, and has to change nothing then.
type Message struct {
	EventID string
	// Body is JSON: a ResultMessage or an ApprovalMessage, depending on the URL that the
	// gateway was given. Later versions may add fields.
	Body json.RawMessage
}

// VerifyMessage checks a message for a receiver that does not use WebhookReceiver. body is
// the request body, byte for byte.
func (k *Keys) VerifyMessage(h http.Header, body []byte, now time.Time) (Message, error) {
	timestamp := h.Get("X-AF-Timestamp")
	signed := false
	for _, secret := range k.secrets(h) {
		want := "v1=" + hex.EncodeToString(hmacSHA256(secret, timestamp, ".", string(body)))
		signed = signed || hmac.Equal([]byte(h.Get("X-AF-Signature")), []byte(want))
	}
	sentAt, err := strconv.ParseInt(timestamp, 10, 64)
	if !signed || err != nil || now.Sub(time.Unix(sentAt, 0)).Abs() > messageTolerance {
		return Message{}, ErrInvalidMessage
	}
	var content struct {
		EventID string `json:"event_id"`
	}
	// The signature does not cover the header.
	if json.Unmarshal(body, &content) != nil || content.EventID == "" || content.EventID != h.Get("X-AF-Event-Id") {
		return Message{}, ErrInvalidMessage
	}
	return Message{EventID: content.EventID, Body: body}, nil
}

// WebhookReceiver receives the messages of the gateway.
type WebhookReceiver struct {
	Keys *Keys
	// Receive returns nil once the message is stored or dealt with. After an error the
	// gateway sends it again, with growing pauses, up to 12 times in all. An answer after
	// more than 10 seconds counts as an error.
	Receive func(context.Context, Message) error
	Now     func() time.Time // time.Now if nil
	Logger  *slog.Logger     // slog.Default() if nil
}

// Handler is for ACTION_FIREWALL_RESULT_WEBHOOK_URL or ..._APPROVAL_WEBHOOK_URL.
func (wr WebhookReceiver) Handler() (http.Handler, error) {
	if wr.Keys == nil || wr.Receive == nil {
		return nil, errors.New("a webhook receiver needs keys and a receive function")
	}
	now, log := clock(wr.Now), logger(wr.Logger)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !onlyPOST(w, r) {
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMessageBytes))
		if err != nil {
			// Not a 4xx, after which the gateway would give the message up.
			writeError(w, http.StatusInternalServerError, "body_not_read")
			return
		}
		m, err := wr.Keys.VerifyMessage(r.Header, body, now())
		if err != nil {
			log.WarnContext(r.Context(), "refused a webhook message", "known_key_ids", wr.Keys.IDs())
			writeError(w, http.StatusUnauthorized, "invalid_message")
			return
		}
		if err := wr.Receive(r.Context(), m); err != nil {
			log.ErrorContext(r.Context(), "a webhook message was not dealt with and will come again", "event_id", m.EventID, "error", err)
			writeError(w, http.StatusInternalServerError, "not_received")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}), nil
}

// ResultMessage tells that an action has ended, or needs a person, after its submission was
// answered.
type ResultMessage struct {
	EventID    string          `json:"event_id"`
	TenantID   string          `json:"tenant_id"`
	ActionID   string          `json:"action_id"`
	Tool       string          `json:"tool"`
	Target     Target          `json:"target"`
	ActorID    string          `json:"actor_id"`
	Approvers  []string        `json:"approvers,omitempty"`
	ExecutorID string          `json:"executor_id,omitempty"`
	State      State           `json:"state"`
	Reason     string          `json:"reason_code,omitempty"`
	Result     json.RawMessage `json:"result,omitempty"`
	OccurredAt time.Time       `json:"occurred_at"`
}

// ApprovalMessage asks people for a decision. A message that is delivered again has the
// same event id but new tokens.
type ApprovalMessage struct {
	EventID       string          `json:"event_id"`
	TenantID      string          `json:"tenant_id"`
	ActionID      string          `json:"action_id"`
	Round         uint32          `json:"round"`
	Tool          string          `json:"tool"`
	Target        Target          `json:"target"`
	ActorID       string          `json:"actor_id"`
	SubjectID     string          `json:"subject_id,omitempty"`
	Action        json.RawMessage `json:"action"` // arguments and summary, redacted
	Reason        string          `json:"reason_code,omitempty"`
	ActionHash    string          `json:"action_hash"`
	PolicyVersion string          `json:"policy_version"`
	ExpiresAt     time.Time       `json:"expires_at"`
	Routes        []ApprovalRoute `json:"routes"`
}

// ApprovalRoute is one decision that is needed. The token lets whoever has it decide, so
// it must reach nobody but an approver of the route.
type ApprovalRoute struct {
	RouteID               string `json:"route_id"`
	Token                 string `json:"token"`
	SelfApprovalForbidden bool   `json:"self_approval_forbidden"`
}
