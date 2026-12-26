package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/webhook"
)

// Kinds of messages in the outbox.
const (
	MessageApproval         = "approval"          // ask people to decide, with fresh tokens
	MessageResult           = "result"            // an action reached a final state
	MessageChannel          = "channel"           // an informational message to a chat channel
	MessageWatchMaterialize = "watch_materialize" // materialize watch hits into action_alerts + alert_deliveries
	MessageWatchChannel     = "watch_channel"     // coalesced Watch alert card to a chat channel
)

const (
	deliveryTimeout = 15 * time.Second
	// The lease outlives a delivery and the storing of its result.
	deliveryLease       = time.Minute
	maxDeliveryAttempts = 12
	firstDeliveryDelay  = 5 * time.Second
	maxDeliveryDelay    = 15 * time.Minute
)

// Sender delivers one JSON body to an endpoint of the operator. *webhook.Sender
// implements it; webhook.IsPermanent tells errors that are not worth a retry.
type Sender interface {
	Send(ctx context.Context, eventID string, body []byte) error
}

// ApprovalDispatch is passed to the ApprovalHook whenever an action enters
// PENDING_APPROVAL. Tokens are keyed by route_id and are never returned to the
// untrusted agent caller.
type ApprovalDispatch struct {
	Intent   staging.Intent
	Envelope envelope.ActionEnvelope
	Tokens   map[string]string
}

// Notification tells that an action ended after its submission was answered.
type Notification struct {
	TenantID   string             `json:"tenant_id"`
	ActionID   string             `json:"action_id"`
	Tool       string             `json:"tool"`
	Target     envelope.TargetRef `json:"target"`
	ActorID    string             `json:"actor_id"`
	Approvers  []string           `json:"approvers,omitempty"`
	ExecutorID string             `json:"executor_id,omitempty"`
	State      staging.State      `json:"state"`
	Reason     string             `json:"reason_code,omitempty"`
	Result     json.RawMessage    `json:"result,omitempty"`
	OccurredAt time.Time          `json:"occurred_at"`
}

type ApprovalHook func(context.Context, ApprovalDispatch) error
type Notifier func(context.Context, Notification) error

// ApprovalRequest is the body of the approval webhook. A message that is
// delivered again carries the same event id but new tokens.
type ApprovalRequest struct {
	EventID       string             `json:"event_id"`
	TenantID      string             `json:"tenant_id"`
	ActionID      string             `json:"action_id"`
	Round         uint32             `json:"round"`
	Tool          string             `json:"tool"`
	Target        envelope.TargetRef `json:"target"`
	ActorID       string             `json:"actor_id"`
	SubjectID     string             `json:"subject_id,omitempty"`
	Action        json.RawMessage    `json:"action"` // see ShownAction
	Reason        string             `json:"reason_code,omitempty"`
	ActionHash    string             `json:"action_hash"`
	PolicyVersion string             `json:"policy_version"`
	ExpiresAt     time.Time          `json:"expires_at"`
	Routes        []ApprovalRoute    `json:"routes"`
}

type ApprovalRoute struct {
	RouteID               string `json:"route_id"`
	Token                 string `json:"token"`
	SelfApprovalForbidden bool   `json:"self_approval_forbidden"`
}

// ResultMessage is the body of the result webhook.
type ResultMessage struct {
	EventID string `json:"event_id"`
	Notification
}

// message is a delivery that belongs to a change. Exactly one field next to kind
// is used. In queued mode its payload is stored, so it must not contain secrets.
type message struct {
	id        string
	kind      string
	round     approvalPayload
	result    Notification
	channel   channelPayload
	watchMat  watchMaterializeSeed
	watchChan watchChannelPayload
}

type approvalPayload struct {
	Round uint32 `json:"round"`
}

type channelPayload struct {
	ChannelID string         `json:"channel_id"`
	Message   notify.Message `json:"message"`
}

func (m message) payload() any {
	switch m.kind {
	case MessageApproval:
		return m.round
	case MessageResult:
		return m.result
	case MessageWatchMaterialize:
		return m.watchMat
	case MessageWatchChannel:
		return m.watchChan
	default:
		return m.channel
	}
}

func (s *Service) approvalMessage(after staging.Intent) []message {
	if s.approvalHook == nil && s.approvalWebhook == nil {
		return nil // approvers use the console
	}
	return []message{{kind: MessageApproval, round: approvalPayload{Round: max(after.ApprovalRound, 1)}}}
}

// resultMessage announces a final state. result is what the store kept of the
// downstream answer.
func (s *Service) resultMessage(after staging.Intent, now time.Time, approvers []string, result json.RawMessage) []message {
	if s.notifier == nil && s.resultWebhook == nil {
		return nil
	}
	var env envelope.ActionEnvelope
	_ = json.Unmarshal(after.ActionPayload, &env)
	return []message{{kind: MessageResult, result: Notification{
		TenantID:   after.TenantID,
		ActionID:   after.ActionID,
		Tool:       after.ToolName,
		Target:     env.Action.Target,
		ActorID:    after.ActorID,
		Approvers:  approvers,
		ExecutorID: after.ExecutorID,
		State:      after.State,
		Reason:     after.FailureReason,
		Result:     result,
		OccurredAt: now,
	}}}
}

// channelMessages are the informational messages that the rules asked for. A
// message that shadow mode suppresses leaves an event instead.
func (s *Service) channelMessages(after staging.Intent, eval policy.Result, now time.Time) ([]message, []audit.Event) {
	return s.toChannels(after, eval, eval.NotifyChannels, s.channelMessage(after, eval, now), now)
}

func (s *Service) channelMessage(after staging.Intent, eval policy.Result, now time.Time) notify.Message {
	var env envelope.ActionEnvelope
	_ = json.Unmarshal(after.ActionPayload, &env)
	return notify.Message{
		TenantID:               after.TenantID,
		ActionID:               after.ActionID,
		Decision:               string(eval.Decision),
		State:                  string(after.State),
		Reason:                 eval.Reason,
		ActorID:                after.ActorID,
		Tool:                   after.ToolName,
		TargetType:             env.Action.Target.Type,
		TargetID:               env.Action.Target.ID,
		Summary:                redact.Text(env.Action.IntentSummary),
		MatchedRules:           eval.Matched,
		ApprovalRoutes:         eval.ApprovalRoutes,
		SelfApprovalDisallowed: eval.SelfApprovalDisallowed,
		AuditRef:               after.ActionHash,
		ShadowMode:             s.shadowMode,
		OccurredAt:             now,
	}
}

func (s *Service) toChannels(after staging.Intent, eval policy.Result, channels []string, msg notify.Message, now time.Time) (messages []message, events []audit.Event) {
	if s.demoMode || s.channelNotifier == nil || s.channelNotifier.PreviewOnly() {
		return nil, nil
	}
	for _, channel := range channels {
		if s.queued && s.shadowMode && !s.channelNotifier.ShadowNotify() {
			events = append(events, withEvaluation(s.event(after, "shadow_notify_suppressed", now, map[string]any{
				"channel_id": channel, "shadow_mode": true, "would_decide": string(eval.Decision), "status": "suppressed",
			}), eval))
			continue
		}
		perChannel := msg
		if policy, ok := s.ChannelPolicy(channel); !ok || !policy.AllowPolicySummary {
			perChannel.Summary = ""
		}
		messages = append(messages, message{kind: MessageChannel, channel: channelPayload{ChannelID: channel, Message: perChannel}})
	}
	return messages, events
}

// deliverNow hands the messages of a committed change to the in-process hooks of
// inline mode. A failing hook cannot undo the change, so it is only logged.
func (s *Service) deliverNow(ctx context.Context, fx effect) {
	if len(fx.messages) == 0 {
		return
	}
	ctx, cancel := detached(ctx, writeBackTimeout)
	defer cancel()
	for _, m := range fx.messages {
		var err error
		switch m.kind {
		case MessageApproval:
			var env envelope.ActionEnvelope
			_ = json.Unmarshal(fx.after.ActionPayload, &env)
			var tokens map[string]string
			if tokens, err = s.issueRouteTokens(fx.after); err == nil {
				err = s.approvalHook(ctx, ApprovalDispatch{Intent: fx.after, Envelope: env, Tokens: tokens})
			}
		case MessageResult:
			err = s.notifier(ctx, m.result)
		case MessageChannel:
			s.channelNotifier.Dispatch([]string{m.channel.ChannelID}, m.channel.Message)
		case MessageWatchMaterialize:
			err = s.materializeWatchSeed(ctx, "", m.watchMat)
		}
		if err != nil {
			slog.Error("action-firewall hook failed", "kind", m.kind, "tenant_id", fx.after.TenantID, "action_id", fx.after.ActionID,
				"error", redact.Text(err.Error()))
		}
	}
}

// ClaimMessages takes up to limit due messages of one kind. Each has to be passed to
// Deliver at once.
func (s *Service) ClaimMessages(ctx context.Context, kind string, limit int) ([]ports.OutboxEvent, error) {
	return s.store.ClaimOutbox(ctx, kind, s.clock(), deliveryLease, limit)
}

// Deliver sends one claimed message and records what became of it. If that fails
// the message is sent again after its lease: receivers drop repeated event ids.
func (s *Service) Deliver(ctx context.Context, m ports.OutboxEvent) error {
	switch m.Kind {
	case MessageWatchMaterialize:
		return s.deliverWatchMaterialize(ctx, m)
	case MessageWatchChannel:
		return s.deliverWatchChannel(ctx, m)
	}
	defer s.running.begin()()
	sendCtx, cancel := detached(ctx, deliveryTimeout)
	sent, failure := s.send(sendCtx, m)
	cancel()

	ctx, cancel = detached(ctx, writeBackTimeout)
	defer cancel()
	now := s.clock()
	details := map[string]any{"kind": m.Kind, "attempts": m.Attempts}
	var channel channelPayload
	if m.Kind == MessageChannel {
		_ = json.Unmarshal(m.Payload, &channel)
		details["channel_id"] = channel.ChannelID
	}
	report := audit.Event{OccurredAt: now, TenantID: m.TenantID, ActionID: m.ActionID, ActorID: channel.Message.ActorID,
		Tool: channel.Message.Tool, State: channel.Message.State, Decision: channel.Message.Decision, Details: details}
	if failure == nil {
		if err := s.store.MarkDelivered(ctx, m.ID, now); err != nil {
			return fmt.Errorf("mark message %s as delivered: %w", m.ID, err)
		}
		if !sent {
			s.meter.Delivered(m.Kind, "dropped")
		} else {
			s.meter.Delivered(m.Kind, "sent")
			report.EventType, details["status"] = "notification.sent", "sent"
			s.note(ctx, report)
		}
		return nil
	}

	var coded *webhook.Error
	reason := "delivery_failed" // other errors may contain an address
	if errors.As(failure, &coded) {
		reason = coded.Reason
	}
	f := ports.DeliveryFailure{EventID: m.ID, Attempts: m.Attempts, Error: reason}
	if !webhook.IsPermanent(failure) && m.Attempts < maxDeliveryAttempts {
		s.meter.Delivered(m.Kind, "retry")
		return ignoreConflict(s.store.RescheduleOutbox(ctx, f, now.Add(deliveryDelay(m.Attempts))))
	}
	report.EventID, report.EventType, report.Reason, details["status"] = newEventID(), "notification.failed", reason, reason
	if err := s.store.MarkDead(ctx, f, now, report); err != nil {
		return ignoreConflict(err)
	}
	s.meter.Delivered(m.Kind, "dead")
	// The key id tells a receiver that does not know the secret from other refusals.
	about := []any{"kind", m.Kind, "tenant_id", m.TenantID, "action_id", m.ActionID, "attempts", m.Attempts, "reason", reason}
	if s.webhooks != nil && m.Kind != MessageChannel {
		about = append(about, "key_id", s.webhooks.Current().ID())
	}
	slog.Warn("action-firewall gives up a message that its receiver has not accepted", about...)
	s.mirror(report)
	return nil
}

// ignoreConflict accepts that another deliverer was faster.
func ignoreConflict(err error) error {
	if errors.Is(err, ports.ErrConflict) {
		return nil
	}
	return err
}

// deliveryDelay is the wait after the given number of failed attempts.
func deliveryDelay(attempts uint32) time.Duration {
	delay := firstDeliveryDelay
	for i := uint32(1); i < attempts && delay < maxDeliveryDelay; i++ {
		delay *= 2
	}
	return min(delay, maxDeliveryDelay)
}

// send reports false without an error if there is nothing left to say.
func (s *Service) send(ctx context.Context, m ports.OutboxEvent) (sent bool, err error) {
	unreadable := &webhook.Error{Reason: "unreadable_payload", Permanent: true}
	switch m.Kind {
	case MessageApproval:
		var p approvalPayload
		if json.Unmarshal(m.Payload, &p) != nil {
			return false, unreadable
		}
		return s.sendApproval(ctx, m, p.Round)
	case MessageResult:
		body := ResultMessage{EventID: m.ID}
		if json.Unmarshal(m.Payload, &body.Notification) != nil {
			return false, unreadable
		}
		return true, post(ctx, s.resultWebhook, m.ID, body)
	case MessageChannel:
		if s.demoMode {
			return false, nil
		}
		var p channelPayload
		if json.Unmarshal(m.Payload, &p) != nil {
			return false, unreadable
		}
		if s.channelNotifier == nil {
			return false, errNoReceiver
		}
		return true, s.channelNotifier.Send(ctx, m.ID, p.ChannelID, p.Message)
	}
	// A newer version may know this kind.
	return false, &webhook.Error{Reason: "unknown_kind"}
}

// errNoReceiver may be a mistake in the configuration, so the message waits.
var errNoReceiver = &webhook.Error{Reason: "no_receiver_configured"}

func post(ctx context.Context, to Sender, eventID string, body any) error {
	if to == nil {
		return errNoReceiver
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return &webhook.Error{Reason: "unreadable_payload", Permanent: true}
	}
	return to.Send(ctx, eventID, raw)
}

func (s *Service) sendApproval(ctx context.Context, m ports.OutboxEvent, round uint32) (bool, error) {
	it, err := s.store.GetIntent(ctx, m.TenantID, m.ActionID)
	if err != nil {
		return false, &webhook.Error{Reason: "store_unavailable"}
	}
	if it.State != staging.PendingApproval || max(it.ApprovalRound, 1) != round || !it.ExpiresAt.After(s.clock()) {
		return false, nil // decided or expired meanwhile
	}
	var env envelope.ActionEnvelope
	if json.Unmarshal(it.ActionPayload, &env) != nil {
		return false, &webhook.Error{Reason: "unreadable_payload", Permanent: true}
	}
	action := ShownAction(it)
	if action == nil {
		return false, &webhook.Error{Reason: "unreadable_payload", Permanent: true}
	}
	tokens, err := s.issueRouteTokens(it)
	if err != nil {
		return false, &webhook.Error{Reason: "token_unavailable"}
	}
	eval, _ := storedEvaluation(it)
	body := ApprovalRequest{
		EventID: m.ID, TenantID: it.TenantID, ActionID: it.ActionID, Round: round, Tool: it.ToolName, Target: env.Action.Target,
		ActorID: it.ActorID, SubjectID: it.SubjectID, Action: action, Reason: eval.Reason,
		ActionHash: it.ActionHash, PolicyVersion: it.PolicyVersion, ExpiresAt: it.ExpiresAt,
	}
	for _, route := range it.RequiredRoutes {
		body.Routes = append(body.Routes, ApprovalRoute{RouteID: route, Token: tokens[route], SelfApprovalForbidden: s.ownApprovalForbidden(it, route)})
	}
	return true, post(ctx, s.approvalWebhook, m.ID, body)
}
