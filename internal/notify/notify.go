// Package notify delivers best-effort informational notifications (allow,
// approve, quarantine, deny alerts) to logical server-configured chat/webhook
// channels. It is physically isolated from approval credential dispatch and
// MUST NEVER receive or emit plaintext approval tokens.
package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"action-firewall/internal/audit"
	"action-firewall/internal/redact"
)

const (
	DefaultTimeout   = 3 * time.Second
	DefaultQueueSize = 256
)

var (
	ErrUnknownChannel  = errors.New("unknown notify channel")
	ErrRedirectBlocked = errors.New("http redirects are disabled for notification webhooks")
	validChannelID     = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
)

// ChannelConfig defines one server-configured outbound notification target.
// URLs and secrets are strictly server-side and never logged or audited.
type ChannelConfig struct {
	Type   string `json:"type"`   // generic | feishu | slack | dingtalk | wecom
	URL    string `json:"url"`    // http(s) webhook URL
	Secret string `json:"secret"` // optional HMAC signing secret
}

// Message is the informational payload sent to a logical channel.
// It deliberately has NO approval_token field.
type Message struct {
	TenantID               string          `json:"tenant_id"`
	ActionID               string          `json:"action_id"`
	ChannelID              string          `json:"channel_id"`
	Decision               string          `json:"decision"`
	State                  string          `json:"state"`
	Reason                 string          `json:"reason_code"`
	ActorID                string          `json:"actor_id"`
	Tool                   string          `json:"tool"`
	TargetType             string          `json:"target_type"`
	TargetID               string          `json:"target_id"`
	Summary                string          `json:"summary,omitempty"`
	MatchedRules           []string        `json:"matched_rules,omitempty"`
	ApprovalRoutes         []string        `json:"approval_routes,omitempty"`
	SelfApprovalDisallowed map[string]bool `json:"self_approval_disallowed,omitempty"`
	AuditRef               string          `json:"audit_ref,omitempty"`
	ConsoleURL             string          `json:"console_url,omitempty"`
	ShadowMode             bool            `json:"shadow_mode,omitempty"`
	OccurredAt             time.Time       `json:"occurred_at"`
}

// Registry validates and stores logical channel_id -> ChannelConfig mappings.
type Registry struct {
	channels map[string]ChannelConfig
}

// NewRegistry validates and copies a channel map loaded from server config.
func NewRegistry(cfg map[string]ChannelConfig) (*Registry, error) {
	out := make(map[string]ChannelConfig, len(cfg))
	for id, ch := range cfg {
		if !validChannelID.MatchString(id) {
			return nil, fmt.Errorf("invalid notify channel id %q", id)
		}
		ch.Type = strings.ToLower(strings.TrimSpace(ch.Type))
		switch ch.Type {
		case "generic", "feishu", "slack", "dingtalk", "wecom":
		default:
			return nil, fmt.Errorf("notify channel %q: unsupported type %q", id, ch.Type)
		}
		u, err := url.Parse(strings.TrimSpace(ch.URL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("notify channel %q: invalid webhook url", id)
		}
		ch.URL = u.String()
		out[id] = ch
	}
	return &Registry{channels: out}, nil
}

// ValidateChannels ensures every policy-referenced channel_id exists in the
// server registry (fail-fast at startup/load time).
func (r *Registry) ValidateChannels(ids []string) error {
	for _, id := range ids {
		if r == nil {
			return fmt.Errorf("%w: %q", ErrUnknownChannel, id)
		}
		if _, ok := r.channels[id]; !ok {
			return fmt.Errorf("%w: %q", ErrUnknownChannel, id)
		}
	}
	return nil
}

// ChannelIDs returns sorted registered channel IDs.
func (r *Registry) ChannelIDs() []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.channels))
	for id := range r.channels {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func (r *Registry) lookup(id string) (ChannelConfig, bool) {
	if r == nil {
		return ChannelConfig{}, false
	}
	ch, ok := r.channels[id]
	return ch, ok
}

// DispatcherConfig configures the bounded async notification dispatcher.
type DispatcherConfig struct {
	Registry     *Registry
	Audit        audit.Sink
	ConsoleBase  string
	ShadowNotify bool // When false (default), ShadowMode notifications are suppressed.
	QueueSize    int
	Timeout      time.Duration
	Transport    http.RoundTripper // Optional custom transport for tests.
}

type queuedDelivery struct {
	channelID string
	cfg       ChannelConfig
	msg       Message
}

// Dispatcher sends redacted informational notifications asynchronously via a
// bounded queue with a strict 3s timeout and redirect blocking.
type Dispatcher struct {
	registry     *Registry
	audit        audit.Sink
	consoleBase  string
	shadowNotify bool
	previewOnly  bool
	client       *http.Client

	mu     sync.Mutex
	closed bool
	queue  chan queuedDelivery
	wg     sync.WaitGroup
}

// NewDispatcher creates and starts a bounded async notification dispatcher.
func NewDispatcher(cfg DispatcherConfig) *Dispatcher {
	qSize := cfg.QueueSize
	if qSize <= 0 {
		qSize = DefaultQueueSize
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: cfg.Transport,
		// Strictly reject redirects to prevent SSRF bypasses.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return ErrRedirectBlocked
		},
	}
	d := &Dispatcher{
		registry:     cfg.Registry,
		audit:        cfg.Audit,
		consoleBase:  strings.TrimRight(strings.TrimSpace(cfg.ConsoleBase), "/"),
		shadowNotify: cfg.ShadowNotify,
		client:       client,
		queue:        make(chan queuedDelivery, qSize),
	}
	d.wg.Add(1)
	go d.worker()
	return d
}

// ValidateChannels checks all channel IDs against the server registry.
func (d *Dispatcher) ValidateChannels(ids []string) error {
	if d == nil {
		if len(ids) == 0 {
			return nil
		}
		return fmt.Errorf("%w: %q", ErrUnknownChannel, ids[0])
	}
	return d.registry.ValidateChannels(ids)
}

// Dispatch enqueues a redacted informational notification for each logical
// channel. Failures never block or fail the main action state machine.
func (d *Dispatcher) Dispatch(channels []string, base Message) {
	if d == nil || d.previewOnly || len(channels) == 0 {
		return
	}
	sanitized := sanitizeMessage(base, d.consoleBase)
	for _, chID := range channels {
		msg := sanitized
		msg.ChannelID = chID

		if msg.ShadowMode && !d.shadowNotify {
			d.recordAudit(msg, "shadow_notify_suppressed", "", map[string]any{
				"channel_id":   chID,
				"shadow_mode":  true,
				"would_decide": msg.Decision,
				"status":       "suppressed",
			})
			continue
		}

		chCfg, ok := d.registry.lookup(chID)
		if !ok {
			d.recordAudit(msg, "notification.failed", "unknown_channel", map[string]any{
				"channel_id": chID,
				"status":     "unknown_channel",
			})
			continue
		}

		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			d.recordAudit(msg, "notification.failed", "dispatcher_closed", map[string]any{
				"channel_id":   chID,
				"channel_type": chCfg.Type,
				"status":       "dispatcher_closed",
			})
			continue
		}
		select {
		case d.queue <- queuedDelivery{channelID: chID, cfg: chCfg, msg: msg}:
			d.mu.Unlock()
		default:
			d.mu.Unlock()
			d.recordAudit(msg, "notification.failed", "queue_full", map[string]any{
				"channel_id":   chID,
				"channel_type": chCfg.Type,
				"status":       "queue_full",
			})
		}
	}
}

// Close stops accepting new notifications and drains queued deliveries until
// completion or ctx cancellation.
func (d *Dispatcher) Close(ctx context.Context) error {
	if d == nil || d.previewOnly {
		return nil
	}
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.queue)
	}
	d.mu.Unlock()

	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *Dispatcher) worker() {
	defer d.wg.Done()
	for item := range d.queue {
		d.deliver(item)
	}
}

func (d *Dispatcher) deliver(item queuedDelivery) {
	body, headers, err := FormatPayload(item.cfg, item.msg)
	if err != nil {
		d.recordAudit(item.msg, "notification.failed", "format_failed", map[string]any{
			"channel_id":   item.channelID,
			"channel_type": item.cfg.Type,
			"status":       "format_failed",
		})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), d.client.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, item.cfg.URL, bytes.NewReader(body))
	if err != nil {
		d.recordAudit(item.msg, "notification.failed", "request_build_failed", map[string]any{
			"channel_id":   item.channelID,
			"channel_type": item.cfg.Type,
			"status":       "request_build_failed",
		})
		return
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := d.client.Do(req)
	if err != nil {
		status := "request_failed"
		if errors.Is(err, ErrRedirectBlocked) {
			status = "redirect_blocked"
		} else if errors.Is(err, context.DeadlineExceeded) {
			status = "timeout"
		}
		// Never write err.Error() into audit because net/http embeds the full webhook URL.
		d.recordAudit(item.msg, "notification.failed", status, map[string]any{
			"channel_id":   item.channelID,
			"channel_type": item.cfg.Type,
			"status":       status,
		})
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode/100 != 2 {
		status := fmt.Sprintf("http_status_%d", resp.StatusCode)
		d.recordAudit(item.msg, "notification.failed", status, map[string]any{
			"channel_id":   item.channelID,
			"channel_type": item.cfg.Type,
			"status":       status,
			"http_status":  resp.StatusCode,
		})
		return
	}
	d.recordAudit(item.msg, "notification.sent", "", map[string]any{
		"channel_id":   item.channelID,
		"channel_type": item.cfg.Type,
		"status":       "sent",
		"http_status":  resp.StatusCode,
	})
}

func (d *Dispatcher) recordAudit(msg Message, eventType, reason string, details map[string]any) {
	if d.audit == nil {
		return
	}
	ts := msg.OccurredAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	_ = d.audit.Append(audit.Event{
		OccurredAt:   ts,
		EventType:    eventType,
		TenantID:     msg.TenantID,
		ActionID:     msg.ActionID,
		ActorID:      msg.ActorID,
		Tool:         msg.Tool,
		State:        msg.State,
		Decision:     msg.Decision,
		Reason:       reason,
		MatchedRules: msg.MatchedRules,
		ActionHash:   msg.AuditRef,
		Details:      details,
	})
}

func sanitizeMessage(m Message, consoleBase string) Message {
	m.TenantID = redact.Text(m.TenantID)
	m.ActionID = redact.Text(m.ActionID)
	m.Decision = redact.Text(m.Decision)
	m.State = redact.Text(m.State)
	m.Reason = redact.Text(m.Reason)
	m.ActorID = redact.Text(m.ActorID)
	m.Tool = redact.Text(m.Tool)
	m.TargetType = redact.Text(m.TargetType)
	m.TargetID = redact.Text(m.TargetID)
	m.Summary = redact.Text(m.Summary)
	m.AuditRef = redact.Text(m.AuditRef)
	if len(m.MatchedRules) > 0 {
		rules := make([]string, len(m.MatchedRules))
		for i, r := range m.MatchedRules {
			rules[i] = redact.Text(r)
		}
		m.MatchedRules = rules
	}
	if len(m.ApprovalRoutes) > 0 {
		routes := make([]string, len(m.ApprovalRoutes))
		for i, r := range m.ApprovalRoutes {
			routes[i] = redact.Text(r)
		}
		m.ApprovalRoutes = routes
	}
	if m.ConsoleURL == "" && consoleBase != "" && m.ActionID != "" {
		path := "/audit"
		if m.State == "PENDING_APPROVAL" || m.State == "QUARANTINED" || m.State == "UNKNOWN" {
			path = "/inbox"
		}
		m.ConsoleURL = consoleBase + path + "?action_id=" + url.QueryEscape(m.ActionID)
	}
	if m.OccurredAt.IsZero() {
		m.OccurredAt = time.Now().UTC()
	}
	return m
}
