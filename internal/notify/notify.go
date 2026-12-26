// Package notify delivers best-effort informational notifications (allow,
// approve, quarantine, deny alerts) to logical server-configured chat/webhook
// channels. It is physically isolated from approval credential dispatch and
// MUST NEVER receive or emit plaintext approval tokens.
package notify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/webhook"
)

const (
	DefaultTimeout   = 3 * time.Second
	DefaultQueueSize = 256
)

var (
	ErrUnknownChannel = errors.New("unknown notify channel")
	validChannelID    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
)

// ChannelConfig defines one server-configured outbound notification target.
// URLs and secrets are strictly server-side and never logged or audited.
type ChannelConfig struct {
	Type         string   `json:"type"`                    // generic | feishu | slack | dingtalk | wecom
	URL          string   `json:"url"`                     // http(s) webhook URL
	Secret       string   `json:"secret,omitempty"`        // optional HMAC signing secret
	Tenants      []string `json:"tenants,omitempty"`       // authorized tenants ("*" for all; empty = file-only legacy)
	AllowSummary *bool    `json:"allow_summary,omitempty"` // server privacy ceiling (Watch requires explicit true)
}

// TargetFingerprint returns a non-reversible SHA-256 fingerprint of the channel
// protocol type and webhook destination URL so queued deliveries detect receiver changes.
func (c ChannelConfig) TargetFingerprint() string {
	h := sha256.New()
	h.Write([]byte("af/channel-target/v1\x00"))
	h.Write([]byte(strings.ToLower(strings.TrimSpace(c.Type))))
	h.Write([]byte{0})
	h.Write([]byte(strings.TrimSpace(c.URL)))
	return "cfp_" + hex.EncodeToString(h.Sum(nil))[:32]
}

// AllowsPolicySummary reports whether legacy decision notifications may include
// redacted intent_summary. Omitted defaults to true for v1.2 backward compatibility.
func (c ChannelConfig) AllowsPolicySummary() bool {
	return c.AllowSummary == nil || *c.AllowSummary
}

// AllowsWatchSummary reports whether Watch notifications may include redacted
// intent_summary. Watch alerts fail closed unless allow_summary is explicitly true.
func (c ChannelConfig) AllowsWatchSummary() bool {
	return c.AllowSummary != nil && *c.AllowSummary
}

// AllowsTenant reports whether tenantID may send Watch alerts to this channel.
// Online tenant-published watches require an explicit tenant entry or "*".
// Operator-deployed disk files may also use legacy channels where Tenants is unset.
func (c ChannelConfig) AllowsTenant(tenantID string, onlineRelease bool) bool {
	if len(c.Tenants) == 0 {
		return !onlineRelease
	}
	return slices.Contains(c.Tenants, "*") || (tenantID != "" && slices.Contains(c.Tenants, tenantID))
}

// ChannelPolicy is the safe, URL-free projection of a channel's governance limits.
type ChannelPolicy struct {
	ID                 string   `json:"id"`
	Type               string   `json:"type"`
	Tenants            []string `json:"-"` // a shared channel must not enumerate peer tenants
	AllowPolicySummary bool     `json:"allow_policy_summary"`
	AllowWatchSummary  bool     `json:"allow_watch_summary"`
	TargetFingerprint  string   `json:"-"` // worker-only, not part of the editor API
}

// WatchRuleHit describes one matched watch rule inside a coalesced Watch notification.
type WatchRuleHit struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Severity      string   `json:"severity"`
	MatchedFields []string `json:"matched_fields,omitempty"`
}

// WatchNotice marks a Message as a Watch alert rather than a decision/result notice.
type WatchNotice struct {
	Stage    string         `json:"stage"`
	Severity string         `json:"severity"`
	Executed bool           `json:"executed"`
	Rules    []WatchRuleHit `json:"rules"`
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
	// WaitingSince is set in a reminder that nobody has approved the action yet.
	WaitingSince *time.Time `json:"waiting_since,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"` // of the approval, in a reminder
	// Watch is set when this message originates from Watch Rules.
	Watch *WatchNotice `json:"watch,omitempty"`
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
		if len(ch.Tenants) > 0 {
			tenants := make([]string, 0, len(ch.Tenants))
			for _, t := range ch.Tenants {
				t = strings.TrimSpace(t)
				if t != "*" && !envelope.ValidIdentifier(t) {
					return nil, fmt.Errorf("notify channel %q: invalid tenant %q", id, t)
				}
				if !slices.Contains(tenants, t) {
					tenants = append(tenants, t)
				}
			}
			ch.Tenants = tenants
		}
		if ch.AllowSummary != nil {
			v := *ch.AllowSummary
			ch.AllowSummary = &v
		}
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

// Policy returns the URL-free governance metadata for channel id.
func (r *Registry) Policy(id string) (ChannelPolicy, bool) {
	ch, ok := r.lookup(id)
	if !ok {
		return ChannelPolicy{}, false
	}
	return ChannelPolicy{
		ID:                 id,
		Type:               ch.Type,
		Tenants:            slices.Clone(ch.Tenants),
		AllowPolicySummary: ch.AllowsPolicySummary(),
		AllowWatchSummary:  ch.AllowsWatchSummary(),
		TargetFingerprint:  ch.TargetFingerprint(),
	}, true
}

// PoliciesForTenant returns sorted channel policies usable by tenantID.
func (r *Registry) PoliciesForTenant(tenantID string, onlineRelease bool) []ChannelPolicy {
	if r == nil {
		return nil
	}
	var out []ChannelPolicy
	for _, id := range r.ChannelIDs() {
		ch := r.channels[id]
		if !ch.AllowsTenant(tenantID, onlineRelease) {
			continue
		}
		if p, ok := r.Policy(id); ok {
			out = append(out, p)
		}
	}
	return out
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
	Now          func() time.Time  // Optional clock for signatures.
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
	now          func() time.Time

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
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	d := &Dispatcher{
		registry:     cfg.Registry,
		audit:        cfg.Audit,
		consoleBase:  strings.TrimRight(strings.TrimSpace(cfg.ConsoleBase), "/"),
		shadowNotify: cfg.ShadowNotify,
		client:       &http.Client{Timeout: timeout, Transport: cfg.Transport}, // webhook.Post refuses redirects
		now:          now,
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

// PreviewOnly reports whether the dispatcher only checks channel ids and never
// sends anything.
func (d *Dispatcher) PreviewOnly() bool { return d != nil && d.previewOnly }

// ShadowNotify reports whether messages about shadow decisions are sent.
func (d *Dispatcher) ShadowNotify() bool { return d != nil && d.shadowNotify }

// ChannelPolicy returns the safe governance metadata for channelID.
func (d *Dispatcher) ChannelPolicy(channelID string) (ChannelPolicy, bool) {
	if d == nil {
		return ChannelPolicy{}, false
	}
	return d.registry.Policy(channelID)
}

// ChannelPoliciesForTenant returns sorted channels authorized for tenantID.
func (d *Dispatcher) ChannelPoliciesForTenant(tenantID string, onlineRelease bool) []ChannelPolicy {
	if d == nil {
		return nil
	}
	return d.registry.PoliciesForTenant(tenantID, onlineRelease)
}

// AllowsTenant reports whether channelID exists and permits tenantID.
func (d *Dispatcher) AllowsTenant(channelID, tenantID string, onlineRelease bool) bool {
	if d == nil || d.registry == nil {
		return false
	}
	ch, ok := d.registry.lookup(channelID)
	return ok && ch.AllowsTenant(tenantID, onlineRelease)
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
		if (msg.Watch != nil && !chCfg.AllowsWatchSummary()) || (msg.Watch == nil && !chCfg.AllowsPolicySummary()) {
			msg.Summary = ""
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
	defer func() {
		if p := recover(); p != nil {
			logPanic(item.msg, p)
		}
	}()
	status, err := d.send(context.Background(), "", item.cfg, item.msg)
	details := map[string]any{
		"channel_id":   item.channelID,
		"channel_type": item.cfg.Type,
		"status":       "sent",
	}
	if status != 0 {
		details["http_status"] = status
	}
	if err != nil {
		// Reasons are safe codes. The error of net/http would contain the full webhook URL.
		details["status"] = err.Reason
		d.recordAudit(item.msg, "notification.failed", err.Reason, details)
		return
	}
	d.recordAudit(item.msg, "notification.sent", "", details)
}

// Send delivers one notification now and reports the result, so that an outbox
// can repeat it: see webhook.IsPermanent. It does not write an audit event.
// Receivers can recognize a repetition by the event id. A shadow notification
// that is switched off is a permanent error; a preview dispatcher sends nothing
// and succeeds.
func (d *Dispatcher) Send(ctx context.Context, eventID, channelID string, base Message) error {
	if d != nil && d.previewOnly {
		return nil
	}
	if d == nil {
		return &webhook.Error{Reason: "unknown_channel", Permanent: true}
	}
	if base.ShadowMode && !d.shadowNotify {
		return &webhook.Error{Reason: "shadow_notify_suppressed", Permanent: true}
	}
	cfg, ok := d.registry.lookup(channelID)
	if !ok {
		return &webhook.Error{Reason: "unknown_channel", Permanent: true}
	}
	msg := sanitizeMessage(base, d.consoleBase)
	msg.ChannelID = channelID
	if (msg.Watch != nil && !cfg.AllowsWatchSummary()) || (msg.Watch == nil && !cfg.AllowsPolicySummary()) {
		msg.Summary = ""
	}
	if _, err := d.send(ctx, eventID, cfg, msg); err != nil {
		return err
	}
	return nil
}

// send expects a sanitized message.
func (d *Dispatcher) send(ctx context.Context, eventID string, cfg ChannelConfig, msg Message) (status int, failed *webhook.Error) {
	defer func() {
		if p := recover(); p != nil {
			logPanic(msg, p)
			failed = &webhook.Error{Reason: "panic"}
		}
	}()
	body, extra, err := formatPayload(cfg, msg, d.now())
	if err != nil {
		return 0, &webhook.Error{Reason: "format_failed", Permanent: true}
	}
	header := http.Header{}
	header.Set("Content-Type", "application/json; charset=utf-8")
	for k, v := range extra {
		header.Set(k, v)
	}
	if eventID != "" {
		header.Set(webhook.HeaderEventID, eventID)
	}
	ctx, cancel := context.WithTimeout(ctx, d.client.Timeout)
	defer cancel()
	status, answer, err := webhook.Post(ctx, d.client, cfg.URL, header, body)
	if err != nil {
		if !errors.As(err, &failed) {
			failed = &webhook.Error{Reason: "request_failed"}
		}
		return status, failed
	}
	if code := platformCode(cfg.Type, answer); code != 0 {
		return status, &webhook.Error{Reason: fmt.Sprintf("platform_code_%d", code), Status: status}
	}
	return status, nil
}

// platformCode reads the result of platforms that answer HTTP 200 even when they
// refused a message, for example because of a rate limit.
func platformCode(channelType string, answer []byte) int64 {
	var result struct {
		Code    int64 `json:"code"`    // feishu
		ErrCode int64 `json:"errcode"` // dingtalk, wecom
	}
	if json.Unmarshal(answer, &result) != nil {
		return 0
	}
	switch channelType {
	case "feishu":
		return result.Code
	case "dingtalk", "wecom":
		return result.ErrCode
	}
	return 0
}

func logPanic(msg Message, p any) {
	slog.Error("action-firewall notification panicked", "tenant_id", msg.TenantID, "action_id", msg.ActionID,
		"panic", redact.Text(fmt.Sprint(p)), "stack", string(debug.Stack()))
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
	m = m.with(redact.Text)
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

// with returns a copy of the message with edited texts. The address of the console is ours.
func (m Message) with(edit func(string) string) Message {
	for _, text := range []*string{&m.TenantID, &m.ActionID, &m.Decision, &m.State, &m.Reason, &m.ActorID, &m.Tool, &m.TargetType, &m.TargetID, &m.Summary, &m.AuditRef} {
		*text = edit(*text)
	}
	for _, list := range []*[]string{&m.MatchedRules, &m.ApprovalRoutes} {
		*list = slices.Clone(*list)
		for i, text := range *list {
			(*list)[i] = edit(text)
		}
	}
	if m.Watch != nil {
		w := *m.Watch
		w.Stage = edit(w.Stage)
		w.Severity = edit(w.Severity)
		w.Rules = make([]WatchRuleHit, len(m.Watch.Rules))
		for i, r := range m.Watch.Rules {
			hit := WatchRuleHit{
				ID:            edit(r.ID),
				Name:          edit(r.Name),
				Severity:      edit(r.Severity),
				MatchedFields: slices.Clone(r.MatchedFields),
			}
			for j, f := range hit.MatchedFields {
				hit.MatchedFields[j] = edit(f)
			}
			w.Rules[i] = hit
		}
		m.Watch = &w
	}
	return m
}
