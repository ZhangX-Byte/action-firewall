package firewall

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	watchpkg "github.com/ZhangX-Byte/action-firewall/internal/watch"
	"github.com/ZhangX-Byte/action-firewall/internal/webhook"
	"go.yaml.in/yaml/v3"
)

const (
	watchMatFirstDelay = time.Second
	watchMatMaxDelay   = time.Minute
	maxCachedReplays   = 256
	replayCacheTTL     = 30 * time.Minute
)

var (
	// ErrWatchInterference blocks a Watch publish if replay detected any change in
	// business decisions, reasons, routes, self-approval flags, notify channels or policy_version.
	ErrWatchInterference = errors.New("watch replay detected business decision interference")
	// ErrWatchReportMismatch blocks publish when the acknowledged report hash was not
	// verified for this exact tenant, tool, active policy, base watch and candidate YAML.
	ErrWatchReportMismatch = errors.New("watch replay report does not match current candidate or baseline")
	// ErrWatchFindingsNotAcknowledged blocks publish when findings require explicit confirmation.
	ErrWatchFindingsNotAcknowledged = errors.New("watch replay findings must be acknowledged before publishing")
	// ErrWatchReasonRequired blocks publish or file revert with an empty reason.
	ErrWatchReasonRequired = errors.New("a reason is required to change active watch rules")
)

// WatchTextError means a candidate watches.yaml failed schema, budget, CEL or channel checks.
type WatchTextError struct{ Err error }

func (e *WatchTextError) Error() string { return "watches YAML rejected: " + e.Err.Error() }
func (e *WatchTextError) Unwrap() error { return e.Err }

type tenantToolKey struct {
	tenantID string
	toolName string
}

type cachedTenantWatch struct {
	seq       uint64
	releaseID string
	engine    *watchpkg.Engine
	yamlText  string
}

type cachedWatchReplay struct {
	report    watchpkg.ReplayReport
	expiresAt time.Time
}

type watchSeedTarget struct {
	ChannelIndex   int  `json:"c"`
	IncludeSummary bool `json:"u,omitempty"`
}

type watchSeedHit struct {
	ID       string            `json:"id"`
	Name     string            `json:"n"`
	Severity string            `json:"s"`
	Fields   []int             `json:"f,omitempty"`
	Targets  []watchSeedTarget `json:"t,omitempty"`
}

// Persist the submission-time ceiling in the seed and the sealed audit event.
// Grants are indexed by the seed's channel dictionary. The binding is scoped to
// this request so audit readers learn neither a URL nor a stable endpoint ID.
type watchGrant struct {
	Binding string `json:"binding,omitempty"`
	Online  bool   `json:"online,omitempty"`
	Summary bool   `json:"summary,omitempty"`
}

type watchDispatch struct {
	Preview    bool         `json:"preview,omitempty"`
	Suppressed bool         `json:"suppressed,omitempty"`
	Grants     []watchGrant `json:"grants,omitempty"`
}

func watchBinding(tenant, action, channel, target string) string {
	if target == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("af/watch-dispatch/v1\x00" + tenant + "\x00" + action + "\x00" + channel + "\x00" + target))
	return hex.EncodeToString(sum[:16])
}

type watchMaterializeSeed struct {
	Stage        string         `json:"stage,omitempty"`
	Occurrence   string         `json:"occurrence,omitempty"`
	Version      int            `json:"v"`
	TenantID     string         `json:"tenant_id"`
	ActionID     string         `json:"action_id"`
	Tool         string         `json:"tool"`
	ActorID      string         `json:"actor_id"`
	TargetType   string         `json:"target_type"`
	TargetID     string         `json:"target_id"`
	WatchVersion string         `json:"watch_version"`
	Dispatch     watchDispatch  `json:"dispatch"`
	Decision     string         `json:"decision"`
	State        string         `json:"state"`
	Reason       string         `json:"reason,omitempty"`
	ActionHash   string         `json:"action_hash,omitempty"`
	ShadowMode   bool           `json:"shadow_mode,omitempty"`
	Summary      string         `json:"summary,omitempty"`
	Fields       []string       `json:"fields,omitempty"`
	Channels     []string       `json:"channels,omitempty"`
	Hits         []watchSeedHit `json:"hits"`
	OccurredAt   time.Time      `json:"occurred_at"`
}

type watchChannelPayload struct {
	ChannelID         string         `json:"channel_id"`
	TargetFingerprint string         `json:"target_fingerprint"`
	FromOnlineRelease bool           `json:"from_online_release,omitempty"`
	IncludeSummary    bool           `json:"include_summary,omitempty"`
	Message           notify.Message `json:"message"`
}

func watchMaterializeEventID(tenantID, actionID string) string {
	sum := sha256.Sum256([]byte("af/watch-materialize/v1\x00" + tenantID + "\x00" + actionID))
	return "wm_" + hex.EncodeToString(sum[:16])
}

func watchAlertID(tenantID, actionID, watchID, stage string) string {
	sum := sha256.Sum256([]byte("af/watch-alert/v1\x00" + tenantID + "\x00" + actionID + "\x00" + watchID + "\x00" + stage))
	return "alt_" + hex.EncodeToString(sum[:16])
}

func watchChannelEventID(tenantID, actionID, stage, channelID string) string {
	sum := sha256.Sum256([]byte("af/watch-channel/v1\x00" + tenantID + "\x00" + actionID + "\x00" + stage + "\x00" + channelID))
	return "wc_" + hex.EncodeToString(sum[:16])
}

// DemoMode reports whether the service is running in Demo mode (where Watch
// notifications strictly remain PREVIEW and never send outbound HTTP requests).
func (s *Service) DemoMode() bool { return s.demoMode }

// ChannelPolicy returns safe URL-free governance metadata for a server channel.
func (s *Service) ChannelPolicy(channelID string) (notify.ChannelPolicy, bool) {
	if s.channelNotifier == nil {
		return notify.ChannelPolicy{}, false
	}
	return s.channelNotifier.ChannelPolicy(channelID)
}

func (s *Service) resetWatchCache(tenantID string) {
	s.watchMu.Lock()
	if tenantID == "" {
		s.tenantWatches = make(map[tenantToolKey]cachedTenantWatch)
	} else {
		for k := range s.tenantWatches {
			if k.tenantID == tenantID {
				delete(s.tenantWatches, k)
			}
		}
	}
	s.watchMu.Unlock()

	s.replayMu.Lock()
	if tenantID == "" {
		s.watchReplays = make(map[string]cachedWatchReplay)
	} else {
		for h, entry := range s.watchReplays {
			if entry.report.TenantID == tenantID {
				delete(s.watchReplays, h)
			}
		}
	}
	s.replayMu.Unlock()
}

func (s *Service) validateFileWatchChannels(w *watchpkg.Engine) error {
	if w == nil {
		return nil
	}
	channels := w.NotifyChannels()
	if len(channels) == 0 {
		return nil
	}
	if err := s.ValidateNotifyChannels(channels); err != nil {
		return err
	}
	if s.channelNotifier == nil {
		return nil
	}
	for _, target := range w.NotifyTargets() {
		if target.IncludeSummary {
			pol, ok := s.channelNotifier.ChannelPolicy(target.Channel)
			if !ok || !pol.AllowWatchSummary {
				return fmt.Errorf("channel %q does not allow watch summary export (set allow_summary: true on server channel)", target.Channel)
			}
		}
	}
	return nil
}

// activeWatchFor returns the immutable Watch engine for (tenantID, tool) and
// whether it came from an online tenant release. It never touches policy_heads.
func (s *Service) activeWatchFor(tenantID string, reg ActionRegistration) (*watchpkg.Engine, bool) {
	toolName := reg.Engine.Definition().Tool.Name
	s.watchMu.RLock()
	entry, ok := s.tenantWatches[tenantToolKey{tenantID: tenantID, toolName: toolName}]
	s.watchMu.RUnlock()
	if ok && entry.releaseID != "" && entry.engine != nil {
		return entry.engine, true
	}
	return reg.Watches, false
}

// evaluateWatches executes a Watch engine behind an explicit panic barrier so no
// bug in Watch evaluation can ever interrupt StageIntent.
func (s *Service) evaluateWatches(ctx context.Context, eng *watchpkg.Engine, in watchpkg.EvaluationInput) (res watchpkg.Result) {
	if eng == nil {
		return watchpkg.Result{}
	}
	defer func() {
		if r := recover(); r != nil {
			slog.Error("action-firewall watch evaluation panicked", "panic", redact.Text(fmt.Sprint(r)))
			res = watchpkg.Result{
				WatchVersion: eng.Version(),
				Errors:       []watchpkg.EvalError{{WatchID: "_service", Reason: "WATCH_PANIC"}},
			}
		}
	}()
	return eng.Evaluate(ctx, in)
}

func addWatchAuditDetails(details map[string]any, res watchpkg.Result, online bool) {
	if res.WatchVersion == "" {
		return
	}
	details["watch_version"] = res.WatchVersion
	if online {
		details["watch_source"] = "release"
	} else {
		details["watch_source"] = "file"
	}
	if len(res.Hits) > 0 {
		details["watch_hits"] = res.Hits
	}
	if len(res.Errors) > 0 {
		details["watch_errors"] = res.Errors
	}
}

// RefreshWatches polls watch_heads and updates the in-memory tenant Watch snapshot
// cache. Any storage or compile failure is logged and isolated — it NEVER fails
// LoadPolicies, NEVER affects policy_heads, and NEVER invalidates approval grants.
func (s *Service) RefreshWatches(ctx context.Context) {
	s.refreshWatches(ctx)
}

func (s *Service) refreshWatches(ctx context.Context) {
	heads, err := s.store.ListWatchHeads(ctx)
	if err != nil {
		slog.Warn("action-firewall could not poll watch_heads; keeping cached watch snapshots", "error", redact.Text(err.Error()))
		return
	}

	s.watchMu.RLock()
	prev := make(map[tenantToolKey]cachedTenantWatch, len(s.tenantWatches))
	for k, v := range s.tenantWatches {
		prev[k] = v
	}
	s.watchMu.RUnlock()

	updates := make(map[tenantToolKey]cachedTenantWatch, len(heads))
	for _, h := range heads {
		key := tenantToolKey{tenantID: h.TenantID, toolName: h.ToolName}
		if h.ReleaseID == "" {
			updates[key] = cachedTenantWatch{seq: h.Seq}
			continue
		}
		if old, ok := prev[key]; ok && old.seq == h.Seq && old.releaseID == h.ReleaseID && old.engine != nil {
			updates[key] = old
			continue
		}
		tool, files, _, _ := s.tools.view(h.ToolName)
		if tool == nil {
			continue
		}
		rel, err := s.store.GetWatchRelease(ctx, h.TenantID, h.ToolName, h.ReleaseID)
		if err != nil {
			slog.Warn("action-firewall could not load active watch release; keeping previous watch snapshot",
				"tenant_id", h.TenantID, "tool", h.ToolName, "release_id", h.ReleaseID, "error", redact.Text(err.Error()))
			if old, ok := prev[key]; ok {
				updates[key] = old
			}
			continue
		}
		eng, err := s.compileOnlineWatch(h.TenantID, files, []byte(rel.WatchesText), false)
		if err != nil {
			slog.Warn("action-firewall active watch release failed compile; falling back to mandatory/file rules",
				"tenant_id", h.TenantID, "tool", h.ToolName, "release_id", h.ReleaseID, "error", redact.Text(err.Error()))
			if old, ok := prev[key]; ok && old.engine != nil {
				updates[key] = old
			}
			continue
		}
		updates[key] = cachedTenantWatch{
			seq:       h.Seq,
			releaseID: h.ReleaseID,
			engine:    eng,
			yamlText:  rel.WatchesText,
		}
	}

	for key, next := range updates {
		s.cacheWatch(key, next)
	}
}

// Polling, editor reads and publish responses may arrive out of order. A file
// activation has its own sequence and must fence out late release snapshots.
func (s *Service) cacheWatch(key tenantToolKey, next cachedTenantWatch) {
	s.watchMu.Lock()
	defer s.watchMu.Unlock()
	if s.tenantWatches[key].seq <= next.seq {
		s.tenantWatches[key] = next
	}
}

func (s *Service) compileOnlineWatch(tenantID string, files ActionRegistration, rawYAML []byte, strictChannels bool) (*watchpkg.Engine, error) {
	var baseMandatory []watchpkg.Rule
	if files.Watches != nil {
		baseMandatory = files.Watches.MandatoryRules()
	}
	opts := watchpkg.Options{
		Limits:         files.Engine.Limits(),
		Inspector:      files.Engine.Inspector(),
		AllowMandatory: false,
		BaseMandatory:  baseMandatory,
	}
	if strictChannels {
		opts.CheckChannel = func(channel string, includeSummary bool, mandatory bool) error {
			if mandatory {
				return nil
			}
			if s.channelNotifier == nil {
				return fmt.Errorf("notify channel %q is not configured on this gateway", channel)
			}
			pol, ok := s.channelNotifier.ChannelPolicy(channel)
			if !ok {
				return fmt.Errorf("notify channel %q is not configured on this gateway", channel)
			}
			if !s.channelNotifier.AllowsTenant(channel, tenantID, true) {
				return fmt.Errorf("notify channel %q is not authorized for tenant %q", channel, tenantID)
			}
			if includeSummary && !pol.AllowWatchSummary {
				return fmt.Errorf("notify channel %q does not allow summary export (allow_summary is false)", channel)
			}
			return nil
		}
	}
	return watchpkg.CompileWith(rawYAML, files.Engine.Definition(), opts)
}

func (s *Service) watchMaterializeMessage(after staging.Intent, env envelope.ActionEnvelope, eval policy.Result, res watchpkg.Result, online bool, now time.Time) (message, bool) {
	if len(res.Hits) == 0 {
		return message{}, false
	}
	seed := s.buildWatchMaterializeSeed(after, env, eval, res, online, now)
	return message{
		id:       watchMaterializeEventID(after.TenantID, after.ActionID),
		kind:     MessageWatchMaterialize,
		watchMat: seed,
	}, true
}

func (s *Service) buildWatchMaterializeSeed(after staging.Intent, env envelope.ActionEnvelope, eval policy.Result, res watchpkg.Result, online bool, now time.Time) watchMaterializeSeed {
	fieldIdx := map[string]int{}
	var fields []string
	internField := func(f string) int {
		if idx, ok := fieldIdx[f]; ok {
			return idx
		}
		idx := len(fields)
		fieldIdx[f] = idx
		fields = append(fields, f)
		return idx
	}

	chanIdx := map[string]int{}
	var channels []string
	internChannel := func(c string) int {
		if idx, ok := chanIdx[c]; ok {
			return idx
		}
		idx := len(channels)
		chanIdx[c] = idx
		channels = append(channels, c)
		return idx
	}

	// Inherited operator rules keep file-only channels, but the presence of any
	// tenant rule on a channel requires explicit online authorization.
	onlineChannel := map[string]bool{}
	chanAllIncludeSummary := map[string]bool{}

	seedHits := make([]watchSeedHit, 0, len(res.Hits))
	for _, h := range res.Hits {
		fIdxs := make([]int, 0, len(h.MatchedFields))
		for _, f := range h.MatchedFields {
			fIdxs = append(fIdxs, internField(f))
		}
		targets := make([]watchSeedTarget, 0, len(h.Notify))
		for _, t := range h.Notify {
			cIdx := internChannel(t.Channel)
			targets = append(targets, watchSeedTarget{
				ChannelIndex:   cIdx,
				IncludeSummary: t.IncludeSummary,
			})
			onlineChannel[t.Channel] = onlineChannel[t.Channel] || (online && !h.Mandatory)
			prev, seen := chanAllIncludeSummary[t.Channel]
			chanAllIncludeSummary[t.Channel] = (!seen || prev) && t.IncludeSummary
		}
		seedHits = append(seedHits, watchSeedHit{
			ID:       h.WatchID,
			Name:     h.WatchName,
			Severity: string(h.Severity),
			Fields:   fIdxs,
			Targets:  targets,
		})
	}

	dispatch := watchDispatch{
		Preview:    s.demoMode || s.channelNotifier.PreviewOnly(),
		Suppressed: s.shadowMode && !s.channelNotifier.ShadowNotify(),
		Grants:     make([]watchGrant, len(channels)),
	}
	summary := ""
	for i, ch := range channels {
		grant := &dispatch.Grants[i]
		grant.Online = onlineChannel[ch]
		pol, ok := s.ChannelPolicy(ch)
		if !ok || !s.channelNotifier.AllowsTenant(ch, after.TenantID, grant.Online) {
			continue
		}
		grant.Binding = watchBinding(after.TenantID, after.ActionID, ch, pol.TargetFingerprint)
		grant.Summary = pol.AllowWatchSummary && chanAllIncludeSummary[ch]
		if grant.Summary && summary == "" && !dispatch.Suppressed {
			summary = redact.Text(env.Action.IntentSummary)
		}
	}

	return watchMaterializeSeed{
		Version:      1,
		TenantID:     after.TenantID,
		ActionID:     after.ActionID,
		Tool:         after.ToolName,
		ActorID:      after.ActorID,
		TargetType:   env.Action.Target.Type,
		TargetID:     env.Action.Target.ID,
		WatchVersion: res.WatchVersion,
		Dispatch:     dispatch,
		Decision:     string(eval.Decision),
		State:        string(after.State),
		Reason:       eval.Reason,
		ActionHash:   after.ActionHash,
		ShadowMode:   s.shadowMode,
		Summary:      summary,
		Fields:       fields,
		Channels:     channels,
		Hits:         seedHits,
		OccurredAt:   now,
	}
}

func (s *Service) materializeWatchSeed(ctx context.Context, seedOutboxID string, seed watchMaterializeSeed) error {
	if len(seed.Hits) == 0 {
		if seedOutboxID != "" {
			return s.store.MarkDelivered(ctx, seedOutboxID, s.clock())
		}
		return nil
	}
	stage := cmp.Or(seed.Stage, "submitted")
	occurrence := cmp.Or(seed.Occurrence, stage)
	now := s.clock()
	occurredAt := seed.OccurredAt
	if occurredAt.IsZero() {
		occurredAt = now
	}

	type coalescedChannel struct {
		index             int
		maxSeverity       watchpkg.Severity
		allIncludeSummary bool
		rules             []notify.WatchRuleHit
	}
	byChannel := map[string]*coalescedChannel{}
	var channelOrder []string

	resolveFields := func(idxs []int) []string {
		out := make([]string, 0, len(idxs))
		for _, idx := range idxs {
			if idx >= 0 && idx < len(seed.Fields) {
				out = append(out, seed.Fields[idx])
			}
		}
		return out
	}

	for _, h := range seed.Hits {
		fields := resolveFields(h.Fields)
		sev := watchpkg.Severity(h.Severity)
		for _, t := range h.Targets {
			if t.ChannelIndex < 0 || t.ChannelIndex >= len(seed.Channels) {
				continue
			}
			chID := seed.Channels[t.ChannelIndex]
			cc, exists := byChannel[chID]
			if !exists {
				cc = &coalescedChannel{
					index:             t.ChannelIndex,
					maxSeverity:       sev,
					allIncludeSummary: t.IncludeSummary,
				}
				byChannel[chID] = cc
				channelOrder = append(channelOrder, chID)
			} else {
				if watchpkg.SeverityRank(sev) > watchpkg.SeverityRank(cc.maxSeverity) {
					cc.maxSeverity = sev
				}
				cc.allIncludeSummary = cc.allIncludeSummary && t.IncludeSummary
			}
			cc.rules = append(cc.rules, notify.WatchRuleHit{
				ID:            h.ID,
				Name:          h.Name,
				Severity:      h.Severity,
				MatchedFields: slices.Clone(fields),
			})
		}
	}

	type channelPlan struct {
		status         ports.AlertDeliveryStatus
		includeSummary bool
		outboxEventID  string
		lastError      string
		deadAt         *time.Time
	}
	plans := make(map[string]channelPlan, len(channelOrder))
	var outboxMsgs []ports.OutboxMessage

	isPreviewMode := seed.Dispatch.Preview || s.demoMode || s.channelNotifier.PreviewOnly()

	for _, chID := range channelOrder {
		cc := byChannel[chID]
		var grant watchGrant
		if cc.index < len(seed.Dispatch.Grants) {
			grant = seed.Dispatch.Grants[cc.index]
		}
		pol, chExists := s.ChannelPolicy(chID)
		tenantAllowed := chExists && grant.Binding != "" && s.channelNotifier.AllowsTenant(chID, seed.TenantID, grant.Online)
		sameTarget := tenantAllowed && grant.Binding == watchBinding(seed.TenantID, seed.ActionID, chID, pol.TargetFingerprint)
		effectiveSummary := sameTarget && grant.Summary && pol.AllowWatchSummary && cc.allIncludeSummary

		switch {
		case isPreviewMode:
			// Hard Demo preview lock (Rule 八 / A26): never enqueue watch_channel or send HTTP in Demo mode.
			plans[chID] = channelPlan{
				status:         ports.DeliveryPreview,
				includeSummary: effectiveSummary,
			}
		case seed.Dispatch.Suppressed || (seed.ShadowMode && !s.channelNotifier.ShadowNotify()):
			plans[chID] = channelPlan{
				status:         ports.DeliverySuppressed,
				includeSummary: effectiveSummary,
			}
		case !sameTarget:
			reason := "channel_unauthorized"
			if !chExists {
				reason = "unknown_channel"
			} else if tenantAllowed {
				reason = "channel_target_changed"
			}
			dead := now
			plans[chID] = channelPlan{
				status:         ports.DeliveryFailed,
				includeSummary: false,
				lastError:      reason,
				deadAt:         &dead,
			}
		default:
			eventID := watchChannelEventID(seed.TenantID, seed.ActionID, occurrence, chID)
			// Build a completely independent notify.Message value for this channel.
			summaryForThisChannel := ""
			if effectiveSummary && seed.Summary != "" {
				summaryForThisChannel = redact.Text(seed.Summary)
			}
			rulesCopy := make([]notify.WatchRuleHit, len(cc.rules))
			for i, r := range cc.rules {
				rulesCopy[i] = notify.WatchRuleHit{
					ID:            r.ID,
					Name:          r.Name,
					Severity:      r.Severity,
					MatchedFields: slices.Clone(r.MatchedFields),
				}
			}
			msg := notify.Message{
				TenantID:   seed.TenantID,
				ActionID:   seed.ActionID,
				ChannelID:  chID,
				Decision:   seed.Decision,
				State:      seed.State,
				Reason:     seed.Reason,
				ActorID:    seed.ActorID,
				Tool:       seed.Tool,
				TargetType: seed.TargetType,
				TargetID:   seed.TargetID,
				Summary:    summaryForThisChannel,
				AuditRef:   seed.ActionHash,
				ShadowMode: seed.ShadowMode,
				OccurredAt: occurredAt,
				Watch: &notify.WatchNotice{
					Stage:    stage,
					Severity: string(cc.maxSeverity),
					Executed: stage != "submitted" && seed.State == string(staging.Succeeded),
					Rules:    rulesCopy,
				},
			}
			payloadBytes, err := json.Marshal(watchChannelPayload{
				ChannelID:         chID,
				TargetFingerprint: pol.TargetFingerprint,
				FromOnlineRelease: grant.Online,
				IncludeSummary:    effectiveSummary && summaryForThisChannel != "",
				Message:           msg,
			})
			if err != nil {
				return err
			}
			outboxMsgs = append(outboxMsgs, ports.OutboxMessage{
				ID:      eventID,
				Kind:    MessageWatchChannel,
				Payload: payloadBytes,
			})
			plans[chID] = channelPlan{
				status:         ports.DeliveryPending,
				includeSummary: effectiveSummary && summaryForThisChannel != "",
				outboxEventID:  eventID,
			}
		}
	}

	alerts := make([]ports.ActionAlert, 0, len(seed.Hits))
	for _, h := range seed.Hits {
		alertID := watchAlertID(seed.TenantID, seed.ActionID, h.ID, stage)
		deliveries := make([]ports.AlertDelivery, 0, len(h.Targets))
		for _, t := range h.Targets {
			if t.ChannelIndex < 0 || t.ChannelIndex >= len(seed.Channels) {
				continue
			}
			chID := seed.Channels[t.ChannelIndex]
			pl := plans[chID]
			deliveries = append(deliveries, ports.AlertDelivery{
				TenantID:       seed.TenantID,
				AlertID:        alertID,
				ActionID:       seed.ActionID,
				ChannelID:      chID,
				IncludeSummary: pl.includeSummary,
				OutboxEventID:  pl.outboxEventID,
				Status:         pl.status,
				LastError:      pl.lastError,
				CreatedAt:      occurredAt,
				UpdatedAt:      now,
				DeadAt:         pl.deadAt,
			})
		}
		aggStatus, notifiedAt := ports.AggregateAlertNotifyStatus(deliveries)
		alerts = append(alerts, ports.ActionAlert{
			TenantID:        seed.TenantID,
			AlertID:         alertID,
			ActionID:        seed.ActionID,
			ToolName:        seed.Tool,
			ActorID:         seed.ActorID,
			TargetType:      seed.TargetType,
			TargetID:        seed.TargetID,
			WatchID:         h.ID,
			WatchName:       h.Name,
			WatchVersion:    seed.WatchVersion,
			Severity:        h.Severity,
			Stage:           stage,
			MatchedFields:   resolveFields(h.Fields),
			DecisionAtAlert: seed.Decision,
			StateAtAlert:    seed.State,
			ShadowMode:      seed.ShadowMode,
			NotifyStatus:    aggStatus,
			CreatedAt:       occurredAt,
			UpdatedAt:       now,
			NotifiedAt:      notifiedAt,
			Deliveries:      deliveries,
		})
	}

	if err := s.store.MaterializeWatchAlerts(ctx, ports.MaterializeWatchInput{
		SeedOutboxID: seedOutboxID,
		Alerts:       alerts,
		Outbox:       outboxMsgs,
		Now:          now,
	}); err != nil {
		return err
	}
	if len(outboxMsgs) == 0 {
		return nil
	}
	if s.queued {
		wake(s.messagesDue)
		return nil
	}
	// ClaimOutbox is global, not scoped to the current action. Honour every
	// lease we take, including a card created by a concurrent submission.
	due, err := s.store.ClaimOutbox(ctx, MessageWatchChannel, s.clock(), deliveryLease, len(outboxMsgs))
	if err != nil {
		return err
	}
	var failures []error
	for _, ev := range due {
		if err := s.deliverWatchChannel(ctx, ev); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func watchMaterializeDelay(attempts uint32) time.Duration {
	delay := watchMatFirstDelay
	for i := uint32(1); i < attempts && delay < watchMatMaxDelay; i++ {
		delay *= 2
	}
	return min(delay, watchMatMaxDelay)
}

// deliverWatchMaterialize processes an internal watch_materialize seed. Unlike external
// webhooks, transient storage outages NEVER call MarkDead — the seed is rescheduled with
// bounded exponential backoff (1s..60s) until action_alerts recovers.
func (s *Service) deliverWatchMaterialize(ctx context.Context, m ports.OutboxEvent) error {
	defer s.running.begin()()
	var seed watchMaterializeSeed
	if err := json.Unmarshal(m.Payload, &seed); err != nil {
		writeCtx, cancel := detached(ctx, writeBackTimeout)
		defer cancel()
		now := s.clock()
		ev := audit.Event{
			EventID: newEventID(), OccurredAt: now, TenantID: m.TenantID, ActionID: m.ActionID,
			EventType: "watch.materialize_failed", Reason: "unreadable_payload",
			Details: map[string]any{"kind": m.Kind, "attempts": m.Attempts, "status": "unreadable_payload"},
		}
		if err := s.store.MarkDead(writeCtx, ports.DeliveryFailure{EventID: m.ID, Attempts: m.Attempts, Error: "unreadable_payload"}, now, ev); err != nil {
			return ignoreConflict(err)
		}
		s.meter.Delivered(m.Kind, "dead")
		s.mirror(ev)
		return nil
	}

	workCtx, cancelWork := detached(ctx, deliveryTimeout)
	err := s.materializeWatchSeed(workCtx, m.ID, seed)
	cancelWork()
	if err == nil {
		s.meter.Delivered(m.Kind, "sent")
		return nil
	}
	if errors.Is(err, ports.ErrConflict) {
		return nil
	}

	writeCtx, cancelWrite := detached(ctx, writeBackTimeout)
	defer cancelWrite()
	now := s.clock()
	delay := watchMaterializeDelay(m.Attempts)
	s.meter.Delivered(m.Kind, "retry")
	slog.Warn("action-firewall watch materialization deferred; will keep retrying without data loss",
		"tenant_id", m.TenantID, "action_id", m.ActionID, "attempts", m.Attempts, "next_in", delay.String(), "error", redact.Text(err.Error()))
	return ignoreConflict(s.store.RescheduleOutbox(writeCtx, ports.DeliveryFailure{
		EventID:  m.ID,
		Attempts: m.Attempts,
		Error:    "storage_unavailable",
	}, now.Add(delay)))
}

// deliverWatchChannel sends one coalesced Watch notification card after re-verifying
// live channel existence, tenant authorization, target URL fingerprint and allow_summary.
func (s *Service) deliverWatchChannel(ctx context.Context, m ports.OutboxEvent) error {
	defer s.running.begin()()
	var p watchChannelPayload
	if err := json.Unmarshal(m.Payload, &p); err != nil {
		return s.failWatchChannel(ctx, m, p, "unreadable_payload")
	}

	// Hard Demo preview lock (Rule 八 / A26): never send outbound HTTP in Demo mode.
	preview := s.demoMode || s.channelNotifier.PreviewOnly()
	if preview || (p.Message.ShadowMode && !s.channelNotifier.ShadowNotify()) {
		status := ports.DeliverySuppressed
		if preview {
			status = ports.DeliveryPreview
		}
		writeCtx, cancel := detached(ctx, writeBackTimeout)
		defer cancel()
		if err := s.store.CompleteWatchChannelDelivery(writeCtx, ports.WatchDeliverySuccess{
			OutboxEventID: m.ID,
			Skipped:       status,
			Attempts:      m.Attempts,
			Now:           s.clock(),
		}); err != nil {
			return ignoreConflict(err)
		}
		s.meter.Delivered(m.Kind, "dropped")
		return nil
	}

	if s.channelNotifier == nil {
		return s.retryOrFailWatchChannel(ctx, m, p, errNoReceiver)
	}

	// Second-stage re-authorization against live server configuration (Rule 五 / A23).
	pol, ok := s.channelNotifier.ChannelPolicy(p.ChannelID)
	if !ok {
		return s.failWatchChannel(ctx, m, p, "unknown_channel")
	}
	if !s.channelNotifier.AllowsTenant(p.ChannelID, m.TenantID, p.FromOnlineRelease) {
		return s.failWatchChannel(ctx, m, p, "channel_unauthorized")
	}
	if p.TargetFingerprint == "" || pol.TargetFingerprint != p.TargetFingerprint {
		return s.failWatchChannel(ctx, m, p, "channel_target_changed")
	}

	msg := p.Message
	actualSummary := p.IncludeSummary && msg.Summary != ""
	if !pol.AllowWatchSummary {
		// Server privacy ceiling tightened while queued: strip summary before egress!
		msg.Summary = ""
		actualSummary = false
	} else if !p.IncludeSummary {
		// Server privacy ceiling loosened later: never resurrect an unauthorized summary!
		msg.Summary = ""
		actualSummary = false
	}

	sendCtx, cancelSend := detached(ctx, deliveryTimeout)
	sendErr := s.channelNotifier.Send(sendCtx, m.ID, p.ChannelID, msg)
	cancelSend()

	if sendErr != nil {
		return s.retryOrFailWatchChannel(ctx, m, p, sendErr)
	}

	writeCtx, cancelWrite := detached(ctx, writeBackTimeout)
	defer cancelWrite()
	now := s.clock()
	if err := s.store.CompleteWatchChannelDelivery(writeCtx, ports.WatchDeliverySuccess{
		OutboxEventID:        m.ID,
		IncludeSummaryActual: &actualSummary,
		Attempts:             m.Attempts,
		Now:                  now,
	}); err != nil {
		return ignoreConflict(err)
	}
	s.meter.Delivered(m.Kind, "sent")
	report := audit.Event{
		OccurredAt: now,
		TenantID:   m.TenantID,
		ActionID:   m.ActionID,
		EventType:  "watch.notification_sent",
		ActorID:    msg.ActorID,
		Tool:       msg.Tool,
		Decision:   msg.Decision,
		Details: map[string]any{
			"kind":            m.Kind,
			"channel_id":      p.ChannelID,
			"attempts":        m.Attempts,
			"include_summary": actualSummary,
			"state_at_alert":  msg.State,
			"status":          "sent",
		},
	}
	s.note(writeCtx, report)
	return nil
}

func (s *Service) retryOrFailWatchChannel(ctx context.Context, m ports.OutboxEvent, p watchChannelPayload, failure error) error {
	var coded *webhook.Error
	reason := "delivery_failed"
	if errors.As(failure, &coded) && coded.Reason != "" {
		reason = coded.Reason
	}
	if !webhook.IsPermanent(failure) && m.Attempts < maxDeliveryAttempts {
		writeCtx, cancel := detached(ctx, writeBackTimeout)
		defer cancel()
		now := s.clock()
		f := ports.DeliveryFailure{EventID: m.ID, Attempts: m.Attempts, Error: reason}
		s.meter.Delivered(m.Kind, "retry")
		return ignoreConflict(s.store.RecordWatchChannelRetry(writeCtx, f, now.Add(deliveryDelay(m.Attempts)), now))
	}
	return s.failWatchChannel(ctx, m, p, reason)
}

func (s *Service) failWatchChannel(ctx context.Context, m ports.OutboxEvent, p watchChannelPayload, reason string) error {
	writeCtx, cancel := detached(ctx, writeBackTimeout)
	defer cancel()
	now := s.clock()
	f := ports.DeliveryFailure{EventID: m.ID, Attempts: m.Attempts, Error: reason}
	ev := audit.Event{
		EventID:    newEventID(),
		OccurredAt: now,
		TenantID:   m.TenantID,
		ActionID:   m.ActionID,
		EventType:  "watch.notification_failed",
		ActorID:    p.Message.ActorID,
		Tool:       p.Message.Tool,
		Decision:   p.Message.Decision,
		Reason:     reason,
		Details: map[string]any{
			"kind":           m.Kind,
			"channel_id":     p.ChannelID,
			"attempts":       m.Attempts,
			"state_at_alert": p.Message.State,
			"status":         reason,
		},
	}
	if err := s.store.FailWatchChannelDelivery(writeCtx, f, now, ev); err != nil {
		return ignoreConflict(err)
	}
	s.meter.Delivered(m.Kind, "dead")
	s.mirror(ev)
	return nil
}

// ReconcileWatchAlerts scans sealed action.evaluated audit records for tenantID and
// idempotently backfills any missing action_alerts / alert_deliveries / watch_channel
// rows (explicit disaster-recovery compensation complementing automatic retries).
func (s *Service) ReconcileWatchAlerts(ctx context.Context, tenantID string, limit int) (int, error) {
	if limit <= 0 {
		limit = 200
	}
	events, _, err := s.store.SearchAudit(ctx, audit.Query{
		TenantID:  tenantID,
		EventType: "action.evaluated",
		Limit:     min(limit, 1000),
	})
	if err != nil {
		return 0, err
	}
	later, _, err := s.store.SearchAudit(ctx, audit.Query{TenantID: tenantID, EventType: "watch.matched", Limit: min(limit, 1000)})
	if err != nil {
		return 0, err
	}
	events = append(events, later...)
	reconciled := 0
	for _, ev := range events {
		rawHits, ok := ev.Details["watch_hits"]
		if !ok || rawHits == nil {
			continue
		}
		hitsBytes, err := json.Marshal(rawHits)
		if err != nil {
			continue
		}
		var hits []watchpkg.Hit
		if err := json.Unmarshal(hitsBytes, &hits); err != nil || len(hits) == 0 {
			continue
		}
		it, err := s.store.GetIntent(ctx, tenantID, ev.ActionID)
		if errors.Is(err, ports.ErrNotFound) {
			continue
		}
		if err != nil {
			return reconciled, err
		}
		var env envelope.ActionEnvelope
		if json.Unmarshal(it.ActionPayload, &env) != nil {
			continue
		}
		online, _ := ev.Details["watch_source"].(string)
		watchVer, _ := ev.Details["watch_version"].(string)
		if watchVer == "" && len(hits) > 0 {
			watchVer = hits[0].WatchVersion
		}
		afterSnap := it
		afterSnap.State = staging.State(cmp.Or(ev.State, string(it.State)))
		evalSnap := policy.Result{
			Decision: policy.Decision(cmp.Or(ev.Decision, string(it.PolicyDecision()))),
			Reason:   ev.Reason,
		}
		seed := s.buildWatchMaterializeSeed(afterSnap, env, evalSnap, watchpkg.Result{
			WatchVersion: watchVer,
			Hits:         hits,
		}, online == "release", ev.OccurredAt)
		// The recovery process cannot grant new destinations or opt an old
		// request into summary export, even when its own config is broader.
		seed.ShadowMode, _ = ev.Details["shadow_mode"].(bool)
		if ev.EventType == "watch.matched" {
			seed.Stage = string(hits[0].Stage)
			seed.Occurrence, _ = ev.Details["watch_occurrence"].(string)
		}
		seed.Dispatch = watchDispatch{}
		if raw, ok := ev.Details["watch_dispatch"]; ok {
			b, err := json.Marshal(raw)
			if err != nil {
				return reconciled, err
			}
			if err := json.Unmarshal(b, &seed.Dispatch); err != nil {
				return reconciled, err
			}
		}
		if err := s.materializeWatchSeed(ctx, "", seed); err != nil {
			return reconciled, err
		}
		reconciled++
	}
	return reconciled, nil
}

// ---------------------------------------------------------------------------
// Tenant Watch Governance, Replay & Bound Publish

// TenantWatchView describes the active Watch configuration of one (tenant, tool)
// for authorized watch_admin callers.
type TenantWatchView struct {
	Scope              string                  `json:"scope"`
	TenantID           string                  `json:"tenant_id"`
	Tool               string                  `json:"tool"`
	ToolVersion        string                  `json:"tool_version"`
	TargetType         string                  `json:"target_type"`
	Source             string                  `json:"source"` // "file" | "release"
	Seq                uint64                  `json:"seq"`
	ReleaseID          string                  `json:"release_id,omitempty"`
	PolicyVersion      string                  `json:"policy_version"`
	WatchVersion       string                  `json:"watch_version"`
	FileWatchVersion   string                  `json:"file_watch_version"`
	WatchesYAML        string                  `json:"watches_yaml"`
	HasInspector       bool                    `json:"has_inspector"`
	RuleCount          int                     `json:"rule_count"`
	Rules              []watchpkg.RuleSummary  `json:"rules"`
	MandatoryRules     []watchpkg.RuleSummary  `json:"mandatory_rules"`
	AllowedFields      []watchpkg.FieldSpec    `json:"allowed_fields"`
	AuthorizedChannels []notify.ChannelPolicy  `json:"authorized_channels"`
	Releases           []ports.WatchRelease    `json:"releases,omitempty"`
	Activations        []ports.WatchActivation `json:"activations,omitempty"`
}

func defaultEmptyWatchYAML(def envelope.ActionDefinition) string {
	doc := watchpkg.Document{
		APIVersion: watchpkg.APIVersion,
		Kind:       watchpkg.Kind,
		Tool:       def.Tool,
		Watches:    []watchpkg.Rule{},
	}
	raw, err := yaml.Marshal(doc)
	if err != nil {
		return fmt.Sprintf("apiVersion: %s\nkind: %s\ntool:\n  name: %s\n  version: %q\nwatches: []\n",
			watchpkg.APIVersion, watchpkg.Kind, def.Tool.Name, def.Tool.Version)
	}
	return string(raw)
}

func (s *Service) visibleToolFiles(tenantID, toolName string) (files ActionRegistration, live ActionRegistration, ok bool) {
	tool, files, live, _ := s.tools.view(toolName)
	if tool == nil {
		return ActionRegistration{}, ActionRegistration{}, false
	}
	if files.bundle != nil && !files.bundle.Access.PermitsTenant(tenantID) {
		return ActionRegistration{}, ActionRegistration{}, false
	}
	return files, live, true
}

// PublicWatchSummaries returns non-sensitive Watch summaries for regular approvers.
func (s *Service) PublicWatchSummaries(tenantID, toolName string) (watchVersion string, summaries []watchpkg.PublicRuleSummary) {
	_, live, ok := s.visibleToolFiles(tenantID, toolName)
	if !ok {
		return "", []watchpkg.PublicRuleSummary{}
	}
	eng, _ := s.activeWatchFor(tenantID, live)
	if eng == nil {
		return "watch-empty", []watchpkg.PublicRuleSummary{}
	}
	return eng.Version(), eng.PublicSummaries()
}

// GetTenantWatch returns the full active Watch configuration and release history
// of one tool for an authorized watch_admin of tenantID.
func (s *Service) GetTenantWatch(ctx context.Context, tenantID, toolName string, includeHistory bool) (TenantWatchView, error) {
	files, live, ok := s.visibleToolFiles(tenantID, toolName)
	if !ok {
		return TenantWatchView{}, fmt.Errorf("%w: %q", ErrUnknownTool, toolName)
	}
	def := files.Engine.Definition()
	fileVersion := "watch-empty"
	var mandatorySummaries []watchpkg.RuleSummary
	if files.Watches != nil {
		fileVersion = files.Watches.Version()
		for _, r := range files.Watches.RuleSummaries() {
			if r.Mandatory {
				mandatorySummaries = append(mandatorySummaries, r)
			}
		}
	}
	if mandatorySummaries == nil {
		mandatorySummaries = []watchpkg.RuleSummary{}
	}

	head, found, err := s.store.WatchHead(ctx, tenantID, toolName)
	if err != nil {
		return TenantWatchView{}, err
	}
	source := "file"
	activeEng := files.Watches
	yamlText := string(files.WatchesYAML)
	if yamlText == "" {
		yamlText = defaultEmptyWatchYAML(def)
	}
	if found && head.ReleaseID != "" {
		rel, err := s.store.GetWatchRelease(ctx, tenantID, toolName, head.ReleaseID)
		if err != nil {
			return TenantWatchView{}, err
		}
		compiled, err := s.compileOnlineWatch(tenantID, files, []byte(rel.WatchesText), false)
		if err != nil {
			return TenantWatchView{}, err
		}
		activeEng = compiled
		s.cacheWatch(tenantToolKey{tenantID: tenantID, toolName: toolName}, cachedTenantWatch{
			seq:       head.Seq,
			releaseID: head.ReleaseID,
			engine:    compiled,
			yamlText:  rel.WatchesText,
		})
		source = "release"
		yamlText = rel.WatchesText
	} else if found {
		s.cacheWatch(tenantToolKey{tenantID: tenantID, toolName: toolName}, cachedTenantWatch{seq: head.Seq})
	}

	watchVer := fileVersion
	rules := []watchpkg.RuleSummary{}
	if activeEng != nil {
		watchVer = activeEng.Version()
		rules = activeEng.RuleSummaries()
	}

	var channels []notify.ChannelPolicy
	if s.channelNotifier != nil {
		channels = s.channelNotifier.ChannelPoliciesForTenant(tenantID, true)
	}
	if channels == nil {
		channels = []notify.ChannelPolicy{}
	}

	view := TenantWatchView{
		Scope:              "workspace",
		TenantID:           tenantID,
		Tool:               def.Tool.Name,
		ToolVersion:        def.Tool.Version,
		TargetType:         def.TargetType,
		Source:             source,
		Seq:                head.Seq,
		ReleaseID:          head.ReleaseID,
		PolicyVersion:      live.Engine.Version(),
		WatchVersion:       watchVer,
		FileWatchVersion:   fileVersion,
		WatchesYAML:        yamlText,
		HasInspector:       files.Engine.Inspector() != nil,
		RuleCount:          len(rules),
		Rules:              rules,
		MandatoryRules:     mandatorySummaries,
		AllowedFields:      watchpkg.AllowedFields(def),
		AuthorizedChannels: channels,
	}
	if includeHistory {
		releases, acts, err := s.store.ListWatchHistory(ctx, tenantID, toolName, 50)
		if err != nil {
			return TenantWatchView{}, err
		}
		view.Releases = releases
		view.Activations = acts
	}
	return view, nil
}

// ValidateTenantWatchDraft compiles and checks a candidate watches.yaml for (tenantID, toolName).
func (s *Service) ValidateTenantWatchDraft(tenantID, toolName, rawYAML string) (*watchpkg.Engine, error) {
	files, _, ok := s.visibleToolFiles(tenantID, toolName)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownTool, toolName)
	}
	eng, err := s.compileOnlineWatch(tenantID, files, []byte(rawYAML), true)
	if err != nil {
		return nil, &WatchTextError{Err: err}
	}
	return eng, nil
}

// WatchReplayRequest describes a dual-track Watch Replay Diff request.
type WatchReplayRequest struct {
	TenantID   string
	Tool       string
	DraftYAML  string
	Source     string // "history" (default) | "builtin" | "upload"
	CasesJSONL string
	Fixtures   func(string) ([]byte, error)
	Limit      int
}

type SignedWatchReplay struct {
	watchpkg.ReplayReport
	ReportSignature string `json:"report_signature"`
}

func (s *Service) signWatchReport(rep watchpkg.ReplayReport) string {
	raw, _ := envelope.CanonicalJSON(rep)
	data := append([]byte("action-firewall/watch-replay/v1\x00"), raw...)
	return hex.EncodeToString(s.idempotency.Current().MAC(data))
}

func (s *Service) verifyWatchReportSig(rep watchpkg.ReplayReport, sig string) bool {
	if sig == "" {
		return false
	}
	raw, _ := envelope.CanonicalJSON(rep)
	data := append([]byte("action-firewall/watch-replay/v1\x00"), raw...)
	for _, k := range s.idempotency.Keys() {
		want := hex.EncodeToString(k.MAC(data))
		if subtle.ConstantTimeCompare([]byte(want), []byte(sig)) == 1 {
			return true
		}
	}
	return false
}

// ReplayTenantWatch runs real dual-track policy + watch replay on tenant-isolated samples
// and caches/signs the resulting report for bound publish verification.
func (s *Service) ReplayTenantWatch(ctx context.Context, req WatchReplayRequest) (SignedWatchReplay, error) {
	files, live, ok := s.visibleToolFiles(req.TenantID, req.Tool)
	if !ok {
		return SignedWatchReplay{}, fmt.Errorf("%w: %q", ErrUnknownTool, req.Tool)
	}
	candWatch, err := s.compileOnlineWatch(req.TenantID, files, []byte(req.DraftYAML), true)
	if err != nil {
		return SignedWatchReplay{}, &WatchTextError{Err: err}
	}

	view, err := s.GetTenantWatch(ctx, req.TenantID, req.Tool, false)
	if err != nil {
		return SignedWatchReplay{}, err
	}
	var baseWatch *watchpkg.Engine
	if view.Source == "release" && view.ReleaseID != "" {
		baseWatch, _ = s.compileOnlineWatch(req.TenantID, files, []byte(view.WatchesYAML), false)
	} else {
		baseWatch = files.Watches
	}
	if baseWatch == nil {
		baseWatch, err = watchpkg.EmptyEngine(files.Engine.Definition(), watchpkg.Options{
			Limits:    files.Engine.Limits(),
			Inspector: files.Engine.Inspector(),
		})
		if err != nil {
			return SignedWatchReplay{}, err
		}
	}

	samples, sampleMeta, err := s.loadWatchReplaySamples(ctx, live, req)
	if err != nil {
		return SignedWatchReplay{}, err
	}

	if sampleMeta.source == "history" && (baseWatch.UsesEvents() || candWatch.UsesEvents()) {
		for i := range samples {
			sample := &samples[i]
			if sample.SkipReason != "" {
				continue
			}
			rows, err := s.store.AuditChain(ctx, req.TenantID, sample.Name, 0, 100)
			if err != nil {
				return SignedWatchReplay{}, err
			}
			if len(rows) == 100 {
				sample.SkipReason = release.SkipTruncated
				continue
			}
			for _, row := range rows {
				stage := watchStage(row.EventType)
				if row.EventType == "action.evaluated" {
					stage = watchpkg.StageSubmitted
				}
				if stage == "" {
					continue
				}
				ev, err := row.Event()
				if err != nil {
					sample.SkipReason = release.SkipUnreadable
					break
				}
				point := watchpkg.ReplayEvent{Stage: stage, State: ev.State}
				if !slices.Contains(sample.Events, point) {
					sample.Events = append(sample.Events, point)
				}
			}
			if len(sample.Events) == 0 {
				sample.SkipReason = release.SkipUnreadable
			}
		}
	}
	rep, err := watchpkg.Replay(ctx, watchpkg.ReplayInput{
		TenantID:      req.TenantID,
		BaseSeq:       view.Seq,
		ExpiresAt:     s.clock().Add(replayCacheTTL).Unix(),
		SampleSource:  sampleMeta.source,
		WindowDays:    sampleMeta.windowDays,
		WindowFrom:    sampleMeta.windowFrom,
		WindowTo:      sampleMeta.windowTo,
		PolicyEngine:  live.Engine,
		BaseWatch:     baseWatch,
		CandWatch:     candWatch,
		CandidateYAML: []byte(req.DraftYAML),
		Samples:       samples,
	})
	if err != nil {
		return SignedWatchReplay{}, err
	}

	now := s.clock()
	s.replayMu.Lock()
	for h, entry := range s.watchReplays {
		if !now.Before(entry.expiresAt) {
			delete(s.watchReplays, h)
		}
	}
	if len(s.watchReplays) >= maxCachedReplays {
		for h := range s.watchReplays {
			delete(s.watchReplays, h)
			break
		}
	}
	s.watchReplays[rep.ReportHash] = cachedWatchReplay{report: rep, expiresAt: time.Unix(rep.ExpiresAt, 0)}
	s.replayMu.Unlock()

	return SignedWatchReplay{
		ReplayReport:    rep,
		ReportSignature: s.signWatchReport(rep),
	}, nil
}

const (
	watchReplayWindowDays = 7
	watchReplayWindow     = watchReplayWindowDays * 24 * time.Hour
)

type watchReplaySampleMeta struct {
	source     string
	windowDays int
	windowFrom string
	windowTo   string
}

func (s *Service) loadWatchReplaySamples(ctx context.Context, live ActionRegistration, req WatchReplayRequest) ([]watchpkg.ReplaySample, watchReplaySampleMeta, error) {
	source := strings.ToLower(strings.TrimSpace(req.Source))
	if source == "" {
		if strings.TrimSpace(req.CasesJSONL) != "" {
			source = "upload"
		} else {
			source = "history"
		}
	}

	switch source {
	case "upload":
		if strings.TrimSpace(req.CasesJSONL) == "" {
			return nil, watchReplaySampleMeta{}, fmt.Errorf("%w: cases_jsonl is required for upload replay", ports.ErrInvalidInput)
		}
		fixtures, err := policy.LoadReplayFixtures(strings.NewReader(req.CasesJSONL), "")
		if err != nil {
			return nil, watchReplaySampleMeta{}, fmt.Errorf("%w: %v", ports.ErrInvalidInput, err)
		}
		out := make([]watchpkg.ReplaySample, len(fixtures))
		for i, f := range fixtures {
			out[i] = watchpkg.ReplaySample{Name: f.Name, Policy: f.EvaluationInput}
		}
		return out, watchReplaySampleMeta{source: "upload"}, nil

	case "builtin":
		if req.Fixtures == nil {
			return nil, watchReplaySampleMeta{}, fmt.Errorf("%w: built-in fixtures are not available", ports.ErrNotFound)
		}
		raw, err := req.Fixtures(req.Tool)
		if err != nil {
			return nil, watchReplaySampleMeta{}, fmt.Errorf("%w: %v", ports.ErrNotFound, err)
		}
		fixtures, err := policy.LoadReplayFixtures(bytes.NewReader(raw), "")
		if err != nil {
			return nil, watchReplaySampleMeta{}, fmt.Errorf("%w: %v", ports.ErrInvalidInput, err)
		}
		out := make([]watchpkg.ReplaySample, len(fixtures))
		for i, f := range fixtures {
			out[i] = watchpkg.ReplaySample{Name: f.Name, Policy: f.EvaluationInput}
		}
		return out, watchReplaySampleMeta{source: "builtin"}, nil

	case "history":
		limit := req.Limit
		if limit <= 0 || limit > 200 {
			limit = 100
		}
		now := s.clock().UTC()
		since := now.Add(-watchReplayWindow)
		intents, _, err := s.store.ListIntents(ctx, ports.ListIntentsFilter{
			TenantID: req.TenantID,
			ToolName: req.Tool,
			Since:    &since,
			Limit:    limit,
		})
		if err != nil {
			return nil, watchReplaySampleMeta{}, err
		}
		out := make([]watchpkg.ReplaySample, 0, len(intents))
		for _, it := range intents {
			out = append(out, reconstructWatchSample(live.Engine, it))
		}
		return out, watchReplaySampleMeta{
			source:     "history",
			windowDays: watchReplayWindowDays,
			windowFrom: since.Format(time.RFC3339),
			windowTo:   now.Format(time.RFC3339),
		}, nil

	default:
		return nil, watchReplaySampleMeta{}, fmt.Errorf("%w: unknown replay source %q", ports.ErrInvalidInput, source)
	}
}

func reconstructWatchSample(eng *policy.Engine, it staging.Intent) watchpkg.ReplaySample {
	def := eng.Definition()
	var env envelope.ActionEnvelope
	if json.Unmarshal(it.ActionPayload, &env) != nil {
		return watchpkg.ReplaySample{Name: it.ActionID, SkipReason: release.SkipUnreadable}
	}
	if hash, err := env.ActionHash(); err != nil || hash != it.ActionHash {
		return watchpkg.ReplaySample{Name: it.ActionID, SkipReason: release.SkipUnreadable}
	}

	refusedByInspector := eng.RefusesArguments(env.Action.Arguments)
	var factsMap map[string]any
	if len(def.Facts.Requested) == 0 {
		factsMap = map[string]any{}
	} else if len(it.FactSnapshot) == 0 {
		if !refusedByInspector {
			return watchpkg.ReplaySample{Name: it.ActionID, SkipReason: release.SkipFacts}
		}
		// Inspector-refused actions never fetched facts; policy refuses before facts and
		// keyword/SQL-inspector Watch rules can still replay faithfully with nil facts.
		factsMap = nil
	} else {
		val, err := envelope.NormalizeJSON(it.FactSnapshot)
		obj, isObj := val.(map[string]any)
		if err != nil || !isObj {
			return watchpkg.ReplaySample{Name: it.ActionID, SkipReason: release.SkipUnreadable}
		}
		if _, cut := obj["_truncated"]; cut {
			return watchpkg.ReplaySample{Name: it.ActionID, SkipReason: release.SkipTruncated}
		}
		if bytes.Contains(it.FactSnapshot, []byte(redact.Marker)) {
			return watchpkg.ReplaySample{Name: it.ActionID, SkipReason: release.SkipRedacted}
		}
		factsMap = make(map[string]any, len(def.Facts.Requested))
		for _, name := range def.Facts.Requested {
			v, exists := obj[name]
			if !exists {
				return watchpkg.ReplaySample{Name: it.ActionID, SkipReason: release.SkipFacts}
			}
			factsMap[name] = v
		}
	}

	specs := make([]staging.CounterSpec, 0, len(def.Counters))
	for _, name := range def.Counters {
		spec, _ := staging.LookupCounter(name)
		specs = append(specs, spec)
	}
	counters, ok := it.SeenCounters(specs)
	if !ok {
		return watchpkg.ReplaySample{Name: it.ActionID, SkipReason: release.SkipCounters}
	}
	usage, ok := it.SeenUsage(eng.Limits())
	if !ok {
		return watchpkg.ReplaySample{Name: it.ActionID, SkipReason: release.SkipUsage}
	}
	seen := it.State == staging.Rejected && it.FailureReason == "DUPLICATE_ACTION"
	return watchpkg.ReplaySample{
		Name: it.ActionID,
		Policy: policy.EvaluationInput{
			Envelope:           env,
			Facts:              factsMap,
			Counters:           counters,
			IdempotencyKeySeen: &seen,
			Usage:              usage,
		},
	}
}

// PublishTenantWatchInput carries the bound inputs required to publish a Watch release.
type PublishTenantWatchInput struct {
	TenantID               string
	Tool                   string
	Author                 string
	WatchesYAML            string
	ExpectedSeq            uint64
	AcknowledgedReportHash string
	AcknowledgedFindings   []string
	Reason                 string
	// Optional multi-replica fallback when /replay ran on another API instance.
	Report          *watchpkg.ReplayReport
	ReportSignature string
}

// PublishTenantWatch verifies that the candidate watches.yaml matches a server-verified
// Replay Diff report with 0 business decision changes, checks finding acknowledgements
// and expected_seq, persists the release, and updates the live tenant Watch snapshot.
func (s *Service) PublishTenantWatch(ctx context.Context, in PublishTenantWatchInput) (ports.WatchRelease, ports.WatchHead, error) {
	reason := strings.TrimSpace(redact.Text(in.Reason))
	if reason == "" {
		return ports.WatchRelease{}, ports.WatchHead{}, ErrWatchReasonRequired
	}
	files, live, ok := s.visibleToolFiles(in.TenantID, in.Tool)
	if !ok {
		return ports.WatchRelease{}, ports.WatchHead{}, fmt.Errorf("%w: %q", ErrUnknownTool, in.Tool)
	}
	candWatch, err := s.compileOnlineWatch(in.TenantID, files, []byte(in.WatchesYAML), true)
	if err != nil {
		return ports.WatchRelease{}, ports.WatchHead{}, &WatchTextError{Err: err}
	}

	view, err := s.GetTenantWatch(ctx, in.TenantID, in.Tool, false)
	if err != nil {
		return ports.WatchRelease{}, ports.WatchHead{}, err
	}
	if view.Seq != in.ExpectedSeq {
		return ports.WatchRelease{}, ports.WatchHead{}, &ports.WatchHeadMovedError{CurrentSeq: view.Seq}
	}
	baseVer := view.WatchVersion
	if view.Source == "file" && files.Watches == nil {
		emptyBase, err := watchpkg.EmptyEngine(files.Engine.Definition(), watchpkg.Options{
			Limits:    files.Engine.Limits(),
			Inspector: files.Engine.Inspector(),
		})
		if err != nil {
			return ports.WatchRelease{}, ports.WatchHead{}, err
		}
		baseVer = emptyBase.Version()
	}

	rep, found := s.lookupVerifiedWatchReplay(in.AcknowledgedReportHash, in.Report, in.ReportSignature)
	if !found {
		return ports.WatchRelease{}, ports.WatchHead{}, ErrWatchReportMismatch
	}
	yamlSum := sha256.Sum256([]byte(in.WatchesYAML))
	yamlHash := hex.EncodeToString(yamlSum[:])

	if rep.BusinessDecisionsChanged > 0 || slices.Contains(rep.Findings, watchpkg.FindingInterference) {
		return ports.WatchRelease{}, ports.WatchHead{}, ErrWatchInterference
	}
	if rep.TenantID != in.TenantID ||
		rep.Tool != in.Tool ||
		rep.PolicyVersion != live.Engine.Version() ||
		rep.BaseSeq != in.ExpectedSeq ||
		rep.BaseWatchVersion != baseVer ||
		rep.CandidateWatchVersion != candWatch.Version() ||
		rep.CandidateYAMLHash != yamlHash {
		return ports.WatchRelease{}, ports.WatchHead{}, ErrWatchReportMismatch
	}
	for _, f := range rep.Findings {
		if !slices.Contains(in.AcknowledgedFindings, f) {
			return ports.WatchRelease{}, ports.WatchHead{}, fmt.Errorf("%w: %s", ErrWatchFindingsNotAcknowledged, f)
		}
	}

	relID, err := identity.RandomID("wrel_")
	if err != nil {
		return ports.WatchRelease{}, ports.WatchHead{}, err
	}
	reportJSON, err := json.Marshal(rep)
	if err != nil {
		return ports.WatchRelease{}, ports.WatchHead{}, err
	}
	now := s.clock()
	ev := audit.Event{
		EventID:    newEventID(),
		OccurredAt: now,
		EventType:  "watch.published",
		TenantID:   in.TenantID,
		ActionID:   "watch:" + in.Tool,
		ActorID:    in.Author,
		Tool:       in.Tool,
		State:      "ACTIVE",
		Reason:     reason,
		Details: map[string]any{
			"release_id":       relID,
			"expected_seq":     in.ExpectedSeq,
			"seq":              in.ExpectedSeq + 1,
			"watch_version":    candWatch.Version(),
			"base_version":     baseVer,
			"report_hash":      rep.ReportHash,
			"rule_count":       candWatch.Count(),
			"replayed_samples": rep.ReplayedSamples,
			"findings":         rep.Findings,
		},
	}

	rel, head, err := s.store.PublishWatchRelease(ctx, ports.PublishWatchInput{
		TenantID:     in.TenantID,
		ToolName:     in.Tool,
		ReleaseID:    relID,
		ExpectedSeq:  in.ExpectedSeq,
		WatchesText:  in.WatchesYAML,
		WatchVersion: candWatch.Version(),
		BaseVersion:  baseVer,
		Report:       string(reportJSON),
		ReportHash:   rep.ReportHash,
		Author:       in.Author,
		Reason:       reason,
		AuditEvent:   ev,
		Now:          now,
	})
	if err != nil {
		return ports.WatchRelease{}, ports.WatchHead{}, err
	}

	s.cacheWatch(tenantToolKey{tenantID: in.TenantID, toolName: in.Tool}, cachedTenantWatch{
		seq:       head.Seq,
		releaseID: rel.ReleaseID,
		engine:    candWatch,
		yamlText:  in.WatchesYAML,
	})
	s.mirror(ev)
	return rel, head, nil
}

func (s *Service) lookupVerifiedWatchReplay(hash string, provided *watchpkg.ReplayReport, sig string) (watchpkg.ReplayReport, bool) {
	if hash == "" {
		return watchpkg.ReplayReport{}, false
	}
	now := s.clock()
	// A supplied report must pass the same checks on the replica that ran
	// replay as on any other replica. Only hash-only requests use the cache.
	if provided != nil || sig != "" {
		if provided != nil && provided.ReportHash == hash && now.Unix() < provided.ExpiresAt && s.verifyWatchReportSig(*provided, sig) {
			return *provided, true
		}
		return watchpkg.ReplayReport{}, false
	}
	s.replayMu.Lock()
	entry, ok := s.watchReplays[hash]
	if ok && !now.Before(entry.expiresAt) {
		delete(s.watchReplays, hash)
		ok = false
	}
	s.replayMu.Unlock()
	return entry.report, ok
}

// RevertTenantWatchToFile switches a tenant tool's active Watch head back to the
// deployed disk watches.yaml file (plus mandatory rules).
func (s *Service) RevertTenantWatchToFile(ctx context.Context, tenantID, toolName, by, rawReason string, expectedSeq uint64) (ports.WatchHead, error) {
	files, _, ok := s.visibleToolFiles(tenantID, toolName)
	if !ok {
		return ports.WatchHead{}, fmt.Errorf("%w: %q", ErrUnknownTool, toolName)
	}
	fileVer := "watch-empty"
	if files.Watches != nil {
		fileVer = files.Watches.Version()
	}
	head, ev, err := UseWatchFile(ctx, s.store, ports.UseWatchFileInput{
		TenantID:         tenantID,
		ToolName:         toolName,
		ExpectedSeq:      expectedSeq,
		FileWatchVersion: fileVer,
		ActivatedBy:      by,
		Reason:           rawReason,
		Now:              s.clock(),
	})
	if err != nil {
		return ports.WatchHead{}, err
	}
	s.cacheWatch(tenantToolKey{tenantID: tenantID, toolName: toolName}, cachedTenantWatch{seq: head.Seq})
	s.mirror(ev)
	return head, nil
}

// UseWatchFile records the same audit event for CLI and console reverts, in
// the transaction that retires the release and advances the tenant's head.
func UseWatchFile(ctx context.Context, store ports.WatchStore, in ports.UseWatchFileInput) (ports.WatchHead, audit.Event, error) {
	in.Reason = strings.TrimSpace(redact.Text(in.Reason))
	if in.Reason == "" {
		return ports.WatchHead{}, audit.Event{}, ErrWatchReasonRequired
	}
	if in.FileWatchVersion == "" {
		in.FileWatchVersion = "watch-empty"
	}
	in.AuditEvent = audit.Event{
		EventID:    newEventID(),
		OccurredAt: in.Now,
		EventType:  "watch.reverted_to_file",
		TenantID:   in.TenantID,
		ActionID:   "watch:" + in.ToolName,
		ActorID:    in.ActivatedBy,
		Tool:       in.ToolName,
		State:      "FILE",
		Reason:     in.Reason,
		Details: map[string]any{
			"expected_seq":  in.ExpectedSeq,
			"seq":           in.ExpectedSeq + 1,
			"watch_version": in.FileWatchVersion,
		},
	}
	head, err := store.UseWatchFile(ctx, in)
	return head, in.AuditEvent, err
}
