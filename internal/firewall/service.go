// Package firewall coordinates L1 validation, L2 fact fetching, CEL policy
// evaluation, durable Action Intent transitions, single-use approvals,
// execution and audit. It is completely business-agnostic.
//
// ADR 0001 sections 3 to 8 are its contract. Every change of an action is one
// store call that carries its audit events and messages:
//
//	submit.go     validate, evaluate, commit
//	bundle.go     what a bundle adds: access, limits, settings per tool
//	live.go       which policy a tool uses, and how activations reach a process
//	operations.go escalation, reassignment and delegation of approvals
//	meter.go      what is counted
//	releases.go   what people do with policy releases
//	shadow.go     evaluations of a release that decides nothing yet
//	slots.go      idempotency slots and the rotation of their secret
//	engine.go     claim, recheck, begin, send, settle
//	review.go     approvals, quarantine, cancellation, manual resolution
//	reconcile.go  ask the downstream about unknown results
//	recovery.go   act on passed deadlines
//	reevaluate.go evaluate actions again that wait for approval under an old policy
//	outbox.go     messages to people and other systems
//	journal.go    audit events and what follows a commit
//	wait.go       callers that wait for a worker
//	status.go     what callers and reviewers are told about an action
//
// In inline mode a call processes the action it permitted before it returns. In
// queued mode package worker drives the same functions.
package firewall

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	watchpkg "github.com/ZhangX-Byte/action-firewall/internal/watch"
)

// Store is the persistence contract required by the orchestrator.
type Store = ports.Store

// ActionRegistration binds one business tool's definition and compiled policy
// to its L2 Fact Provider and downstream Executor.
type ActionRegistration struct {
	Engine      *policy.Engine
	Watches     *watchpkg.Engine
	Facts       facts.Provider
	Executor    executor.Executor
	PolicyPath  string
	PolicyYAML  []byte
	WatchesPath string
	WatchesYAML []byte
	// DistinctApprovers demands a different person for each route of a round.
	DistinctApprovers bool
	// bundle has everything that only bundles can say: access, timeout, maximum age of
	// facts, approval settings. nil means as in v0.4, which includes that everybody has
	// access. Only RegisterBundle sets it.
	bundle *bundle.Bundle
	// credentials are the keys of this tool. nil means those of the service.
	credentials *keys.Ring

	// The rest is set by load, see Policy.
	seq         uint64
	releaseID   string
	fileIgnored bool
	broken      error
	shadow      *shadowRelease
}

type AuditErrorHandler func(audit.Event, error)

type Config struct {
	Store Store
	// Audit is an optional copy of the audit log, for example a JSONL file. The
	// store keeps the real one: a failing copy is reported and blocks nothing.
	Audit             audit.Sink
	IdempotencySecret []byte
	ApprovalSecret    []byte
	CredentialSecret  []byte
	// The secrets that are being replaced (ADR 0001 section 11). Usually empty.
	PreviousIdempotencySecret []byte
	PreviousApprovalSecret    []byte
	PreviousCredentialSecret  []byte
	// WebhookKeys sign the messages of ApprovalWebhook and ResultWebhook. The service
	// does not use them: it makes sure that no bundle gets one of them.
	WebhookKeys *keys.Ring
	// ExecutorID names this deployment in audit events and stored rows. It must be
	// ASCII and at most 100 characters long.
	ExecutorID         string
	RequestTTL         time.Duration
	DefaultApprovalTTL time.Duration
	CredentialTTL      time.Duration
	// ExecutionWindow is how long a permitted action may wait for a worker.
	// Default ports.DefaultExecutionWindow.
	ExecutionWindow time.Duration
	// ExecutionTimeout bounds one downstream call. It does not depend on the
	// request that triggered it. Default 30s.
	ExecutionTimeout time.Duration
	FactMaxAge       time.Duration
	DemoMode         bool
	ShadowMode       bool
	// AskFirst asks the downstream about the idempotency key of every action before it is
	// sent, and sends it only after the answer NOT_APPLIED. It is meant for the time after a
	// restore, when the database may not know what was executed. Every tool needs an
	// executor that is an executor.Querier.
	AskFirst bool

	// Queued leaves execution, reconciliation and messages to a worker, see
	// package worker. Otherwise calls process the action they permitted themselves.
	Queued bool
	// WithoutWorker says that no worker runs in this process. Its policy versions never
	// become the current ones then (ADR 0001 section 11): the process could not evaluate
	// waiting actions again, and would keep the workers of other versions from it.
	WithoutWorker bool
	// SyncWait is how long a call waits in queued mode for a worker to finish the
	// action. Default 30s; negative means not at all.
	SyncWait time.Duration

	// ApprovalHook and Notifier are called in inline mode right after a commit.
	// Their errors are only logged.
	ApprovalHook ApprovalHook
	Notifier     Notifier
	// ApprovalWebhook and ResultWebhook receive the messages of the outbox in
	// queued mode, usually a *webhook.Sender each.
	ApprovalWebhook Sender
	ResultWebhook   Sender
	ChannelNotifier *notify.Dispatcher

	// Meter counts for a monitoring system. nil counts nothing.
	Meter        Meter
	OnAuditError AuditErrorHandler
	Now          func() time.Time
}

type Service struct {
	catalogMu          sync.Mutex
	store              Store
	audit              audit.Sink
	idempotency        *keys.Ring
	approvals          *keys.Ring
	credentials        *keys.Ring
	webhooks           *keys.Ring // nil without a webhook secret
	executorID         string
	workerID           string // owner of the leases of this process
	requestTTL         time.Duration
	defaultApprovalTTL time.Duration
	credentialTTL      time.Duration
	executionTimeout   time.Duration
	executionWindow    time.Duration
	factMaxAge         time.Duration
	demoMode           bool
	shadowMode         bool
	askFirst           bool
	queued             bool
	withoutWorker      bool
	syncWait           time.Duration
	approvalHook       ApprovalHook
	notifier           Notifier
	approvalWebhook    Sender
	resultWebhook      Sender
	channelNotifier    *notify.Dispatcher
	meter              Meter
	onAuditError       AuditErrorHandler
	now                func() time.Time
	running            inflight
	waiters            waiters
	actionsDue         chan struct{}
	messagesDue        chan struct{}

	tools   registry
	shadows shadows

	reevaluators int           // reevaluateWorkers; the random walk needs one
	turn         atomic.Int64  // see Reevaluate
	validating   chan struct{} // one validation at a time
	replayBudget time.Duration // release.ReplayBudget

	statsMu      sync.Mutex
	evalByTenant map[string]*tenantEvalStats

	watchMu       sync.RWMutex
	tenantWatches map[tenantToolKey]cachedTenantWatch
	replayMu      sync.Mutex
	watchReplays  map[string]cachedWatchReplay
}

type tenantEvalStats struct {
	counts map[policy.Decision]int64
	durUS  []int64
}

func New(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, errors.New("intent store is required")
	}
	// A hook that is never called would be a silent loss of approval requests.
	if cfg.Queued && (cfg.ApprovalHook != nil || cfg.Notifier != nil) {
		return nil, errors.New("ApprovalHook and Notifier work in inline mode only; queued mode needs webhooks")
	}
	if !cfg.Queued && (cfg.ApprovalWebhook != nil || cfg.ResultWebhook != nil) {
		return nil, errors.New("webhooks need queued mode")
	}
	executorID := nonEmpty(cfg.ExecutorID, "firewall-executor")
	if len(executorID) > 100 || strings.ContainsFunc(executorID, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
		return nil, errors.New("executor id must be ASCII and at most 100 characters long")
	}
	workerID, err := identity.RandomID(executorID + ":")
	if err != nil {
		return nil, err
	}
	idempotency, err := keys.NewRing(cfg.IdempotencySecret, cfg.PreviousIdempotencySecret)
	if err != nil {
		return nil, fmt.Errorf("idempotency secret: %w", err)
	}
	approvals, err := keys.Resolve(cfg.ApprovalSecret, cfg.PreviousApprovalSecret, idempotency, "action-firewall/approval-v1")
	if err != nil {
		return nil, fmt.Errorf("approval secret: %w", err)
	}
	credentials, err := keys.Resolve(cfg.CredentialSecret, cfg.PreviousCredentialSecret, idempotency, "action-firewall/credential-v1")
	if err != nil {
		return nil, fmt.Errorf("credential secret: %w", err)
	}
	s := &Service{
		store:              cfg.Store,
		audit:              cfg.Audit,
		idempotency:        idempotency,
		approvals:          approvals,
		credentials:        credentials,
		webhooks:           cfg.WebhookKeys,
		executorID:         executorID,
		workerID:           workerID[:len(workerID)-16],
		requestTTL:         positiveOr(cfg.RequestTTL, 30*time.Second),
		defaultApprovalTTL: positiveOr(cfg.DefaultApprovalTTL, 30*time.Minute),
		credentialTTL:      positiveOr(cfg.CredentialTTL, time.Minute),
		executionTimeout:   positiveOr(cfg.ExecutionTimeout, defaultExecutionTimeout),
		executionWindow:    positiveOr(cfg.ExecutionWindow, ports.DefaultExecutionWindow),
		factMaxAge:         cfg.FactMaxAge,
		demoMode:           cfg.DemoMode,
		shadowMode:         cfg.ShadowMode,
		askFirst:           cfg.AskFirst,
		queued:             cfg.Queued,
		withoutWorker:      cfg.WithoutWorker,
		syncWait:           cfg.SyncWait,
		approvalHook:       cfg.ApprovalHook,
		notifier:           cfg.Notifier,
		approvalWebhook:    cfg.ApprovalWebhook,
		resultWebhook:      cfg.ResultWebhook,
		channelNotifier:    cfg.ChannelNotifier,
		meter:              cfg.Meter,
		onAuditError:       cfg.OnAuditError,
		now:                cfg.Now,
		actionsDue:         make(chan struct{}, 1),
		messagesDue:        make(chan struct{}, 1),
		tools:              registry{tools: map[string]*tool{}},
		shadows:            shadows{jobs: make(chan shadowJob, shadowQueue), counts: map[ports.ShadowCount]uint64{}},
		reevaluators:       reevaluateWorkers,
		validating:         make(chan struct{}, 1),
		replayBudget:       release.ReplayBudget,
		evalByTenant:       make(map[string]*tenantEvalStats),
		tenantWatches:      make(map[tenantToolKey]cachedTenantWatch),
		watchReplays:       make(map[string]cachedWatchReplay),
	}
	if s.syncWait == 0 {
		s.syncWait = defaultSyncWait
	}
	if s.meter == nil {
		s.meter = NopMeter{}
	}
	if s.onAuditError == nil {
		s.onAuditError = func(ev audit.Event, err error) {
			slog.Default().Warn("action-firewall audit event or its copy was lost",
				"event_type", ev.EventType, "tenant_id", ev.TenantID, "action_id", ev.ActionID, "error", err)
		}
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s, nil
}

func (s *Service) RegisterAction(reg ActionRegistration) error {
	if reg.Engine == nil {
		return errors.New("action registration requires a compiled policy engine")
	}
	if reg.Engine.HasMemberSteps() && !reg.WorkspaceScoped() {
		return errors.New("member approvals require a single workspace")
	}
	def := reg.Engine.Definition()
	if err := def.Check(staging.IsKnownCounter); err != nil {
		return err
	}
	if len(def.Facts.Requested) > 0 && reg.Facts == nil {
		return fmt.Errorf("tool %q declares requested facts but no Fact Provider was supplied", def.Tool.Name)
	}
	if err := s.ValidateNotifyChannels(reg.Engine.NotifyChannels()); err != nil {
		return fmt.Errorf("tool %q: %w", def.Tool.Name, err)
	}
	if reg.Watches != nil {
		if reg.Watches.Definition().Tool != def.Tool {
			return fmt.Errorf("tool %q: watches definition %v does not match %v", def.Tool.Name, reg.Watches.Definition().Tool, def.Tool)
		}
		if err := s.validateFileWatchChannels(reg.Watches); err != nil {
			return fmt.Errorf("tool %q watches: %w", def.Tool.Name, err)
		}
	}
	name := def.Tool.Name
	if _, asks := reg.Executor.(executor.Querier); s.askFirst && reg.Executor != nil && !asks {
		return fmt.Errorf("tool %q has no query endpoint, so nobody can be asked before an execution", name)
	}
	if name == StatusToolName {
		return fmt.Errorf("tool name %q is reserved", name)
	}
	if old, exists := s.tools.get(name); exists && old.bundle != nil && reg.bundle == nil {
		return fmt.Errorf("tool %q belongs to a bundle", name) // it would lose its access list
	}
	// It may be a copy of a registration in use.
	reg.seq, reg.releaseID, reg.fileIgnored, reg.broken, reg.shadow = 0, "", false, nil, nil
	s.tools.put(name, reg)
	return nil
}

func (s *Service) Definitions() []envelope.ActionDefinition {
	all := s.tools.all()
	out := make([]envelope.ActionDefinition, 0, len(all))
	for _, reg := range all {
		out = append(out, reg.Engine.Definition())
	}
	return out
}

// Registration returns what a tool works with now.
func (s *Service) Registration(toolName string) (ActionRegistration, bool) {
	return s.tools.get(toolName)
}

// KeyIDs names the secrets in use, the current one of each kind first.
func (s *Service) KeyIDs() map[string][]string {
	out := map[string][]string{}
	add := func(kind string, ring *keys.Ring) {
		for _, k := range ring.Keys() {
			out[kind] = append(out[kind], k.ID())
		}
	}
	add("idempotency", s.idempotency)
	add("approval", s.approvals)
	add("credential", s.credentials)
	if s.webhooks != nil {
		add("webhook", s.webhooks)
	}
	for _, reg := range s.tools.all() {
		if reg.credentials != nil {
			add("credential of "+reg.Engine.Definition().Tool.Name, reg.credentials)
		}
	}
	return out
}

// EvalStats summarizes recent in-process policy evaluation metrics.
type EvalStats struct {
	TotalEvaluations int64            `json:"total_evaluations"`
	ByDecision       map[string]int64 `json:"by_decision"`
	P50US            float64          `json:"p50_us"`
	P95US            float64          `json:"p95_us"`
	P99US            float64          `json:"p99_us"`
}

func (s *Service) recordEval(tenantID string, decision policy.Decision, dur time.Duration) {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	bucket, ok := s.evalByTenant[tenantID]
	if !ok {
		bucket = &tenantEvalStats{counts: make(map[policy.Decision]int64)}
		s.evalByTenant[tenantID] = bucket
	}
	bucket.counts[decision]++
	if len(bucket.durUS) >= 4096 {
		copy(bucket.durUS, bucket.durUS[1:])
		bucket.durUS[len(bucket.durUS)-1] = dur.Microseconds()
	} else {
		bucket.durUS = append(bucket.durUS, dur.Microseconds())
	}
}

// ResetEvalStats clears in-memory policy evaluation counts and latency samples
// for a single tenant (or all tenants when tenantID is empty). Used by demo
// mode reset so stats stay synchronized with cleared intent state.
func (s *Service) ResetEvalStats(tenantID string) {
	s.statsMu.Lock()
	if tenantID == "" {
		s.evalByTenant = make(map[string]*tenantEvalStats)
	} else {
		delete(s.evalByTenant, tenantID)
	}
	s.statsMu.Unlock()
	s.resetWatchCache(tenantID)
}

// EvalStats returns tenant-isolated evaluation metrics so tenant A can never
// observe tenant B's activity.
func (s *Service) EvalStats(tenantID string) EvalStats {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	bucket, ok := s.evalByTenant[tenantID]
	if !ok {
		return EvalStats{ByDecision: map[string]int64{}}
	}
	byDec := make(map[string]int64, len(bucket.counts))
	var total int64
	for d, c := range bucket.counts {
		byDec[string(d)] = c
		total += c
	}
	out := EvalStats{TotalEvaluations: total, ByDecision: byDec}
	if len(bucket.durUS) > 0 {
		sorted := slices.Clone(bucket.durUS)
		slices.Sort(sorted)
		pct := func(p int) float64 {
			idx := (p*len(sorted)+99)/100 - 1
			if idx < 0 {
				idx = 0
			}
			return float64(sorted[idx])
		}
		out.P50US = pct(50)
		out.P95US = pct(95)
		out.P99US = pct(99)
	}
	return out
}

// VerifyApprovalToken verifies signature, TTL, tenant, and action bindings,
// returning the embedded claims so callers can enforce route-level RBAC.
func (s *Service) VerifyApprovalToken(token, tenantID, actionID string) (staging.ApprovalClaims, error) {
	claims, err := staging.VerifyApprovalTokenWith(s.approvals, token, s.now().UTC())
	if err != nil {
		return staging.ApprovalClaims{}, err
	}
	if claims.TenantID != tenantID || claims.ActionID != actionID {
		return staging.ApprovalClaims{}, staging.ErrInvalidToken
	}
	return claims, nil
}

// Store returns the underlying Store for read-only console queries. Whoever
// changes an action through it skips every rule of this package.
func (s *Service) Store() Store { return s.store }

// clock is the time that stores keep, UTC in microseconds.
func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// Now is the clock that decides about deadlines and delegations.
func (s *Service) Now() time.Time { return s.clock() }

// ShadowMode reports whether the service is running in passive observation
// mode where downstream executors are never invoked.
func (s *Service) ShadowMode() bool { return s.shadowMode }

// ValidateNotifyChannels verifies that every logical channel_id referenced by
// a policy is registered in the server-side notify registry.
func (s *Service) ValidateNotifyChannels(channels []string) error {
	if len(channels) == 0 {
		return nil
	}
	return s.channelNotifier.ValidateChannels(channels)
}

func resolveCounters(names []string) ([]staging.CounterSpec, error) {
	out := make([]staging.CounterSpec, 0, len(names))
	for _, name := range names {
		spec, ok := staging.LookupCounter(name)
		if !ok {
			return nil, fmt.Errorf("unknown counter %q", name)
		}
		out = append(out, spec)
	}
	return out, nil
}

func principalID(p *envelope.Principal) string {
	if p == nil {
		return ""
	}
	return p.ID
}

func nonEmpty(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func positiveOr(v, fallback time.Duration) time.Duration {
	if v <= 0 {
		return fallback
	}
	return v
}
