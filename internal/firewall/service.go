// Package firewall coordinates L1 validation, L2 fact fetching, CEL policy
// evaluation, durable Action Intent transitions, single-use approvals,
// execution and audit. It is completely business-agnostic.
//
// ADR 0001 sections 3 to 8 are its contract. Every change of an action is one
// store call that carries its audit events and messages:
//
//	submit.go     validate, evaluate, commit
//	bundle.go     what a bundle adds: access, limits, settings per tool
//	engine.go     claim, recheck, begin, send, settle
//	review.go     approvals, quarantine, cancellation, manual resolution
//	reconcile.go  ask the downstream about unknown results
//	recovery.go   act on passed deadlines
//	outbox.go     messages to people and other systems
//	journal.go    audit events and what follows a commit
//	wait.go       callers that wait for a worker
//	status.go     what callers and reviewers are told about an action
//
// In inline mode a call processes the action it permitted before it returns. In
// queued mode package worker drives the same functions.
package firewall

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"action-firewall/internal/audit"
	"action-firewall/internal/bundle"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/facts"
	"action-firewall/internal/identity"
	"action-firewall/internal/notify"
	"action-firewall/internal/policy"
	"action-firewall/internal/ports"
	"action-firewall/internal/staging"
)

// Store is the persistence contract required by the orchestrator.
type Store = ports.Store

// ActionRegistration binds one business tool's definition and compiled policy
// to its L2 Fact Provider and downstream Executor.
type ActionRegistration struct {
	Engine     *policy.Engine
	Facts      facts.Provider
	Executor   executor.Executor
	PolicyPath string
	PolicyYAML []byte
	// DistinctApprovers demands a different person for each route of a round.
	DistinctApprovers bool
	// bundle has everything that only bundles can say: access, timeout, maximum age of
	// facts, approval settings. nil means as in v0.4, which includes that everybody has
	// access. Only RegisterBundle sets it.
	bundle *bundle.Bundle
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
	ShadowMode       bool

	// Queued leaves execution, reconciliation and messages to a worker, see
	// package worker. Otherwise calls process the action they permitted themselves.
	Queued bool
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

	OnAuditError AuditErrorHandler
	Now          func() time.Time
}

type Service struct {
	store              Store
	audit              audit.Sink
	idempotencySecret  []byte
	approvalSecret     []byte
	credentialSecret   []byte
	executorID         string
	workerID           string // owner of the leases of this process
	requestTTL         time.Duration
	defaultApprovalTTL time.Duration
	credentialTTL      time.Duration
	executionTimeout   time.Duration
	executionWindow    time.Duration
	factMaxAge         time.Duration
	shadowMode         bool
	queued             bool
	syncWait           time.Duration
	approvalHook       ApprovalHook
	notifier           Notifier
	approvalWebhook    Sender
	resultWebhook      Sender
	channelNotifier    *notify.Dispatcher
	onAuditError       AuditErrorHandler
	now                func() time.Time
	running            inflight
	waiters            waiters
	actionsDue         chan struct{}
	messagesDue        chan struct{}

	order   []string
	actions map[string]ActionRegistration

	statsMu      sync.Mutex
	evalByTenant map[string]*tenantEvalStats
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
	if len(cfg.IdempotencySecret) < 32 {
		return nil, errors.New("idempotency HMAC key must have at least 32 bytes")
	}
	approvalSecret, err := subkey(cfg.ApprovalSecret, cfg.IdempotencySecret, "action-firewall/approval-v1")
	if err != nil {
		return nil, err
	}
	credentialSecret, err := subkey(cfg.CredentialSecret, cfg.IdempotencySecret, "action-firewall/credential-v1")
	if err != nil {
		return nil, err
	}
	s := &Service{
		store:              cfg.Store,
		audit:              cfg.Audit,
		idempotencySecret:  append([]byte(nil), cfg.IdempotencySecret...),
		approvalSecret:     approvalSecret,
		credentialSecret:   credentialSecret,
		executorID:         executorID,
		workerID:           workerID[:len(workerID)-16],
		requestTTL:         positiveOr(cfg.RequestTTL, 30*time.Second),
		defaultApprovalTTL: positiveOr(cfg.DefaultApprovalTTL, 30*time.Minute),
		credentialTTL:      positiveOr(cfg.CredentialTTL, time.Minute),
		executionTimeout:   positiveOr(cfg.ExecutionTimeout, defaultExecutionTimeout),
		executionWindow:    positiveOr(cfg.ExecutionWindow, ports.DefaultExecutionWindow),
		factMaxAge:         cfg.FactMaxAge,
		shadowMode:         cfg.ShadowMode,
		queued:             cfg.Queued,
		syncWait:           cfg.SyncWait,
		approvalHook:       cfg.ApprovalHook,
		notifier:           cfg.Notifier,
		approvalWebhook:    cfg.ApprovalWebhook,
		resultWebhook:      cfg.ResultWebhook,
		channelNotifier:    cfg.ChannelNotifier,
		onAuditError:       cfg.OnAuditError,
		now:                cfg.Now,
		actionsDue:         make(chan struct{}, 1),
		messagesDue:        make(chan struct{}, 1),
		actions:            make(map[string]ActionRegistration),
		evalByTenant:       make(map[string]*tenantEvalStats),
	}
	if s.syncWait == 0 {
		s.syncWait = defaultSyncWait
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
	name := def.Tool.Name
	if name == StatusToolName {
		return fmt.Errorf("tool name %q is reserved", name)
	}
	old, exists := s.actions[name]
	if exists && old.bundle != nil && reg.bundle == nil {
		return fmt.Errorf("tool %q belongs to a bundle", name) // it would lose its access list
	}
	if !exists {
		s.order = append(s.order, name)
	}
	s.actions[name] = reg
	return nil
}

func (s *Service) Definitions() []envelope.ActionDefinition {
	out := make([]envelope.ActionDefinition, 0, len(s.order))
	for _, name := range s.order {
		out = append(out, s.actions[name].Engine.Definition())
	}
	return out
}

// Registration returns the registered action configuration for a tool.
func (s *Service) Registration(toolName string) (ActionRegistration, bool) {
	reg, ok := s.actions[toolName]
	return reg, ok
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
	defer s.statsMu.Unlock()
	if tenantID == "" {
		s.evalByTenant = make(map[string]*tenantEvalStats)
		return
	}
	delete(s.evalByTenant, tenantID)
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
	claims, err := staging.VerifyApprovalToken(s.approvalSecret, token, s.now().UTC())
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

func subkey(explicit, master []byte, label string) ([]byte, error) {
	if len(explicit) > 0 {
		if len(explicit) < 32 {
			return nil, fmt.Errorf("%s key must have at least 32 bytes", label)
		}
		return append([]byte(nil), explicit...), nil
	}
	mac := hmac.New(sha256.New, master)
	_, _ = mac.Write([]byte(label))
	return mac.Sum(nil), nil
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
