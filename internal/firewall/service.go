// Package firewall coordinates L1 validation, L2 fact fetching, CEL policy
// evaluation, durable Action Intent transitions, single-use approvals,
// independent post-approval execution and append-only audit logging.
// It is completely business-agnostic.
package firewall

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/facts"
	"action-firewall/internal/identity"
	"action-firewall/internal/notify"
	"action-firewall/internal/policy"
	"action-firewall/internal/redact"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
)

var (
	ErrUnknownTool           = errors.New("tool is not registered with the firewall")
	ErrSelfApprovalForbidden = errors.New("SELF_APPROVAL_FORBIDDEN")
)

// Store is the persistence contract required by the orchestrator. *mysql.Store
// is the production implementation.
type Store interface {
	CreateIntent(context.Context, mysql.CreateIntentInput) (staging.Intent, staging.DecisionContext, error)
	GetIntent(context.Context, string, string) (staging.Intent, error)
	Transition(context.Context, mysql.TransitionInput) (staging.Intent, error)
	Approve(context.Context, mysql.ApproveInput) (mysql.ApproveResult, error)
	Reject(context.Context, mysql.RejectInput) (staging.Intent, error)
	ReviewQuarantine(context.Context, mysql.ReviewQuarantineInput) (staging.Intent, error)
	ResolveUnknown(context.Context, mysql.ResolveUnknownInput) (staging.Intent, error)
	ListGrants(context.Context, string, string) ([]staging.ApprovalGrant, error)
	ListIntents(context.Context, mysql.ListIntentsFilter) ([]staging.Intent, int64, error)
	CountByState(context.Context, string) (map[staging.State]int64, error)
	CountIntents(ctx context.Context, specs []staging.CounterSpec, tenantID, actorID, subjectID, tool string,
		ts time.Time, excludeActionID string) (map[string]int64, error)
	SlotHolder(ctx context.Context, tenantID, key, selfActionID string) (*staging.Intent, bool, error)
}

// ActionRegistration binds one business tool's definition and compiled policy
// to its L2 Fact Provider and downstream Executor.
type ActionRegistration struct {
	Engine     *policy.Engine
	Facts      facts.Provider
	Executor   executor.Executor
	PolicyPath string
	PolicyYAML []byte
}

// ApprovalDispatch is sent to the customer's approval webhook/card system when
// an intent enters PENDING_APPROVAL. Tokens are keyed by route_id and are never
// returned to the untrusted agent caller.
type ApprovalDispatch struct {
	Intent   staging.Intent
	Envelope envelope.ActionEnvelope
	Tokens   map[string]string
}

// Notification is sent to the customer's result webhook after post-approval
// recheck or downstream execution finishes.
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
type AuditErrorHandler func(audit.Event, error)

type Config struct {
	Store              Store
	Audit              audit.Sink
	IdempotencySecret  []byte
	ApprovalSecret     []byte
	CredentialSecret   []byte
	ExecutorID         string
	RequestTTL         time.Duration
	DefaultApprovalTTL time.Duration
	CredentialTTL      time.Duration
	FactMaxAge         time.Duration
	ShadowMode         bool
	ApprovalHook       ApprovalHook
	Notifier           Notifier
	ChannelNotifier    *notify.Dispatcher
	OnAuditError       AuditErrorHandler
	Now                func() time.Time
}

type Service struct {
	store              Store
	audit              audit.Sink
	idempotencySecret  []byte
	approvalSecret     []byte
	credentialSecret   []byte
	executorID         string
	requestTTL         time.Duration
	defaultApprovalTTL time.Duration
	credentialTTL      time.Duration
	factMaxAge         time.Duration
	shadowMode         bool
	approvalHook       ApprovalHook
	notifier           Notifier
	channelNotifier    *notify.Dispatcher
	onAuditError       AuditErrorHandler
	now                func() time.Time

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
	if cfg.Store == nil || cfg.Audit == nil {
		return nil, errors.New("intent store and audit sink are required")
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
		executorID:         nonEmpty(cfg.ExecutorID, "firewall-executor"),
		requestTTL:         positiveOr(cfg.RequestTTL, 30*time.Second),
		defaultApprovalTTL: positiveOr(cfg.DefaultApprovalTTL, 30*time.Minute),
		credentialTTL:      positiveOr(cfg.CredentialTTL, time.Minute),
		factMaxAge:         cfg.FactMaxAge,
		shadowMode:         cfg.ShadowMode,
		approvalHook:       cfg.ApprovalHook,
		notifier:           cfg.Notifier,
		channelNotifier:    cfg.ChannelNotifier,
		onAuditError:       cfg.OnAuditError,
		now:                cfg.Now,
		actions:            make(map[string]ActionRegistration),
		evalByTenant:       make(map[string]*tenantEvalStats),
	}
	if s.onAuditError == nil {
		s.onAuditError = func(ev audit.Event, err error) {
			slog.Default().Warn("action-firewall non-blocking audit append failed",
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
	if _, exists := s.actions[name]; !exists {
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

// Store returns the underlying Store for read-only console queries.
func (s *Service) Store() Store { return s.store }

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

// SubmitRequest combines transport-authenticated identity with untrusted
// action input.
type SubmitRequest struct {
	Binding   identity.Binding
	Action    envelope.UntrustedAction
	RequestID string
	ActionID  string
}

type Submission struct {
	ActionID        string                  `json:"action_id"`
	IdempotencyKey  string                  `json:"idempotency_key"`
	Envelope        envelope.ActionEnvelope `json:"envelope"`
	Intent          staging.Intent          `json:"intent"`
	Evaluation      policy.Result           `json:"evaluation"`
	ShadowMode      bool                    `json:"shadow_mode"`
	Executed        bool                    `json:"executed"`
	ExecutionResult json.RawMessage         `json:"execution_result,omitempty"`
	Message         string                  `json:"message,omitempty"`
	AuditError      string                  `json:"audit_error,omitempty"`
}

func encodeRedactedFactSnapshot(snap facts.Snapshot) json.RawMessage {
	if len(snap.Facts) == 0 {
		return nil
	}
	raw, err := json.Marshal(snap.Facts)
	if err != nil {
		return nil
	}
	const maxBytes = 16 << 10
	cleaned := redact.JSON(raw)
	if len(cleaned) > maxBytes {
		b, _ := json.Marshal(map[string]any{"_truncated": true, "bytes": len(cleaned)})
		return b
	}
	return cleaned
}

// Submit validates, evaluates, stages and (when allowed) executes an action.
// When approval is required it returns immediately with PENDING_APPROVAL.
func (s *Service) Submit(ctx context.Context, req SubmitRequest) (Submission, error) {
	if err := req.Binding.Validate(); err != nil {
		return Submission{}, err
	}
	reg, ok := s.actions[req.Action.Tool.Name]
	if !ok {
		return Submission{}, fmt.Errorf("%w: %q", ErrUnknownTool, req.Action.Tool.Name)
	}
	def := reg.Engine.Definition()
	if req.Action.Tool.Version == "" {
		req.Action.Tool.Version = def.Tool.Version
	}
	req.Action.IntentSummary = redact.Text(req.Action.IntentSummary)
	ts := s.now().UTC()
	tc, err := identity.NewTrustedContext(req.Binding, ts, s.requestTTL)
	if err != nil {
		return Submission{}, err
	}
	reqID := req.RequestID
	if reqID == "" {
		if reqID, err = identity.RandomID("req_"); err != nil {
			return Submission{}, err
		}
	}
	actID := req.ActionID
	if actID == "" {
		if actID, err = identity.RandomID("act_"); err != nil {
			return Submission{}, err
		}
	}
	env := envelope.ActionEnvelope{
		ContractVersion: envelope.ContractVersion,
		RequestID:       reqID,
		ActionID:        actID,
		TrustedContext:  tc,
		Action:          req.Action,
	}
	if err := env.Validate(def, ts); err != nil {
		s.appendNonBlockingAudit(s.baseEvent(ts, "action.invalid", env, "", "", "", policy.Result{
			Decision: policy.Deny, Reason: "INVALID_ACTION", PolicyVersion: reg.Engine.Version(),
		}, map[string]any{"error": err.Error()}))
		return Submission{}, err
	}
	normArgs, err := def.Arguments.Normalize(env.Action.Arguments)
	if err != nil {
		return Submission{}, err
	}
	canonicalArgs, err := json.Marshal(normArgs)
	if err != nil {
		return Submission{}, err
	}
	env.Action.Arguments = canonicalArgs

	idemKey, err := env.IdempotencyKey(s.idempotencySecret, def)
	if err != nil {
		return Submission{}, err
	}
	env.TrustedContext.IdempotencyKey = idemKey
	actionHash, err := env.ActionHash()
	if err != nil {
		return Submission{}, err
	}
	payload, err := json.Marshal(env)
	if err != nil {
		return Submission{}, err
	}

	factSnap, factMap, factErr := s.fetchFacts(ctx, reg, def, tc.TenantID, env.Action.Target, actID, ts)
	counterSpecs, err := resolveCounters(def.Counters)
	if err != nil {
		return Submission{}, err
	}
	approvalTTL := def.ApprovalTTL
	if approvalTTL <= 0 {
		approvalTTL = s.defaultApprovalTTL
	}

	var eval policy.Result
	intent, dc, err := s.store.CreateIntent(ctx, mysql.CreateIntentInput{
		Intent: staging.Intent{
			TenantID:          tc.TenantID,
			ActionID:          actID,
			ActorID:           tc.Actor.ID,
			SubjectID:         principalID(tc.Subject),
			ToolName:          def.Tool.Name,
			IdempotencyKey:    idemKey,
			NonceHash:         env.NonceHash(),
			ActionHash:        actionHash,
			PolicyVersion:     reg.Engine.Version(),
			ActionPayload:     payload,
			FactSnapshotHash:  factSnap.SnapshotHash,
			FactSourceVersion: factSnap.SourceVersion,
			FactSnapshot:      encodeRedactedFactSnapshot(factSnap),
			ExpiresAt:         ts.Add(approvalTTL),
		},
		Counters: counterSpecs,
		Now:      ts,
		Decide: func(dc staging.DecisionContext) (staging.InitialDecision, error) {
			seen := dc.KeySeen
			evalStart := time.Now()
			eval = reg.Engine.Evaluate(ctx, policy.EvaluationInput{
				Envelope:           env,
				Facts:              factMap,
				Counters:           dc.Counters,
				IdempotencyKeySeen: &seen,
			})
			if dc.KeySeen && eval.Decision != policy.Deny {
				eval.Decision = policy.Deny
				eval.Reason = "DUPLICATE_ACTION"
				eval.ApprovalRoutes = nil
				eval.SelfApprovalDisallowed = nil
				eval.NotifyChannels = nil
			}
			s.recordEval(tc.TenantID, eval.Decision, time.Since(evalStart))
			encoded, err := json.Marshal(eval)
			if err != nil {
				return staging.InitialDecision{}, err
			}
			switch eval.Decision {
			case policy.Allow:
				if s.shadowMode {
					return staging.InitialDecision{
						State: staging.Rejected, FailureReason: "SHADOW_ALLOW", ResultPayload: encoded,
					}, nil
				}
				if reg.Executor == nil {
					return staging.InitialDecision{
						State: staging.Rejected, FailureReason: "EXECUTOR_UNAVAILABLE", ResultPayload: encoded,
					}, nil
				}
				attemptID, err := identity.RandomID("att_")
				if err != nil {
					return staging.InitialDecision{}, err
				}
				return staging.InitialDecision{
					State: staging.Executing, ResultPayload: encoded,
					ExecutorID: s.executorID, AttemptID: attemptID, ClaimSlot: true,
				}, nil
			case policy.Approve:
				return staging.InitialDecision{
					State: staging.PendingApproval, RequiredRoutes: eval.ApprovalRoutes,
					ResultPayload: encoded, ClaimSlot: true,
				}, nil
			case policy.Quarantine:
				return staging.InitialDecision{
					State: staging.Quarantined, FailureReason: eval.Reason,
					ResultPayload: encoded, ClaimSlot: true,
				}, nil
			default:
				return staging.InitialDecision{
					State: staging.Rejected, FailureReason: eval.Reason,
					ResultPayload: encoded, ClaimSlot: false,
				}, nil
			}
		},
	})
	if err != nil {
		return Submission{}, err
	}

	details := map[string]any{
		"idempotency_key":  idemKey,
		"idempotency_seen": dc.KeySeen,
		"counters":         dc.Counters,
		"hits":             eval.Hits,
		"shadow":           s.shadowMode,
		"shadow_mode":      s.shadowMode,
		"would_decide":     string(eval.Decision),
		"executed":         false,
		"approval_routes":  eval.ApprovalRoutes,
		"fact_source":      factSnap.SourceVersion,
	}
	if factErr != nil {
		details["fact_error"] = factErr.Error()
	}
	if err := s.audit.Append(s.baseEvent(ts, "action.evaluated", env, actionHash, factSnap.SnapshotHash,
		string(intent.State), eval, details)); err != nil {
		if intent.State == staging.Executing {
			_, _ = s.store.Transition(ctx, mysql.TransitionInput{
				TenantID: intent.TenantID, ActionID: intent.ActionID,
				From: staging.Executing, To: staging.Failed, ExpectedVersion: intent.Version,
				ActionHash: intent.ActionHash, PolicyVersion: intent.PolicyVersion,
				FailureClass: staging.FailurePreExecution, FailureReason: "AUDIT_UNAVAILABLE", Now: ts,
			})
		}
		return Submission{}, fmt.Errorf("audit unavailable (fail-closed): %w", err)
	}

	sub := Submission{
		ActionID: intent.ActionID, IdempotencyKey: idemKey,
		Envelope: env, Intent: intent, Evaluation: eval,
		ShadowMode: s.shadowMode, Executed: false,
	}
	if s.shadowMode && eval.Decision == policy.Allow {
		sub.Message = "Shadow mode active: policy would ALLOW this action; downstream write was NOT executed."
		s.dispatchChannels(eval, intent, env, ts)
		return sub, nil
	}
	switch intent.State {
	case staging.PendingApproval:
		sub.Message = "Action staged for human approval. Inform the user to wait for confirmation and do not retry."
		if s.shadowMode {
			sub.Message = "Shadow mode active: policy would REQUIRE APPROVAL; downstream write will NOT execute."
		}
		tokens, err := s.issueRouteTokens(intent)
		if err != nil {
			return Submission{}, err
		}
		if s.approvalHook != nil {
			if err := s.approvalHook(ctx, ApprovalDispatch{Intent: intent, Envelope: env, Tokens: tokens}); err != nil {
				return Submission{}, err
			}
		}
		s.dispatchChannels(eval, intent, env, ts)
		return sub, nil
	case staging.Executing:
		finalIntent, out, auditWarn, err := s.runExecutor(ctx, reg, intent, env, nil)
		if err != nil {
			return Submission{}, err
		}
		sub.Intent = finalIntent
		sub.Executed = true
		sub.ExecutionResult = out
		sub.AuditError = auditWarn
		s.dispatchChannels(eval, finalIntent, env, s.now().UTC())
		return sub, nil
	default:
		if s.shadowMode {
			sub.Message = fmt.Sprintf("Shadow mode active: policy would %s this action; downstream write was NOT executed.", strings.ToUpper(string(eval.Decision)))
		}
		s.dispatchChannels(eval, intent, env, ts)
		return sub, nil
	}
}

// IssueApprovalToken signs a single-use approval token bound to the intent's
// action hash, policy version, route and expiration time.
func (s *Service) IssueApprovalToken(ctx context.Context, tenantID, actionID, routeID string) (string, error) {
	intent, err := s.store.GetIntent(ctx, tenantID, actionID)
	if err != nil {
		return "", err
	}
	return s.signRouteToken(intent, routeID)
}

func (s *Service) issueRouteTokens(intent staging.Intent) (map[string]string, error) {
	out := make(map[string]string, len(intent.RequiredRoutes))
	for _, route := range intent.RequiredRoutes {
		tok, err := s.signRouteToken(intent, route)
		if err != nil {
			return nil, err
		}
		out[route] = tok
	}
	return out, nil
}

func (s *Service) signRouteToken(intent staging.Intent, routeID string) (string, error) {
	tokenID, err := identity.RandomID("apr_")
	if err != nil {
		return "", err
	}
	return staging.IssueApprovalToken(s.approvalSecret, staging.ApprovalClaims{
		TokenID:       tokenID,
		TenantID:      intent.TenantID,
		ActionID:      intent.ActionID,
		RouteID:       routeID,
		ActionHash:    intent.ActionHash,
		PolicyVersion: intent.PolicyVersion,
		ExpiresAt:     intent.ExpiresAt,
	})
}

// ApprovalCallback is the input from an approval webhook or approval card.
type ApprovalCallback struct {
	TenantID   string
	ActionID   string
	ApprovedBy string
	Token      string
}

// Approve validates the single-use token and records the approval grant.
func (s *Service) Approve(ctx context.Context, cb ApprovalCallback) (mysql.ApproveResult, error) {
	ts := s.now().UTC()
	claims, err := staging.VerifyApprovalToken(s.approvalSecret, cb.Token, ts)
	if err != nil || claims.TenantID != cb.TenantID || claims.ActionID != cb.ActionID {
		s.appendNonBlockingAudit(audit.WithTokenFingerprint(audit.Event{
			OccurredAt: ts, EventType: "approval.invalid_token",
			TenantID: cb.TenantID, ActionID: cb.ActionID, ActorID: cb.ApprovedBy,
		}, claims.TokenID, cb.Token))
		if err != nil {
			return mysql.ApproveResult{}, err
		}
		return mysql.ApproveResult{}, staging.ErrInvalidToken
	}
	current, err := s.store.GetIntent(ctx, cb.TenantID, cb.ActionID)
	if err != nil {
		return mysql.ApproveResult{}, err
	}
	// Enforce self-approval prohibition BEFORE inserting approval_grants or
	// consuming the single-use approval token so a rejected self-approval never
	// burns a valid token that a teammate can still use.
	if isSelfApprovalDisallowed(current.ResultPayload, claims.RouteID) &&
		samePrincipalID(cb.ApprovedBy, current.ActorID) {
		s.appendNonBlockingAudit(audit.WithTokenFingerprint(audit.Event{
			OccurredAt: ts, EventType: "approval.self_approval_blocked",
			TenantID: cb.TenantID, ActionID: cb.ActionID, ActorID: cb.ApprovedBy,
			Tool: current.ToolName, State: string(current.State),
			Reason:        ErrSelfApprovalForbidden.Error(),
			PolicyVersion: current.PolicyVersion, ActionHash: current.ActionHash,
			Details: map[string]any{
				"route_id":   claims.RouteID,
				"error_code": ErrSelfApprovalForbidden.Error(),
			},
		}, claims.TokenID, cb.Token))
		return mysql.ApproveResult{Intent: current}, ErrSelfApprovalForbidden
	}
	approveIn := mysql.ApproveInput{
		TenantID:        cb.TenantID,
		ActionID:        cb.ActionID,
		RouteID:         claims.RouteID,
		ExpectedVersion: current.Version,
		ActionHash:      claims.ActionHash,
		PolicyVersion:   claims.PolicyVersion,
		ApprovedBy:      cb.ApprovedBy,
		TokenID:         claims.TokenID,
		TokenHash:       staging.TokenHash(cb.Token),
		GrantExpires:    claims.ExpiresAt,
		Now:             ts,
	}
	res, err := s.store.Approve(ctx, approveIn)
	var ce *mysql.ConflictError
	if errors.As(err, &ce) && ce.Current == staging.PendingApproval && ce.CurrentVersion != approveIn.ExpectedVersion {
		approveIn.ExpectedVersion = ce.CurrentVersion
		res, err = s.store.Approve(ctx, approveIn)
	}
	if err != nil {
		s.appendNonBlockingAudit(audit.WithTokenFingerprint(audit.Event{
			OccurredAt: ts, EventType: "approval.rejected",
			TenantID: cb.TenantID, ActionID: cb.ActionID, ActorID: cb.ApprovedBy,
			State: string(res.Intent.State), PolicyVersion: claims.PolicyVersion, ActionHash: claims.ActionHash,
			Details: map[string]any{"route_id": claims.RouteID, "error": err.Error()},
		}, claims.TokenID, cb.Token))
		return res, err
	}
	if err := s.audit.Append(audit.WithTokenFingerprint(audit.Event{
		OccurredAt: ts, EventType: "approval.granted",
		TenantID: cb.TenantID, ActionID: cb.ActionID, ActorID: cb.ApprovedBy,
		Tool: res.Intent.ToolName, State: string(res.Intent.State),
		PolicyVersion: res.Intent.PolicyVersion, ActionHash: res.Intent.ActionHash,
		Details: map[string]any{"route_id": claims.RouteID, "fully_approved": res.FullyApproved},
	}, claims.TokenID, cb.Token)); err != nil {
		return res, fmt.Errorf("audit unavailable: %w", err)
	}
	return res, nil
}

// ApproveAndExecute records an approval and, once every required route is
// satisfied, immediately runs the independent recheck and downstream execution.
func (s *Service) ApproveAndExecute(ctx context.Context, cb ApprovalCallback) (Submission, error) {
	res, err := s.Approve(ctx, cb)
	if err != nil {
		return Submission{ActionID: cb.ActionID, Intent: res.Intent}, err
	}
	if !res.FullyApproved {
		return Submission{
			ActionID:       res.Intent.ActionID,
			IdempotencyKey: res.Intent.IdempotencyKey,
			Intent:         res.Intent,
		}, nil
	}
	return s.ExecuteApproved(ctx, cb.TenantID, cb.ActionID)
}

// Reject marks a PENDING_APPROVAL intent as REJECTED.
func (s *Service) Reject(ctx context.Context, tenantID, actionID, rejectedBy, reason string) (staging.Intent, error) {
	reason = redact.Text(reason)
	ts := s.now().UTC()
	current, err := s.store.GetIntent(ctx, tenantID, actionID)
	if err != nil {
		return staging.Intent{}, err
	}
	intent, err := s.store.Reject(ctx, mysql.RejectInput{
		TenantID: tenantID, ActionID: actionID, ExpectedVersion: current.Version,
		ActionHash: current.ActionHash, PolicyVersion: current.PolicyVersion,
		RejectedBy: rejectedBy, Reason: reason, Now: ts,
	})
	if err != nil {
		return intent, err
	}
	s.appendNonBlockingAudit(audit.Event{
		OccurredAt: ts, EventType: "approval.denied", TenantID: tenantID, ActionID: actionID,
		ActorID: rejectedBy, Tool: intent.ToolName, State: string(intent.State),
		Reason: intent.FailureReason, PolicyVersion: intent.PolicyVersion, ActionHash: intent.ActionHash,
	})
	return intent, nil
}

// ExecuteApproved performs Execution Mode A: independent fact refresh, action
// hash & policy version check, CEL re-evaluation, downstream execution with a
// scoped one-time credential and result notification.
func (s *Service) ExecuteApproved(ctx context.Context, tenantID, actionID string) (Submission, error) {
	ts := s.now().UTC()
	intent, err := s.store.GetIntent(ctx, tenantID, actionID)
	if err != nil {
		return Submission{}, err
	}
	reg, ok := s.actions[intent.ToolName]
	if !ok {
		return Submission{}, fmt.Errorf("%w: %q", ErrUnknownTool, intent.ToolName)
	}
	var env envelope.ActionEnvelope
	if err := json.Unmarshal(intent.ActionPayload, &env); err != nil {
		return Submission{}, fmt.Errorf("decode stored envelope: %w", err)
	}
	if !ts.Before(intent.ExpiresAt) {
		expired, _ := s.store.Transition(ctx, mysql.TransitionInput{
			TenantID: tenantID, ActionID: actionID, From: intent.State, To: staging.Expired,
			ExpectedVersion: intent.Version, ActionHash: intent.ActionHash, PolicyVersion: intent.PolicyVersion,
			FailureReason: "APPROVAL_EXPIRED", Now: ts,
		})
		return Submission{ActionID: actionID, Intent: expired}, mysql.ErrExpired
	}
	intent, err = s.store.Transition(ctx, mysql.TransitionInput{
		TenantID: tenantID, ActionID: actionID, From: staging.Approved, To: staging.Rechecking,
		ExpectedVersion: intent.Version, ActionHash: intent.ActionHash, PolicyVersion: intent.PolicyVersion, Now: ts,
	})
	if err != nil {
		return Submission{ActionID: actionID, Intent: intent}, err
	}
	return s.recheckAndApply(ctx, reg, intent, env, false, nil, ts)
}

// ReleaseQuarantine handles manual disposition of a QUARANTINED intent:
//   - mode == "reject": closes it as REJECTED with failure_class = MANUAL_RECONCILED.
//   - mode == "recheck": moves it to RECHECKING, re-fetches authoritative facts,
//     and re-evaluates all CEL rules. Quarantine rules are waived ONLY for this
//     intent's bound action_hash + policy_version; any deny rule STILL rejects.
func (s *Service) ReleaseQuarantine(ctx context.Context, tenantID, actionID, mode, reviewedBy, reason string) (Submission, error) {
	ts := s.now().UTC()
	intent, err := s.store.GetIntent(ctx, tenantID, actionID)
	if err != nil {
		return Submission{}, err
	}
	if mode != "reject" && mode != "recheck" {
		return Submission{ActionID: actionID, Intent: intent}, fmt.Errorf("invalid quarantine disposition mode %q (expected reject or recheck)", mode)
	}
	target := staging.Rejected
	if mode == "recheck" {
		target = staging.Rechecking
	}
	reason = redact.Text(reason)
	updated, err := s.store.ReviewQuarantine(ctx, mysql.ReviewQuarantineInput{
		TenantID:        tenantID,
		ActionID:        actionID,
		To:              target,
		ExpectedVersion: intent.Version,
		ActionHash:      intent.ActionHash,
		PolicyVersion:   intent.PolicyVersion,
		ReviewedBy:      reviewedBy,
		Reason:          reason,
		Now:             ts,
	})
	if err != nil {
		return Submission{ActionID: actionID, Intent: updated}, err
	}
	auditWarn := s.appendNonBlockingAudit(audit.Event{
		OccurredAt:    ts,
		EventType:     "quarantine.reviewed",
		TenantID:      updated.TenantID,
		ActionID:      updated.ActionID,
		ActorID:       reviewedBy,
		Tool:          updated.ToolName,
		State:         string(updated.State),
		Reason:        updated.FailureReason,
		PolicyVersion: updated.PolicyVersion,
		ActionHash:    updated.ActionHash,
		Details: map[string]any{
			"mode":          mode,
			"review_reason": reason,
			"failure_class": updated.FailureClass,
		},
	})
	if target == staging.Rejected {
		return Submission{
			ActionID:       updated.ActionID,
			IdempotencyKey: updated.IdempotencyKey,
			Intent:         updated,
			AuditError:     auditWarn,
		}, nil
	}
	reg, ok := s.actions[updated.ToolName]
	if !ok {
		return s.quarantineRecheckFailure(ctx, updated, envelope.ActionEnvelope{}, "RECHECK_UNKNOWN_TOOL", ErrUnknownTool, ts)
	}
	var env envelope.ActionEnvelope
	if err := json.Unmarshal(updated.ActionPayload, &env); err != nil {
		return s.quarantineRecheckFailure(ctx, updated, envelope.ActionEnvelope{}, "RECHECK_ENVELOPE_ERROR", err, ts)
	}
	sub, err := s.recheckAndApply(ctx, reg, updated, env, true, []string{reviewedBy}, ts)
	if sub.AuditError == "" {
		sub.AuditError = auditWarn
	}
	return sub, err
}

// ResolveUnknown records manual operator reconciliation of an UNKNOWN intent
// with a required, redacted external evidence reference (e.g. bank receipt or
// downstream query ID).
func (s *Service) ResolveUnknown(ctx context.Context, tenantID, actionID string, to staging.State, resolvedBy, reason, evidenceRef string) (staging.Intent, error) {
	ts := s.now().UTC()
	reason = redact.Text(strings.TrimSpace(reason))
	evidenceRef = redact.Text(strings.TrimSpace(evidenceRef))
	if evidenceRef == "" {
		return staging.Intent{}, fmt.Errorf("%w: evidence_ref is required", mysql.ErrInvalidInput)
	}
	current, err := s.store.GetIntent(ctx, tenantID, actionID)
	if err != nil {
		return staging.Intent{}, err
	}
	updated, err := s.store.ResolveUnknown(ctx, mysql.ResolveUnknownInput{
		TenantID:        tenantID,
		ActionID:        actionID,
		To:              to,
		ExpectedVersion: current.Version,
		ActionHash:      current.ActionHash,
		PolicyVersion:   current.PolicyVersion,
		ResolvedBy:      resolvedBy,
		Reason:          reason,
		EvidenceRef:     evidenceRef,
		Now:             ts,
	})
	if err != nil {
		return updated, err
	}
	s.appendNonBlockingAudit(audit.Event{
		OccurredAt:    ts,
		EventType:     "unknown.resolved",
		TenantID:      updated.TenantID,
		ActionID:      updated.ActionID,
		ActorID:       resolvedBy,
		Tool:          updated.ToolName,
		State:         string(updated.State),
		Reason:        updated.FailureReason,
		PolicyVersion: updated.PolicyVersion,
		ActionHash:    updated.ActionHash,
		Details: map[string]any{
			"failure_class": updated.FailureClass,
			"reason":        reason,
			"evidence_ref":  updated.ManualResolveEvidenceRef,
		},
	})
	return updated, nil
}

func (s *Service) recheckAndApply(ctx context.Context, reg ActionRegistration, intent staging.Intent,
	env envelope.ActionEnvelope, waiveQuarantine bool, reviewers []string, ts time.Time) (Submission, error) {
	tenantID, actionID := intent.TenantID, intent.ActionID
	def := reg.Engine.Definition()
	factSnap, factMap, factErr := s.fetchFacts(ctx, reg, def, tenantID, env.Action.Target, actionID, ts)
	if factErr != nil {
		return s.quarantineRecheckFailure(ctx, intent, env, "RECHECK_FACT_PROVIDER_ERROR", factErr, ts)
	}
	specs, err := resolveCounters(def.Counters)
	if err != nil {
		return s.quarantineRecheckFailure(ctx, intent, env, "RECHECK_COUNTER_CONFIG_ERROR", err, ts)
	}
	counters, err := s.store.CountIntents(ctx, specs, tenantID, intent.ActorID, intent.SubjectID, intent.ToolName, ts, actionID)
	if err != nil {
		return s.quarantineRecheckFailure(ctx, intent, env, "RECHECK_COUNTER_QUERY_ERROR", err, ts)
	}
	_, blockedByOther, err := s.store.SlotHolder(ctx, tenantID, intent.IdempotencyKey, actionID)
	if err != nil {
		return s.quarantineRecheckFailure(ctx, intent, env, "RECHECK_IDEMPOTENCY_ERROR", err, ts)
	}
	storedGrants, err := s.store.ListGrants(ctx, tenantID, actionID)
	if err != nil {
		return s.quarantineRecheckFailure(ctx, intent, env, "RECHECK_GRANT_QUERY_ERROR", err, ts)
	}
	var policyGrants []policy.ApprovalGrant
	var approvers []string
	for _, g := range storedGrants {
		if ts.Before(g.ExpiresAt) {
			policyGrants = append(policyGrants, policy.ApprovalGrant{
				RouteID: g.RouteID, ActionHash: g.ActionHash, PolicyVersion: g.PolicyVersion,
			})
			approvers = append(approvers, g.ApprovedBy)
		}
	}
	approvers = append(approvers, reviewers...)

	evalInput := policy.EvaluationInput{
		Envelope:           env,
		Facts:              factMap,
		Counters:           counters,
		IdempotencyKeySeen: &blockedByOther,
	}
	evalStart := time.Now()
	var eval policy.Result
	if waiveQuarantine {
		waivedIDs := extractQuarantineRuleIDs(intent.ResultPayload)
		eval = reg.Engine.RecheckAfterQuarantineRelease(ctx, evalInput, intent.ActionHash, intent.PolicyVersion, policyGrants, waivedIDs)
	} else {
		eval = reg.Engine.Recheck(ctx, evalInput, policyGrants)
	}
	if blockedByOther && eval.Decision != policy.Deny {
		eval.Decision, eval.Reason, eval.ApprovalRoutes, eval.SelfApprovalDisallowed, eval.NotifyChannels = policy.Deny, "DUPLICATE_ACTION", nil, nil, nil
	}
	s.recordEval(tenantID, eval.Decision, time.Since(evalStart))
	evalJSON, err := json.Marshal(eval)
	if err != nil {
		return s.quarantineRecheckFailure(ctx, intent, env, "RECHECK_ENCODE_ERROR", err, ts)
	}

	sub := Submission{
		ActionID: actionID, IdempotencyKey: intent.IdempotencyKey,
		Envelope: env, Evaluation: eval, ShadowMode: s.shadowMode, Executed: false,
	}
	factSnapJSON := encodeRedactedFactSnapshot(factSnap)
	recheckDetails := map[string]any{
		"approvers":    approvers,
		"counters":     counters,
		"hits":         eval.Hits,
		"fact_source":  factSnap.SourceVersion,
		"shadow":       s.shadowMode,
		"shadow_mode":  s.shadowMode,
		"would_decide": string(eval.Decision),
	}

	switch eval.Decision {
	case policy.Allow:
		if s.shadowMode || reg.Executor == nil {
			reason := "EXECUTOR_UNAVAILABLE"
			if s.shadowMode {
				reason = "SHADOW_ALLOW"
			}
			updated, err := s.store.Transition(ctx, mysql.TransitionInput{
				TenantID: tenantID, ActionID: actionID, From: staging.Rechecking, To: staging.Rejected,
				ExpectedVersion: intent.Version, ActionHash: intent.ActionHash, PolicyVersion: intent.PolicyVersion,
				FailureReason: reason, Result: evalJSON,
				FactSnapshotHash: factSnap.SnapshotHash, FactSourceVersion: factSnap.SourceVersion, FactSnapshot: factSnapJSON, Now: ts,
			})
			if err != nil {
				return Submission{}, err
			}
			if s.shadowMode {
				recheckDetails["executed"] = false
				sub.AuditError = s.appendNonBlockingAudit(s.baseEvent(ts, "recheck.shadow_skipped", env, updated.ActionHash,
					factSnap.SnapshotHash, string(updated.State), eval, recheckDetails))
				sub.Message = "Shadow mode active: post-approval/recheck would ALLOW this action; downstream write was NOT executed."
			}
			s.dispatchChannels(eval, updated, env, ts)
			sub.Intent = updated
			return sub, nil
		}
		attemptID, err := identity.RandomID("att_")
		if err != nil {
			return s.quarantineRecheckFailure(ctx, intent, env, "RECHECK_ATTEMPT_ID_ERROR", err, ts)
		}
		executing, err := s.store.Transition(ctx, mysql.TransitionInput{
			TenantID: tenantID, ActionID: actionID, From: staging.Rechecking, To: staging.Executing,
			ExpectedVersion: intent.Version, ActionHash: intent.ActionHash, PolicyVersion: intent.PolicyVersion,
			Result: evalJSON, ExecutorID: s.executorID, AttemptID: attemptID,
			FactSnapshotHash: factSnap.SnapshotHash, FactSourceVersion: factSnap.SourceVersion, FactSnapshot: factSnapJSON, Now: ts,
		})
		if err != nil {
			return Submission{}, err
		}
		if err := s.audit.Append(s.baseEvent(ts, "recheck.allowed", env, executing.ActionHash,
			factSnap.SnapshotHash, string(executing.State), eval, recheckDetails)); err != nil {
			_, _ = s.store.Transition(ctx, mysql.TransitionInput{
				TenantID: tenantID, ActionID: actionID, From: staging.Executing, To: staging.Failed,
				ExpectedVersion: executing.Version, ActionHash: executing.ActionHash, PolicyVersion: executing.PolicyVersion,
				FailureClass: staging.FailurePreExecution, FailureReason: "AUDIT_UNAVAILABLE", Now: ts,
			})
			return Submission{}, fmt.Errorf("audit unavailable (fail-closed): %w", err)
		}
		finalIntent, out, auditWarn, err := s.runExecutor(ctx, reg, executing, env, approvers)
		if err != nil {
			return Submission{}, err
		}
		sub.Intent = finalIntent
		sub.Executed = true
		sub.ExecutionResult = out
		sub.AuditError = auditWarn
		s.dispatchChannels(eval, finalIntent, env, s.now().UTC())
		return sub, nil

	case policy.Approve:
		updated, err := s.store.Transition(ctx, mysql.TransitionInput{
			TenantID: tenantID, ActionID: actionID, From: staging.Rechecking, To: staging.PendingApproval,
			ExpectedVersion: intent.Version, ActionHash: intent.ActionHash, PolicyVersion: intent.PolicyVersion,
			RequiredRoutes: eval.ApprovalRoutes, Result: evalJSON,
			FactSnapshotHash: factSnap.SnapshotHash, FactSourceVersion: factSnap.SourceVersion, FactSnapshot: factSnapJSON, Now: ts,
		})
		if err != nil {
			return Submission{}, err
		}
		sub.AuditError = s.appendNonBlockingAudit(s.baseEvent(ts, "recheck.reapproval_required", env, updated.ActionHash,
			factSnap.SnapshotHash, string(updated.State), eval, recheckDetails))
		s.dispatchChannels(eval, updated, env, ts)
		sub.Intent = updated
		return sub, nil

	case policy.Quarantine:
		updated, err := s.store.Transition(ctx, mysql.TransitionInput{
			TenantID: tenantID, ActionID: actionID, From: staging.Rechecking, To: staging.Quarantined,
			ExpectedVersion: intent.Version, ActionHash: intent.ActionHash, PolicyVersion: intent.PolicyVersion,
			FailureReason: eval.Reason, Result: evalJSON,
			FactSnapshotHash: factSnap.SnapshotHash, FactSourceVersion: factSnap.SourceVersion, FactSnapshot: factSnapJSON, Now: ts,
		})
		if err != nil {
			return Submission{}, err
		}
		sub.AuditError = s.appendNonBlockingAudit(s.baseEvent(ts, "recheck.quarantined", env, updated.ActionHash,
			factSnap.SnapshotHash, string(updated.State), eval, recheckDetails))
		s.notify(ctx, updated, env, approvers, nil, ts)
		s.dispatchChannels(eval, updated, env, ts)
		sub.Intent = updated
		return sub, nil

	default:
		updated, err := s.store.Transition(ctx, mysql.TransitionInput{
			TenantID: tenantID, ActionID: actionID, From: staging.Rechecking, To: staging.Rejected,
			ExpectedVersion: intent.Version, ActionHash: intent.ActionHash, PolicyVersion: intent.PolicyVersion,
			FailureReason: eval.Reason, Result: evalJSON,
			FactSnapshotHash: factSnap.SnapshotHash, FactSourceVersion: factSnap.SourceVersion, FactSnapshot: factSnapJSON, Now: ts,
		})
		if err != nil {
			return Submission{}, err
		}
		sub.AuditError = s.appendNonBlockingAudit(s.baseEvent(ts, "recheck.denied", env, updated.ActionHash,
			factSnap.SnapshotHash, string(updated.State), eval, recheckDetails))
		s.notify(ctx, updated, env, approvers, nil, ts)
		s.dispatchChannels(eval, updated, env, ts)
		sub.Intent = updated
		return sub, nil
	}
}

func (s *Service) quarantineRecheckFailure(ctx context.Context, intent staging.Intent,
	env envelope.ActionEnvelope, reason string, cause error, ts time.Time) (Submission, error) {
	quarantined, txErr := s.store.Transition(ctx, mysql.TransitionInput{
		TenantID:        intent.TenantID,
		ActionID:        intent.ActionID,
		From:            staging.Rechecking,
		To:              staging.Quarantined,
		ExpectedVersion: intent.Version,
		ActionHash:      intent.ActionHash,
		PolicyVersion:   intent.PolicyVersion,
		FailureClass:    staging.FailurePreExecution,
		FailureReason:   reason,
		Now:             ts,
	})
	if txErr != nil {
		return Submission{ActionID: intent.ActionID, Intent: intent},
			fmt.Errorf("%s (%v); quarantine fallback failed: %w", reason, cause, txErr)
	}
	auditWarn := s.appendNonBlockingAudit(audit.Event{
		OccurredAt:    ts,
		EventType:     "recheck.quarantined_on_error",
		TenantID:      quarantined.TenantID,
		ActionID:      quarantined.ActionID,
		ActorID:       env.TrustedContext.Actor.ID,
		SubjectID:     principalID(env.TrustedContext.Subject),
		AgentID:       principalID(env.TrustedContext.Agent),
		TraceID:       env.TrustedContext.TraceID,
		Tool:          quarantined.ToolName,
		State:         string(quarantined.State),
		Reason:        reason,
		PolicyVersion: quarantined.PolicyVersion,
		ActionHash:    quarantined.ActionHash,
		Details: map[string]any{
			"failure_class": staging.FailurePreExecution,
			"error":         cause.Error(),
		},
	})
	s.notify(ctx, quarantined, env, nil, nil, ts)
	return Submission{
		ActionID:       quarantined.ActionID,
		IdempotencyKey: quarantined.IdempotencyKey,
		Envelope:       env,
		Intent:         quarantined,
		AuditError:     auditWarn,
	}, fmt.Errorf("%s: %w", reason, cause)
}

func (s *Service) runExecutor(ctx context.Context, reg ActionRegistration, intent staging.Intent,
	env envelope.ActionEnvelope, approvers []string) (staging.Intent, json.RawMessage, string, error) {
	if s.shadowMode {
		return staging.Intent{}, nil, "", errors.New("refusing to invoke downstream executor in shadow mode")
	}
	ts := s.now().UTC()
	scope := executor.CredentialScope{
		TenantID:   intent.TenantID,
		ActionID:   intent.ActionID,
		AttemptID:  intent.ExecutionAttemptID,
		Tool:       intent.ToolName,
		Target:     env.Action.Target,
		ActionHash: intent.ActionHash,
		ExpiresAt:  ts.Add(s.credentialTTL),
	}
	cred, err := executor.IssueCredential(s.credentialSecret, scope)
	if err != nil {
		return staging.Intent{}, nil, "", err
	}
	outcome := executor.Run(ctx, reg.Executor, executor.Request{
		Envelope:          env,
		ActionHash:        intent.ActionHash,
		IdempotencyKey:    intent.IdempotencyKey,
		FactSourceVersion: intent.FactSourceVersion,
		AttemptID:         intent.ExecutionAttemptID,
		Credential:        cred,
	})
	doneTs := s.now().UTC()
	finalIntent, err := s.store.Transition(ctx, mysql.TransitionInput{
		TenantID:        intent.TenantID,
		ActionID:        intent.ActionID,
		From:            staging.Executing,
		To:              outcome.State,
		ExpectedVersion: intent.Version,
		ActionHash:      intent.ActionHash,
		PolicyVersion:   intent.PolicyVersion,
		FailureClass:    outcome.FailureClass,
		FailureReason:   outcome.FailureReason,
		Result:          outcome.Result,
		Now:             doneTs,
	})
	if err != nil {
		return staging.Intent{}, nil, "", err
	}
	auditWarn := s.appendNonBlockingAudit(audit.Event{
		OccurredAt:    doneTs,
		EventType:     "action.executed",
		TenantID:      finalIntent.TenantID,
		ActionID:      finalIntent.ActionID,
		ActorID:       env.TrustedContext.Actor.ID,
		SubjectID:     principalID(env.TrustedContext.Subject),
		AgentID:       principalID(env.TrustedContext.Agent),
		TraceID:       env.TrustedContext.TraceID,
		Tool:          finalIntent.ToolName,
		State:         string(finalIntent.State),
		Reason:        finalIntent.FailureReason,
		PolicyVersion: finalIntent.PolicyVersion,
		ActionHash:    finalIntent.ActionHash,
		FactHash:      finalIntent.FactSnapshotHash,
		Details: map[string]any{
			"approvers":           approvers,
			"executor_id":         finalIntent.ExecutorID,
			"attempt_id":          finalIntent.ExecutionAttemptID,
			"execution_scope":     scope,
			"fact_source_version": finalIntent.FactSourceVersion,
			"failure_class":       finalIntent.FailureClass,
		},
	})
	s.notify(ctx, finalIntent, env, approvers, outcome.Result, doneTs)
	return finalIntent, outcome.Result, auditWarn, nil
}

func (s *Service) appendNonBlockingAudit(ev audit.Event) string {
	if err := s.audit.Append(ev); err != nil {
		if s.onAuditError != nil {
			s.onAuditError(ev, err)
		}
		return err.Error()
	}
	return ""
}

func (s *Service) notify(ctx context.Context, intent staging.Intent, env envelope.ActionEnvelope,
	approvers []string, result json.RawMessage, ts time.Time) {
	if s.notifier == nil {
		return
	}
	_ = s.notifier(ctx, Notification{
		TenantID:   intent.TenantID,
		ActionID:   intent.ActionID,
		Tool:       intent.ToolName,
		Target:     env.Action.Target,
		ActorID:    intent.ActorID,
		Approvers:  approvers,
		ExecutorID: intent.ExecutorID,
		State:      intent.State,
		Reason:     intent.FailureReason,
		Result:     result,
		OccurredAt: ts,
	})
}

func (s *Service) dispatchChannels(eval policy.Result, intent staging.Intent, env envelope.ActionEnvelope, ts time.Time) {
	if s.channelNotifier == nil || len(eval.NotifyChannels) == 0 {
		return
	}
	s.channelNotifier.Dispatch(eval.NotifyChannels, notify.Message{
		TenantID:               intent.TenantID,
		ActionID:               intent.ActionID,
		Decision:               string(eval.Decision),
		State:                  string(intent.State),
		Reason:                 eval.Reason,
		ActorID:                intent.ActorID,
		Tool:                   intent.ToolName,
		TargetType:             env.Action.Target.Type,
		TargetID:               env.Action.Target.ID,
		Summary:                env.Action.IntentSummary,
		MatchedRules:           eval.Matched,
		ApprovalRoutes:         eval.ApprovalRoutes,
		SelfApprovalDisallowed: eval.SelfApprovalDisallowed,
		AuditRef:               intent.ActionHash,
		ShadowMode:             s.shadowMode,
		OccurredAt:             ts,
	})
}

func (s *Service) fetchFacts(ctx context.Context, reg ActionRegistration, def envelope.ActionDefinition,
	tenantID string, target envelope.TargetRef, actionID string, ts time.Time) (facts.Snapshot, map[string]any, error) {
	if len(def.Facts.Requested) == 0 {
		return facts.Snapshot{}, map[string]any{}, nil
	}
	if reg.Facts == nil {
		return facts.Snapshot{}, nil, errors.New("fact provider is not configured")
	}
	q := facts.Query{
		TenantID:       tenantID,
		Target:         target,
		RequestedFacts: append([]string(nil), def.Facts.Requested...),
		ActionID:       actionID,
	}
	snap, err := reg.Facts.Fetch(ctx, q)
	if err != nil {
		return facts.Snapshot{}, nil, err
	}
	snap, err = facts.Verify(q, snap, ts, facts.Rules{
		MaxAge:     s.factMaxAge,
		MaxSkew:    5 * time.Second,
		RequireAll: true,
	})
	if err != nil {
		return facts.Snapshot{}, nil, err
	}
	normalized, err := facts.Normalize(snap.Facts)
	if err != nil {
		return facts.Snapshot{}, nil, err
	}
	snap.Facts = normalized
	return snap, normalized, nil
}

func (s *Service) baseEvent(ts time.Time, eventType string, env envelope.ActionEnvelope,
	actionHash, factHash, state string, eval policy.Result, details map[string]any) audit.Event {
	return audit.Event{
		OccurredAt:    ts,
		EventType:     eventType,
		TenantID:      env.TrustedContext.TenantID,
		ActionID:      env.ActionID,
		ActorID:       env.TrustedContext.Actor.ID,
		SubjectID:     principalID(env.TrustedContext.Subject),
		AgentID:       principalID(env.TrustedContext.Agent),
		TraceID:       env.TrustedContext.TraceID,
		Tool:          env.Action.Tool.Name,
		State:         state,
		Decision:      string(eval.Decision),
		Reason:        eval.Reason,
		MatchedRules:  eval.Matched,
		PolicyVersion: eval.PolicyVersion,
		ActionHash:    actionHash,
		FactHash:      factHash,
		Details:       details,
	}
}

func extractQuarantineRuleIDs(resultPayload json.RawMessage) []string {
	if len(resultPayload) == 0 {
		return nil
	}
	var prev policy.Result
	if err := json.Unmarshal(resultPayload, &prev); err != nil {
		return nil
	}
	var out []string
	for _, h := range prev.Hits {
		if h.Decision == policy.Quarantine && h.RuleID != "" {
			out = append(out, h.RuleID)
		}
	}
	return out
}

func isSelfApprovalDisallowed(resultPayload json.RawMessage, routeID string) bool {
	if len(resultPayload) == 0 || routeID == "" {
		return false
	}
	var prev policy.Result
	if err := json.Unmarshal(resultPayload, &prev); err != nil {
		return false
	}
	return prev.SelfApprovalDisallowed[routeID]
}

func samePrincipalID(a, b string) bool {
	na := strings.TrimSpace(a)
	nb := strings.TrimSpace(b)
	return na != "" && nb != "" && strings.EqualFold(na, nb)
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
