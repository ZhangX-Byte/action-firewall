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
	"time"

	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/facts"
	"action-firewall/internal/identity"
	"action-firewall/internal/policy"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
)

var (
	ErrUnknownTool = errors.New("tool is not registered with the firewall")
)

// Store is the persistence contract required by the orchestrator. *mysql.Store
// is the production implementation.
type Store interface {
	CreateIntent(context.Context, mysql.CreateIntentInput) (staging.Intent, staging.DecisionContext, error)
	GetIntent(context.Context, string, string) (staging.Intent, error)
	Transition(context.Context, mysql.TransitionInput) (staging.Intent, error)
	Approve(context.Context, mysql.ApproveInput) (mysql.ApproveResult, error)
	Reject(context.Context, mysql.RejectInput) (staging.Intent, error)
	ListGrants(context.Context, string, string) ([]staging.ApprovalGrant, error)
	CountIntents(ctx context.Context, specs []staging.CounterSpec, tenantID, actorID, subjectID, tool string,
		ts time.Time, excludeActionID string) (map[string]int64, error)
	SlotHolder(ctx context.Context, tenantID, key, selfActionID string) (*staging.Intent, bool, error)
}

// ActionRegistration binds one business tool's definition and compiled policy
// to its L2 Fact Provider and downstream Executor.
type ActionRegistration struct {
	Engine   *policy.Engine
	Facts    facts.Provider
	Executor executor.Executor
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
	onAuditError       AuditErrorHandler
	now                func() time.Time

	order   []string
	actions map[string]ActionRegistration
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
		onAuditError:       cfg.OnAuditError,
		now:                cfg.Now,
		actions:            make(map[string]ActionRegistration),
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
	ExecutionResult json.RawMessage         `json:"execution_result,omitempty"`
	Message         string                  `json:"message,omitempty"`
	AuditError      string                  `json:"audit_error,omitempty"`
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
			ExpiresAt:         ts.Add(approvalTTL),
		},
		Counters: counterSpecs,
		Now:      ts,
		Decide: func(dc staging.DecisionContext) (staging.InitialDecision, error) {
			seen := dc.KeySeen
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
			}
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
		"shadow_mode":      s.shadowMode,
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
	}
	switch intent.State {
	case staging.PendingApproval:
		sub.Message = "Action staged for human approval. Inform the user to wait for confirmation and do not retry."
		tokens, err := s.issueRouteTokens(intent)
		if err != nil {
			return Submission{}, err
		}
		if s.approvalHook != nil {
			if err := s.approvalHook(ctx, ApprovalDispatch{Intent: intent, Envelope: env, Tokens: tokens}); err != nil {
				return Submission{}, err
			}
		}
		return sub, nil
	case staging.Executing:
		finalIntent, out, auditWarn, err := s.runExecutor(ctx, reg, intent, env, nil)
		if err != nil {
			return Submission{}, err
		}
		sub.Intent = finalIntent
		sub.ExecutionResult = out
		sub.AuditError = auditWarn
		return sub, nil
	default:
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

	eval := reg.Engine.Recheck(ctx, policy.EvaluationInput{
		Envelope:           env,
		Facts:              factMap,
		Counters:           counters,
		IdempotencyKeySeen: &blockedByOther,
	}, policyGrants)
	if blockedByOther && eval.Decision != policy.Deny {
		eval.Decision, eval.Reason, eval.ApprovalRoutes = policy.Deny, "DUPLICATE_ACTION", nil
	}
	evalJSON, err := json.Marshal(eval)
	if err != nil {
		return s.quarantineRecheckFailure(ctx, intent, env, "RECHECK_ENCODE_ERROR", err, ts)
	}

	sub := Submission{
		ActionID: actionID, IdempotencyKey: intent.IdempotencyKey,
		Envelope: env, Evaluation: eval,
	}
	recheckDetails := map[string]any{
		"approvers":   approvers,
		"counters":    counters,
		"hits":        eval.Hits,
		"fact_source": factSnap.SourceVersion,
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
				FactSnapshotHash: factSnap.SnapshotHash, FactSourceVersion: factSnap.SourceVersion, Now: ts,
			})
			if err != nil {
				return Submission{}, err
			}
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
			FactSnapshotHash: factSnap.SnapshotHash, FactSourceVersion: factSnap.SourceVersion, Now: ts,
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
		sub.ExecutionResult = out
		sub.AuditError = auditWarn
		return sub, nil

	case policy.Approve:
		updated, err := s.store.Transition(ctx, mysql.TransitionInput{
			TenantID: tenantID, ActionID: actionID, From: staging.Rechecking, To: staging.PendingApproval,
			ExpectedVersion: intent.Version, ActionHash: intent.ActionHash, PolicyVersion: intent.PolicyVersion,
			RequiredRoutes: eval.ApprovalRoutes, Result: evalJSON,
			FactSnapshotHash: factSnap.SnapshotHash, FactSourceVersion: factSnap.SourceVersion, Now: ts,
		})
		if err != nil {
			return Submission{}, err
		}
		sub.AuditError = s.appendNonBlockingAudit(s.baseEvent(ts, "recheck.reapproval_required", env, updated.ActionHash,
			factSnap.SnapshotHash, string(updated.State), eval, recheckDetails))
		sub.Intent = updated
		return sub, nil

	case policy.Quarantine:
		updated, err := s.store.Transition(ctx, mysql.TransitionInput{
			TenantID: tenantID, ActionID: actionID, From: staging.Rechecking, To: staging.Quarantined,
			ExpectedVersion: intent.Version, ActionHash: intent.ActionHash, PolicyVersion: intent.PolicyVersion,
			FailureReason: eval.Reason, Result: evalJSON,
			FactSnapshotHash: factSnap.SnapshotHash, FactSourceVersion: factSnap.SourceVersion, Now: ts,
		})
		if err != nil {
			return Submission{}, err
		}
		sub.AuditError = s.appendNonBlockingAudit(s.baseEvent(ts, "recheck.quarantined", env, updated.ActionHash,
			factSnap.SnapshotHash, string(updated.State), eval, recheckDetails))
		s.notify(ctx, updated, env, approvers, nil, ts)
		sub.Intent = updated
		return sub, nil

	default:
		updated, err := s.store.Transition(ctx, mysql.TransitionInput{
			TenantID: tenantID, ActionID: actionID, From: staging.Rechecking, To: staging.Rejected,
			ExpectedVersion: intent.Version, ActionHash: intent.ActionHash, PolicyVersion: intent.PolicyVersion,
			FailureReason: eval.Reason, Result: evalJSON,
			FactSnapshotHash: factSnap.SnapshotHash, FactSourceVersion: factSnap.SourceVersion, Now: ts,
		})
		if err != nil {
			return Submission{}, err
		}
		sub.AuditError = s.appendNonBlockingAudit(s.baseEvent(ts, "recheck.denied", env, updated.ActionHash,
			factSnap.SnapshotHash, string(updated.State), eval, recheckDetails))
		s.notify(ctx, updated, env, approvers, nil, ts)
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
