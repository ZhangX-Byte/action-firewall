// Package api exposes the HTTP server for Action Firewall: health probes,
// Streamable HTTP MCP, generic REST action submission, and authenticated
// console/approval/replay/audit management endpoints. It contains no business
// domain logic.
package api

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	afmcp "github.com/ZhangX-Byte/action-firewall/internal/mcp"
	"github.com/ZhangX-Byte/action-firewall/internal/oidc"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/webui/headers"
)

const Version = "2.0.0"

// DemoWorkspace describes one isolated demo tenant workspace surfaced only when demo_mode=true.
type DemoWorkspace struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	DefaultRole string `json:"default_role"`
	Description string `json:"description,omitempty"`
}

// DemoRole describes a selectable demo identity surfaced only when demo_mode=true.
type DemoRole struct {
	ID            string   `json:"id"`
	Label         string   `json:"label"`
	Kind          string   `json:"kind"` // "caller" | "approver"
	TenantID      string   `json:"tenant_id"`
	Workspace     string   `json:"workspace,omitempty"`
	AllowedRoutes []string `json:"allowed_routes,omitempty"`
	CanManage     bool     `json:"can_manage,omitempty"`
	PolicyAdmin   bool     `json:"policy_admin,omitempty"`
	WatchAdmin    bool     `json:"watch_admin,omitempty"`
	Description   string   `json:"description,omitempty"`
	Token         string   `json:"token,omitempty"`
}

// DemoHandler handles optional demo Playground triggers when demo_mode=true.
type DemoHandler interface {
	Workspaces() []DemoWorkspace
	WorkspaceForTenant(tenantID string) string
	Roles() []DemoRole
	RolesForWorkspace(workspace string) []DemoRole
	IssueSession(tenantID, roleID string) (DemoRole, string, error)
	State(ctx context.Context, tenantID string) (any, error)
	Trigger(ctx context.Context, tenantID, scenarioID string) (any, error)
	Reset(ctx context.Context, tenantID string) (any, error)
}

// FixtureLoader returns named built-in JSONL replay fixtures (for /api/v1/replay).
type FixtureLoader func(name string) ([]byte, error)

// Options configures the HTTP server.
type Options struct {
	Service      *firewall.Service
	CallerAuth   identity.Authenticator
	ApproverAuth identity.ApproverAuthenticator
	// Approvers names the approvers who are not signed in. nil takes ApproverAuth if it is
	// an identity.Directory too. Without one, names cannot be checked before their use.
	Approvers     identity.Directory
	SignIn        *oidc.Provider // nil without OIDC: people paste a token
	Version       string
	StorageMode   string // "mysql" (default) or "memory"
	DemoMode      bool
	Demo          DemoHandler
	Readiness     func(context.Context) error
	Fixtures      FixtureLoader
	AllowedOrigin string
	UI            http.Handler
}

// Server holds the configured HTTP mux.
type Server struct {
	previews      draftPreviews
	impact        impactAdmission // policy/watch administrators
	readImpact    impactAdmission // read-only previews cannot starve administrators
	confirmImpact impactAdmission // receipt checks never replay history
	opts          Options
	mux           *http.ServeMux
}

// New builds a Server and mounts every route.
func New(opts Options) (*Server, error) {
	if opts.Service == nil {
		return nil, errors.New("firewall service is required")
	}
	if opts.CallerAuth == nil {
		return nil, errors.New("caller authenticator is required")
	}
	if opts.ApproverAuth == nil {
		return nil, errors.New("approver authenticator is required")
	}
	if opts.Approvers == nil {
		opts.Approvers, _ = opts.ApproverAuth.(identity.Directory)
	}
	s := &Server{opts: opts, mux: http.NewServeMux()}

	s.mountProbes()

	// Only the native HTTP server exposes the streaming MCP transport.
	if runtime.GOOS != "js" {
		mcpHandler, err := afmcp.NewStreamableHTTPHandler(afmcp.HTTPOptions{
			Service:       opts.Service,
			Authenticator: opts.CallerAuth,
			Version:       Version,
		})
		if err != nil {
			return nil, fmt.Errorf("mount /mcp handler: %w", err)
		}
		s.mux.Handle("/mcp", mcpHandler)
	}

	// Generic REST endpoints of callers
	s.mux.Handle("POST /v1/actions/submit", s.requireCaller(s.handleSubmit))
	s.mux.Handle("POST /v2/actions", s.requireCaller(s.handleCreateAction))
	s.mux.Handle("GET /v2/actions/{action_id}", s.requireCaller(s.handleActionStatus))
	s.mux.Handle("POST /v2/actions/{action_id}/cancel", s.requireCaller(s.handleCancelAction))

	// Authenticated console & approval APIs (/api/v1/*)
	s.mountSignIn()
	s.mountCatalog()
	s.mux.Handle("GET /api/v1/meta", s.requireApprover(s.handleMeta))
	s.mux.Handle("GET /api/v1/stats", s.requireApprover(s.handleStats))
	s.mux.Handle("GET /api/v1/actions", s.requireApprover(s.handleActions))
	s.mux.Handle("GET /api/v1/actions/{tool_name}", s.requireApprover(s.handleActions))
	s.mux.Handle("GET /api/v1/intents/counts", s.requireApprover(s.handleQueue))
	s.mux.Handle("GET /api/v1/intents", s.requireApprover(s.handleListIntents))
	s.mux.Handle("GET /api/v1/intents/{action_id}", s.requireApprover(s.handleGetIntent))
	s.mux.Handle("GET /api/v1/intents/{action_id}/timeline", s.requireApprover(s.handleTimeline))
	s.mux.Handle("POST /api/v1/intents/{action_id}/approve", s.requireApprover(s.handleApprove))
	s.mux.Handle("POST /api/v1/intents/{action_id}/reject", s.requireApprover(s.handleReject))
	s.mux.Handle("POST /api/v1/intents/{action_id}/release-quarantine", s.requireApprover(s.handleReleaseQuarantine))
	s.mux.Handle("POST /api/v1/intents/{action_id}/resolve-unknown", s.requireApprover(s.handleResolveUnknown))
	s.mux.Handle("GET /api/v1/policies/active", s.requireApprover(s.handleActivePolicies))
	s.mux.Handle("POST /api/v1/policies/validate", s.requireApprover(s.handleValidatePolicy))
	s.mountReleases()
	s.mountWatches()
	s.mountOperations()
	s.mux.Handle("POST /api/v1/replay", s.requireApprover(s.handleReplay))
	s.mux.Handle("GET /api/v1/audit", s.requireApprover(s.handleAuditSearch))
	s.mux.Handle("GET /api/v1/audit/export", s.requireApprover(s.handleAuditExport))

	if opts.DemoMode && opts.Demo != nil {
		// Demo-only session switcher (strictly 404 when DEMO_MODE=false).
		s.mux.HandleFunc("GET /api/v1/demo/bootstrap", func(w http.ResponseWriter, _ *http.Request) {
			workspaces := opts.Demo.Workspaces()
			defaultTenant, defaultRole := "tenant_engineering", "user_alice"
			if len(workspaces) > 0 {
				defaultTenant = workspaces[0].ID
				defaultRole = workspaces[0].DefaultRole
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"demo_mode":      true,
				"default_tenant": defaultTenant,
				"default_role":   defaultRole,
				"workspaces":     workspaces,
				"roles":          publicDemoRoles(opts.Demo.Roles()),
			})
		})
		s.mux.Handle("GET /api/v1/demo/state", s.requireApprover(s.handleDemoState))
		s.mux.HandleFunc("POST /api/v1/demo/session", s.handleDemoSession)
		s.mux.Handle("POST /api/v1/demo/trigger", s.requireApprover(s.handleDemoTrigger))
		s.mux.Handle("POST /api/v1/demo/reset", s.requireApprover(s.handleDemoReset))
	}

	if opts.UI != nil {
		s.mux.Handle("/", opts.UI)
	}

	return s, nil
}

// NewProbes serves nothing but the probes, for a process without an API.
func NewProbes(opts Options) (http.Handler, error) {
	if opts.Service == nil {
		return nil, errors.New("firewall service is required")
	}
	s := &Server{opts: opts, mux: http.NewServeMux()}
	s.mountProbes()
	return s.mux, nil
}

func (s *Server) mountProbes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
}

func (s *Server) Handler() http.Handler {
	return s.corsMiddleware(s.mux)
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers.Apply(w.Header())
		if strings.HasPrefix(r.URL.Path, "/api/v1/demo/") {
			if !s.opts.DemoMode || s.opts.Demo == nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
				return
			}
		}
		if origin := s.opts.AllowedOrigin; origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, X-API-Key, Content-Type, Mcp-Session-Id, Prefer")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) storageMode() string {
	if s.opts.StorageMode == "memory" {
		return "memory"
	}
	return "mysql"
}

func (s *Server) version() string {
	if s.opts.Version != "" {
		return s.opts.Version
	}
	return Version
}

// readinessTimeout is less than what probes usually wait.
const readinessTimeout = 2 * time.Second

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": s.version()})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if len(s.opts.Service.Definitions()) == 0 {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready", "error": "no policies loaded"})
		return
	}
	if s.opts.Readiness != nil {
		ctx, cancel := context.WithTimeout(r.Context(), readinessTimeout)
		defer cancel()
		if err := s.opts.Readiness(ctx); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready", "error": "database_unavailable"})
			return
		}
	}
	ready := map[string]any{"status": "ready", "version": s.version()}
	// The other tools go on, so the process stays in service.
	if broken := s.opts.Service.UnavailableTools(); len(broken) > 0 {
		ready["unavailable_tools"] = broken
	}
	writeJSON(w, http.StatusOK, ready)
}

// ---------------------------------------------------------------------------
// Generic REST Action Submit

type restSubmitResponse struct {
	Status                 string          `json:"status"`
	ActionID               string          `json:"action_id"`
	ActorID                string          `json:"actor_id,omitempty"`
	IdempotencyKey         string          `json:"idempotency_key"`
	Decision               string          `json:"decision"`
	Reason                 string          `json:"reason_code,omitempty"`
	FailureClass           string          `json:"failure_class,omitempty"`
	FailureReason          string          `json:"failure_reason,omitempty"`
	PolicyVersion          string          `json:"policy_version"`
	MatchedRules           []string        `json:"matched_rules,omitempty"`
	Hits                   []policyHitView `json:"hits,omitempty"`
	ApprovalRoutes         []string        `json:"approval_routes,omitempty"`
	SelfApprovalDisallowed map[string]bool `json:"self_approval_disallowed,omitempty"`
	NotifyChannels         []string        `json:"notify_channels,omitempty"`
	ExpiresAt              string          `json:"expires_at,omitempty"`
	Message                string          `json:"message,omitempty"`
	ShadowMode             bool            `json:"shadow_mode"`
	Executed               bool            `json:"executed"`
	ExecutionResult        json.RawMessage `json:"execution_result,omitempty"`
	AuditError             string          `json:"audit_error,omitempty"`
	Replayed               bool            `json:"replayed"`
}

// policyHitView keeps the REST shape stable and explicit for console clients.
// The policy package remains responsible for evaluation and ordering.
type policyHitView struct {
	RuleID     string `json:"rule_id"`
	Decision   string `json:"decision"`
	ReasonCode string `json:"reason_code"`
}

func policyHitViews(hits []policy.Hit) []policyHitView {
	if len(hits) == 0 {
		return nil
	}
	out := make([]policyHitView, 0, len(hits))
	for _, hit := range hits {
		out = append(out, policyHitView{
			RuleID:     hit.RuleID,
			Decision:   string(hit.Decision),
			ReasonCode: hit.Reason,
		})
	}
	return out
}

func (s *Server) handleSubmit(w http.ResponseWriter, r *http.Request, binding identity.Binding) {
	action, ok := decodeAction(w, r, binding)
	if !ok {
		return
	}
	sub, err := s.opts.Service.Submit(r.Context(), firewall.SubmitRequest{Binding: binding, Action: action})
	if err != nil {
		writeSubmitError(w, r, binding.TraceID, err)
		return
	}

	resp := restSubmitResponse{
		Status:                 string(sub.Intent.State),
		ActionID:               sub.ActionID,
		ActorID:                sub.Intent.ActorID,
		IdempotencyKey:         sub.IdempotencyKey,
		Decision:               string(sub.Evaluation.Decision),
		Reason:                 redact.Text(sub.Evaluation.Reason),
		FailureClass:           redact.Text(sub.Intent.FailureClass),
		FailureReason:          sub.PublicFailureReason(),
		PolicyVersion:          sub.Evaluation.PolicyVersion,
		MatchedRules:           sub.Evaluation.Matched,
		Hits:                   policyHitViews(sub.Evaluation.Hits),
		ApprovalRoutes:         sub.Evaluation.ApprovalRoutes,
		SelfApprovalDisallowed: sub.Evaluation.SelfApprovalDisallowed,
		NotifyChannels:         sub.Evaluation.NotifyChannels,
		Message:                sub.Message,
		ShadowMode:             sub.ShadowMode,
		Executed:               sub.Executed,
		ExecutionResult:        redact.JSON(sub.ExecutionResult),
		AuditError:             redact.Text(sub.AuditError),
		Replayed:               sub.Replayed,
	}
	status := http.StatusOK
	if sub.Running() {
		status = http.StatusAccepted
	}
	if sub.Intent.State == staging.PendingApproval {
		resp.ExpiresAt = sub.Intent.ExpiresAt.UTC().Format(time.RFC3339)
		status = http.StatusAccepted
	}
	writeJSON(w, status, resp)
}

// ---------------------------------------------------------------------------
// Approver authentication middleware

type approverHandler func(http.ResponseWriter, *http.Request, identity.ApproverIdentity)

func (s *Server) requireApprover(next approverHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cred := bearerOrAPIKey(r)
		if cred == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="action-firewall-console"`)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		approver, err := s.opts.ApproverAuth.AuthenticateApprover(r.Context(), cred)
		if err != nil || approver.ApproverID == "" || !envelope.ValidIdentifier(approver.TenantID) { // the tenant ~installation is nobody's
			w.Header().Set("WWW-Authenticate", `Bearer realm="action-firewall-console"`)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		next(w, r, approver)
	})
}

// ---------------------------------------------------------------------------
// Console metadata & statistics

func (s *Server) handleMeta(w http.ResponseWriter, _ *http.Request, approver identity.ApproverIdentity) {
	visible := s.opts.Service.VisibleTo(approver.TenantID)
	policies := make([]map[string]any, 0, len(visible))
	for _, reg := range visible {
		d := reg.Engine.Definition()
		watchVer, pubWatches := s.opts.Service.PublicWatchSummaries(approver.TenantID, d.Tool.Name)
		policies = append(policies, map[string]any{
			"tool":           d.Tool.Name,
			"tool_version":   d.Tool.Version,
			"target_type":    d.TargetType,
			"policy_path":    reg.PolicyPath,
			"policy_version": reg.Engine.Version(),
			"rule_count":     reg.Engine.Count(),
			"watch_version":  watchVer,
			"watch_count":    len(pubWatches),
		})
	}
	resp := map[string]any{
		"version":      s.version(),
		"demo_mode":    s.opts.DemoMode,
		"shadow_mode":  s.opts.Service.ShadowMode(),
		"storage_mode": s.storageMode(),
		"approver":     approver,
		"policies":     policies,
	}
	if s.opts.DemoMode && s.opts.Demo != nil {
		ws := s.opts.Demo.WorkspaceForTenant(approver.TenantID)
		roles := s.opts.Demo.RolesForWorkspace(ws)
		sanitized := make([]DemoRole, 0, len(roles))
		for _, r := range roles {
			r.TenantID = approver.TenantID
			r.Token = "" // Never return reusable tokens from /api/v1/meta.
			sanitized = append(sanitized, r)
		}
		resp["demo_workspace"] = ws
		resp["demo_workspaces"] = s.opts.Demo.Workspaces()
		resp["demo_roles"] = sanitized
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	counts, err := s.opts.Service.Store().CountByState(r.Context(), approver.TenantID)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	byState := make(map[string]int64, len(counts))
	var total int64
	for st, n := range counts {
		byState[string(st)] = n
		total += n
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tenant_id": approver.TenantID,
		"total":     total,
		"by_state":  byState,
		"eval":      s.opts.Service.EvalStats(approver.TenantID),
	})
}

// ---------------------------------------------------------------------------
// Intents listing, detail and lifecycle disposition

type intentSummary struct {
	AgentID                  string          `json:"agent_id,omitempty"`
	ActorType                string          `json:"actor_type,omitempty"`
	RequestID                string          `json:"request_id,omitempty"`
	TenantID                 string          `json:"tenant_id"`
	ActionID                 string          `json:"action_id"`
	ActorID                  string          `json:"actor_id"`
	SubjectID                string          `json:"subject_id,omitempty"`
	ToolName                 string          `json:"tool_name"`
	IdempotencyKey           string          `json:"idempotency_key"`
	ActionHash               string          `json:"action_hash"`
	PolicyVersion            string          `json:"policy_version"`
	State                    staging.State   `json:"state"`
	FailureClass             string          `json:"failure_class,omitempty"`
	FailureReason            string          `json:"failure_reason,omitempty"`
	RequiredRoutes           []string        `json:"required_routes"`
	FactSnapshotHash         string          `json:"fact_snapshot_hash,omitempty"`
	FactSourceVersion        string          `json:"fact_source_version,omitempty"`
	FactSnapshot             json.RawMessage `json:"fact_snapshot,omitempty"`
	ExecutorID               string          `json:"executor_id,omitempty"`
	ExecutionAttemptID       string          `json:"execution_attempt_id,omitempty"`
	ApprovedAt               *time.Time      `json:"approved_at,omitempty"`
	ExpiresAt                time.Time       `json:"expires_at"`
	ManualResolvedBy         string          `json:"manual_resolved_by,omitempty"`
	ManualResolvedAt         *time.Time      `json:"manual_resolved_at,omitempty"`
	ManualResolveEvidenceRef string          `json:"manual_resolve_evidence_ref,omitempty"`
	QuarantineReviewedBy     string          `json:"quarantine_reviewed_by,omitempty"`
	QuarantineReviewReason   string          `json:"quarantine_review_reason,omitempty"`
	QuarantineReviewedAt     *time.Time      `json:"quarantine_reviewed_at,omitempty"`
	ApprovalRound            uint32          `json:"approval_round"`
	RoundStartedAt           *time.Time      `json:"round_started_at,omitempty"`
	EscalatedAt              *time.Time      `json:"escalated_at,omitempty"`
	ClaimCount               uint32          `json:"claim_count"`
	ReconcileCount           uint32          `json:"reconcile_count"`
	NextRunAt                *time.Time      `json:"next_run_at,omitempty"`
	LeaseUntil               *time.Time      `json:"lease_until,omitempty"`
	Version                  uint64          `json:"version"`
	CreatedAt                time.Time       `json:"created_at"`
	UpdatedAt                time.Time       `json:"updated_at"`
	Action                   json.RawMessage `json:"action,omitempty"`
	Result                   json.RawMessage `json:"result,omitempty"`
}

type grantView struct {
	RouteID       string    `json:"route_id"`
	Round         uint32    `json:"round"`
	ActionHash    string    `json:"action_hash"`
	PolicyVersion string    `json:"policy_version"`
	ApprovedBy    string    `json:"approved_by"`
	OnBehalfOf    string    `json:"on_behalf_of,omitempty"`
	DelegationID  string    `json:"delegation_id,omitempty"`
	TokenID       string    `json:"token_id,omitempty"`
	TokenHash     string    `json:"token_hash,omitempty"`
	ApprovedAt    time.Time `json:"approved_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type attemptView struct {
	AttemptID           string          `json:"attempt_id"`
	WorkerID            string          `json:"worker_id"`
	CreatedAt           time.Time       `json:"created_at"`
	SentAt              *time.Time      `json:"sent_at,omitempty"`
	CredentialExpiresAt time.Time       `json:"credential_expires_at"`
	FinishedAt          *time.Time      `json:"finished_at,omitempty"`
	Outcome             string          `json:"outcome,omitempty"`
	OutcomeDetail       json.RawMessage `json:"outcome_detail,omitempty"`
	Late                bool            `json:"late"`
	QueryCount          uint32          `json:"query_count"`
	LastQueryAt         *time.Time      `json:"last_query_at,omitempty"`
	LastQueryResult     string          `json:"last_query_result,omitempty"`
}

func toIntentSummary(it staging.Intent, includePayload bool) intentSummary {
	out := intentSummary{
		TenantID:                 it.TenantID,
		ActionID:                 it.ActionID,
		ActorID:                  it.ActorID,
		SubjectID:                it.SubjectID,
		ToolName:                 it.ToolName,
		IdempotencyKey:           it.IdempotencyKey,
		ActionHash:               it.ActionHash,
		PolicyVersion:            it.PolicyVersion,
		State:                    it.State,
		FailureClass:             it.FailureClass,
		FailureReason:            it.FailureReason,
		RequiredRoutes:           it.RequiredRoutes,
		FactSnapshotHash:         it.FactSnapshotHash,
		FactSourceVersion:        it.FactSourceVersion,
		ExecutorID:               it.ExecutorID,
		ExecutionAttemptID:       it.ExecutionAttemptID,
		ApprovedAt:               it.ApprovedAt,
		ExpiresAt:                it.ExpiresAt,
		ManualResolvedBy:         it.ManualResolvedBy,
		ManualResolvedAt:         it.ManualResolvedAt,
		ManualResolveEvidenceRef: it.ManualResolveEvidenceRef,
		QuarantineReviewedBy:     it.QuarantineReviewedBy,
		QuarantineReviewReason:   it.QuarantineReviewReason,
		QuarantineReviewedAt:     it.QuarantineReviewedAt,
		ApprovalRound:            max(it.ApprovalRound, 1),
		RoundStartedAt:           it.RoundStartedAt,
		EscalatedAt:              it.EscalatedAt,
		ClaimCount:               it.ClaimCount,
		ReconcileCount:           it.ReconcileCount,
		NextRunAt:                it.NextRunAt,
		LeaseUntil:               it.LeaseUntil,
		Version:                  it.Version,
		CreatedAt:                it.CreatedAt,
		UpdatedAt:                it.UpdatedAt,
	}
	if out.RequiredRoutes == nil {
		out.RequiredRoutes = []string{}
	}
	if includePayload {
		var e envelope.ActionEnvelope
		if json.Unmarshal(it.ActionPayload, &e) == nil {
			out.ActorType = redact.Text(e.TrustedContext.Actor.Type)
			out.RequestID = redact.Text(e.RequestID)
			if agent := e.TrustedContext.Agent; agent != nil {
				out.AgentID = redact.Text(agent.ID)
			}
		}
		out.Action = firewall.ShownAction(it)
		out.Result = redact.JSON(it.ResultPayload)
		out.FactSnapshot = redact.JSON(it.FactSnapshot)
	}
	out.FailureReason = redact.Text(out.FailureReason)
	out.ManualResolveEvidenceRef = redact.Text(out.ManualResolveEvidenceRef)
	out.QuarantineReviewReason = redact.Text(out.QuarantineReviewReason)
	return out
}

// listed is an action as the lists show it: with ?include=action also what the
// agent asked for, so that one can tell two refunds apart.
func listed(r *http.Request, it staging.Intent) intentSummary {
	out := toIntentSummary(it, false)
	if r.URL.Query().Get("include") == "action" {
		out.Action = firewall.ShownAction(it)
	}
	return out
}

func (s *Server) handleListIntents(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	if q.Has("view") || q.Has("q") || q.Has("scenario_id") {
		s.handleQueue(w, r, approver)
		return
	}
	items, total, err := s.opts.Service.Store().ListIntents(r.Context(), ports.ListIntentsFilter{
		TenantID: approver.TenantID,
		State:    staging.State(strings.TrimSpace(q.Get("state"))),
		ToolName: strings.TrimSpace(q.Get("tool_name")),
		ActorID:  strings.TrimSpace(q.Get("actor_id")),
		Limit:    limit,
		Offset:   offset,
	})
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	views := make([]intentSummary, 0, len(items))
	for _, it := range items {
		views = append(views, listed(r, it))
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "items": views})
}

func (s *Server) handleGetIntent(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	actionID := r.PathValue("action_id")
	it, err := s.opts.Service.Store().GetIntent(r.Context(), approver.TenantID, actionID)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	grants, err := s.opts.Service.Store().ListGrants(r.Context(), approver.TenantID, actionID)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	attempts, err := s.opts.Service.Store().ListAttempts(r.Context(), approver.TenantID, actionID)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	assigned, err := s.opts.Service.Store().ListReassignments(r.Context(), approver.TenantID, actionID)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	who, err := s.reviewer(r.Context(), approver)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	history := make([]reassignmentView, 0, len(assigned))
	for _, a := range assigned {
		history = append(history, toReassignmentView(a))
	}
	slices.SortStableFunc(history, func(a, b reassignmentView) int { return cmp.Compare(a.Round, b.Round) })
	routes := s.opts.Service.RouteReviews(it, grants, assigned, who)
	gv := make([]grantView, 0, len(grants))
	for _, g := range grants {
		gv = append(gv, grantView{
			RouteID: g.RouteID, Round: max(g.Round, 1), ActionHash: g.ActionHash, PolicyVersion: g.PolicyVersion,
			ApprovedBy: g.ApprovedBy, OnBehalfOf: g.OnBehalfOf, DelegationID: g.DelegationID, TokenID: g.TokenID, TokenHash: g.TokenHash,
			ApprovedAt: g.ApprovedAt, ExpiresAt: g.ExpiresAt,
		})
	}
	av := make([]attemptView, 0, len(attempts))
	for _, a := range attempts {
		av = append(av, attemptView{
			AttemptID: a.AttemptID, WorkerID: a.WorkerID, CreatedAt: a.CreatedAt, SentAt: a.SentAt, CredentialExpiresAt: a.CredentialExpiresAt,
			FinishedAt: a.FinishedAt, Outcome: string(a.Outcome), OutcomeDetail: redact.JSON(a.OutcomeDetail), Late: a.Late,
			QueryCount: a.QueryCount, LastQueryAt: a.LastQueryAt, LastQueryResult: a.LastQueryResult,
		})
	}
	told, err := s.opts.Service.Explain(r.Context(), it)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	alerts, watchPreviews, alertErr := s.alertsForIntentView(r.Context(), approver, it)
	detail := map[string]any{
		"intent":          toIntentSummary(it, true),
		"approval_grants": gv,
		"attempts":        av,
		"routes":          routeViews(routes),
		"reassignments":   history,
		"manual_actions":  manualActions(approver, who, it, routes, s.opts.Service.OpenReviews(it, grants, attempts, approver.ApproverID)),
	}
	if s.opts.DemoMode && s.opts.Demo != nil {
		detail["demo_reviewers"] = s.demoReviewers(approver, it, grants, assigned, attempts)
	}
	if len(routes) == 0 && slices.ContainsFunc(it.RequiredRoutes, staging.MemberRoute) {
		if rules, err := staging.ParseApprovalRules(it.ApprovalRules); err == nil {
			labels := map[string]staging.MemberSlot{}
			for route, rule := range rules.Routes {
				if rule.Member != nil {
					labels[route] = *rule.Member
				}
			}
			detail["member_steps"] = labels
		}
	}
	if alertErr != nil {
		// Alert history is supplemental. Its store cannot block disposition.
		detail["alerts_unavailable"] = true
	} else if len(alerts) > 0 {
		detail["alerts"] = alerts
	}
	if previews := s.notificationPreviews(it); len(previews) > 0 {
		detail["notification_previews"] = previews
	}
	if len(watchPreviews) > 0 {
		detail["watch_notification_previews"] = watchPreviews
	}
	if len(told.Limits) > 0 {
		detail["limits"] = told.Limits
	}
	if told.Inspection != nil {
		detail["inspection"] = told.Inspection
	}
	writeJSON(w, http.StatusOK, detail)
}

// manualActions names what the approver may do now. It is a hint for the console;
// every endpoint checks again. "resolve_not_applied" is resolve-unknown with the
// outcome NOT_APPLIED, "close_quarantine" is release-quarantine with mode reject.
func manualActions(approver identity.ApproverIdentity, who firewall.Reviewer, it staging.Intent, routes []firewall.RouteReview, open firewall.Reviews) []string {
	out := []string{}
	for _, action := range []struct {
		name string
		may  bool
	}{
		{"approve", slices.ContainsFunc(routes, mayApproveRoute)},
		{"reject", open.Reject && (canReject(approver, it, routes) || mayRejectWith(who, it))},
		{"release_quarantine", open.Release && canReviewQuarantine(approver)},
		{"close_quarantine", open.Close && canReviewQuarantine(approver)},
		{"resolve_unknown", open.Resolve && canResolveUnknown(approver)},
		{"resolve_not_applied", open.ResolveNotApplied && canResolveUnknown(approver)},
	} {
		if action.may {
			out = append(out, action.name)
		}
	}
	return out
}

func canReject(approver identity.ApproverIdentity, it staging.Intent, routes []firewall.RouteReview) bool {
	if slices.ContainsFunc(it.RequiredRoutes, staging.MemberRoute) {
		return slices.ContainsFunc(routes, func(r firewall.RouteReview) bool { return r.Own })
	}
	return approver.CanManage || approver.CanApproveRoute("*") || slices.ContainsFunc(it.RequiredRoutes, approver.CanApproveRoute)
}

func canReviewQuarantine(approver identity.ApproverIdentity) bool {
	return approver.CanManage || approver.CanApproveRoute("quarantine") || approver.CanApproveRoute("*")
}

func canResolveUnknown(approver identity.ApproverIdentity) bool {
	return approver.CanManage || approver.CanApproveRoute("*")
}

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	actionID := r.PathValue("action_id")
	var body struct {
		RouteID string `json:"route_id"`
		Comment string `json:"comment,omitempty"`
		Token   string `json:"token,omitempty"`
		// The approval_round that the approver was shown.
		ExpectedRound *uint32 `json:"expected_round,omitempty"`
		// A delegation whose right is used instead of the own one.
		DelegationID string `json:"delegation_id,omitempty"`
	}
	if err := decodeStrictJSON(r.Body, 16<<10, &body); err != nil || body.RouteID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "route_id is required"})
		return
	}
	if staging.MemberRoute(body.RouteID) {
		if body.DelegationID != "" || !canBeNamed(approver) {
			writeStoreError(w, r, ports.ErrMemberApproval)
			return
		}
		it, err := s.opts.Service.Store().GetIntent(r.Context(), approver.TenantID, actionID)
		if err != nil {
			writeStoreError(w, r, err)
			return
		}
		reviews, err := s.reviewRights(r, approver, it)
		if err != nil {
			writeStoreError(w, r, err)
			return
		}
		if !slices.ContainsFunc(reviews, func(review firewall.RouteReview) bool { return review.RouteID == body.RouteID && review.Own }) {
			writeStoreError(w, r, ports.ErrMemberApproval)
			return
		}
	} else if body.DelegationID == "" && !approver.CanApproveRoute(body.RouteID) {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":    "forbidden",
			"detail":   fmt.Sprintf("approver %q is not authorized for route %q", approver.ApproverID, body.RouteID),
			"route_id": body.RouteID,
		})
		return
	}
	lent, err := s.actingFor(r.Context(), approver, body.DelegationID, body.RouteID)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	token := body.Token
	if token != "" {
		// Strictly bind external token claims to body.RouteID AND caller RBAC.
		claims, err := s.opts.Service.VerifyApprovalToken(token, approver.TenantID, actionID)
		if err != nil {
			s.opts.Service.RefusedToken(r.Context(), firewall.ApprovalCallback{TenantID: approver.TenantID, ActionID: actionID,
				ApprovedBy: approver.ApproverID, Token: token}, err)
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_approval_token"})
			return
		}
		if claims.RouteID != body.RouteID {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":    "forbidden",
				"detail":   "approval token route does not match requested route or caller permissions",
				"route_id": body.RouteID,
			})
			return
		}
	} else {
		token, err = s.opts.Service.IssueApprovalToken(r.Context(), approver.TenantID, actionID, body.RouteID)
		if err != nil {
			writeStoreError(w, r, err)
			return
		}
	}
	sub, err := s.opts.Service.ApproveAndExecute(r.Context(), firewall.ApprovalCallback{
		TenantID:   approver.TenantID,
		ActionID:   actionID,
		ApprovedBy: approver.ApproverID,
		For:        lent,
		Token:      token,
		SeenRound:  body.ExpectedRound,
	})
	if err != nil {
		writeReviewError(w, r, sub, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"action_id":        sub.ActionID,
		"intent":           toIntentSummary(sub.Intent, true),
		"evaluation":       sub.Evaluation,
		"shadow_mode":      s.opts.Service.ShadowMode(),
		"executed":         sub.Executed,
		"message":          sub.Message,
		"execution_result": redact.JSON(sub.ExecutionResult),
		"audit_error":      redact.Text(sub.AuditError),
	})
}

func (s *Server) handleReject(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	actionID := r.PathValue("action_id")
	var body struct {
		Reason string `json:"reason"`
		// Needed only by somebody without any of the required routes.
		DelegationID string `json:"delegation_id,omitempty"`
	}
	if err := decodeStrictJSON(r.Body, 16<<10, &body); err != nil || strings.TrimSpace(body.Reason) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "reason is required"})
		return
	}
	// Verify the caller is authorized for at least one required route (or manages the tenant).
	current, err := s.opts.Service.Store().GetIntent(r.Context(), approver.TenantID, actionID)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	lent, err := s.actingFor(r.Context(), approver, body.DelegationID, "")
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	var reviews []firewall.RouteReview
	if slices.ContainsFunc(current.RequiredRoutes, staging.MemberRoute) {
		reviews, err = s.reviewRights(r, approver, current)
		if err != nil {
			writeStoreError(w, r, err)
			return
		}
	}
	if body.DelegationID == "" && !canReject(approver, current, reviews) {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":  "forbidden",
			"detail": "approver is not authorized to reject this intent's required routes",
		})
		return
	}
	it, err := s.opts.Service.RejectAt(r.Context(), approver.TenantID, actionID, approver.ApproverID, lent, redact.Text(strings.TrimSpace(body.Reason)), &current.Version)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"intent": toIntentSummary(it, true)})
}

func (s *Server) handleReleaseQuarantine(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	actionID := r.PathValue("action_id")
	var body struct {
		Mode   string `json:"mode"` // "recheck" | "reject"
		Reason string `json:"reason"`
		// The version of the action that the reviewer was shown.
		ExpectedVersion *uint64 `json:"expected_version,omitempty"`
	}
	if err := decodeStrictJSON(r.Body, 16<<10, &body); err != nil || strings.TrimSpace(body.Reason) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "mode and reason are required"})
		return
	}
	if !canReviewQuarantine(approver) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "approver is not authorized to review quarantined intents"})
		return
	}
	sub, err := s.opts.Service.ReleaseQuarantine(r.Context(), firewall.QuarantineReview{TenantID: approver.TenantID, ActionID: actionID,
		Mode: body.Mode, ReviewedBy: approver.ApproverID, Reason: body.Reason, SeenVersion: body.ExpectedVersion})
	if err != nil {
		writeReviewError(w, r, sub, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"action_id":        sub.ActionID,
		"intent":           toIntentSummary(sub.Intent, true),
		"evaluation":       sub.Evaluation,
		"shadow_mode":      s.opts.Service.ShadowMode(),
		"executed":         sub.Executed,
		"message":          sub.Message,
		"execution_result": redact.JSON(sub.ExecutionResult),
		"audit_error":      redact.Text(sub.AuditError),
	})
}

func (s *Server) handleResolveUnknown(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	actionID := r.PathValue("action_id")
	var body struct {
		Outcome     string `json:"outcome"`      // "SUCCEEDED" | "FAILED" | "NOT_APPLIED"
		Reason      string `json:"reason"`       // human reconciliation note
		EvidenceRef string `json:"evidence_ref"` // required external query / receipt reference
	}
	if err := decodeStrictJSON(r.Body, 16<<10, &body); err != nil ||
		strings.TrimSpace(body.Reason) == "" || strings.TrimSpace(body.EvidenceRef) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "outcome, reason, and evidence_ref are required"})
		return
	}
	if !canResolveUnknown(approver) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "approver is not authorized to resolve UNKNOWN intents"})
		return
	}
	it, err := s.opts.Service.ResolveUnknown(
		r.Context(),
		approver.TenantID,
		actionID,
		ports.Resolution(body.Outcome),
		approver.ApproverID,
		redact.Text(strings.TrimSpace(body.Reason)),
		redact.Text(strings.TrimSpace(body.EvidenceRef)),
	)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"intent": toIntentSummary(it, true)})
}

// ---------------------------------------------------------------------------
// Policy inspection, validation & replay

// policyView tells where the policy comes from.
func policyView(item map[string]any, reg firewall.ActionRegistration) {
	p := reg.Policy()
	item["source"], item["seq"] = policySource(p.ReleaseID), p.Seq
	if p.ReleaseID != "" {
		item["release_id"], item["file_ignored"] = p.ReleaseID, p.FileIgnored
	}
	if p.Unavailable != nil { // rules and yaml are those of the file, which decides nothing
		item["unavailable"] = true
	}
}

// bundleView adds what a bundle says to the description of its policy. Endpoints and
// the names of token variables stay on the server.
func bundleView(item map[string]any, reg firewall.ActionRegistration, tenantID string) {
	if limits := reg.Engine.Limits(); len(limits) > 0 {
		for i := range limits {
			limits[i] = limits[i].Canonical()
		}
		item["limits"] = limits
	}
	if inspector := reg.Engine.Inspector(); inspector != nil {
		item["inspect"] = inspector.Config().Canonical()
	}
	b, ok := reg.Bundle()
	if !ok {
		return
	}
	item["access"] = accessView(b.Access, tenantID)
	approval := map[string]any{"distinct_approvers": b.Approval.DistinctApprovers, "allow_self_approval": b.Approval.AllowSelfApproval}
	if e := b.Escalation; e.After > 0 {
		approval["escalate_after"], approval["escalate_notify"] = e.After.String(), e.Notify
	}
	item["approval"] = approval
	item["executor_protocol"] = b.Executor.Protocol
	if b.Facts != nil {
		item["facts_protocol"] = b.Facts.Protocol
	}
}

// accessView leaves out what belongs to other tenants. Callers have no tenant in a
// bundle, so those of a shared one are only counted.
func accessView(access bundle.Access, tenantID string) map[string]any {
	view := map[string]any{"tenants": []string{tenantID}}
	if slices.Contains(access.Tenants, bundle.Everyone) {
		view["tenants"] = []string{bundle.Everyone}
	}
	if slices.Equal(access.Tenants, []string{tenantID}) || slices.Contains(access.Callers, bundle.Everyone) {
		view["callers"] = access.Callers
	} else {
		view["caller_count"] = len(access.Callers)
	}
	return view
}

func (s *Server) handleActivePolicies(w http.ResponseWriter, _ *http.Request, approver identity.ApproverIdentity) {
	visible := s.opts.Service.VisibleTo(approver.TenantID)
	items := make([]map[string]any, 0, len(visible))
	for _, reg := range visible {
		d := reg.Engine.Definition()
		item := map[string]any{
			"tool":             d.Tool.Name,
			"tool_version":     d.Tool.Version,
			"target_type":      d.TargetType,
			"policy_path":      reg.PolicyPath,
			"policy_version":   reg.Engine.Version(),
			"rule_count":       reg.Engine.Count(),
			"rules":            reg.Engine.RuleSummaries(),
			"member_approvals": reg.WorkspaceScoped() || s.opts.DemoMode,
			"yaml":             reg.Engine.SourceYAML(),
			"policy_scope":     policyScope(reg),
		}
		if name, _ := reg.GateLabel(); name != "" {
			item["display_name"] = name
		}
		policyView(item, reg)
		bundleView(item, reg, approver.TenantID)
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": items})
}

func (s *Server) handleValidatePolicy(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	var body struct {
		Tool string `json:"tool"`
		YAML string `json:"yaml"`
	}
	if err := decodeStrictJSON(r.Body, 128<<10, &body); err != nil || body.YAML == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "yaml is required"})
		return
	}
	reg, ok := s.pickRegistration(approver.TenantID, body.Tool)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "tool is not registered"})
		return
	}
	engine, err := reg.Engine.Draft([]byte(body.YAML))
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"valid":  false,
			"error":  "policy_invalid",
			"detail": sanitizeDiagnostic(err),
		})
		return
	}
	if !s.validateMembers(w, approver, reg, engine, s.opts.DemoMode) {
		return
	}
	if err := s.opts.Service.ValidateNotifyChannels(engine.NotifyChannels()); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"valid":  false,
			"error":  "unknown_notify_channel",
			"detail": sanitizeDiagnostic(err),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":          true,
		"tool":           engine.Definition().Tool.Name,
		"policy_version": engine.Version(),
		"rule_count":     engine.Count(),
		"rules":          engine.RuleSummaries(),
	})
}

func (s *Server) handleReplay(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	var body struct {
		Tool        string `json:"tool"`
		DraftYAML   string `json:"draft_yaml"`
		FixtureName string `json:"fixture_name,omitempty"`
		CasesJSONL  string `json:"cases_jsonl,omitempty"`
	}
	if err := decodeStrictJSON(r.Body, 1<<20, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid replay request"})
		return
	}
	reg, ok := s.pickRegistration(approver.TenantID, body.Tool)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "tool is not registered"})
		return
	}
	var cand *policy.Engine
	if strings.TrimSpace(body.DraftYAML) != "" {
		var err error
		cand, err = reg.Engine.Draft([]byte(body.DraftYAML))
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"error":  "draft_policy_invalid",
				"detail": sanitizeDiagnostic(err),
			})
			return
		}
	}
	var raw []byte
	if strings.TrimSpace(body.CasesJSONL) != "" {
		raw = []byte(body.CasesJSONL)
	} else if s.opts.Fixtures != nil {
		name := body.FixtureName
		if name == "" {
			name = reg.Engine.Definition().Tool.Name
		}
		var err error
		raw, err = s.opts.Fixtures(name)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "fixture_not_found"})
			return
		}
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "cases_jsonl is required"})
		return
	}
	fixtures, err := policy.LoadReplayFixtures(bytes.NewReader(raw), "")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_fixtures"})
		return
	}
	report := policy.Replay(r.Context(), reg.Engine, cand, fixtures)
	writeJSON(w, http.StatusOK, report)
}

// pickRegistration finds a tool that the tenant may know about, the first one if tool
// is empty.
func (s *Server) pickRegistration(tenantID, tool string) (firewall.ActionRegistration, bool) {
	for _, reg := range s.opts.Service.VisibleTo(tenantID) {
		if tool == "" || reg.Engine.Definition().Tool.Name == tool {
			return reg, true
		}
	}
	return firewall.ActionRegistration{}, false
}

// ---------------------------------------------------------------------------
// Audit search & export, see history.go

func auditQueryFromRequest(r *http.Request, tenantID string) audit.Query {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	return audit.Query{
		TenantID:  tenantID,
		ActionID:  strings.TrimSpace(q.Get("action_id")),
		EventType: strings.TrimSpace(q.Get("event_type")),
		ActorID:   strings.TrimSpace(q.Get("actor_id")),
		Tool:      strings.TrimSpace(q.Get("tool")),
		State:     strings.TrimSpace(q.Get("state")),
		Decision:  strings.TrimSpace(q.Get("decision")),
		Limit:     limit,
		Offset:    offset,
	}
}

// ---------------------------------------------------------------------------
// Optional Demo Playground endpoints (only mounted when DemoMode=true)

func (s *Server) handleDemoSession(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID string `json:"tenant_id,omitempty"`
		Role     string `json:"role,omitempty"`
	}
	if err := decodeStrictJSON(r.Body, 4<<10, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	role, token, err := s.opts.Demo.IssueSession(strings.TrimSpace(body.TenantID), strings.TrimSpace(body.Role))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown_demo_role"})
		return
	}
	role.Token = ""
	writeJSON(w, http.StatusOK, map[string]any{
		"tenant_id": role.Workspace,
		"role":      role,
		"token":     token,
	})
}

func (s *Server) handleDemoState(w http.ResponseWriter, r *http.Request, a identity.ApproverIdentity) {
	state, err := s.opts.Demo.State(r.Context(), a.TenantID)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "demo_state_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, state)
}

func (s *Server) handleDemoTrigger(w http.ResponseWriter, r *http.Request, a identity.ApproverIdentity) {
	var body struct {
		ScenarioID string `json:"scenario_id"`
	}
	if err := decodeStrictJSON(r.Body, 16<<10, &body); err != nil || body.ScenarioID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "scenario_id is required"})
		return
	}
	result, err := s.opts.Demo.Trigger(r.Context(), a.TenantID, body.ScenarioID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "demo_trigger_failed"})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleDemoReset(w http.ResponseWriter, r *http.Request, a identity.ApproverIdentity) {
	result, err := s.opts.Demo.Reset(r.Context(), a.TenantID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "demo_reset_failed"})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// ---------------------------------------------------------------------------
// Helpers

func bearerOrAPIKey(r *http.Request) string {
	if auth := r.Header.Get("Authorization"); auth != "" {
		return auth
	}
	return r.Header.Get("X-API-Key")
}

func decodeStrictJSON(r io.Reader, limit int64, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func writeSubmitError(w http.ResponseWriter, r *http.Request, traceID string, err error) {
	kind, code := firewall.ClassifySubmitError(err)
	status := http.StatusBadRequest
	switch kind {
	case firewall.ErrorInvalid:
	case firewall.ErrorUnauthenticated:
		status = http.StatusUnauthorized
		w.Header().Set("WWW-Authenticate", `Bearer realm="action-firewall"`)
	case firewall.ErrorUnknownTool:
		status = http.StatusNotFound
	case firewall.ErrorConflict:
		status = http.StatusConflict
	default:
		writeUnavailable(w, r, traceID, err)
		return
	}
	writeJSON(w, status, map[string]any{"error": code})
}

// writeUnavailable answers an internal failure. The cause is only logged; the
// trace id lets an operator find it.
func writeUnavailable(w http.ResponseWriter, r *http.Request, traceID string, err error) {
	firewall.LogInternalError(r.Method+" "+r.URL.Path, traceID, err)
	code := "temporarily_unavailable"
	if errors.Is(err, firewall.ErrPolicyUnavailable) {
		code = "policy_unavailable"
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": code, "trace_id": traceID})
}

// writeReviewError answers a review that permitted an action or was refused. If the
// facts could not be checked again, the decision counts, but nothing was sent and the
// action is in quarantine.
func writeReviewError(w http.ResponseWriter, r *http.Request, sub firewall.Submission, err error) {
	if errors.Is(err, firewall.ErrRecheckFailed) {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "recheck_failed", "intent": toIntentSummary(sub.Intent, true)})
		return
	}
	writeStoreError(w, r, err)
}

func writeStoreError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, firewall.ErrSelfApprovalForbidden), errors.Is(err, ports.ErrSelfApproval):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "SELF_APPROVAL_FORBIDDEN"})
	case errors.Is(err, firewall.ErrSelfReviewForbidden):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "SELF_REVIEW_FORBIDDEN"})
	case errors.Is(err, ports.ErrSameApprover):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "SAME_APPROVER_FORBIDDEN"})
	case errors.Is(err, ports.ErrDelegationInvalid):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "delegation_invalid"})
	case errors.Is(err, ports.ErrDelegationEnded):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "delegation_ended"})
	case errors.Is(err, ports.ErrMemberApproval):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "member_approval_forbidden"})
	case errors.Is(err, ports.ErrReassigned):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "route_reassigned"})
	case errors.Is(err, firewall.ErrPolicyChanged):
		// The action is about to be evaluated again. The page has to be loaded again.
		writeJSON(w, http.StatusConflict, map[string]any{"error": "policy_changed"})
	case errors.Is(err, ports.ErrCredentialLive):
		// The request may still be applied. Asking again later helps.
		writeJSON(w, http.StatusConflict, map[string]any{"error": "execution_may_still_be_applied"})
	case errors.Is(err, ports.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	case errors.Is(err, ports.ErrTokenReused):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "token_reused"})
	case errors.Is(err, ports.ErrExpired):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "intent_expired"})
	case errors.Is(err, ports.ErrConflict):
		var ce *ports.ConflictError
		payload := map[string]any{"error": "state_conflict"}
		if errors.As(err, &ce) {
			payload["current_state"] = ce.Current
			payload["current_version"] = ce.CurrentVersion
		}
		writeJSON(w, http.StatusConflict, payload)
	case errors.Is(err, staging.ErrUnknownExecution):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown_execution_not_retryable"})
	case errors.Is(err, staging.ErrInvalidTransition):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_state_transition"})
	case errors.Is(err, ports.ErrInvalidRoute):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_approval_route"})
	case errors.Is(err, ports.ErrGrantMismatch):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "grant_mismatch"})
	case errors.Is(err, staging.ErrInvalidToken):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_approval_token"})
	case errors.Is(err, ports.ErrInvalidInput):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_input"})
	default:
		writeUnavailable(w, r, firewall.NewTraceID(), err)
	}
}

func sanitizeDiagnostic(err error) string {
	if err == nil {
		return ""
	}
	msg := redact.Text(err.Error())
	// Strip absolute or relative file path leaks and internal wrapper details.
	if strings.Contains(msg, "/") || strings.Contains(msg, `\`) || strings.Contains(strings.ToLower(msg), "open ") {
		return "policy compilation failed"
	}
	if cut := 256; len(msg) > cut {
		for !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = msg[:cut]
	}
	return msg
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
