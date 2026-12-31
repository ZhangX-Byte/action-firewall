package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
)

// Policy releases (ADR 0001 section 11). They are the same for all tenants, so they have
// a right of their own.

const (
	maxActivations = 50
	retryAfter     = "5" // seconds
)

func (s *Server) mountReleases() {
	s.mux.Handle("POST /api/v1/policies/impact", s.requireApprover(s.handleImpact))
	const one = "/api/v1/policies/releases/{tool}/{release_id}"
	admin := func(next approverHandler) http.Handler {
		return s.requireApprover(func(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
			tool := r.PathValue("tool")
			if r.Method == "GET" && tool == "" {
				tool = strings.TrimSpace(r.URL.Query().Get("tool"))
			}
			if tool != "" && !s.canReleaseTool(approver, tool) || tool == "" && !approver.PolicyAdmin && !(r.Method == "POST" && s.demoGateReviewer(approver)) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "policy_admin_required"})
				return
			}
			next(w, r, approver)
		})
	}
	s.mux.Handle("GET /api/v1/policies/releases", admin(s.handleListReleases))
	s.mux.Handle("POST /api/v1/policies/releases", admin(s.handleCreateRelease))
	s.mux.Handle("GET "+one, admin(s.handleGetRelease))
	svc := s.opts.Service
	s.mux.Handle("POST "+one+"/validate", admin(changeRelease(svc.ValidateRelease)))
	s.mux.Handle("POST "+one+"/shadow", admin(changeRelease(svc.ShadowRelease)))
	s.mux.Handle("POST "+one+"/approve", admin(changeRelease(svc.ApproveRelease)))
	s.mux.Handle("POST "+one+"/reject", admin(changeRelease(svc.RejectRelease)))
	s.mux.Handle("POST "+one+"/activate", admin(activateRelease(svc.ActivateRelease)))
	s.mux.Handle("POST "+one+"/rollback", admin(activateRelease(svc.RollbackRelease)))
}

type releaseView struct {
	Tool          string        `json:"tool"`
	ReleaseID     string        `json:"release_id"`
	Revision      uint64        `json:"revision"`
	State         release.State `json:"state"`
	PolicyVersion string        `json:"policy_version,omitempty"`
	Base          string        `json:"base,omitempty"`
	ReportHash    string        `json:"report_hash,omitempty"`
	Author        string        `json:"author"`
	Reviewer      string        `json:"reviewer,omitempty"`
	ReviewReason  string        `json:"review_reason,omitempty"`
	CreatedAt     time.Time     `json:"created_at"`
	ValidatedAt   *time.Time    `json:"validated_at,omitempty"`
	ShadowSince   *time.Time    `json:"shadow_since,omitempty"`
	ReviewedAt    *time.Time    `json:"reviewed_at,omitempty"`
	UpdatedAt     time.Time     `json:"updated_at"`

	// Not in a list.
	YAML     string          `json:"yaml,omitempty"`
	Report   json.RawMessage `json:"report,omitempty"`
	Findings []string        `json:"findings,omitempty"` // what an approver has to acknowledge
}

// toReleaseView shows a release to a policy admin of one tenant.
func toReleaseView(r release.Release, tenantID string) releaseView {
	view := releaseView{Tool: r.ToolName, ReleaseID: r.ID, Revision: r.Revision, State: r.State, PolicyVersion: r.PolicyVersion, Base: r.Base,
		ReportHash: r.ReportHash, Author: r.Author, Reviewer: r.Reviewer, ReviewReason: r.ReviewReason, CreatedAt: r.CreatedAt,
		ValidatedAt: r.ValidatedAt, ShadowSince: r.ShadowSince, ReviewedAt: r.ReviewedAt, UpdatedAt: r.UpdatedAt, YAML: r.Policy}
	if r.Report != "" {
		var err error
		if view.Report, view.Findings, err = release.ReportFor(r.Report, tenantID); err != nil {
			slog.Error("a stored validation report is unreadable", "tool", r.ToolName, "release_id", r.ID, "error", redact.Text(err.Error()))
		}
	}
	return view
}

type activationView struct {
	Seq         uint64    `json:"seq"`
	Source      string    `json:"source"` // file or console
	ReleaseID   string    `json:"release_id,omitempty"`
	ActivatedBy string    `json:"activated_by"`
	Reason      string    `json:"reason,omitempty"`
	ActivatedAt time.Time `json:"activated_at"`
}

func toActivationView(a release.Activation) activationView {
	return activationView{Seq: a.Seq, Source: policySource(a.ReleaseID), ReleaseID: a.ReleaseID, ActivatedBy: a.By, Reason: a.Reason, ActivatedAt: a.At}
}

func policySource(releaseID string) string {
	if releaseID == "" {
		return "file"
	}
	return "console"
}

type shadowView struct {
	Hour        time.Time `json:"hour"`
	Active      string    `json:"active_decision"`
	Shadow      string    `json:"shadow_decision"`
	Evaluations uint64    `json:"evaluations"`
}

// handleListReleases also returns the activations if it is asked about one tool.
func (s *Server) handleListReleases(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	tool := strings.TrimSpace(q.Get("tool"))
	store := s.opts.Service.Store()
	found, total, err := store.ListReleases(r.Context(), ports.ReleaseFilter{TenantID: approver.TenantID, ToolName: tool,
		State: release.State(strings.TrimSpace(q.Get("state"))), Limit: limit, Offset: offset})
	if err != nil {
		writeReleaseError(w, r, err)
		return
	}
	items := make([]releaseView, 0, len(found))
	for _, rel := range found {
		items = append(items, toReleaseView(rel, approver.TenantID))
	}
	out := map[string]any{"total": total, "items": items}
	if tool != "" {
		history, err := store.ListActivations(r.Context(), tool, maxActivations)
		if err != nil {
			writeReleaseError(w, r, err)
			return
		}
		activations := make([]activationView, 0, len(history))
		for _, a := range history {
			activations = append(activations, toActivationView(a))
		}
		out["activations"] = activations
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetRelease(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	store, tool, id := s.opts.Service.Store(), r.PathValue("tool"), r.PathValue("release_id")
	rel, err := store.GetRelease(r.Context(), tool, id)
	if err != nil {
		writeReleaseError(w, r, err)
		return
	}
	counts, err := store.ShadowCounts(r.Context(), tool, id)
	if err != nil {
		writeReleaseError(w, r, err)
		return
	}
	stats := make([]shadowView, 0, len(counts))
	for _, c := range counts {
		stats = append(stats, shadowView{Hour: c.Hour, Active: c.Active, Shadow: c.Shadow, Evaluations: c.Evaluations})
	}
	writeJSON(w, http.StatusOK, map[string]any{"release": toReleaseView(rel, approver.TenantID), "shadow_stats": stats, "tenant_id": approver.TenantID})
}

func (s *Server) handleCreateRelease(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	var body struct {
		Preview string `json:"preview_id"`
		Handoff string `json:"handoff_id"`
		Tool    string `json:"tool"`
		YAML    string `json:"yaml"`
	}
	if err := decodeStrictJSON(r.Body, 128<<10, &body); err != nil || body.Tool == "" || strings.TrimSpace(body.YAML) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "tool and yaml are required"})
		return
	}
	if !s.canReleaseTool(approver, body.Tool) {
		writeJSON(w, 403, map[string]string{"error": "policy_admin_required"})
		return
	}
	if body.Handoff != "" && (s.opts.DemoMode || body.Preview == "") {
		writeJSON(w, 409, map[string]string{"error": "preview_outdated"})
		return
	}
	if reg, ok := s.pickRegistration(approver.TenantID, body.Tool); ok {
		if candidate, err := reg.Engine.Draft([]byte(body.YAML)); err == nil && !s.validateMembers(w, approver, reg, candidate, false) {
			return
		}
	}
	var expected *release.Head
	if body.Preview != "" {
		expected = s.previews.check(body.Preview, approver, body.Tool, body.YAML, body.Handoff, true)
		if expected == nil {
			writeJSON(w, 409, map[string]string{"error": "preview_outdated"})
			return
		}
	}
	var rel release.Release
	var err error
	if body.Handoff != "" {
		rel, err = s.opts.Service.CreateHandoffDraft(r.Context(), body.Tool, body.YAML, policyAdmin(approver), expected, body.Handoff)
		if errors.Is(err, ports.ErrConflict) {
			writeJSON(w, 409, map[string]string{"error": "handoff_exists", "release_id": body.Handoff})
			return
		}
	} else {
		rel, err = s.opts.Service.CreateReviewedDraft(r.Context(), body.Tool, body.YAML, policyAdmin(approver), expected)
	}
	if err != nil {
		writeReleaseError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"release": toReleaseView(rel, approver.TenantID), "tenant_id": approver.TenantID})
}

func policyAdmin(a identity.ApproverIdentity) firewall.PolicyAdmin {
	return firewall.PolicyAdmin{ID: a.ApproverID, TenantID: a.TenantID}
}

func changeRelease(change func(context.Context, firewall.ReleaseStep) (release.Release, error)) approverHandler {
	return func(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
		var body struct {
			ExpectedRevision *uint64 `json:"expected_revision"`
			Reason           string  `json:"reason,omitempty"`
			// The report_hash whose findings an approver accepts.
			AcknowledgedReport string `json:"acknowledged_report,omitempty"`
		}
		if err := decodeStrictJSON(r.Body, 16<<10, &body); err != nil || body.ExpectedRevision == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "expected_revision is required"})
			return
		}
		rel, err := change(r.Context(), firewall.ReleaseStep{Tool: r.PathValue("tool"), ReleaseID: r.PathValue("release_id"), Revision: *body.ExpectedRevision,
			By: policyAdmin(approver), Reason: body.Reason, Acknowledged: body.AcknowledgedReport})
		if err != nil {
			writeReleaseError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"release": toReleaseView(rel, approver.TenantID)})
	}
}

func activateRelease(activate func(context.Context, firewall.Activation) (ports.Activated, error)) approverHandler {
	return func(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
		var body struct {
			ReplacesSeq *uint64 `json:"replaces_seq"`
			Reason      string  `json:"reason,omitempty"`
		}
		if err := decodeStrictJSON(r.Body, 16<<10, &body); err != nil || body.ReplacesSeq == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "replaces_seq is required"})
			return
		}
		done, err := activate(r.Context(), firewall.Activation{Tool: r.PathValue("tool"), ReleaseID: r.PathValue("release_id"), Replaces: *body.ReplacesSeq,
			By: policyAdmin(approver), Reason: body.Reason})
		if err != nil {
			writeReleaseError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"release": toReleaseView(*done.Release, approver.TenantID), "activation": toActivationView(done.Activation)})
	}
}

func writeReleaseError(w http.ResponseWriter, r *http.Request, err error) {
	var (
		text     *firewall.PolicyTextError
		conflict *ports.ReleaseConflictError
		moved    *ports.PolicyMovedError
		state    *release.TransitionError
	)
	switch {
	case errors.As(err, &text):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "policy_invalid", "detail": sanitizeDiagnostic(text.Err)})
	case errors.As(err, &conflict):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "release_conflict", "current_state": conflict.Current, "current_revision": conflict.Revision})
	case errors.As(err, &moved):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "policy_changed", "current_seq": moved.Seq})
	case errors.As(err, &state):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "invalid_release_state", "current_state": state.From})
	case errors.Is(err, release.ErrTransition):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "invalid_release_state"})
	case errors.Is(err, ports.ErrShadowTaken):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "shadow_taken"})
	case errors.Is(err, release.ErrOutdated):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "validation_outdated"})
	case errors.Is(err, release.ErrNotAcknowledged):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "findings_not_acknowledged"})
	case errors.Is(err, release.ErrSameAuthor):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "SAME_AUTHOR_FORBIDDEN"})
	case errors.Is(err, release.ErrReasonRequired):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "reason_required"})
	case errors.Is(err, release.ErrInvalid):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_input"})
	case errors.Is(err, firewall.ErrValidationRunning):
		w.Header().Set("Retry-After", retryAfter)
		writeJSON(w, http.StatusConflict, map[string]any{"error": "validation_running"})
	case errors.Is(err, ports.ErrPolicyBusy):
		w.Header().Set("Retry-After", retryAfter)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "policy_busy"})
	case errors.Is(err, firewall.ErrUnknownTool):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown_tool"})
	case errors.Is(err, ports.ErrReleaseNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	default:
		writeStoreError(w, r, err)
	}
}
