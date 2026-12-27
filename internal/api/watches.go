package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
)

func (s *Server) mountWatches() {
	watchAdmin := func(next approverHandler) http.Handler {
		return s.requireApprover(func(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
			if !approver.WatchAdmin {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "watch_admin_required"})
				return
			}
			next(w, r, approver)
		})
	}

	// Alert inbox & per-user read state (open to any authenticated tenant approver).
	s.mux.Handle("GET /api/v1/alerts", s.requireApprover(s.handleListAlerts))
	s.mux.Handle("GET /api/v1/alerts/counts", s.requireApprover(s.handleAlertCounts))
	s.mux.Handle("POST /api/v1/alerts/{alert_id}/read", s.requireApprover(s.handleMarkSingleAlertRead))
	s.mux.Handle("POST /api/v1/alerts/read", s.requireApprover(s.handleMarkAlertsRead))

	// Watch rule governance, dual-track replay & bound publish (strictly watch_admin only).
	s.mux.Handle("GET /api/v1/watches", watchAdmin(s.handleListWatches))
	s.mux.Handle("GET /api/v1/watches/{tool_name}", watchAdmin(s.handleGetWatch))
	s.mux.Handle("POST /api/v1/watches/{tool_name}/validate", watchAdmin(s.handleValidateWatch))
	s.mux.Handle("POST /api/v1/watches/{tool_name}/replay", watchAdmin(s.handleReplayWatch))
	s.mux.Handle("POST /api/v1/watches/{tool_name}/publish", watchAdmin(s.handlePublishWatch))
	s.mux.Handle("POST /api/v1/watches/{tool_name}/use-file", watchAdmin(s.handleUseWatchFile))
}

func (s *Server) handleAlertCounts(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	counts, err := s.opts.Service.Store().AlertCounts(r.Context(), approver.TenantID, approver.ApproverID)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, counts)
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	q := r.URL.Query()
	if len(q.Get("q")) > 512 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_alert_filter"})
		return
	}
	sev := strings.ToLower(strings.TrimSpace(q.Get("severity")))
	switch sev {
	case "", "info", "warning", "high", "critical":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_severity"})
		return
	}
	status := ports.AlertNotifyStatus(strings.ToUpper(strings.TrimSpace(q.Get("notify_status"))))
	switch status {
	case "", ports.AlertNotifyNone, ports.AlertNotifyPending, ports.AlertNotifyNotified,
		ports.AlertNotifyPartial, ports.AlertNotifyFailed, ports.AlertNotifySuppressed, ports.AlertNotifyPreview:
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_notify_status"})
		return
	}
	var since *time.Time
	if rawSince := strings.TrimSpace(q.Get("since")); rawSince != "" {
		parsed, err := time.Parse(time.RFC3339, rawSince)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_since"})
			return
		}
		since = &parsed
	}
	unreadOnly := q.Get("unread_only") == "1" || strings.EqualFold(q.Get("unread_only"), "true")
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))

	page, err := s.opts.Service.Store().ListAlerts(r.Context(), ports.AlertQuery{
		TenantID:     approver.TenantID,
		ViewerID:     approver.ApproverID,
		Severity:     sev,
		NotifyStatus: status,
		ToolName:     strings.TrimSpace(q.Get("tool_name")),
		ActionID:     strings.TrimSpace(q.Get("action_id")),
		UnreadOnly:   unreadOnly,
		Search:       strings.TrimSpace(q.Get("q")),
		Since:        since,
		Limit:        limit,
		Offset:       offset,
	})
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	for i := range page.Items {
		page.Items[i] = sanitizeAlertForAPI(page.Items[i])
	}
	writeJSON(w, http.StatusOK, page)
}

func sanitizeAlertForAPI(a ports.ActionAlert) ports.ActionAlert {
	a.WatchName = redact.Text(a.WatchName)
	a.CurrentFailureReason = redact.Text(a.CurrentFailureReason)
	for i := range a.Deliveries {
		a.Deliveries[i].LastError = redact.Text(a.Deliveries[i].LastError)
	}
	return a
}

func (s *Server) handleMarkSingleAlertRead(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	alertID := strings.TrimSpace(r.PathValue("alert_id"))
	if alertID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "alert_id is required"})
		return
	}
	marked, err := s.opts.Service.Store().MarkAlertsRead(r.Context(), ports.MarkAlertsReadInput{
		TenantID:   approver.TenantID,
		ApproverID: approver.ApproverID,
		AlertIDs:   []string{alertID},
		Now:        s.opts.Service.Now(),
	})
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	counts, err := s.opts.Service.Store().AlertCounts(r.Context(), approver.TenantID, approver.ApproverID)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"marked": marked, "counts": counts})
}

func (s *Server) handleMarkAlertsRead(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	var body struct {
		AlertIDs    []string `json:"alert_ids,omitempty"`
		AllFiltered bool     `json:"all_filtered,omitempty"`
		Severity    string   `json:"severity,omitempty"`
		ToolName    string   `json:"tool_name,omitempty"`
		Before      string   `json:"before,omitempty"`
	}
	if err := decodeStrictJSON(r.Body, 64<<10, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	sev := strings.ToLower(strings.TrimSpace(body.Severity))
	switch sev {
	case "", "info", "warning", "high", "critical":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_severity"})
		return
	}
	var before *time.Time
	if raw := strings.TrimSpace(body.Before); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_before"})
			return
		}
		before = &t
	}
	marked, err := s.opts.Service.Store().MarkAlertsRead(r.Context(), ports.MarkAlertsReadInput{
		TenantID:    approver.TenantID,
		ApproverID:  approver.ApproverID,
		AlertIDs:    body.AlertIDs,
		AllFiltered: body.AllFiltered,
		Severity:    sev,
		ToolName:    strings.TrimSpace(body.ToolName),
		Before:      before,
		Now:         s.opts.Service.Now(),
	})
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	counts, err := s.opts.Service.Store().AlertCounts(r.Context(), approver.TenantID, approver.ApproverID)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"marked": marked, "counts": counts})
}

func (s *Server) alertsForIntentView(ctx context.Context, approver identity.ApproverIdentity, it staging.Intent) ([]ports.ActionAlert, []map[string]any, error) {
	alerts, err := s.opts.Service.Store().AlertsForAction(ctx, approver.TenantID, it.ActionID, approver.ApproverID)
	if err != nil {
		return nil, nil, err
	}
	for i := range alerts {
		alerts[i] = sanitizeAlertForAPI(alerts[i])
	}
	previews := s.buildWatchNotificationPreviews(it, alerts)
	return alerts, previews, nil
}

// buildWatchNotificationPreviews renders coalesced Watch notification preview cards
// for an intent's materialized alerts, strictly obeying strictest-wins summary privacy:
// Summary is included ONLY IF every coalesced delivery on that channel stored
// IncludeSummary == true AND the live server channel still has AllowWatchSummary == true.
func (s *Server) buildWatchNotificationPreviews(it staging.Intent, alerts []ports.ActionAlert) []map[string]any {
	if len(alerts) == 0 {
		return nil
	}
	var action envelope.UntrustedAction
	_ = json.Unmarshal(firewall.ShownAction(it), &action)

	type coalesced struct {
		stage             string
		channelID         string
		maxSeverity       watch.Severity
		allIncludeSummary bool
		status            ports.AlertDeliveryStatus
		rules             []notify.WatchRuleHit
		decision          string
		state             string
		shadow            bool
		occurredAt        time.Time
	}
	byChannel := map[string]*coalesced{}
	var order []string
	for _, a := range alerts {
		sev := watch.Severity(a.Severity)
		for _, d := range a.Deliveries {
			key := d.ChannelID + "\x00" + a.Stage + "\x00" + d.OutboxEventID
			cc, ok := byChannel[key]
			if !ok {
				cc = &coalesced{stage: a.Stage,
					channelID:         d.ChannelID,
					maxSeverity:       sev,
					allIncludeSummary: d.IncludeSummary,
					status:            d.Status,
					decision:          a.DecisionAtAlert,
					state:             a.StateAtAlert,
					shadow:            a.ShadowMode,
					occurredAt:        a.CreatedAt,
				}
				byChannel[key] = cc
				order = append(order, key)
			} else {
				if watch.SeverityRank(sev) > watch.SeverityRank(cc.maxSeverity) {
					cc.maxSeverity = sev
				}
				cc.allIncludeSummary = cc.allIncludeSummary && d.IncludeSummary
			}
			cc.rules = append(cc.rules, notify.WatchRuleHit{
				ID:            a.WatchID,
				Name:          a.WatchName,
				Severity:      a.Severity,
				MatchedFields: slices.Clone(a.MatchedFields),
			})
		}
	}

	var out []map[string]any
	for _, key := range order {
		cc := byChannel[key]
		chID := cc.channelID
		pol, ok := s.opts.Service.ChannelPolicy(chID)
		allowSummary := ok && pol.AllowWatchSummary && cc.allIncludeSummary
		summary := ""
		if allowSummary {
			summary = redact.Text(action.IntentSummary)
		}
		msg := notify.Message{
			TenantID:   it.TenantID,
			ActionID:   it.ActionID,
			ChannelID:  chID,
			Decision:   cc.decision,
			State:      cc.state,
			Reason:     redact.Text(it.FailureReason),
			ActorID:    it.ActorID,
			Tool:       it.ToolName,
			TargetType: action.Target.Type,
			TargetID:   action.Target.ID,
			Summary:    summary,
			AuditRef:   it.ActionHash,
			ShadowMode: cc.shadow,
			OccurredAt: cc.occurredAt,
			Watch: &notify.WatchNotice{
				Stage:    cc.stage,
				Severity: string(cc.maxSeverity),
				Executed: cc.stage != "submitted" && cc.state == string(staging.Succeeded),
				Rules:    cc.rules,
			},
		}
		out = append(out, map[string]any{
			"channel_id":      chID,
			"severity":        string(cc.maxSeverity),
			"delivery_status": string(cc.status),
			"include_summary": allowSummary && summary != "",
			"previews":        notify.BuildPreviews(msg, ""),
		})
	}
	return out
}

// ---------------------------------------------------------------------------
// Watch Admin Governance Endpoints

func (s *Server) handleListWatches(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	visible := s.opts.Service.VisibleTo(approver.TenantID)
	items := make([]firewall.TenantWatchView, 0, len(visible))
	for _, reg := range visible {
		toolName := reg.Engine.Definition().Tool.Name
		view, err := s.opts.Service.GetTenantWatch(r.Context(), approver.TenantID, toolName, false)
		if err != nil {
			writeWatchError(w, r, err)
			return
		}
		items = append(items, view)
	}
	slices.SortFunc(items, func(a, b firewall.TenantWatchView) int {
		return cmp.Compare(a.Tool, b.Tool)
	})
	writeJSON(w, http.StatusOK, map[string]any{"watches": items})
}

func (s *Server) handleGetWatch(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	toolName := strings.TrimSpace(r.PathValue("tool_name"))
	view, err := s.opts.Service.GetTenantWatch(r.Context(), approver.TenantID, toolName, true)
	if err != nil {
		writeWatchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleValidateWatch(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	toolName := strings.TrimSpace(r.PathValue("tool_name"))
	var body struct {
		WatchesYAML string `json:"watches_yaml"`
	}
	if err := decodeStrictJSON(r.Body, 128<<10, &body); err != nil || strings.TrimSpace(body.WatchesYAML) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "watches_yaml is required"})
		return
	}
	eng, err := s.opts.Service.ValidateTenantWatchDraft(approver.TenantID, toolName, body.WatchesYAML)
	if err != nil {
		var textErr *firewall.WatchTextError
		if errors.As(err, &textErr) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"valid":  false,
				"error":  "watch_invalid",
				"detail": sanitizeWatchDiagnostic(textErr.Err),
			})
			return
		}
		writeWatchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":         true,
		"tool":          eng.Definition().Tool.Name,
		"watch_version": eng.Version(),
		"rule_count":    eng.Count(),
		"rules":         eng.RuleSummaries(),
	})
}

func (s *Server) handleReplayWatch(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	toolName := strings.TrimSpace(r.PathValue("tool_name"))
	var body struct {
		WatchesYAML string `json:"watches_yaml"`
		Source      string `json:"source,omitempty"` // "history" | "builtin" | "upload"
		CasesJSONL  string `json:"cases_jsonl,omitempty"`
		Limit       int    `json:"limit,omitempty"`
	}
	if err := decodeStrictJSON(r.Body, 1<<20, &body); err != nil || strings.TrimSpace(body.WatchesYAML) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "watches_yaml is required"})
		return
	}
	rep, err := s.opts.Service.ReplayTenantWatch(r.Context(), firewall.WatchReplayRequest{
		TenantID:   approver.TenantID,
		Tool:       toolName,
		DraftYAML:  body.WatchesYAML,
		Source:     body.Source,
		CasesJSONL: body.CasesJSONL,
		Fixtures:   s.opts.Fixtures,
		Limit:      body.Limit,
	})
	if err != nil {
		writeWatchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handlePublishWatch(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	toolName := strings.TrimSpace(r.PathValue("tool_name"))
	var body struct {
		WatchesYAML            string                      `json:"watches_yaml"`
		ExpectedSeq            *uint64                     `json:"expected_seq"`
		AcknowledgedReportHash string                      `json:"acknowledged_report_hash"`
		AcknowledgedFindings   []string                    `json:"acknowledged_findings,omitempty"`
		Reason                 string                      `json:"reason"`
		Report                 *firewall.SignedWatchReplay `json:"report,omitempty"`
		ReportSignature        string                      `json:"report_signature,omitempty"`
	}
	if err := decodeStrictJSON(r.Body, 1<<20, &body); err != nil || body.ExpectedSeq == nil || strings.TrimSpace(body.WatchesYAML) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "watches_yaml and expected_seq are required"})
		return
	}
	var report *watch.ReplayReport
	sig := strings.TrimSpace(body.ReportSignature)
	if body.Report != nil {
		rep := body.Report.ReplayReport
		report = &rep
		if sig != "" && body.Report.ReportSignature != "" && sig != body.Report.ReportSignature {
			writeWatchError(w, r, firewall.ErrWatchReportMismatch)
			return
		}
		if sig == "" {
			sig = strings.TrimSpace(body.Report.ReportSignature)
		}
	}
	rel, head, err := s.opts.Service.PublishTenantWatch(r.Context(), firewall.PublishTenantWatchInput{
		TenantID:               approver.TenantID,
		Tool:                   toolName,
		Author:                 approver.ApproverID,
		WatchesYAML:            body.WatchesYAML,
		ExpectedSeq:            *body.ExpectedSeq,
		AcknowledgedReportHash: strings.TrimSpace(body.AcknowledgedReportHash),
		AcknowledgedFindings:   body.AcknowledgedFindings,
		Reason:                 body.Reason,
		Report:                 report,
		ReportSignature:        sig,
	})
	if err != nil {
		writeWatchError(w, r, err)
		return
	}
	rel.WatchesText = ""
	rel.Report = ""
	writeJSON(w, http.StatusOK, map[string]any{
		"release": rel,
		"head":    head,
	})
}

func (s *Server) handleUseWatchFile(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	toolName := strings.TrimSpace(r.PathValue("tool_name"))
	var body struct {
		ExpectedSeq *uint64 `json:"expected_seq"`
		Reason      string  `json:"reason"`
	}
	if err := decodeStrictJSON(r.Body, 16<<10, &body); err != nil || body.ExpectedSeq == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "expected_seq and reason are required"})
		return
	}
	head, err := s.opts.Service.RevertTenantWatchToFile(r.Context(), approver.TenantID, toolName, approver.ApproverID, body.Reason, *body.ExpectedSeq)
	if err != nil {
		writeWatchError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"head": head})
}

func sanitizeWatchDiagnostic(err error) string {
	if err == nil {
		return ""
	}
	msg := redact.Text(err.Error())
	if strings.Contains(msg, `\`) || strings.Contains(strings.ToLower(msg), "open ") {
		return "watch rules compilation failed"
	}
	if len(msg) > 256 {
		msg = msg[:256]
	}
	return msg
}

func writeWatchError(w http.ResponseWriter, r *http.Request, err error) {
	var (
		textErr *firewall.WatchTextError
		moved   *ports.WatchHeadMovedError
	)
	switch {
	case errors.As(err, &textErr):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error":  "watch_invalid",
			"detail": sanitizeWatchDiagnostic(textErr.Err),
		})
	case errors.Is(err, firewall.ErrWatchInterference):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error":  "interference_detected",
			"detail": "watch candidate altered a business decision field during replay",
		})
	case errors.As(err, &moved):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":       "watch_head_moved",
			"current_seq": moved.CurrentSeq,
		})
	case errors.Is(err, firewall.ErrWatchReportMismatch):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":  "report_mismatch",
			"detail": "run Replay Diff against the current watch baseline before publishing",
		})
	case errors.Is(err, firewall.ErrWatchFindingsNotAcknowledged):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":  "findings_not_acknowledged",
			"detail": sanitizeWatchDiagnostic(err),
		})
	case errors.Is(err, firewall.ErrWatchReasonRequired):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "reason_required"})
	case errors.Is(err, ports.ErrPolicyBusy):
		w.Header().Set("Retry-After", retryAfter)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "watch_busy"})
	case errors.Is(err, firewall.ErrUnknownTool), errors.Is(err, ports.ErrWatchReleaseNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	default:
		writeStoreError(w, r, err)
	}
}
