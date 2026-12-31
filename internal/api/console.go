package api

import (
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func publicDemoRoles(roles []DemoRole) []DemoRole {
	out := []DemoRole{}
	for _, role := range roles {
		if role.Kind == "approver" {
			out = append(out, DemoRole{
				ID:            role.ID,
				Label:         role.Label,
				Kind:          role.Kind,
				TenantID:      role.Workspace,
				Workspace:     role.Workspace,
				AllowedRoutes: slices.Clone(role.AllowedRoutes),
				CanManage:     role.CanManage,
				PolicyAdmin:   role.PolicyAdmin,
				WatchAdmin:    role.WatchAdmin,
				Description:   role.Description,
			})
		}
	}
	return out
}

func (s *Server) handleQueue(w http.ResponseWriter, r *http.Request, a identity.ApproverIdentity) {
	q := r.URL.Query()
	view := cmp.Or(q.Get("view"), ports.AllQueue)
	if _, valid := ports.NewQueuePage().Total(view); !valid || len(q.Get("q")) > 512 {
		writeJSON(w, 400, map[string]string{"error": "invalid_queue_filter"})
		return
	}
	who, err := s.reviewer(r.Context(), a)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	f := ports.QueueFilter{ListIntentsFilter: ports.ListIntentsFilter{
		TenantID: a.TenantID, State: staging.State(strings.TrimSpace(q.Get("state"))), ToolName: strings.TrimSpace(q.Get("tool_name")), ActorID: strings.TrimSpace(q.Get("actor_id")), Limit: limit, Offset: offset},
		View: view, Search: strings.TrimSpace(q.Get("q")), CountsOnly: r.URL.Path == "/api/v1/intents/counts",
		CanApprove: func(it staging.Intent, g []staging.ApprovalGrant, assigned []staging.Reassignment) bool {
			return slices.ContainsFunc(s.opts.Service.RouteReviews(it, g, assigned, who), mayApproveRoute)
		}}
	f.Overview = !f.CountsOnly && view == ports.AttentionQueue && q.Get("overview") == "1"
	if id := q.Get("scenario_id"); id != "" {
		f.ScenarioTools, err = s.scenarioTools(r.Context(), a.TenantID, id)
		if err != nil {
			writeStoreError(w, r, err)
			return
		}
	}
	page, err := s.opts.Service.Store().Queue(r.Context(), f)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	if f.CountsOnly {
		writeJSON(w, 200, page.Counts)
		return
	}
	type queueItem struct {
		intentSummary
		Routes []routeView `json:"routes,omitempty"`
	}
	items := make([]queueItem, 0, len(page.Items))
	for _, it := range page.Items {
		item := queueItem{intentSummary: listed(r, it)}
		if review, ok := page.Reviews[it.ActionID]; ok {
			item.Routes = routeViews(s.opts.Service.RouteReviews(it, review.Grants, review.Assigned, who))
		}
		items = append(items, item)
	}
	total, _ := page.Total(view)
	result := map[string]any{"total": total, "counts": page.Counts, "items": items}
	if f.Overview {
		recent := make([]intentSummary, 0, len(page.Recent))
		for _, it := range page.Recent {
			recent = append(recent, listed(r, it))
		}
		result["recent"] = recent
		result["open_by_tool"] = page.OpenByTool
		result["by_state"] = page.ByState
	}
	writeJSON(w, 200, result)
}

func mayApproveRoute(r firewall.RouteReview) bool { return r.Own || len(r.Lent) > 0 }

// Project only the public contract. Never serialize registrations, connector
// configuration, policy source, conditions or environment variable names.
func (s *Server) handleActions(w http.ResponseWriter, r *http.Request, a identity.ApproverIdentity) {
	name := r.PathValue("tool_name")
	items := []map[string]any{}
	for _, reg := range s.opts.Service.VisibleTo(a.TenantID) {
		d := reg.Engine.Definition()
		if name != "" && d.Tool.Name != name {
			continue
		}
		pol := reg.Policy()
		b, hasBundle := reg.Bundle()
		origin := "file"
		execProto := ""
		factsProto := ""
		_, supportsQuery := reg.Executor.(executor.Querier)
		supportsQuery = supportsQuery && !reg.LocalGate()
		if hasBundle {
			origin = "bundle"
			execProto = b.Executor.Protocol
			if b.Facts != nil {
				factsProto = b.Facts.Protocol
			}
		} else {
			if reg.Executor != nil {
				execProto = "http"
			}
			if reg.Facts != nil {
				factsProto = "http"
			}
		}
		watchVer, pubWatches := s.opts.Service.PublicWatchSummaries(a.TenantID, d.Tool.Name)
		routes := []string{}
		var plans [][]policy.ApprovalStep
		if pol.Unavailable == nil {
			for _, rule := range reg.Engine.RuleSummaries() {
				if len(rule.Steps) > 0 {
					plans = append(plans, rule.Steps)
				}
				if rule.Route != "" && !slices.Contains(routes, rule.Route) {
					routes = append(routes, rule.Route)
				}
			}
			slices.Sort(routes)
		}
		item := map[string]any{
			"tool":             d.Tool.Name,
			"tool_version":     d.Tool.Version,
			"target_type":      d.TargetType,
			"description":      redact.Text(d.Description),
			"loaded":           pol.Unavailable == nil,
			"origin":           origin,
			"policy_source":    policySource(pol.ReleaseID),
			"rule_count":       0,
			"approval_routes":  routes,
			"member_approvals": reg.WorkspaceScoped() || s.opts.DemoMode,
			"watch_version":    watchVer,
			"watch_count":      len(pubWatches),
			"executor_status":  map[string]any{"configured": reg.Executor != nil, "protocol": execProto, "supports_query": supportsQuery},
			"facts_status":     map[string]any{"configured": reg.Facts != nil, "protocol": factsProto},
		}
		if len(plans) > 0 {
			item["approval_steps"] = plans
		}
		if reg.LocalGate() {
			item["origin"] = "local_gate"
			item["description"], item["revision"] = reg.GateLabel()
			item["can_edit"] = s.canCreateGate(a)
			item["can_release"] = s.canReleaseTool(a, d.Tool.Name)
			item["key_arguments"] = d.Idempotency.KeyArguments
		}
		if pol.Unavailable == nil {
			item["policy_version"] = reg.Engine.Version()
			item["rule_count"] = reg.Engine.Count()
		}
		if name == "" {
			items = append(items, item)
			continue
		}
		if r.URL.Query().Get("view") != "contract" {
			connection, err := s.connection(r.Context(), a.TenantID, reg)
			if err != nil {
				writeStoreError(w, r, err)
				return
			}
			item["connection"] = connection
		}
		item["arguments"] = d.Arguments
		item["policy_scope"] = policyScope(reg)
		item["can_release"] = s.canReleaseTool(a, d.Tool.Name)
		item["facts"] = append([]string{}, d.Facts.Requested...)
		item["distinct_approvers"] = reg.DistinctApprovers
		item["public_watches"] = pubWatches
		item["has_limits"] = len(reg.Engine.Limits()) > 0
		item["has_inspector"] = reg.Engine.Inspector() != nil
		item["notify_channels"] = reg.Engine.NotifyChannels()
		// Zero is a real baseline (the deployed policy file) and must be
		// echoed back by clients for optimistic concurrency checks.
		item["policy_seq"] = pol.Seq
		if pol.ReleaseID != "" {
			item["release_id"] = pol.ReleaseID
		}
		if hasBundle {
			item["allow_self_approval"] = b.Approval.AllowSelfApproval
		}
		if d.ApprovalTTL > 0 {
			item["approval_ttl"] = d.ApprovalTTL.String()
		}
		rules := []map[string]any{}
		if pol.Unavailable == nil {
			for _, rule := range reg.Engine.RuleSummaries() {
				entry := map[string]any{"id": rule.ID, "decision": rule.Decision, "reason_code": rule.Reason, "approval_route": rule.Route, "disallow_self_approval": rule.DisallowSelfApproval}
				if len(rule.Steps) > 0 {
					entry["approval_steps"] = rule.Steps
				}
				if len(rule.Notify) > 0 {
					entry["notify"] = append([]string(nil), rule.Notify...)
				}
				rules = append(rules, entry)
			}
		}
		item["rules"] = rules
		writeJSON(w, 200, item)
		return
	}
	if name != "" {
		writeJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	slices.SortFunc(items, func(a, b map[string]any) int { return cmp.Compare(a["tool"].(string), b["tool"].(string)) })
	writeJSON(w, 200, map[string]any{"items": items})
}

// Only preview a stored policy evaluation, never interpret a downstream
// execution payload as a decision or infer delivery from the preview.
func (s *Server) notificationPreviews(it staging.Intent) []map[string]any {
	if it.State != staging.PendingApproval && it.State != staging.Quarantined {
		return nil
	}
	var eval policy.Result
	var a envelope.UntrustedAction
	if json.Unmarshal(redact.JSON(it.ResultPayload), &eval) != nil || eval.PolicyVersion != it.PolicyVersion || len(eval.NotifyChannels) == 0 || json.Unmarshal(firewall.ShownAction(it), &a) != nil {
		return nil
	}
	var out []map[string]any
	for _, ch := range eval.NotifyChannels {
		msg := notify.Message{TenantID: it.TenantID, ActionID: it.ActionID, ChannelID: ch, Decision: string(eval.Decision), State: string(it.State), Reason: eval.Reason, ActorID: it.ActorID, Tool: it.ToolName, TargetType: a.Target.Type, TargetID: a.Target.ID, Summary: a.IntentSummary, MatchedRules: eval.Matched, ApprovalRoutes: eval.ApprovalRoutes, SelfApprovalDisallowed: eval.SelfApprovalDisallowed, OccurredAt: it.CreatedAt}
		if policy, ok := s.opts.Service.ChannelPolicy(ch); !ok || !policy.AllowPolicySummary {
			msg.Summary = ""
		}
		out = append(out, map[string]any{"channel_id": ch, "previews": notify.BuildPreviews(msg, "")})
	}
	return out
}
