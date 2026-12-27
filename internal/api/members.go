package api

import (
	"net/http"
	"slices"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// A management capability by itself is never an approval credential.
func canBeNamed(a identity.ApproverIdentity) bool {
	return slices.ContainsFunc(a.AllowedRoutes, func(r string) bool { return strings.TrimSpace(r) != "" && !staging.MemberRoute(r) })
}

func (s *Server) workspacePeople(a identity.ApproverIdentity) ([]identity.ApproverIdentity, bool) {
	var people []identity.ApproverIdentity
	complete := false
	if s.opts.Approvers != nil {
		people, complete = s.opts.Approvers.Approvers(a.TenantID)
	}
	out := make([]identity.ApproverIdentity, 0, len(people)+1)
	for _, p := range people {
		if p.TenantID == a.TenantID && p.Validate() == nil {
			out = append(out, p)
		}
	}
	if !slices.ContainsFunc(out, func(p identity.ApproverIdentity) bool { return p.ApproverID == a.ApproverID }) {
		out = append(out, a)
	}
	slices.SortFunc(out, func(x, y identity.ApproverIdentity) int { return strings.Compare(x.ApproverID, y.ApproverID) })
	return out, complete
}

func (s *Server) handleMembers(w http.ResponseWriter, _ *http.Request, a identity.ApproverIdentity) {
	people, complete := s.workspacePeople(a)
	type reference struct {
		Tool   string `json:"tool"`
		Rule   string `json:"rule"`
		Step   int    `json:"step,omitempty"`
		Reason string `json:"reason_code"`
	}
	type member struct {
		ID      string      `json:"id"`
		Approve bool        `json:"can_approve"`
		Manage  bool        `json:"can_manage"`
		Policy  bool        `json:"policy_admin"`
		Watch   bool        `json:"watch_admin"`
		Rules   []reference `json:"rules"`
	}
	out := make([]member, 0, len(people))
	for _, p := range people {
		out = append(out, member{p.ApproverID, canBeNamed(p), p.CanManage, p.PolicyAdmin, p.WatchAdmin, []reference{}})
	}
	for _, reg := range s.opts.Service.VisibleTo(a.TenantID) {
		if reg.Policy().Unavailable != nil {
			continue
		}
		tool := reg.Engine.Definition().Tool.Name
		for _, rule := range reg.Engine.RuleSummaries() {
			if rule.Decision != policy.Approve {
				continue
			}
			for i, p := range people {
				ref := reference{Tool: tool, Rule: rule.ID, Reason: rule.Reason}
				if len(rule.Steps) > 0 {
					ref.Step = 1 + slices.IndexFunc(rule.Steps, func(step policy.ApprovalStep) bool { return slices.Contains(step.Members, p.ApproverID) })
					if ref.Step == 0 {
						continue
					}
				} else if !p.CanApproveRoute(rule.Route) {
					continue
				}
				out[i].Rules = append(out[i].Rules, ref)
			}
		}
	}
	writeJSON(w, 200, map[string]any{"members": out, "complete": complete})
}

func (s *Server) validateMembers(w http.ResponseWriter, a identity.ApproverIdentity, reg firewall.ActionRegistration, engine *policy.Engine, preview bool) bool {
	if !engine.HasMemberSteps() {
		return true
	}
	fail := func(detail string) bool {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"valid": false, "error": "policy_invalid", "detail": detail})
		return false
	}
	if !reg.WorkspaceScoped() && !preview {
		return fail("Member approvals require a single workspace.")
	}
	people, complete := s.workspacePeople(a)
	eligible := map[string]bool{}
	for _, p := range people {
		eligible[p.ApproverID] = canBeNamed(p)
	}
	for _, rule := range engine.RuleSummaries() {
		for _, step := range rule.Steps {
			for _, id := range step.Members {
				// A partial directory cannot enumerate OIDC subjects. On every
				// decision the signed-in identity must still match and hold a right.
				if allowed, known := eligible[id]; !allowed && (known || complete) {
					return fail("Unknown or read-only workspace approver.")
				}
			}
		}
	}
	return true
}

// Suggest only identities the Demo session endpoint actually offers. Switching
// sessions never carries a grant or submits an approval.
func (s *Server) demoReviewers(a identity.ApproverIdentity, it staging.Intent, grants []staging.ApprovalGrant, assigned []staging.Reassignment, attempts []ports.Attempt) []string {
	ids := []string{}
	ws := s.opts.Demo.WorkspaceForTenant(a.TenantID)
	for _, role := range s.opts.Demo.RolesForWorkspace(ws) {
		if role.Kind != "approver" || role.ID == a.ApproverID || role.Workspace != ws {
			continue
		}
		person := identity.ApproverIdentity{TenantID: a.TenantID, ApproverID: role.ID, AllowedRoutes: role.AllowedRoutes, CanManage: role.CanManage}
		switch it.State {
		case staging.PendingApproval:
			who := firewall.Reviewer{ID: role.ID, Holds: person.CanApproveRoute, MemberEligible: canBeNamed(person)}
			if !slices.ContainsFunc(s.opts.Service.RouteReviews(it, grants, assigned, who), mayApproveRoute) {
				continue
			}
		case staging.Quarantined:
			if !canReviewQuarantine(person) || !s.opts.Service.OpenReviews(it, grants, attempts, role.ID).Release {
				continue
			}
		case staging.Unknown:
			if !canResolveUnknown(person) || !s.opts.Service.OpenReviews(it, grants, attempts, role.ID).Resolve {
				continue
			}
		default:
			return ids
		}
		ids = append(ids, role.ID)
	}
	return ids
}

func (s *Server) reviewRights(r *http.Request, a identity.ApproverIdentity, it staging.Intent) ([]firewall.RouteReview, error) {
	store := s.opts.Service.Store()
	grants, err := store.ListGrants(r.Context(), a.TenantID, it.ActionID)
	if err != nil {
		return nil, err
	}
	assigned, err := store.ListReassignments(r.Context(), a.TenantID, it.ActionID)
	if err != nil {
		return nil, err
	}
	return s.opts.Service.RouteReviews(it, grants, assigned, firewall.Reviewer{ID: a.ApproverID, Holds: a.CanApproveRoute, MemberEligible: canBeNamed(a)}), nil
}
