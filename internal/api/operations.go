package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Reassignment and delegation of approvals (ADR 0001 section 11). The engine does not know
// who holds a route, so every right is checked here, at the time of the request.

const (
	inboxLimit       = 50
	delegationsLimit = 100
	maxNote          = 512 // characters of a reason
)

func (s *Server) mountOperations() {
	s.mux.Handle("GET /api/v1/inbox", s.requireApprover(s.handleInbox))
	s.mux.Handle("GET /api/v1/members", s.requireApprover(s.handleMembers))
	s.mux.Handle("GET /api/v1/approvers", s.requireApprover(s.handleApprovers))
	s.mux.Handle("POST /api/v1/intents/{action_id}/reassign", s.requireApprover(s.handleReassign))
	s.mux.Handle("GET /api/v1/delegations", s.requireApprover(s.handleListDelegations))
	s.mux.Handle("POST /api/v1/delegations", s.requireApprover(s.handleCreateDelegation))
	s.mux.Handle("POST /api/v1/delegations/{delegation_id}/end", s.requireApprover(s.handleEndDelegation))
	s.mux.Handle("GET /api/v1/audit/chain", s.requireApprover(s.handleAuditChain))
}

// known finds an approver of the tenant who is not signed in. complete means that there is
// nobody else.
func (s *Server) known(tenantID, person string) (who identity.ApproverIdentity, found, complete bool) {
	if s.opts.Approvers == nil {
		return who, false, false
	}
	all, complete := s.opts.Approvers.Approvers(tenantID)
	i := slices.IndexFunc(all, func(a identity.ApproverIdentity) bool { return a.ApproverID == person })
	if i < 0 {
		return who, false, complete
	}
	return all[i], true, complete
}

// stillHolds tells whether somebody holds a route who is not signed in. Of a person from
// OIDC the gateway cannot know that. One whose token is in the files has the routes that
// are named there, whatever an issuer says as well.
func (s *Server) stillHolds(tenantID, person, routeID string) bool {
	who, found, complete := s.known(tenantID, person)
	return found && who.CanApproveRoute(routeID) || !found && !complete
}

// ---------------------------------------------------------------------------
// What a person may do with the routes of an action

type routeView struct {
	Step              int        `json:"step,omitempty"`
	RuleID            string     `json:"rule_id,omitempty"`
	Members           []string   `json:"members,omitempty"`
	Waiting           bool       `json:"waiting_previous,omitempty"`
	RouteID           string     `json:"route_id"`
	Status            string     `json:"status"` // open or granted
	GrantedBy         string     `json:"granted_by,omitempty"`
	GrantedOnBehalfOf string     `json:"granted_on_behalf_of,omitempty"`
	AssignedTo        string     `json:"assigned_to,omitempty"`
	MayApprove        bool       `json:"may_approve"`
	OwnRight          bool       `json:"own_right"`
	Delegations       []lentView `json:"delegations"`
	MayReassign       bool       `json:"may_reassign"`
}

type lentView struct {
	DelegationID string    `json:"delegation_id"`
	Delegator    string    `json:"delegator"`
	EndsAt       time.Time `json:"ends_at"`
}

// reviewer adds to an approver what others have lent.
func (s *Server) reviewer(ctx context.Context, approver identity.ApproverIdentity) (firewall.Reviewer, error) {
	lent, err := s.opts.Service.Store().ListDelegations(ctx, ports.DelegationFilter{TenantID: approver.TenantID, Delegate: approver.ApproverID,
		ActiveAt: s.opts.Service.Now(), Limit: ports.MaxBatch})
	lent = slices.DeleteFunc(lent, func(d staging.Delegation) bool { return !s.stillHolds(d.TenantID, d.Delegator, d.RouteID) })
	return firewall.Reviewer{ID: approver.ApproverID, MemberEligible: canBeNamed(approver), Holds: approver.CanApproveRoute, Admin: approver.PolicyAdmin, Lent: lent}, err
}

func routeViews(open []firewall.RouteReview) []routeView {
	out := make([]routeView, 0, len(open))
	for _, r := range open {
		v := routeView{RouteID: r.RouteID, Status: "open", AssignedTo: r.AssignedTo, OwnRight: r.Own, MayApprove: r.Own || len(r.Lent) > 0,
			Delegations: []lentView{}, MayReassign: r.Reassign}
		if r.Member != nil {
			v.Step, v.RuleID, v.Members, v.Waiting = r.Member.Step, r.Member.RuleID, r.Member.Members, r.Waiting
		}
		if r.Grant != nil {
			v.Status, v.GrantedBy, v.GrantedOnBehalfOf = "granted", r.Grant.ApprovedBy, r.Grant.OnBehalfOf
		}
		for _, d := range r.Lent {
			v.Delegations = append(v.Delegations, lentView{DelegationID: d.ID, Delegator: d.Delegator, EndsAt: d.EndsAt})
		}
		out = append(out, v)
	}
	return out
}

// mayRejectWith tells whether a person can reject with a delegation.
func mayRejectWith(who firewall.Reviewer, it staging.Intent) bool {
	return !it.Involves(who.ID) && slices.ContainsFunc(who.Lent, func(d staging.Delegation) bool {
		return !staging.MemberRoute(d.RouteID) && slices.Contains(it.RequiredRoutes, d.RouteID) && !it.Involves(d.Delegator)
	})
}

type inboxItem struct {
	intentSummary
	Routes        []routeView `json:"routes"`
	ManualActions []string    `json:"manual_actions"`
}

// handleInbox lists what waits for approval, with what the approver may do about it.
func (s *Server) handleInbox(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	q, store := r.URL.Query(), s.opts.Service.Store()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	if limit <= 0 || limit > inboxLimit {
		limit = inboxLimit
	}
	who, err := s.reviewer(r.Context(), approver)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	waiting, total, err := store.ListIntents(r.Context(), ports.ListIntentsFilter{TenantID: approver.TenantID, State: staging.PendingApproval, Limit: limit, Offset: offset})
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	items := make([]inboxItem, 0, len(waiting))
	for _, it := range waiting {
		grants, err := store.ListGrants(r.Context(), it.TenantID, it.ActionID)
		if err != nil {
			writeStoreError(w, r, err)
			return
		}
		assigned, err := store.ListReassignments(r.Context(), it.TenantID, it.ActionID)
		if err != nil {
			writeStoreError(w, r, err)
			return
		}
		routes := s.opts.Service.RouteReviews(it, grants, assigned, who)
		items = append(items, inboxItem{listed(r, it), routeViews(routes),
			manualActions(approver, who, it, routes, s.opts.Service.OpenReviews(it, grants, nil, approver.ApproverID))})
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "items": items})
}

type reassignmentView struct {
	RouteID    string    `json:"route_id"`
	Round      uint32    `json:"round"`
	AssignedTo string    `json:"assigned_to"`
	AssignedBy string    `json:"assigned_by"`
	Reason     string    `json:"reason,omitempty"`
	AssignedAt time.Time `json:"assigned_at"`
}

func toReassignmentView(a staging.Reassignment) reassignmentView {
	return reassignmentView{a.RouteID, a.Round, a.AssignedTo, a.AssignedBy, redact.Text(a.Reason), a.AssignedAt}
}

// ---------------------------------------------------------------------------
// Changes

func badRequest(w http.ResponseWriter, code string) {
	writeJSON(w, http.StatusBadRequest, map[string]any{"error": code})
}

func forbiddenRoute(w http.ResponseWriter, routeID string) {
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "detail": "you are not an approver of this route", "route_id": routeID})
}

func (s *Server) handleReassign(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	var body struct {
		RouteID       string  `json:"route_id"`
		AssignTo      string  `json:"assign_to"`
		Reason        string  `json:"reason,omitempty"`
		ExpectedRound *uint32 `json:"expected_round,omitempty"`
	}
	if err := decodeStrictJSON(r.Body, 16<<10, &body); err != nil || body.RouteID == "" || body.AssignTo == "" {
		badRequest(w, "route_id and assign_to are required")
		return
	}
	if staging.MemberRoute(body.RouteID) || !approver.PolicyAdmin && !approver.CanApproveRoute(body.RouteID) {
		forbiddenRoute(w, body.RouteID)
		return
	}
	known, found, complete := s.known(approver.TenantID, body.AssignTo)
	if body.AssignTo == approver.ApproverID { // the token is better evidence than the files
		known, found = approver, true
	}
	switch {
	case utf8.RuneCountInString(body.Reason) > maxNote:
		badRequest(w, "reason_too_long")
		return
	case !approver.PolicyAdmin && staging.SamePrincipal(body.AssignTo, approver.ApproverID):
		badRequest(w, "same_person")
		return
	case !found && complete:
		badRequest(w, "unknown_approver")
		return
	case found && !known.CanApproveRoute(body.RouteID):
		badRequest(w, "approver_lacks_route")
		return
	}
	it, done, err := s.opts.Service.Reassign(r.Context(), firewall.Reassignment{TenantID: approver.TenantID, ActionID: r.PathValue("action_id"), RouteID: body.RouteID,
		To: body.AssignTo, By: approver.ApproverID, ByAdmin: approver.PolicyAdmin, Reason: strings.TrimSpace(body.Reason), SeenRound: body.ExpectedRound})
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"intent": toIntentSummary(it, true), "reassignment": toReassignmentView(done), "verified": found})
}

type delegationView struct {
	DelegationID string     `json:"delegation_id"`
	RouteID      string     `json:"route_id"`
	Delegator    string     `json:"delegator"`
	Delegate     string     `json:"delegate"`
	Reason       string     `json:"reason,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	EndsAt       time.Time  `json:"ends_at"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
	EndedBy      string     `json:"ended_by,omitempty"`
	Active       bool       `json:"active"`
	Usable       bool       `json:"usable"` // active, and the delegator still has the route
	MayEnd       bool       `json:"may_end"`
}

func (s *Server) toDelegationView(d staging.Delegation, approver identity.ApproverIdentity) delegationView {
	active := d.ActiveAt(s.opts.Service.Now())
	return delegationView{DelegationID: d.ID, RouteID: d.RouteID, Delegator: d.Delegator, Delegate: d.Delegate, Reason: redact.Text(d.Reason),
		CreatedAt: d.CreatedAt, EndsAt: d.EndsAt, EndedAt: d.EndedAt, EndedBy: d.EndedBy, Active: active,
		Usable: active && s.stillHolds(d.TenantID, d.Delegator, d.RouteID),
		MayEnd: active && (approver.PolicyAdmin || approver.ApproverID == d.Delegator || approver.ApproverID == d.Delegate)}
}

// handleListDelegations shows a person the own ones only. A policy admin may see all of
// the tenant.
func (s *Server) handleListDelegations(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	q := r.URL.Query()
	filter := ports.DelegationFilter{TenantID: approver.TenantID, RouteID: strings.TrimSpace(q.Get("route_id")), Limit: delegationsLimit}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		filter.Limit = min(n, ports.MaxBatch)
	}
	if q.Get("active") == "true" {
		filter.ActiveAt = s.opts.Service.Now()
	}
	filters := []ports.DelegationFilter{filter}
	if q.Get("all") == "true" {
		if !approver.PolicyAdmin {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "policy_admin_required"})
			return
		}
	} else {
		given, received := filter, filter
		given.Delegator, received.Delegate = approver.ApproverID, approver.ApproverID
		filters = []ports.DelegationFilter{given, received}
	}
	var found []staging.Delegation
	for _, f := range filters {
		some, err := s.opts.Service.Store().ListDelegations(r.Context(), f)
		if err != nil {
			writeStoreError(w, r, err)
			return
		}
		found = append(found, some...)
	}
	slices.SortStableFunc(found, func(a, b staging.Delegation) int { return b.CreatedAt.Compare(a.CreatedAt) })
	items := []delegationView{}
	for _, d := range found[:min(len(found), filter.Limit)] {
		items = append(items, s.toDelegationView(d, approver))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateDelegation(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	var body struct {
		RouteID  string    `json:"route_id"`
		Delegate string    `json:"delegate"`
		EndsAt   time.Time `json:"ends_at"`
		Reason   string    `json:"reason,omitempty"`
	}
	if err := decodeStrictJSON(r.Body, 16<<10, &body); err != nil || body.RouteID == "" || body.Delegate == "" || body.EndsAt.IsZero() {
		badRequest(w, "route_id, delegate and ends_at are required")
		return
	}
	now := s.opts.Service.Now()
	_, found, complete := s.known(approver.TenantID, body.Delegate)
	switch {
	case body.RouteID == "*": // everything is no route, and would lend more than approvals
		badRequest(w, "invalid_approval_route")
	case staging.MemberRoute(body.RouteID), !approver.CanApproveRoute(body.RouteID), !s.stillHolds(approver.TenantID, approver.ApproverID, body.RouteID):
		// The second check is that of the use. Without it nobody could use this one.
		forbiddenRoute(w, body.RouteID)
	case utf8.RuneCountInString(body.Reason) > maxNote:
		badRequest(w, "reason_too_long")
	case staging.SamePrincipal(body.Delegate, approver.ApproverID):
		badRequest(w, "same_person")
	case !found && complete:
		badRequest(w, "unknown_approver")
	case !body.EndsAt.After(now) || body.EndsAt.After(now.Add(staging.MaxDelegation)):
		badRequest(w, "invalid_delegation_period")
	default:
		d, err := s.opts.Service.CreateDelegation(r.Context(), firewall.NewDelegation{TenantID: approver.TenantID, RouteID: body.RouteID,
			Delegator: approver.ApproverID, Delegate: body.Delegate, Reason: strings.TrimSpace(body.Reason), EndsAt: body.EndsAt})
		if err != nil {
			writeStoreError(w, r, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"delegation": s.toDelegationView(d, approver), "verified": found})
	}
}

func (s *Server) handleEndDelegation(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	d, err := s.opts.Service.EndDelegation(r.Context(), approver.TenantID, r.PathValue("delegation_id"), approver.ApproverID, approver.PolicyAdmin)
	switch {
	case errors.Is(err, ports.ErrDelegationInvalid): // also one of other people: that it exists is not their business
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	case errors.Is(err, ports.ErrDelegationEnded):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "delegation_ended", "delegation": s.toDelegationView(d, approver)})
	case err != nil:
		writeStoreError(w, r, err)
	default:
		writeJSON(w, http.StatusOK, map[string]any{"delegation": s.toDelegationView(d, approver)})
	}
}

// actingFor turns a delegation that a request names into the right of its delegator. The
// route is empty if any will do. The store checks the delegation again under its lock.
func (s *Server) actingFor(ctx context.Context, approver identity.ApproverIdentity, delegationID, routeID string) (ports.ActingFor, error) {
	if delegationID == "" {
		return ports.ActingFor{}, nil
	}
	found, err := s.opts.Service.Store().ListDelegations(ctx, ports.DelegationFilter{TenantID: approver.TenantID, DelegationID: delegationID, Limit: 1})
	if err != nil {
		return ports.ActingFor{}, err
	}
	if len(found) == 0 || found[0].Delegate != approver.ApproverID || routeID != "" && found[0].RouteID != routeID ||
		!s.stillHolds(approver.TenantID, found[0].Delegator, found[0].RouteID) {
		return ports.ActingFor{}, ports.ErrDelegationInvalid
	}
	return ports.ActingFor{DelegationID: found[0].ID, Person: found[0].Delegator}, nil
}

// handleApprovers names those who can be asked, as far as the gateway knows them.
func (s *Server) handleApprovers(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	names, complete := []string{}, false
	if s.opts.Approvers != nil {
		var all []identity.ApproverIdentity
		all, complete = s.opts.Approvers.Approvers(approver.TenantID)
		route := strings.TrimSpace(r.URL.Query().Get("route_id"))
		for _, a := range all {
			if route == "" || a.CanApproveRoute(route) {
				names = append(names, a.ApproverID)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvers": names, "complete": complete})
}

// ---------------------------------------------------------------------------
// Audit chains that belong to no action

// auditTenant is whose events a request is about. Those of the installation concern all
// tenants, so they are for policy admins. If it is empty the request is answered.
func auditTenant(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) string {
	switch scope := r.URL.Query().Get("scope"); {
	case scope == "":
		return approver.TenantID
	case scope != "installation":
		badRequest(w, "invalid_scope")
	case !approver.PolicyAdmin:
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "policy_admin_required"})
	default:
		return release.AuditTenant
	}
	return ""
}

func (s *Server) handleAuditChain(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	tenant := auditTenant(w, r, approver)
	if tenant == "" {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("action_id"))
	if id == "" {
		badRequest(w, "action_id is required")
		return
	}
	events, problem, err := s.readChain(r.Context(), tenant, id)
	if err == nil && problem == "" && len(events) == 0 {
		err = ports.ErrNotFound
	}
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": sanitizeEvents(events), "chain": chainView{Verified: problem == "", Error: problem}})
}
