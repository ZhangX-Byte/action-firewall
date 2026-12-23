package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

// opsRig has more people. Tokens are the name and "-0123456789abcdef".
type opsRig struct {
	*errorRig
	t      *testing.T
	people map[string]identity.ApproverIdentity
	now    time.Time
	// partial is what an installation with OIDC says: there may be others.
	partial bool
	// tokens say something else about a person than the files.
	tokens map[string]identity.ApproverIdentity
	srv    *Server
}

func (r *opsRig) Approvers(tenantID string) (out []identity.ApproverIdentity, complete bool) {
	for _, a := range r.people {
		if a.TenantID == tenantID {
			out = append(out, a)
		}
	}
	return out, !r.partial
}

func (r *opsRig) AuthenticateApprover(_ context.Context, token string) (identity.ApproverIdentity, error) {
	name, ok := strings.CutSuffix(strings.TrimPrefix(token, "Bearer "), "-0123456789abcdef")
	if a, known := r.tokens[name]; ok && known {
		return a, nil
	}
	if a, known := r.people[name]; ok && known {
		return a, nil
	}
	return identity.ApproverIdentity{}, identity.ErrUnauthenticated
}

func newOpsRig(t *testing.T) *opsRig {
	r := &opsRig{t: t, now: time.Now().UTC(), people: map[string]identity.ApproverIdentity{}}
	for name, routes := range map[string][]string{"bob": {"finance"}, "carol": {"finance", "security"}, "dave": {"security"}, "erin": nil, "alice": {"finance"}, "chief": {"*"}} {
		r.people[name] = identity.ApproverIdentity{ApproverID: name, TenantID: "t1", AllowedRoutes: routes}
	}
	r.people["ann"] = identity.ApproverIdentity{ApproverID: "ann", TenantID: "t1", PolicyAdmin: true}
	r.people["other"] = identity.ApproverIdentity{ApproverID: "other", TenantID: "t2", AllowedRoutes: []string{"*"}, CanManage: true, PolicyAdmin: true}
	r.people["max"] = identity.ApproverIdentity{ApproverID: "max", TenantID: "t1", AllowedRoutes: []string{"finance"}, CanManage: true} // no policy admin
	r.errorRig = newErrorRig(t, nil, func(cfg *firewall.Config, _ *firewall.ActionRegistration) {
		cfg.Queued, cfg.SyncWait = true, -1
		cfg.Now = func() time.Time { return r.now }
	})
	callers, err := identity.NewStaticAPIKeys(map[string]identity.Binding{errCaller: {TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "alice"}}})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{Service: r.svc, CallerAuth: callers, ApproverAuth: r})
	if err != nil {
		t.Fatal(err)
	}
	r.srv, r.handler = srv, srv.Handler()
	return r
}

// as sends a request of a person and wants this status and text in the answer.
func (r *opsRig) as(name, method, path, body string, status int, want string) string {
	r.t.Helper()
	rec := r.do(method, path, name+"-0123456789abcdef", body)
	if rec.Code != status || !strings.Contains(rec.Body.String(), want) {
		r.t.Errorf("%s: %s %s %s = %d %s, want %d %s", name, method, path, body, rec.Code, rec.Body, status, want)
	}
	return rec.Body.String()
}

func (r *opsRig) lend(name, route, to string, d time.Duration) string {
	r.t.Helper()
	body := r.as(name, "POST", "/api/v1/delegations", fmt.Sprintf(`{"route_id":%q,"delegate":%q,"ends_at":%q,"reason":"holiday"}`, route, to, r.now.Add(d).Format(time.RFC3339)), 201, `"active":true`)
	var got struct {
		Delegation struct {
			ID string `json:"delegation_id"`
		}
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil || got.Delegation.ID == "" {
		r.t.Fatalf("delegation = %s, %v", body, err)
	}
	return got.Delegation.ID
}

func (r *opsRig) waiting(target, limit string) string {
	r.t.Helper()
	return "/api/v1/intents/" + r.submit(r.t, target, limit, http.StatusAccepted).ActionID
}

// onBothStores runs a test in memory and, where there is one, with MySQL.
func onBothStores(t *testing.T, run func(*testing.T, *opsRig)) {
	t.Run("memory", func(t *testing.T) { run(t, newOpsRig(t)) })
	t.Run("mysql", func(t *testing.T) {
		db, err := mysql.Open(t.Context(), mysqltest.Database(t, "../../migrations"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		r := newOpsRig(t)
		r.store.Store = mysql.New(db)
		run(t, r)
	})
}

func TestReassignOverTheAPI(t *testing.T) { onBothStores(t, testReassign) }

func testReassign(t *testing.T, r *opsRig) {
	path := r.waiting("a1", "9000") // finance and security
	to := func(route, who string) string { return fmt.Sprintf(`{"route_id":%q,"assign_to":%q}`, route, who) }
	r.as("bob", "POST", path+"/reassign", `{}`, 400, "route_id and assign_to are required")
	r.as("bob", "POST", path+"/reassign", to("security", "dave"), 403, "forbidden") // he does not have it himself
	r.as("erin", "POST", path+"/reassign", to("finance", "carol"), 403, "forbidden")
	r.as("other", "POST", path+"/reassign", to("finance", "other"), 404, "not_found")
	r.as("bob", "POST", path+"/reassign", to("finance", "BOB "), 400, "same_person")
	r.as("bob", "POST", path+"/reassign", to("finance", "nobody"), 400, "unknown_approver")
	r.as("bob", "POST", path+"/reassign", to("finance", "other"), 400, "unknown_approver") // of another tenant
	r.as("bob", "POST", path+"/reassign", to("finance", "dave"), 400, "approver_lacks_route")
	r.as("ann", "POST", path+"/reassign", to("finance", "ann"), 400, "approver_lacks_route") // an admin gains nothing
	r.as("bob", "POST", path+"/reassign", to("finance", "alice"), 403, "SELF_APPROVAL_FORBIDDEN")
	r.as("bob", "POST", path+"/reassign", `{"route_id":"finance","assign_to":"carol","expected_round":2}`, 409, "state_conflict")
	r.as("bob", "POST", path+"/reassign", `{"route_id":"finance","assign_to":"carol","reason":"`+strings.Repeat("x", 513)+`"}`, 400, "reason_too_long")
	r.as("bob", "POST", path+"/reassign", to("finance", "carol"), 200, `"verified":true`)
	r.as("bob", "POST", path+"/reassign", to("finance", "chief"), 409, "route_reassigned")
	r.as("max", "POST", path+"/reassign", to("finance", "chief"), 409, "route_reassigned") // can_manage is not enough
	r.as("bob", "POST", path+"/approve", `{"route_id":"finance"}`, 409, "route_reassigned")
	r.as("chief", "GET", path, "", 200, `"assigned_to":"carol","may_approve":false`)

	// The assignee loses the route. Only an admin can help then.
	gone := r.people["carol"]
	gone.AllowedRoutes = nil
	r.people["carol"] = gone
	r.as("carol", "POST", path+"/approve", `{"route_id":"finance"}`, 403, "forbidden")
	r.as("carol", "GET", path, "", 200, `"may_approve":false`)
	r.as("ann", "POST", path+"/reassign", to("finance", "bob"), 200, `"assigned_by":"ann"`)
	r.as("bob", "GET", "/api/v1/inbox", "", 200, `"assigned_to":"bob","may_approve":true,"own_right":true`)
	r.as("bob", "POST", path+"/approve", `{"route_id":"finance"}`, 200, "PENDING_APPROVAL")

	// With OIDC there may be people whom the gateway does not know yet.
	r.partial = true
	r.as("dave", "POST", path+"/reassign", to("security", "kim"), 200, `"verified":false`)
	r.as("ann", "POST", path+"/reassign", to("security", "bob"), 400, "approver_lacks_route")
}

func TestDelegateOverTheAPI(t *testing.T) { onBothStores(t, testDelegate) }

func testDelegate(t *testing.T, r *opsRig) {
	in := func(route, who string, d time.Duration) string {
		return fmt.Sprintf(`{"route_id":%q,"delegate":%q,"ends_at":%q}`, route, who, r.now.Add(d).Format(time.RFC3339))
	}
	const list = "/api/v1/delegations"
	r.as("bob", "POST", list, `{"route_id":"finance"}`, 400, "route_id, delegate and ends_at are required")
	r.as("bob", "POST", list, in("security", "erin", time.Hour), 403, "forbidden")
	r.as("ann", "POST", list, in("finance", "erin", time.Hour), 403, "forbidden") // an admin has no route to lend
	r.as("chief", "POST", list, in("*", "erin", time.Hour), 400, "invalid_approval_route")
	r.as("bob", "POST", list, in("finance", "Bob", time.Hour), 400, "same_person")
	r.as("bob", "POST", list, in("finance", "other", time.Hour), 400, "unknown_approver")
	r.as("bob", "POST", list, in("finance", "erin", -time.Hour), 400, "invalid_delegation_period")
	r.as("bob", "POST", list, in("finance", "erin", 15*24*time.Hour), 400, "invalid_delegation_period")
	id := r.lend("bob", "finance", "erin", time.Hour)
	// What is lent cannot be lent on, and is no right to choose a person.
	r.as("erin", "POST", list, in("finance", "dave", time.Hour), 403, "forbidden")

	path := r.waiting("a1", "900")
	r.as("erin", "POST", path+"/reassign", `{"route_id":"finance","assign_to":"carol"}`, 403, "forbidden")
	r.as("erin", "GET", "/api/v1/inbox", "", 200, `"delegator":"bob"`)
	for _, path := range []string{"/api/v1/inbox?include=action", "/api/v1/intents?state=PENDING_APPROVAL&include=action"} {
		r.as("erin", "GET", path, "", 200, `"action":{`)
	}
	r.as("erin", "GET", path, "", 200, `"may_approve":true,"own_right":false`)
	r.as("erin", "POST", path+"/approve", `{"route_id":"finance"}`, 403, "forbidden") // it has to be named
	with := `{"route_id":"finance","delegation_id":"` + id + `"}`
	for _, name := range []string{"dave", "alice", "other"} { // of others, and of another tenant
		r.as(name, "POST", path+"/approve", with, 403, "delegation_invalid")
	}
	// The delegator loses the route: at once nobody can use it, and nobody offers it.
	bob := r.people["bob"]
	r.people["bob"] = identity.ApproverIdentity{ApproverID: "bob", TenantID: "t1"}
	r.as("erin", "GET", path, "", 200, `"may_approve":false`)
	r.as("erin", "GET", list, "", 200, `"usable":false`)
	r.as("erin", "POST", path+"/approve", with, 403, "delegation_invalid")
	r.as("erin", "POST", path+"/reject", `{"reason":"no","delegation_id":"`+id+`"}`, 403, "delegation_invalid")
	delete(r.people, "bob") // or leaves
	r.as("erin", "POST", path+"/approve", with, 403, "delegation_invalid")
	r.people["bob"] = bob

	// It ends between the page and the click.
	r.as("erin", "GET", path, "", 200, `"may_approve":true`)
	short := r.lend("bob", "finance", "erin", time.Minute)
	r.now = r.now.Add(2 * time.Minute)
	r.as("erin", "POST", path+"/approve", `{"route_id":"finance","delegation_id":"`+short+`"}`, 409, "delegation_ended")
	r.as("dave", "POST", list+"/"+id+"/end", `{}`, 404, "not_found")
	r.as("other", "POST", list+"/"+id+"/end", `{}`, 404, "not_found")
	r.as("max", "POST", list+"/"+id+"/end", `{}`, 404, "not_found")
	stopped := r.lend("bob", "finance", "erin", time.Hour)
	r.as("erin", "POST", list+"/"+stopped+"/end", `{}`, 200, `"ended_by":"erin"`)
	r.as("bob", "POST", list+"/"+stopped+"/end", `{}`, 409, "delegation_ended")
	r.as("erin", "POST", path+"/approve", `{"route_id":"finance","delegation_id":"`+stopped+`"}`, 409, "delegation_ended")

	r.as("erin", "POST", path+"/approve", with, 200, `"APPROVED"`)
	r.as("chief", "GET", path, "", 200, `"on_behalf_of":"bob"`)

	// Rejecting is lent as well, a quarantine release is not.
	path = r.waiting("a2", "900")
	r.as("erin", "POST", path+"/reject", `{"reason":"no"}`, 403, "forbidden")
	r.as("erin", "POST", path+"/reject", `{"reason":"no","delegation_id":"`+id+`"}`, 200, "REJECTED")
	r.facts.risk = true
	held := "/api/v1/intents/" + r.submit(t, "a3", "10", http.StatusOK).ActionID
	r.as("erin", "POST", held+"/release-quarantine", `{"mode":"recheck","reason":"ok"}`, 403, "")

	// Everybody sees the own ones.
	r.as("dave", "GET", list, "", 200, `"items":[]`)
	r.as("dave", "GET", list+"?all=true", "", 403, "policy_admin_required")
	r.as("ann", "GET", list+"?all=true", "", 200, id)
	r.as("other", "GET", list+"?all=true", "", 200, `"items":[]`)
	r.as("bob", "GET", "/api/v1/approvers?route_id=security", "", 200, `"complete":true`)

	// The history of a delegation is part of the audit log.
	r.as("bob", "GET", "/api/v1/audit/chain?action_id=delegation:"+stopped, "", 200, "delegation.ended")
	r.as("other", "GET", "/api/v1/audit/chain?action_id=delegation:"+stopped, "", 404, "not_found")
}

// The requester can neither approve with the right of somebody else nor lend one for the
// own action, even with a token of an old link.
func TestTheRequesterAndDelegations(t *testing.T) {
	r := newOpsRig(t)
	toAlice, fromAlice := r.lend("bob", "finance", "alice", time.Hour), r.lend("alice", "finance", "erin", time.Hour)
	path := r.waiting("a1", "900")
	token, err := r.svc.IssueApprovalToken(t.Context(), "t1", path[strings.LastIndex(path, "/")+1:], "finance")
	if err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]string{"alice": toAlice, "erin": fromAlice} {
		r.as(name, "POST", path+"/approve", `{"route_id":"finance","delegation_id":"`+id+`"}`, 403, "SELF_APPROVAL_FORBIDDEN")
		r.as(name, "POST", path+"/approve", `{"route_id":"finance","token":"`+token+`","delegation_id":"`+id+`"}`, 403, "SELF_APPROVAL_FORBIDDEN")
		r.as(name, "GET", path, "", 200, `"delegations":[]`)
	}
}

// The store would refuse another route as well, but only after this answer was used for an
// audit event about somebody who has nothing to do with it.
func TestADelegationIsForOneRoute(t *testing.T) {
	r := newOpsRig(t)
	id := r.lend("carol", "finance", "erin", time.Hour)
	for route, ok := range map[string]bool{"finance": true, "": true, "security": false} {
		f, err := r.srv.actingFor(t.Context(), r.people["erin"], id, route)
		if ok != (err == nil) || ok && f.Person != "carol" || !ok && f.Person != "" {
			t.Errorf("route %q: %+v, %v", route, f, err)
		}
	}
}

// Of a person in the files the files decide, whatever an issuer says as well: nobody could use
// what this one lends.
func TestOnlyARouteFromTheFilesCanBeLent(t *testing.T) {
	r := newOpsRig(t)
	r.partial = true
	r.tokens = map[string]identity.ApproverIdentity{
		"dave": {ApproverID: "dave", TenantID: "t1", AllowedRoutes: []string{"finance"}, Issuer: "https://login.example.com"},
		"kim":  {ApproverID: "kim", TenantID: "t1", AllowedRoutes: []string{"finance"}, Issuer: "https://login.example.com"},
	}
	body := fmt.Sprintf(`{"route_id":"finance","delegate":"erin","ends_at":%q}`, r.now.Add(time.Hour).Format(time.RFC3339))
	r.as("dave", "POST", "/api/v1/delegations", body, 403, "forbidden")
	r.as("kim", "POST", "/api/v1/delegations", body, 201, `"active":true`) // who is in no file
}

func TestInstallationAudit(t *testing.T) {
	r := newErrorRig(t, nil)
	r.release(t, "", errAdminAnn, asJSON(map[string]string{"tool": "update_limit", "yaml": tighterPolicy}), 201)
	for _, path := range []string{"/api/v1/audit?scope=installation", "/api/v1/audit/export?scope=installation", "/api/v1/audit/chain?scope=installation&action_id=policy:update_limit"} {
		if rec := r.do("GET", path, errReviewer, ""); rec.Code != 403 || !strings.Contains(rec.Body.String(), "policy_admin_required") {
			t.Errorf("%s of a reviewer: %d %s", path, rec.Code, rec.Body)
		}
		if rec := r.do("GET", path, errAdminAnn, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "policy:update_limit") {
			t.Errorf("%s of an admin: %d %s", path, rec.Code, rec.Body)
		}
	}
	if rec := r.do("GET", "/api/v1/audit", errAdminAnn, ""); strings.Contains(rec.Body.String(), "policy:update_limit") {
		t.Errorf("the audit log of the tenant shows the installation: %s", rec.Body)
	}
	if rec := r.do("GET", "/api/v1/audit?scope=all", errAdminAnn, ""); rec.Code != 400 {
		t.Errorf("unknown scope: %d", rec.Code)
	}
}

// Whatever an authenticator says, nobody is part of the installation or without a name.
func TestStrangeIdentities(t *testing.T) {
	r := newOpsRig(t)
	r.people["ghost"] = identity.ApproverIdentity{TenantID: "t1", AllowedRoutes: []string{"*"}, PolicyAdmin: true}
	r.people["root"] = identity.ApproverIdentity{ApproverID: "root", TenantID: "~installation", PolicyAdmin: true}
	r.as("ghost", "GET", "/api/v1/meta", "", 401, "unauthorized")
	r.as("root", "GET", "/api/v1/meta", "", 401, "unauthorized")

	// An invalid token is not rescued by a valid key in the other header.
	req := httptest.NewRequest("GET", "/api/v1/meta", nil)
	req.Header.Set("Authorization", "Bearer eyJhbGciOiJub25lIn0.e30.")
	req.Header.Set("X-API-Key", "bob-0123456789abcdef")
	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Errorf("an invalid token next to a valid key: %d %s", rec.Code, rec.Body)
	}
}
