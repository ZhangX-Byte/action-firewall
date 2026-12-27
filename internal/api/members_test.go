package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func TestWorkspaceApprovalSteps(t *testing.T) {
	onBothStores(t, func(t *testing.T, r *opsRig) {
		def, err := envelope.LoadActionDefinition([]byte(`
tool: {name: deploy, version: "1"}
target_type: build
arguments:
  required: [number]
  properties:
    number: {type: integer}
idempotency:
  key_arguments: [number]
`), staging.IsKnownCounter)
		if err != nil {
			t.Fatal(err)
		}
		const raw = `tool: {name: deploy, version: "1"}
policies:
  - id: deploy_review
    decision: approve
    reason_code: CHECK
    condition: "true"
    disallow_self_approval: true
    approval_steps:
      - {mode: any, members: [alice, bob, carol]}
      - {mode: all, members: [dave, max]}
`
		eng, err := policy.Compile([]byte(raw), def)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.svc.RegisterAction(firewall.ActionRegistration{Engine: eng}); err == nil {
			t.Fatal("accepted globally scoped members")
		}
		b := bundle.Bundle{Engine: eng, PolicyYAML: []byte(raw), Access: bundle.Access{Tenants: []string{"t1"}, Callers: []string{bundle.Everyone}}}
		b.Approval.DistinctApprovers = true
		if err := r.svc.RegisterBundle(b, nil, r.exec, nil); err != nil {
			t.Fatal(err)
		}
		const directory = "/api/v1/members"
		r.as("absent", "GET", directory, "", 401, "")
		people := r.as("bob", "GET", directory, "", 200, `"rule":"deploy_review","step":2`)
		for _, key := range []string{"other", "token", "issuer", "secret", "0123456789abcdef"} {
			if strings.Contains(people, key) {
				t.Fatalf("directory leaked %s", key)
			}
		}
		if strings.Contains(r.as("other", "GET", directory, "", 200, "other"), "bob") {
			t.Fatal("cross tenant")
		}
		for _, bad := range []string{"erin", "ann", "other", "nobody", "Bob"} {
			q, _ := json.Marshal(map[string]string{"tool": "deploy", "yaml": strings.Replace(raw, "dave", bad, 1)})
			r.as("ann", "POST", "/api/v1/policies/validate", string(q), 422, "policy_invalid")
			r.as("ann", "POST", "/api/v1/policies/releases", string(q), 422, "policy_invalid")
		}
		// The policy compiler rejects ambiguous or incomplete requirements.
		for _, bad := range []string{
			strings.Replace(raw, "mode: any", "mode: either", 1),
			strings.Replace(raw, "[dave, max]", "[]", 1),
			strings.Replace(raw, "decision: approve", "decision: allow", 1),
			strings.Replace(raw, "approval_steps:", "approval_route: finance\n    approval_steps:", 1),
		} {
			if _, err := eng.Draft([]byte(bad)); err == nil {
				t.Fatal("invalid plan accepted")
			}
		}
		r.as("other", "GET", "/api/v1/policies/releases?tool=deploy", "", 403, "policy_admin_required")
		alt, err := eng.Draft([]byte(strings.Replace(raw, "mode: all", "mode: any", 1)))
		if err != nil || alt.Version() == eng.Version() || len(policy.RuleChanges(eng, alt)) != 1 || !policy.RuleChanges(eng, alt)[0].Loosens {
			t.Fatalf("member change not reported: %v", err)
		}
		submit := func(n int) string {
			t.Helper()
			res := r.do("POST", "/v1/actions/submit", errCaller, fmt.Sprintf(`{"tool":{"name":"deploy"},"target":{"type":"build","id":"b%d"},"arguments":{"number":%d}}`, n, n))
			var body struct {
				ID string `json:"action_id"`
			}
			if res.Code != 202 || json.Unmarshal(res.Body.Bytes(), &body) != nil || body.ID == "" || strings.Contains(res.Body.String(), "carol") {
				t.Fatal(res.Code, res.Body.String())
			}
			return "/api/v1/intents/" + body.ID
		}
		path := submit(1)
		var d struct{ Routes []routeView }
		if err := json.Unmarshal([]byte(r.as("bob", "GET", path, "", 200, `"waiting_previous":true`)), &d); err != nil || len(d.Routes) != 3 {
			t.Fatalf("routes: %+v %v", d, err)
		}
		count := func(name string, n int) {
			t.Helper()
			r.as(name, "GET", "/api/v1/intents/counts", "", 200, fmt.Sprintf(`"actionable_by_me":%d`, n))
		}
		approve := func(name string, i, code int, want string) {
			t.Helper()
			r.as(name, "POST", path+"/approve", fmt.Sprintf(`{"route_id":%q}`, d.Routes[i].RouteID), code, want)
		}
		count("bob", 1)
		count("carol", 1)
		count("dave", 0)
		count("alice", 0)
		count("chief", 0)
		for _, name := range []string{"alice", "chief", "ann", "dave"} {
			approve(name, 0, 403, "forbidden")
			r.as(name, "POST", path+"/reject", `{"reason":"no"}`, 403, "forbidden")
		}
		approve("dave", 1, 403, "forbidden")
		// An out-of-order callback must fail in the transaction even with a valid token.
		actionID := strings.TrimPrefix(path, "/api/v1/intents/")
		tok, err := r.svc.IssueApprovalToken(t.Context(), "t1", actionID, d.Routes[1].RouteID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.svc.ApproveAndExecute(t.Context(), firewall.ApprovalCallback{TenantID: "t1", ActionID: actionID, ApprovedBy: "dave", Token: tok}); !errors.Is(err, ports.ErrMemberApproval) {
			t.Fatalf("out-of-order grant: %v", err)
		}
		r.as("ann", "POST", path+"/reassign", fmt.Sprintf(`{"route_id":%q,"assign_to":"chief"}`, d.Routes[0].RouteID), 403, "forbidden")
		approve("carol", 0, 200, "PENDING_APPROVAL")
		count("bob", 0)
		count("dave", 1)
		count("max", 1)
		approve("bob", 0, 403, "forbidden")
		approve("max", 2, 200, "PENDING_APPROVAL")
		count("max", 0)
		count("dave", 1)
		approve("dave", 1, 200, `"state":"APPROVED"`)
		count("dave", 0)
		claimed, err := r.svc.Claim(t.Context(), 1)
		if err != nil || len(claimed) != 1 {
			t.Fatalf("claim: %v (%d)", err, len(claimed))
		}
		result, err := r.svc.Process(t.Context(), claimed[0])
		if err != nil || result.Intent.State != staging.Succeeded || !result.Executed {
			t.Fatalf("after approval: %v %s %s", err, result.Intent.State, result.Message)
		}
		r.as("bob", "GET", path, "", 200, `"member_steps"`)
		path = submit(2)
		r.as("bob", "POST", path+"/reject", `{"reason":"no"}`, 200, "REJECTED")
	})
}

// A workflow authored from the member picker must survive the existing
// independent policy review and activation process on a workspace gate.
func TestPublishMemberApprovalGate(t *testing.T) {
	onBothStores(t, func(t *testing.T, r *opsRig) {
		peer := r.people["ann"]
		peer.ApproverID = "pat"
		r.people["pat"] = peer
		data := r.as("ann", "POST", "/api/v1/actions", `{"name":"Deploy","key":"deploy","target_type":"build","fields":[{"name":"build_id","type":"string","required":true,"key":true}]}`, 201, `"tool"`)
		var gate struct{ Tool string }
		if err := json.Unmarshal([]byte(data), &gate); err != nil {
			t.Fatal(err)
		}
		text := fmt.Sprintf(`tool: {name: %s, version: "1"}
policies:
  - id: first_review
    decision: approve
    reason_code: REVIEW
    condition: 'true'
    approval_steps: [{"mode":"any","members":["bob","carol"]},{"mode":"any","members":["dave"]}]
`, gate.Tool)
		const author = "ann-0123456789abcdef"
		const reviewer = "pat-0123456789abcdef"
		rel := r.release(t, "", author, asJSON(map[string]string{"tool": gate.Tool, "yaml": text}), 201).Release
		path := "/" + gate.Tool + "/" + rel.ReleaseID
		r.as("other", "GET", "/api/v1/policies/releases"+path, "", 403, "policy_admin_required")
		change := func(op, user string) {
			t.Helper()
			body := asJSON(map[string]any{"expected_revision": rel.Revision, "acknowledged_report": rel.ReportHash, "reason": "Reviewed approvers and self-approval restrictions"})
			rel = r.release(t, path+op, user, body, 200).Release
		}
		change("/validate", author)
		change("/approve", reviewer)
		r.release(t, path+"/activate", reviewer, `{"replaces_seq":0}`, 200)
		r.as("bob", "GET", "/api/v1/members", "", 200, `"rule":"first_review","step":2`)
		r.as("carol", "GET", "/api/v1/actions/"+gate.Tool, "", 200, `"approval_steps"`)
		res := r.do("POST", "/v1/actions/submit", errCaller, `{"tool":{"name":"`+gate.Tool+`"},"target":{"type":"build","id":"demo"},"arguments":{"build_id":"demo"}}`)
		if res.Code != 202 || !strings.Contains(res.Body.String(), "PENDING_APPROVAL") {
			t.Fatal(res.Code, res.Body.String())
		}
		r.as("bob", "GET", "/api/v1/intents/counts", "", 200, `"actionable_by_me":1`)
		r.as("dave", "GET", "/api/v1/intents/counts", "", 200, `"actionable_by_me":0`)
	})
}
