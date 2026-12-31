package api

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/setup"
)

func TestWorkspaceConnectionEvidence(t *testing.T) {
	r := newErrorRig(t, nil)
	const path = "/api/v1/actions/update_limit"
	get := func(token string) map[string]any {
		t.Helper()
		res := r.do("GET", path, token, "")
		var body struct {
			Connection map[string]any `json:"connection"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &body) != nil || body.Connection == nil {
			t.Fatalf("missing connection: %d %s", res.Code, res.Body)
		}
		return body.Connection
	}
	first := get(errReviewer)
	if first["mode"] != "downstream" || first["last_received_at"] != nil || first["direct_access"] != "unverified" || first["supports_query"] != false {
		t.Fatal(first)
	}
	r.submit(t, "private-object", "17", 200)
	seen := get(errReviewer)
	if seen["last_received_at"] == nil || get(errAdminBen)["last_received_at"] != nil || r.exec.calls != 1 {
		t.Fatal("diagnostic mixed tenants or executed a request", seen)
	}
	for _, forbidden := range []string{"private-object", "alice", "owner_id", `"value":`, "://", "action_id"} {
		if strings.Contains(asJSON(seen), forbidden) {
			t.Errorf("diagnostic exposed %q", forbidden)
		}
	}
	if !strings.Contains(asJSON(seen), `"high_risk"`) {
		t.Fatal("verified boolean field missing")
	}
}

func TestWorkspaceFactEvidenceAcrossActivation(t *testing.T) {
	r := newErrorRig(t, nil)
	r.submit(t, "a1", "10", 200)
	rel := r.release(t, "", errAdminAnn, asJSON(map[string]string{"tool": "update_limit", "yaml": tighterPolicy}), 201).Release
	path := "/update_limit/" + rel.ReleaseID
	rel = r.release(t, path+"/validate", errAdminAnn, `{"expected_revision":0}`, 200).Release
	r.release(t, path+"/approve", errAdminBen, asJSON(map[string]any{"expected_revision": rel.Revision, "acknowledged_report": rel.ReportHash, "reason": "verified baseline"}), 200)
	r.release(t, path+"/activate", errAdminBen, `{"replaces_seq":0}`, 200)
	check := func(state string, available bool) {
		t.Helper()
		res := r.do("GET", "/api/v1/actions/update_limit", errReviewer, "")
		var body struct {
			Connection connectionView `json:"connection"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &body) != nil || string(body.Connection.LastState) != state || (body.Connection.FactTypes["high_risk"] == "boolean") != available {
			t.Fatalf("%d: %+v", res.Code, body.Connection)
		}
	}
	check("SUCCEEDED", true)
	reg, _ := r.svc.Registration("update_limit")
	stored, err := r.store.GetRelease(t.Context(), "update_limit", rel.ReleaseID)
	if err != nil || verifiedBaseline(reg, stored) == "" {
		t.Fatal("missing validated baseline", err)
	}
	changed := stored
	changed.Base = "different contract"
	if verifiedBaseline(reg, changed) != "" {
		t.Fatal("accepted an incompatible definition")
	}
	changed = stored
	changed.Report += " "
	if verifiedBaseline(reg, changed) != "" {
		t.Fatal("accepted a changed report")
	}
	change := recordChange{Kind: "allow", Source: "facts", Field: "high_risk", Operator: "==", Value: "false"}
	if _, ok, err := r.server.handoffCondition(t.Context(), "t1", reg, change); err != nil || !ok {
		t.Fatal("verified fact unavailable to handoff", err)
	}
	if _, ok, err := r.server.handoffCondition(t.Context(), "t2", reg, change); err != nil || ok {
		t.Fatal("another tenant supplied the fact type", err)
	}
	r.facts.err = fmt.Errorf("test provider unavailable")
	for i := range 10 {
		r.do("POST", "/v1/actions/submit", errCaller, submitBody(fmt.Sprintf("unavailable%d", i), "11"))
		check("REJECTED", i < 9)
	}
}

func TestWorkspaceConflictingTypesStayUnavailable(t *testing.T) {
	fields := []string{"high_risk", "currency", "count", "owner_id"}
	types := map[string]string{}
	for _, sample := range []string{`{"high_risk":true,"currency":"USD","count":9,"owner_id":1}`, `{}`, `broken`, `{"high_risk":1,"count":2.1}`, `{"high_risk":false,"count":3}`} {
		mergeFactTypes(types, fields, []byte(sample))
	}
	if types["high_risk"] != "" || types["count"] != "" || types["currency"] != "currency" || types["owner_id"] != "" {
		t.Fatal(types)
	}
}

func TestTeamHandoffCLIAndReceipt(t *testing.T) {
	r := newErrorRig(t, nil)
	srv := httptest.NewServer(r.handler)
	defer srv.Close()
	t.Setenv("AF_CONSOLE_URL", srv.URL)
	t.Setenv("AF_CONSOLE_TOKEN", errAdminAnn)
	mapping := `{"kind":"approve","source":"arguments","field":"limit","operator":">=","value":"50","route":"finance"}`
	req := setup.Request{Command: "plan", Kind: "policy", Tool: "update_limit",
		Handoff: &setup.HandoffItem{Kind: "approve", Condition: "remap"}, Input: []byte(mapping)}
	out, err := setup.Online(req)
	if err != nil {
		t.Fatal(err)
	}
	p := out.(map[string]any)
	id := p["handoff_id"].(string)
	req.Command, req.Confirm = "apply", p["confirm"].(string)
	req.Input = []byte(strings.Replace(mapping, "50", "40", 1))
	if _, err := setup.Online(req); err == nil {
		t.Fatal("changed target accepted")
	}
	req.Input = []byte(mapping)
	t.Setenv("AF_CONSOLE_TOKEN", errReviewer)
	if _, err := setup.Online(req); err == nil {
		t.Fatal("old confirmation reused after loss of privileges")
	}
	t.Setenv("AF_CONSOLE_TOKEN", errAdminAnn)
	got, err := setup.Online(req)
	if err != nil || !strings.Contains(asJSON(got), id) {
		t.Fatal("missing receipt", err, got)
	}
	read := setup.Request{Command: "inspect", Tool: req.Tool, Receipt: id}
	got, err = setup.Online(read)
	if err != nil || !strings.Contains(asJSON(got), `"state":"DRAFT"`) || strings.Contains(asJSON(got), "yaml") {
		t.Fatal("read-only recovery", err, got)
	}
	if _, err := setup.Online(req); err == nil {
		t.Fatal("replayed confirmation")
	}
	t.Setenv("AF_CONSOLE_TOKEN", errReviewer)
	if _, err := setup.Online(read); err == nil {
		t.Fatal("unauthorized receipt lookup")
	}
}

func TestWorkspaceHandoffExactlyOneDraft(t *testing.T) {
	r := newErrorRig(t, nil)
	const preview = "/api/v1/policies/impact"
	const save = "/api/v1/policies/releases"
	reg, _ := r.svc.Registration("update_limit")
	change := map[string]any{"source": "arguments", "field": "limit", "operator": ">=", "value": "20", "kind": "approve", "route": "finance"}
	input := map[string]any{"handoff": true, "tool": "update_limit", "policy_version": reg.Engine.Version(), "policy_seq": 0, "change": change}
	post := func(path, token string, req any, code int) map[string]any {
		t.Helper()
		res := r.do("POST", path, token, asJSON(req))
		var out map[string]any
		if res.Code != code || json.Unmarshal(res.Body.Bytes(), &out) != nil {
			t.Fatalf("%s: wanted %d, got %d %s", path, code, res.Code, res.Body)
		}
		return out
	}
	if res := post(preview, errReviewer, input, 200); res["preview_id"] != nil || res["yaml"] != nil || res["handoff_id"] != nil {
		t.Fatal("read-only viewer received a write capability")
	}
	change["id"] = "local-secret"
	post(preview, errAdminAnn, input, 422)
	delete(change, "id")
	input["action_id"] = "local-event"
	post(preview, errAdminAnn, input, 422)
	delete(input, "action_id")
	p := post(preview, errAdminAnn, input, 200)
	id, ok := p["handoff_id"].(string)
	if !ok || id == "" || p["base_yaml"] == nil || !strings.Contains(fmt.Sprint(p["yaml"]), "disallow_self_approval: true") {
		t.Fatalf("invalid preview: %v", p)
	}
	draft := func(p map[string]any) map[string]any {
		return map[string]any{"handoff_id": p["handoff_id"], "preview_id": p["preview_id"], "tool": p["tool"], "yaml": p["yaml"]}
	}
	wrong := draft(p)
	delete(wrong, "handoff_id")
	post(save, errAdminAnn, wrong, 409)
	post(save, errAdminBen, draft(p), 409)
	q := post(preview, errAdminAnn, input, 200)
	if q["handoff_id"] != id || q["preview_id"] == p["preview_id"] {
		t.Fatal("independent previews must resolve to one stable receipt")
	}
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for _, body := range []string{asJSON(draft(p)), asJSON(draft(q))} {
		wg.Go(func() { codes <- r.do("POST", save, errAdminAnn, body).Code })
	}
	wg.Wait()
	a, b := <-codes, <-codes
	if !(a == 201 && b == 409 || a == 409 && b == 201) {
		t.Fatalf("concurrent imports: %d, %d", a, b)
	}
	rows, total, err := r.store.ListReleases(t.Context(), ports.ReleaseFilter{ToolName: "update_limit"})
	if err != nil || total != 1 || rows[0].ID != id || rows[0].State != "DRAFT" || rows[0].Author != "ann" || r.exec.calls != 0 {
		t.Fatal("must create exactly one inactive draft", rows, err)
	}
	post(save, errAdminAnn, draft(p), 409)
	if res := r.do("GET", save+"/update_limit/"+id, errAdminAnn, ""); res.Code != 200 || !strings.Contains(res.Body.String(), `"state":"DRAFT"`) {
		t.Fatal("cannot recover the committed receipt", res.Code)
	}
}

func TestWorkspaceHandoffNeverAuthorizesFromClientData(t *testing.T) {
	r := newErrorRig(t, nil)
	reg, _ := r.svc.Registration("update_limit")
	for _, body := range []map[string]string{
		{"kind": "allow", "source": "arguments", "field": "limit", "operator": "==", "value": "1"},
		{"kind": "allow", "source": "facts", "field": "high_risk", "operator": "==", "value": "false"},
		{"kind": "deny", "source": "facts", "field": "owner_id", "operator": "==", "value": "private"},
		{"kind": "approve", "source": "arguments", "field": "limit", "operator": "==", "value": "1", "route": "unconfigured"},
	} {
		req := map[string]any{"tool": "update_limit", "handoff": true, "policy_version": reg.Engine.Version(), "policy_seq": 0, "change": body}
		if res := r.do("POST", "/api/v1/policies/impact", errAdminAnn, asJSON(req)); res.Code != 422 {
			t.Fatal(res.Code, res.Body)
		}
	}
	shadow := newErrorRig(t, nil, func(cfg *firewall.Config, _ *firewall.ActionRegistration) { cfg.ShadowMode = true })
	if res := shadow.do("GET", "/api/v1/actions/update_limit", errReviewer, ""); !strings.Contains(res.Body.String(), `"mode":"shadow"`) {
		t.Fatal("shadow mislabeled")
	}
}
