package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
)

const tighterPolicy = `
tool: {name: update_limit, version: "1"}
policies:
  - {id: large, condition: 'action.arguments["limit"] > 5', decision: approve, reason_code: LARGE, approval_route: finance}
  - {id: small, condition: 'action.arguments["limit"] > 0', decision: allow, reason_code: OK}
`

type releaseAnswer struct {
	Error      string         `json:"error"`
	Release    releaseView    `json:"release"`
	Activation activationView `json:"activation"`
}

func (r *errorRig) release(t *testing.T, path, token, body string, status int) (out releaseAnswer) {
	t.Helper()
	rec := r.do("POST", "/api/v1/policies/releases"+path, token, body)
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != status {
		t.Fatalf("%s %s = %d %s, want %d", path, body, rec.Code, rec.Body, status)
	}
	return out
}

func asJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func TestAReleaseFromDraftToRollback(t *testing.T) {
	r := newErrorRig(t, nil)
	r.submit(t, "a1", "10", http.StatusOK)
	if p := r.policies(t, "/api/v1/policies/active", errReviewer)["update_limit"]; p["source"] != "file" || p["seq"] != 0.0 {
		t.Errorf("before: %v", p)
	}

	rel := r.release(t, "", errAdminAnn, asJSON(map[string]string{"tool": "update_limit", "yaml": tighterPolicy}), 201).Release
	if rel.State != release.Draft || rel.Author != "ann" || rel.YAML != tighterPolicy {
		t.Fatalf("draft = %+v", rel)
	}
	path := "/update_limit/" + rel.ReleaseID
	seen := func(more string) string { return fmt.Sprintf(`{"expected_revision":%d%s}`, rel.Revision, more) }
	if got := r.release(t, path+"/approve", errAdminBen, seen(`,"reason":"x"`), 409); got.Error != "invalid_release_state" {
		t.Errorf("approve a draft: %+v", got)
	}
	rel = r.release(t, path+"/validate", errAdminAnn, seen(""), 200).Release
	var report release.Report
	if err := json.Unmarshal(rel.Report, &report); err != nil || rel.State != release.Validated || report.Replayed != 1 || report.Tightened.Total != 1 {
		t.Errorf("validated = %+v, %v", rel, err)
	}
	if got := r.release(t, path+"/shadow", errAdminAnn, `{"expected_revision":0}`, 409); got.Error != "release_conflict" {
		t.Errorf("an old page: %+v", got)
	}
	rel = r.release(t, path+"/shadow", errAdminAnn, seen(""), 200).Release
	if got := r.release(t, path+"/approve", errAdminAnn, seen(""), 403); got.Error != "SAME_AUTHOR_FORBIDDEN" {
		t.Errorf("the author: %+v", got)
	}
	if len(rel.Findings) == 0 { // a rule is gone, which the only stored action does not show
		if got := r.release(t, path+"/approve", errAdminBen, seen(`,"acknowledged_report":"0"`), 409); got.Error != "findings_not_acknowledged" {
			t.Errorf("another report: %+v", got)
		}
	}
	rel = r.release(t, path+"/approve", errAdminBen, seen(`,"acknowledged_report":"`+rel.ReportHash+`"`), 200).Release
	if got := r.release(t, path+"/activate", errAdminBen, `{"replaces_seq":4}`, 409); got.Error != "policy_changed" {
		t.Errorf("a wrong seq: %+v", got)
	}
	if got := r.release(t, path+"/rollback", errAdminBen, `{"replaces_seq":0,"reason":"x"}`, 409); got.Error != "invalid_release_state" {
		t.Errorf("a rollback of something new: %+v", got)
	}
	done := r.release(t, path+"/activate", errAdminBen, `{"replaces_seq":0}`, 200)
	if done.Release.State != release.Active || done.Activation.Seq != 1 || done.Activation.Source != "console" || done.Activation.ActivatedBy != "ben" {
		t.Errorf("activated = %+v", done)
	}
	if p := r.policies(t, "/api/v1/policies/active", errReviewer)["update_limit"]; p["source"] != "console" || p["seq"] != 1.0 ||
		p["release_id"] != rel.ReleaseID || p["file_ignored"] != true || p["yaml"] != tighterPolicy {
		t.Errorf("after: %v", p)
	}
	if out := r.submit(t, "a2", "10", http.StatusAccepted); out.PolicyVersion != rel.PolicyVersion {
		t.Errorf("submission = %+v", out)
	}

	if got := r.release(t, path+"/rollback", errAdminBen, `{"replaces_seq":1,"reason":"x"}`, 409); got.Error != "invalid_release_state" {
		t.Errorf("a rollback to the active one: %+v", got)
	}
	rec := r.do("GET", "/api/v1/policies/releases?tool=update_limit", errAdminAnn, "")
	var list struct {
		Total       int
		Items       []releaseView
		Activations []activationView
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != 200 || list.Total != 1 || list.Items[0].YAML != "" || len(list.Activations) != 1 {
		t.Errorf("list = %d %s, %v", rec.Code, rec.Body, err)
	}
	if rec := r.do("GET", "/api/v1/policies/releases"+path, errAdminAnn, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"shadow_stats":[]`) {
		t.Errorf("detail = %d %s", rec.Code, rec.Body)
	}
}

func TestOnlyPolicyAdminsSeeReleases(t *testing.T) {
	r := newErrorRig(t, nil)
	rel := r.release(t, "", errAdminAnn, asJSON(map[string]string{"tool": "update_limit", "yaml": tighterPolicy}), 201).Release
	path := "/api/v1/policies/releases/update_limit/" + rel.ReleaseID
	for _, call := range []string{"GET /api/v1/policies/releases", "POST /api/v1/policies/releases", "GET " + path, "POST " + path + "/validate", "POST " + path + "/shadow",
		"POST " + path + "/approve", "POST " + path + "/reject", "POST " + path + "/activate", "POST " + path + "/rollback"} {
		method, url, _ := strings.Cut(call, " ")
		// The right to manage a tenant and all routes do not help.
		if rec := r.do(method, url, errReviewer, "{}"); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "policy_admin_required") {
			t.Errorf("%s = %d %s", call, rec.Code, rec.Body)
		}
		if rec := r.do(method, url, "nobody-at-all-0123456", "{}"); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without a token = %d", call, rec.Code)
		}
	}
	// The other way round, too.
	pending := r.submit(t, "a1", "900", http.StatusAccepted)
	if rec := r.do("POST", "/api/v1/intents/"+pending.ActionID+"/approve", errAdminAnn, `{"route_id":"finance"}`); rec.Code != http.StatusForbidden {
		t.Errorf("a policy admin approves an action: %d", rec.Code)
	}
}

func TestMistakesInReleaseRequests(t *testing.T) {
	r := newErrorRig(t, nil)
	rel := r.release(t, "", errAdminAnn, asJSON(map[string]string{"tool": "update_limit", "yaml": tighterPolicy}), 201).Release
	path := "/update_limit/" + rel.ReleaseID
	for _, tc := range []struct {
		path, body string
		status     int
		code       string
	}{
		{"", `{"tool":"update_limit"}`, 400, "tool and yaml are required"},
		{"", `{"tool":"update_limit","yaml":"x","force":true}`, 400, "tool and yaml are required"},
		{"", asJSON(map[string]string{"tool": "update_limit", "yaml": strings.Repeat("x", 200<<10)}), 400, "tool and yaml are required"},
		{"", `{"tool":"update_limit","yaml":"x"}`, 422, "policy_invalid"},
		{"", asJSON(map[string]string{"tool": "other", "yaml": tighterPolicy}), 404, "unknown_tool"},
		{path + "/validate", `{}`, 400, "expected_revision is required"},
		{path + "/activate", `{"reason":"x"}`, 400, "replaces_seq is required"},
		{path + "/reject", `{"expected_revision":0}`, 400, "reason_required"},
		{path + "/reject", asJSON(map[string]any{"expected_revision": 0, "reason": strings.Repeat("x", 600)}), 400, "invalid_input"},
		{"/update_limit/rel_none/validate", `{"expected_revision":0}`, 404, "not_found"},
		{"/other/rel_none/validate", `{"expected_revision":0}`, 404, "unknown_tool"},
	} {
		if got := r.release(t, tc.path, errAdminAnn, tc.body, tc.status); got.Error != tc.code {
			t.Errorf("%s: %s, want %s", tc.path, got.Error, tc.code)
		}
	}
	if got := r.release(t, path+"/reject", errAdminAnn, `{"expected_revision":0,"reason":"not needed"}`, 200).Release; got.State != release.Rejected || got.ReviewReason != "not needed" {
		t.Errorf("rejected = %+v", got)
	}
}

// Somebody who looks at an action that was evaluated under the policy before.
func TestAnApprovalAfterAPolicyChangeIsAConflict(t *testing.T) {
	r := newErrorRig(t, nil, func(cfg *firewall.Config, _ *firewall.ActionRegistration) { cfg.Queued, cfg.SyncWait = true, -1 })
	pending := r.submit(t, "a1", "900", http.StatusAccepted)
	rel := r.release(t, "", errAdminAnn, asJSON(map[string]string{"tool": "update_limit", "yaml": tighterPolicy}), 201).Release
	path := "/update_limit/" + rel.ReleaseID
	rel = r.release(t, path+"/validate", errAdminAnn, `{"expected_revision":0}`, 200).Release
	r.release(t, path+"/approve", errAdminBen, asJSON(map[string]any{"expected_revision": rel.Revision, "reason": "urgent", "acknowledged_report": rel.ReportHash}), 200)
	r.release(t, path+"/activate", errAdminBen, `{"replaces_seq":0}`, 200)

	approve := "/api/v1/intents/" + pending.ActionID + "/approve"
	if rec := r.do("POST", approve, errReviewer, `{"route_id":"finance","expected_round":1}`); rec.Code != http.StatusConflict || rec.Body.String() != "{\"error\":\"policy_changed\"}\n" {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	r.svc.Reevaluate(t.Context())
	if rec := r.do("POST", approve, errReviewer, `{"route_id":"finance","expected_round":2}`); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
}

// Another deployment has a definition that the active release does not fit to.
func TestAToolWithoutAUsablePolicyIsUnavailable(t *testing.T) {
	r := newErrorRig(t, nil)
	rel := r.release(t, "", errAdminAnn, asJSON(map[string]string{"tool": "update_limit", "yaml": tighterPolicy}), 201).Release
	path := "/update_limit/" + rel.ReleaseID
	rel = r.release(t, path+"/validate", errAdminAnn, `{"expected_revision":0}`, 200).Release
	r.release(t, path+"/approve", errAdminBen, asJSON(map[string]any{"expected_revision": rel.Revision, "reason": "urgent", "acknowledged_report": rel.ReportHash}), 200)
	r.release(t, path+"/activate", errAdminBen, `{"replaces_seq":0}`, 200)

	newer := strings.Replace(tighterPolicy, `version: "1"`, `version: "2"`, 1)
	other := newErrorRig(t, nil, func(cfg *firewall.Config, reg *firewall.ActionRegistration) {
		cfg.Store = r.store
		def := reg.Engine.Definition()
		def.Tool.Version = "2"
		engine, err := policy.Compile([]byte(newer), def)
		if err != nil {
			t.Fatal(err)
		}
		reg.Engine = engine
	})
	rec := other.do("POST", "/v1/actions/submit", errCaller, submitBody("a1", "10"))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"error":"policy_unavailable"`) {
		t.Errorf("submit = %d %s", rec.Code, rec.Body)
	}
	// The process stays in service for its other tools, and says so.
	if rec := other.do("GET", "/readyz", "", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), rel.ReleaseID) {
		t.Errorf("readyz = %d %s", rec.Code, rec.Body)
	}
	if p := other.policies(t, "/api/v1/policies/active", errReviewer)["update_limit"]; p["unavailable"] != true {
		t.Errorf("policy = %v", p)
	}
	// The next release can be prepared.
	fix := other.release(t, "", errAdminAnn, asJSON(map[string]string{"tool": "update_limit", "yaml": newer}), 201).Release
	if fix.State != release.Draft {
		t.Errorf("fix = %+v", fix)
	}
}

// Every admin decides about the rules of all tenants, but sees the actions of the own one
// only. Ann belongs to t1, where the actions are, and Ben to t2.
func TestAReportHidesTheActionsOfOtherTenants(t *testing.T) {
	r := newErrorRig(t, nil)
	r.submit(t, "secret_a1", "10", http.StatusOK)
	// check calls the API as somebody and looks at the report of the answer.
	check := func(method, path, token, body string) releaseView {
		t.Helper()
		rec := r.do(method, "/api/v1/policies/releases"+path, token, body)
		var out releaseAnswer
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code/100 != 2 {
			t.Fatalf("%s %s = %d %s", method, path, rec.Code, rec.Body)
		}
		if len(out.Release.Report) == 0 {
			return out.Release
		}
		var report struct {
			release.Report
			RestrictedExamples int `json:"restricted_examples"`
		}
		if err := json.Unmarshal(out.Release.Report, &report); err != nil || report.Tightened.Total != 1 || len(report.Tightened.Examples) != 1 || len(report.Rules) == 0 {
			t.Fatalf("%s %s: report %s, %v", method, path, out.Release.Report, err)
		}
		e := report.Tightened.Examples[0]
		switch {
		case token == errAdminAnn && (e.TenantID != "t1" || e.Restricted || report.RestrictedExamples != 0 || len(e.After.Routes) != 1):
			t.Errorf("%s %s: the admin of the tenant sees %+v", method, path, e)
		case token == errAdminBen && (!e.Restricted || report.RestrictedExamples != 1 || e.Before.Decision != "allow" || e.After.Decision != "approve" ||
			strings.Contains(rec.Body.String(), "secret_a1") || strings.Contains(asJSON(e), "finance") || strings.Contains(asJSON(e), "LARGE") || strings.Contains(asJSON(e), "t1")):
			t.Errorf("%s %s: somebody else sees %s", method, path, asJSON(e))
		}
		return out.Release
	}
	rel := check("POST", "", errAdminAnn, asJSON(map[string]string{"tool": "update_limit", "yaml": tighterPolicy}))
	path := "/update_limit/" + rel.ReleaseID
	seen := func() string { return asJSON(map[string]any{"expected_revision": rel.Revision}) }
	rel = check("POST", path+"/validate", errAdminBen, seen())
	hash := rel.ReportHash
	if mine, theirs := check("GET", path, errAdminAnn, ""), check("GET", path, errAdminBen, ""); mine.ReportHash != hash || theirs.ReportHash != hash || len(theirs.Report) == 0 ||
		asJSON(mine.Findings) != asJSON(theirs.Findings) {
		t.Errorf("hashes: %s %s", mine.ReportHash, theirs.ReportHash)
	}
	rel = check("POST", path+"/shadow", errAdminBen, seen())
	rel = check("POST", path+"/approve", errAdminBen, asJSON(map[string]any{"expected_revision": rel.Revision, "acknowledged_report": hash}))
	check("POST", path+"/activate", errAdminBen, `{"replaces_seq":0}`)
	for _, token := range []string{errAdminAnn, errAdminBen} {
		if rec := r.do("GET", "/api/v1/policies/releases?tool=update_limit", token, ""); strings.Contains(rec.Body.String(), "secret_a1") || strings.Contains(rec.Body.String(), `"report"`) {
			t.Errorf("the list shows a report: %s", rec.Body)
		}
	}

	// Back and forth: the answers of a rejection and of a rollback have a report, too.
	second := check("POST", "", errAdminAnn, asJSON(map[string]string{"tool": "update_limit", "yaml": strings.Replace(tighterPolicy, "> 5'", "> 500'", 1)}))
	next := "/update_limit/" + second.ReleaseID
	second = r.release(t, next+"/validate", errAdminAnn, `{"expected_revision":0}`, 200).Release
	second = r.release(t, next+"/approve", errAdminBen, asJSON(map[string]any{"expected_revision": second.Revision, "acknowledged_report": second.ReportHash, "reason": "x"}), 200).Release
	r.release(t, next+"/activate", errAdminBen, `{"replaces_seq":1}`, 200)
	check("POST", path+"/rollback", errAdminBen, `{"replaces_seq":2,"reason":"back"}`)
	r.release(t, next+"/rollback", errAdminBen, `{"replaces_seq":3,"reason":"forth"}`, 200)
	check("POST", path+"/rollback", errAdminAnn, `{"replaces_seq":4,"reason":"back"}`)
}

func TestPolicyRequestsThatHaveToWait(t *testing.T) {
	r := newErrorRig(t, nil)
	r.submit(t, "a1", "10", http.StatusOK)
	rel := r.release(t, "", errAdminAnn, asJSON(map[string]string{"tool": "update_limit", "yaml": tighterPolicy}), 201).Release
	path := "/update_limit/" + rel.ReleaseID
	want := func(path, body string, status int, code string) {
		t.Helper()
		rec := r.do("POST", "/api/v1/policies/releases"+path, errAdminBen, body)
		if rec.Code != status || rec.Body.String() != `{"error":"`+code+`"}`+"\n" || rec.Header().Get("Retry-After") != "5" {
			t.Errorf("%s = %d %s, retry after %q", path, rec.Code, rec.Body, rec.Header().Get("Retry-After"))
		}
	}
	reading, proceed := make(chan struct{}), make(chan struct{})
	r.store.replay = func() { close(reading); <-proceed }
	first := make(chan int)
	go func() {
		first <- r.do("POST", "/api/v1/policies/releases"+path+"/validate", errAdminAnn, `{"expected_revision":0}`).Code
	}()
	<-reading
	want(path+"/validate", `{"expected_revision":0}`, http.StatusConflict, "validation_running")
	close(proceed)
	if code := <-first; code != http.StatusOK {
		t.Fatalf("the first validation = %d", code)
	}
	r.store.replay = nil

	r.store.policy = fmt.Errorf("lock: %w", ports.ErrPolicyBusy)
	want(path+"/validate", `{"expected_revision":1}`, http.StatusServiceUnavailable, "policy_busy")
	want(path+"/reject", `{"expected_revision":1,"reason":"x"}`, http.StatusServiceUnavailable, "policy_busy")
	r.store.policy = nil
	rel = r.release(t, path+"/reject", errAdminAnn, `{"expected_revision":1,"reason":"x"}`, 200).Release
	if rel.State != release.Rejected {
		t.Errorf("%s", rel.State)
	}
	// Activations.
	other := r.release(t, "", errAdminAnn, asJSON(map[string]string{"tool": "update_limit", "yaml": tighterPolicy}), 201).Release
	path = "/update_limit/" + other.ReleaseID
	other = r.release(t, path+"/validate", errAdminAnn, `{"expected_revision":0}`, 200).Release
	r.release(t, path+"/approve", errAdminBen, asJSON(map[string]any{"expected_revision": 1, "acknowledged_report": other.ReportHash, "reason": "x"}), 200)
	r.store.policy = ports.ErrPolicyBusy
	want(path+"/activate", `{"replaces_seq":0}`, http.StatusServiceUnavailable, "policy_busy")
	r.store.policy = nil
	r.release(t, path+"/activate", errAdminBen, `{"replaces_seq":0}`, 200)
}
