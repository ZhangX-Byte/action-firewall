package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScenarioGateLifecycle(t *testing.T) {
	r := newErrorRig(t, nil)
	do := func(method, path, token, body string, code int) *httptest.ResponseRecorder {
		t.Helper()
		res := r.do(method, "/api/v1/"+path, token, body)
		if res.Code != code {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, res.Code, code, res.Body.String())
		}
		return res
	}
	const gate = `{"name":"Deploy check","key":"deploy","target_type":"build","fields":[{"name":"build_id","type":"string","required":true,"key":true}]}`
	do("POST", "actions", errReviewer, gate, 403)
	do("POST", "actions", errAdminAnn, strings.Replace(gate, `"key":true`, `"key":false`, 1), 400)
	do("POST", "actions", errAdminAnn, strings.Replace(gate, `"key":true`, `"key":true,"endpoint":"https://example.com"`, 1), 400)
	var out struct{ Tool string }
	if err := json.Unmarshal(do("POST", "actions", errAdminAnn, gate, 201).Body.Bytes(), &out); err != nil || out.Tool == "" {
		t.Fatal(err)
	}
	do("POST", "actions", errAdminAnn, gate, 409)
	do("GET", "actions/"+out.Tool, errAdminBen, "", 404)
	rename := "actions/" + out.Tool + "/rename"
	do("POST", rename, errAdminBen, `{"name":"Private","revision":1}`, 404)
	do("POST", rename, errReviewer, `{"name":"Private","revision":1}`, 403)
	do("POST", rename, errAdminAnn, `{"name":"Release build","revision":1}`, 200)
	do("POST", rename, errAdminAnn, `{"name":"Stale","revision":1}`, 409)
	if !strings.Contains(do("GET", "actions/"+out.Tool, errReviewer, "", 200).Body.String(), "Release build") {
		t.Fatal("did not rename")
	}
	do("GET", "policies/releases?tool="+out.Tool, errAdminBen, "", 403)
	do("POST", "policies/releases", errAdminBen, `{"tool":"`+out.Tool+`","yaml":"test"}`, 403)
	const prefix = `{"name":"Release checks","tools":["update_limit","`
	body := prefix + out.Tool + `"]}`
	do("POST", "scenarios", errFinance, body, 403)
	do("POST", "scenarios", errAdminBen, body, 400)
	var sc scenario
	if err := json.Unmarshal(do("POST", "scenarios", errReviewer, body, 201).Body.Bytes(), &sc); err != nil || sc.Revision != 1 {
		t.Fatal(err)
	}
	sc.Name = "Preflight"
	raw, _ := json.Marshal(sc)
	do("POST", "scenarios/"+sc.ID, errAdminBen, string(raw), 400)
	do("POST", "scenarios/"+sc.ID, errReviewer, string(raw), 200)
	do("POST", "scenarios/"+sc.ID, errReviewer, string(raw), 409)
	if strings.Contains(do("GET", "scenarios", errAdminBen, "", 200).Body.String(), "Preflight") || !strings.Contains(do("GET", "scenarios", errFinance, "", 200).Body.String(), "Preflight") {
		t.Fatal("scenario visibility")
	}
	result := r.do("POST", "/v1/actions/submit", errCaller, `{"tool":{"name":"`+out.Tool+`"},"target":{"type":"build","id":"v1"},"arguments":{"build_id":"v1"}}`)
	if result.Code != 200 || !strings.Contains(result.Body.String(), "REJECTED") {
		t.Fatal(result.Body.String())
	}
}
