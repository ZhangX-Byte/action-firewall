package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/api"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
)

func TestConsoleSamples(t *testing.T) {
	cold := time.Now()
	r, err := buildDemoRuntime("")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	start := time.Now()
	if err := r.console.start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Logf("seeded company workspace in %v, total startup %v", time.Since(start), time.Since(cold))
	boot := demoDoJSON(r.handler, "GET", "/api/v1/demo/bootstrap", "", nil).Body.String()
	if !strings.Contains(boot, "user_bob") || strings.Contains(boot, "token") {
		t.Fatalf("invalid login catalog %s", boot)
	}
	for round := range 2 {
		log, err := os.ReadFile(r.auditPath)
		if err != nil {
			t.Fatal(err)
		}
		workspace := "tenant_company"
		items, total, err := r.store.ListIntents(t.Context(), ports.ListIntentsFilter{TenantID: workspace})
		if err != nil || total != 10 {
			t.Fatalf("samples %s total %d, %v", workspace, total, err)
		}
		for _, it := range items {
			if !strings.Contains(string(log), it.ActionID) {
				t.Fatalf("missing mirror event for %s", it.ActionID)
			}
		}
		for _, tc := range []struct {
			tok                string
			mine, others, q, u int
		}{
			{demoTokEngApproverAlice, 0, 4, 1, 1}, {demoTokEngApproverBob, 3, 1, 1, 1}, {demoTokComFinance, 2, 2, 1, 1}, {demoTokComSecurity, 1, 3, 1, 1},
		} {
			rec := demoDoJSON(r.handler, "GET", "/api/v1/intents/counts", companyToken(tc.tok), nil)
			var got map[string]int
			if json.Unmarshal(rec.Body.Bytes(), &got) != nil || got["all"] != 10 || got["actionable_by_me"] != tc.mine || got["waiting_others"] != tc.others || got["quarantined"] != tc.q || got["unknown"] != tc.u {
				t.Fatalf("round %d: unexpected queues %s", round, rec.Body.String())
			}
		}
		if round == 0 {
			rec := demoDoJSON(r.handler, "POST", "/api/v1/demo/reset", companyToken(demoTokComFinance), nil)
			if rec.Code != 200 {
				t.Fatalf("reset %d", rec.Code)
			}
		}
	}
}

func TestCompanyScenarios(t *testing.T) {
	rt, err := buildDemoRuntime("")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()
	if err := rt.console.start(t.Context()); err != nil {
		t.Fatal(err)
	}
	call := func(method, path, token string, body any, want int, out any) {
		t.Helper()
		r := demoDoJSON(rt.handler, method, "/api/v1/"+path, token, body)
		if r.Code != want {
			t.Fatalf("%s %s: %d", method, path, r.Code)
		}
		if out != nil && json.Unmarshal(r.Body.Bytes(), out) != nil {
			t.Fatalf("invalid JSON %s", path)
		}
	}
	var boot struct {
		Workspaces []struct{ ID string }
		Roles      []struct{ Workspace string }
	}
	call("GET", "demo/bootstrap", "", nil, 200, &boot)
	if len(boot.Workspaces) != 1 || boot.Workspaces[0].ID != "tenant_company" || len(boot.Roles) != 6 {
		t.Fatalf("login catalog: %+v", boot)
	}
	for _, role := range boot.Roles {
		if role.Workspace != "tenant_company" {
			t.Fatal(role.Workspace)
		}
	}
	type scenario struct {
		ID       string   `json:"id"`
		Name     string   `json:"name"`
		Revision int      `json:"revision"`
		Tools    []string `json:"tools"`
	}
	list := func(token string) []scenario {
		var data struct{ Items []scenario }
		call("GET", "scenarios", token, nil, 200, &data)
		return data.Items
	}
	bob, finance := companyToken(demoTokEngApproverBob), companyToken(demoTokComFinance)
	items := list(bob)
	if len(items) != 2 || strings.Join(items[0].Tools, ",") != "execute_sql,merge_pull_request" || strings.Join(items[1].Tools, ",") != "refund_order,settle_payee_balance" {
		t.Fatalf("company catalog %+v", items)
	}
	if len(list(demoTokComAdmin)) != 0 || len(list(demoTokEngApproverBob)) != 0 {
		t.Fatal("company catalog visible outside tenant")
	}
	edit := items[0]
	edit.Name = "Platform"
	edit.Tools = []string{"execute_sql", "refund_order"}
	call("POST", "scenarios/"+edit.ID, finance, edit, 403, nil)
	call("POST", "scenarios/"+edit.ID, bob, edit, 200, nil)
	call("POST", "scenarios/"+edit.ID, bob, edit, 409, nil)
	if err := api.SeedDemoScenarios(t.Context(), rt.svc, "tenant_company"); err != nil {
		t.Fatal(err)
	}
	again := list(finance)
	if len(again) != 2 || again[0].Name != "Platform" || again[0].Revision != 2 || again[0].Tools[1] != "refund_order" {
		t.Fatalf("lost edits %+v", again)
	}
	for _, sample := range []string{"ci_merge_pr_412", "pending_approval"} {
		var created struct {
			Response struct {
				ID     string `json:"action_id"`
				Status string
			}
		}
		call("POST", "demo/trigger", bob, map[string]string{"scenario_id": sample}, 200, &created)
		if created.Response.Status != "PENDING_APPROVAL" || created.Response.ID == "" {
			t.Fatal(sample, created.Response)
		}
		path := "intents/" + created.Response.ID
		call("GET", path, finance, nil, 200, nil)
		call("GET", path, demoTokComAdmin, nil, 404, nil)
		call("GET", path, demoTokEngApproverBob, nil, 404, nil)
		call("POST", path+"/approve", finance, map[string]string{"route_id": "tech_lead"}, 403, nil)
		if sample == "ci_merge_pr_412" {
			call("POST", path+"/approve", companyToken(demoTokEngApproverAlice), map[string]string{"route_id": "tech_lead"}, 403, nil)
		}
	}
	call("POST", "demo/reset", bob, nil, 200, nil)
	if fresh := list(bob); len(fresh) != 2 || fresh[0].Name != items[0].Name || fresh[0].Revision != 1 || fresh[0].Tools[1] != "merge_pull_request" {
		t.Fatalf("bad reset %+v", fresh)
	}
}
