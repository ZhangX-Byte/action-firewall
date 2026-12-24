package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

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
	t.Logf("seeded two workspaces in %v, total startup %v", time.Since(start), time.Since(cold))
	boot := demoDoJSON(r.handler, "GET", "/api/v1/demo/bootstrap", "", nil).Body.String()
	if !strings.Contains(boot, "user_bob") || strings.Contains(boot, "token") {
		t.Fatalf("invalid login catalog %s", boot)
	}
	for round := range 2 {
		log, err := os.ReadFile(r.auditPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, workspace := range []string{"tenant_commerce", "tenant_engineering"} {
			items, total, err := r.store.ListIntents(t.Context(), ports.ListIntentsFilter{TenantID: workspace})
			if err != nil || total != 5 {
				t.Fatalf("samples %s total %d, %v", workspace, total, err)
			}
			for _, it := range items {
				if !strings.Contains(string(log), it.ActionID) {
					t.Fatalf("missing mirror event for %s", it.ActionID)
				}
			}
		}
		for _, tc := range []struct {
			tok                string
			mine, others, q, u int
		}{
			{demoTokEngApproverAlice, 0, 2, 1, 0}, {demoTokEngApproverBob, 2, 0, 1, 0}, {demoTokComFinance, 2, 0, 0, 1}, {demoTokComSecurity, 1, 1, 0, 1},
		} {
			rec := demoDoJSON(r.handler, "GET", "/api/v1/intents/counts", tc.tok, nil)
			var got map[string]int
			if json.Unmarshal(rec.Body.Bytes(), &got) != nil || got["all"] != 5 || got["actionable_by_me"] != tc.mine || got["waiting_others"] != tc.others || got["quarantined"] != tc.q || got["unknown"] != tc.u {
				t.Fatalf("round %d: unexpected queues %s", round, rec.Body.String())
			}
		}
		if round == 0 {
			rec := demoDoJSON(r.handler, "POST", "/api/v1/demo/reset", demoTokComFinance, nil)
			if rec.Code != 200 {
				t.Fatalf("reset %d", rec.Code)
			}
		}
	}
}
