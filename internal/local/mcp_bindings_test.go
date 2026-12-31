//go:build !js

package local

import (
	"strings"
	"testing"
	"time"
)

func TestTrustedCorrelationHasOneExactRecentCandidate(t *testing.T) {
	now := time.Now().UTC()
	hook := ActivityEvent{ActionType: "mcp", EvidenceTier: EvidenceClient, ObservedAt: now, ProjectID: "project",
		Source: "codex", MCPServer: "ledger", MCPTool: "write", CorrelationID: "trusted"}
	proxy := hook
	proxy.EvidenceTier, proxy.MCPBindingID, proxy.ProjectID = EvidenceMCPProxy, "binding", "mcp_binding"
	for _, tc := range []struct {
		name   string
		mutate func(*ActivityEvent)
		ok     bool
	}{
		{"same", func(*ActivityEvent) {}, true},
		{"boundary", func(p *ActivityEvent) { p.ObservedAt = now.Add(time.Minute) }, true},
		{"older", func(p *ActivityEvent) { p.ObservedAt = now.Add(-time.Minute - time.Nanosecond) }, false},
		{"newer", func(p *ActivityEvent) { p.ObservedAt = now.Add(time.Minute + time.Nanosecond) }, false},
		{"no-time", func(p *ActivityEvent) { p.ObservedAt = time.Time{} }, false},
		{"different-client", func(p *ActivityEvent) { p.Source = "claude-code" }, false},
		{"different-project", func(p *ActivityEvent) { p.ProjectID = "other" }, false},
		{"server-case", func(p *ActivityEvent) { p.MCPServer = "Ledger" }, false},
		{"tool-case", func(p *ActivityEvent) { p.MCPTool = "Write" }, false},
		{"no-id", func(p *ActivityEvent) { p.CorrelationID = "" }, false},
		{"attached", func(p *ActivityEvent) { p.HookAttached = true }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := proxy
			tc.mutate(&p)
			if (crossEvidenceMatch([]ActivityEvent{hook}, p) == 0) != tc.ok ||
				(crossEvidenceMatch([]ActivityEvent{p}, hook) == 0) != tc.ok {
				t.Fatal("unexpected cross-evidence result")
			}
		})
	}
	if crossEvidenceMatch([]ActivityEvent{hook, hook}, proxy) >= 0 || crossEvidenceMatch([]ActivityEvent{proxy, proxy}, hook) >= 0 {
		t.Fatal("ambiguous ID chose one invocation")
	}
}

func TestMCPBindingsAndCorrelationNoTimeProximityMerge(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	binding, err := st.UpsertMCPBinding(MCPBinding{
		Client:          "codex",
		ConfigPath:      t.TempDir() + "/config.toml",
		ServerName:      "ledger",
		Transport:       "stdio",
		UpstreamCommand: "/usr/bin/env",
		UpstreamArgs:    []string{"ledger-mcp"},
		SelectedTools: []MCPToolBinding{
			{Name: "write_entry", Mode: MCPModeObserve, ContractSHA256: digest},
		},
	})
	if err != nil {
		t.Fatalf("UpsertMCPBinding: %v", err)
	}

	// Register a project for Hook ingestion as well (simulating Hook + MCP proxy co-enabled).
	projDir := t.TempDir()
	proj, err := st.RegisterProjectScope(projDir, "codex", ClientScope{
		ConfigPath: projDir + "/hooks.json",
		Categories: []string{"mcp"},
	})
	if err != nil {
		t.Fatalf("RegisterProjectScope: %v", err)
	}

	// Add a reminder rule for write_entry.
	if _, err := st.CreateRule(ReminderRule{
		Name:        "Watch write_entry",
		Enabled:     true,
		ActionTypes: []string{"mcp"},
		Tools:       []string{"write_entry"},
	}); err != nil {
		t.Fatalf("CreateRule: %v", err)
	}

	now := time.Now().UTC()

	// Case 1: Trusted CorrelationID matches -> Hook + MCP Proxy attach to ONE
	// event, upgrade evidence tier to mcp_proxy, and do NOT double-alert.
	res1, err := st.IngestMCPEvent(ActivityEvent{
		DedupKey:      "mcp-corr-1",
		Source:        "codex",
		EvidenceTier:  EvidenceMCPProxy,
		MCPBindingID:  binding.ID,
		MCPServer:     "ledger",
		MCPTool:       "write_entry",
		CorrelationID: "corr-call-100",
		Outcome:       "reported_ok",
		Phase:         "post",
		Summary:       "MCP ledger.write_entry (reported_ok)",
		ObservedAt:    now,
	})
	if err != nil || res1.AlertsAdded != 1 {
		t.Fatalf("first MCP event failed: res=%+v err=%v", res1, err)
	}

	hookRes, err := st.Ingest(ActivityEvent{
		DedupKey:      "hook-corr-1",
		Source:        "codex",
		ProjectID:     proj.ID,
		ProjectName:   proj.Name,
		ToolName:      "mcp__ledger__write_entry",
		ActionType:    "mcp",
		MCPServer:     "ledger",
		MCPTool:       "write_entry",
		CorrelationID: "corr-call-100",
		Outcome:       "reported_ok",
		Phase:         "post",
		ObservedAt:    now.Add(200 * time.Millisecond),
	})
	if err != nil {
		t.Fatalf("correlated Hook event failed: %v", err)
	}
	if !hookRes.Merged || !hookRes.Duplicate || hookRes.AlertsAdded != 0 {
		t.Fatalf("expected correlated Hook event to attach without duplicate alert, got %+v", hookRes)
	}
	if hookRes.Event.EvidenceTier != EvidenceMCPProxy {
		t.Fatalf("expected higher EvidenceMCPProxy tier preserved, got %q", hookRes.Event.EvidenceTier)
	}

	// Case 2: Uncorrelatable Hook + MCP Proxy within 1s -> MUST NOT merge by time
	// proximity! Both real events stay separate, and the second is flagged PossibleDuplicate.
	res2, err := st.IngestMCPEvent(ActivityEvent{
		DedupKey:     "mcp-uncorr-2",
		Source:       "codex",
		EvidenceTier: EvidenceMCPProxy,
		MCPBindingID: binding.ID,
		MCPServer:    "ledger",
		MCPTool:      "write_entry",
		Outcome:      "reported_ok",
		Phase:        "post",
		ObservedAt:   now.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("uncorrelated MCP event failed: %v", err)
	}
	hookUncorr, err := st.Ingest(ActivityEvent{
		DedupKey:    "hook-uncorr-2",
		Source:      "codex",
		ProjectID:   proj.ID,
		ProjectName: proj.Name,
		ToolName:    "mcp__ledger__write_entry",
		ActionType:  "mcp",
		MCPServer:   "ledger",
		MCPTool:     "write_entry",
		Outcome:     "reported_ok",
		Phase:       "post",
		ObservedAt:  now.Add(2500 * time.Millisecond),
	})
	if err != nil {
		t.Fatalf("uncorrelated Hook event failed: %v", err)
	}
	if hookUncorr.Merged {
		t.Fatalf("uncorrelated events MUST NOT be merged by time proximity")
	}
	if !hookUncorr.Event.PossibleDuplicate || hookUncorr.Event.DuplicateHintID != res2.Event.ID {
		t.Fatalf("expected PossibleDuplicate=true pointing to %s, got %+v", res2.Event.ID, hookUncorr.Event)
	}

	page, err := st.ListEvents(EventFilter{Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 {
		t.Fatalf("expected 3 events (1 correlated + 2 uncorrelatable separate), got %d", page.Total)
	}

	// Verify controlled mode cannot be set without gateway URL.
	if _, err := st.UpdateMCPToolMode(binding.ID, "write_entry", MCPModeControlled); err == nil {
		t.Fatal("expected controlled mode without gateway URL to be rejected")
	}

	// Verify fresh store with MCPModeNotify emits 1 binding-scoped local alert
	// WITHOUT creating a global ReminderRule that bleeds into unrelated bindings (P2-1).
	fresh, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	nbA, err := fresh.UpsertMCPBinding(MCPBinding{
		Client:          "cursor",
		ConfigPath:      t.TempDir() + "/mcp.json",
		ServerName:      "ledgerA",
		Transport:       "stdio",
		UpstreamCommand: "/usr/bin/env",
		SelectedTools: []MCPToolBinding{
			{Name: "write_entry", Mode: MCPModeNotify, ContractSHA256: digest},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	nbB, err := fresh.UpsertMCPBinding(MCPBinding{
		Client:          "cursor",
		ConfigPath:      t.TempDir() + "/mcp2.json",
		ServerName:      "ledgerB",
		Transport:       "stdio",
		UpstreamCommand: "/usr/bin/env",
		SelectedTools: []MCPToolBinding{
			{Name: "write_entry", Mode: MCPModeObserve, ContractSHA256: digest},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rules, err := fresh.ListRules(); err != nil || len(rules) != 0 {
		t.Fatalf("expected 0 global ReminderRules created automatically, got %+v err=%v", rules, err)
	}
	nrA, err := fresh.IngestMCPEvent(ActivityEvent{
		DedupKey:     "notify-fresh-A1",
		Source:       "cursor",
		EvidenceTier: EvidenceMCPProxy,
		MCPBindingID: nbA.ID,
		MCPServer:    "ledgerA",
		MCPTool:      "write_entry",
		MCPDecision:  MCPModeNotify,
		Outcome:      "reported_ok",
		Phase:        "post",
		ObservedAt:   now,
	})
	if err != nil || nrA.AlertsAdded != 1 {
		t.Fatalf("expected A.notify to emit 1 binding-scoped alert, got %+v err=%v", nrA, err)
	}
	// Unrelated binding B with same tool in observe mode MUST emit 0 alerts!
	nrB, err := fresh.IngestMCPEvent(ActivityEvent{
		DedupKey:     "observe-fresh-B1",
		Source:       "cursor",
		EvidenceTier: EvidenceMCPProxy,
		MCPBindingID: nbB.ID,
		MCPServer:    "ledgerB",
		MCPTool:      "write_entry",
		MCPDecision:  MCPModeObserve,
		Outcome:      "reported_ok",
		Phase:        "post",
		ObservedAt:   now,
	})
	if err != nil || nrB.AlertsAdded != 0 {
		t.Fatalf("expected unrelated B.observe to emit 0 alerts, got %+v err=%v", nrB, err)
	}
	// Switching A to observe MUST immediately stop automatic alerts (0 new alerts)!
	if _, err := fresh.UpdateMCPToolMode(nbA.ID, "write_entry", MCPModeObserve); err != nil {
		t.Fatal(err)
	}
	nrA2, err := fresh.IngestMCPEvent(ActivityEvent{
		DedupKey:     "observe-fresh-A2",
		Source:       "cursor",
		EvidenceTier: EvidenceMCPProxy,
		MCPBindingID: nbA.ID,
		MCPServer:    "ledgerA",
		MCPTool:      "write_entry",
		MCPDecision:  MCPModeObserve,
		Outcome:      "reported_ok",
		Phase:        "post",
		ObservedAt:   now,
	})
	if err != nil || nrA2.AlertsAdded != 0 {
		t.Fatalf("expected A switched to observe to emit 0 alerts, got %+v err=%v", nrA2, err)
	}
}
