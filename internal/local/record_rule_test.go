//go:build !js

package local

import (
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/mcpexec"
)

func TestRecordReminderBindingValidation(t *testing.T) {
	for _, id := range []string{"   ", "mcp x", "a/b", "bad\nid", strings.Repeat("x", 97)} {
		if err := ValidateRule(&ReminderRule{Name: "test", MCPBindingID: id}); err == nil {
			t.Errorf("accepted binding %q", id)
		}
	}
	r := ReminderRule{Name: "test", MCPBindingID: "  mcpb_ABC-123 "}
	if err := ValidateRule(&r); err != nil || r.MCPBindingID != "mcpb_ABC-123" {
		t.Fatal(err, r.MCPBindingID)
	}
}

func TestRecordReminderMCPAttachmentAndPassthrough(t *testing.T) {
	s, err := Open(t.TempDir())
	checkErr(t, err)
	dir := t.TempDir()
	proj, err := s.RegisterProjectScope(dir, "codex", ClientScope{ConfigPath: dir + "/hooks.json", Categories: []string{"mcp"}})
	checkErr(t, err)
	bind := func() MCPBinding {
		t.Helper()
		digest := strings.Repeat("a", 64)
		b, err := s.UpsertMCPBinding(MCPBinding{
			Client: "codex", ConfigPath: t.TempDir() + "/config.toml", ServerName: "ledger", Transport: "stdio", UpstreamCommand: "ledger",
			SelectedTools:       []MCPToolBinding{{Name: "write", Mode: MCPModeObserve, ContractSHA256: digest, ContractVersion: mcpexec.ToolContractVersion}},
			PassthroughTools:    []string{"read"},
			PassthroughBindings: []MCPPassthroughBinding{{Name: "read", ContractSHA256: digest, ContractVersion: mcpexec.ToolContractVersion}},
		})
		checkErr(t, err)
		return b
	}
	b, other := bind(), bind()
	r, err := s.CreateRule(ReminderRule{Name: "ledger", Enabled: true, MCPBindingID: b.ID, Tools: []string{"write", "read"}})
	checkErr(t, err)
	hook, err := s.Ingest(ActivityEvent{
		DedupKey: "hook", ProjectID: proj.ID, ProjectName: proj.Name, Source: "codex", ActionType: "mcp",
		ToolName: "mcp__ledger__write", MCPServer: "ledger", MCPTool: "write", CorrelationID: "one", Phase: "post", Outcome: "reported_ok",
		MCPBindingID: b.ID, ProxyDedupKey: "forged",
	})
	checkErr(t, err)
	if hook.Suppressed || hook.AlertsAdded != 0 || hook.Event.MCPBindingID != "" || hook.Event.ProxyDedupKey != "" {
		t.Fatal(hook)
	}
	proxy := func(id, tool, key, corr string, want int) IngestResult {
		t.Helper()
		got, err := s.IngestMCPEvent(ActivityEvent{MCPBindingID: id, MCPServer: "ledger", MCPTool: tool, DedupKey: key,
			CorrelationID: corr, Phase: "post", Outcome: "reported_ok"})
		if err != nil || got.AlertsAdded != want {
			t.Fatalf("%s: %v %+v", key, err, got)
		}
		return got
	}
	got := proxy(b.ID, "write", "proxy1", "one", 1)
	if !got.Merged || got.Event.ID != hook.Event.ID || got.Event.ProjectID != proj.ID || got.Event.Source != "codex" {
		t.Fatal(got)
	}
	if !proxy(b.ID, "write", "proxy1", "one", 0).Merged {
		t.Fatal("duplicate proxy delivery was stored as a new invocation")
	}
	if proxy(b.ID, "write", "proxy2", "one", 1).Merged {
		t.Fatal("a second invocation reused a correlation ID")
	}
	proxy(other.ID, "write", "other", "", 0)
	proxy(b.ID, "read", "read", "", 1)
	preview := func(hits, skipped, throttled int) {
		t.Helper()
		p, err := s.PreviewRule(r)
		if err != nil || p.MatchedCount != hits || p.Skipped["scope"] != skipped || p.Throttled != throttled {
			t.Fatalf("unexpected preview: %+v %v", p, err)
		}
	}
	preview(3, 0, 0)
	r.CooldownSeconds = 60
	preview(3, 0, 2)
	_, err = s.SetMCPBindingPaused(b.ID, true)
	checkErr(t, err)
	preview(0, 3, 0)
	if !proxy(b.ID, "write", "paused", "", 0).Suppressed {
		t.Fatal("paused binding recorded")
	}
	_, err = s.SetMCPBindingPaused(b.ID, false)
	checkErr(t, err)
	checkErr(t, s.MarkMCPToolDrift(b.ID, "read", strings.Repeat("b", 64)))
	proxy(b.ID, "read", "drift", "", 0)
	preview(2, 2, 1)
	checkErr(t, s.DeleteEvent(hook.Event.ID))
	if !proxy(b.ID, "write", "proxy1", "one", 0).Suppressed {
		t.Fatal("replayed proxy delivery restored a deleted Hook record")
	}
	again, err := s.Ingest(hook.Event)
	checkErr(t, err)
	if !again.Suppressed {
		t.Fatal("replayed Hook restored a deleted record")
	}
	preview(1, 2, 0)
}

func TestProxyFirstProjectReminderAndUntrustedHookIDs(t *testing.T) {
	s, err := Open(t.TempDir())
	checkErr(t, err)
	dir := t.TempDir()
	proj, err := s.RegisterProjectScope(dir, "codex", ClientScope{ConfigPath: dir + "/hooks.json", Categories: []string{"mcp"}})
	checkErr(t, err)
	b, err := s.UpsertMCPBinding(MCPBinding{Client: "codex", ServerName: "ledger", ConfigPath: dir + "/config.toml", Transport: "stdio", UpstreamCommand: "ledger",
		SelectedTools: []MCPToolBinding{{Name: "write", Mode: MCPModeObserve, ContractSHA256: strings.Repeat("a", 64), ContractVersion: mcpexec.ToolContractVersion}}})
	checkErr(t, err)
	for _, id := range []string{"", proj.ID} {
		_, err := s.CreateRule(ReminderRule{Name: "ledger " + id, ProjectID: id, Enabled: true, Tools: []string{"write"}})
		checkErr(t, err)
	}
	proxy := ActivityEvent{MCPBindingID: b.ID, MCPServer: "ledger", MCPTool: "write", DedupKey: "p1", CorrelationID: "one", Outcome: "reported_ok", ObservedAt: s.now()}
	hook := ActivityEvent{Source: "codex", ProjectID: proj.ID, ProjectName: proj.Name, ToolName: "mcp__ledger__write", ActionType: "mcp",
		MCPServer: "ledger", MCPTool: "write", DedupKey: "h1", CorrelationID: "one", Outcome: "reported_ok", ObservedAt: s.now()}
	first, err := s.IngestMCPEvent(proxy)
	checkErr(t, err)
	got, err := s.Ingest(hook)
	checkErr(t, err)
	if first.AlertsAdded != 1 || !got.Merged || got.AlertsAdded != 1 || got.Event.ProjectID != proj.ID || got.Event.ID != first.Event.ID || got.Event.ProxyDedupKey != "p1" {
		t.Fatalf("project alert was missed or repeated: %+v %+v", first, got)
	}
	second := proxy
	second.DedupKey = "p2"
	other, err := s.IngestMCPEvent(second)
	checkErr(t, err)
	again, err := s.Ingest(hook)
	checkErr(t, err)
	if other.Merged || !again.Duplicate || again.Event.ID != first.Event.ID || again.AlertsAdded != 0 {
		t.Fatalf("exact key lost priority: %+v %+v", other, again)
	}
	checkErr(t, s.DeleteEvent(first.Event.ID))
	replay, err := s.IngestMCPEvent(proxy)
	checkErr(t, err)
	again, err = s.Ingest(hook)
	checkErr(t, err)
	if !replay.Suppressed || !again.Suppressed {
		t.Fatal("deleted pair was restored")
	}
	hook.DedupKey, hook.ID = "h2", "spooled"
	checkErr(t, EnqueueSpool(s.Dir(), hook))
	_, err = s.DrainSpool()
	checkErr(t, err)
	page, err := s.ListEvents(EventFilter{Limit: 20})
	checkErr(t, err)
	if page.Total != 2 {
		t.Fatalf("spool supplied a trusted correlation: %+v", page)
	}
	checkErr(t, ValidateEventInput(&hook))
	if hook.CorrelationID != "" {
		t.Fatal("IPC supplied a trusted correlation")
	}
}

func TestRecordReminderLifecycle(t *testing.T) {
	s, ev := setupInd(t)
	r := ReminderRule{Name: "Config", Enabled: true, ProjectID: ev.ProjectID, PathPattern: ev.RelativePath, Tools: []string{ev.ToolName}, CooldownSeconds: 30}
	for i, id := range []string{"one", "two", "three"} {
		ev.ID, ev.DedupKey = id, id
		ev.ObservedAt = s.now().Add(time.Duration(i-3) * 10 * time.Second)
		_, err := s.Ingest(ev)
		checkErr(t, err)
	}
	p, err := s.PreviewRule(r)
	checkErr(t, err)
	if p.MatchedCount != 3 || p.Throttled != 2 || p.To.Sub(*p.From) < 20*time.Second || p.Samples[0].ID != "three" {
		t.Fatalf("unexpected preview: %+v", p)
	}
	r, err = s.CreateRule(r)
	checkErr(t, err)
	for _, id := range []string{"hit", "ordinary", "revoked"} {
		ev.ID, ev.DedupKey = id, id
		ev.RelativePath = r.PathPattern
		if id == "ordinary" {
			ev.RelativePath = "readme.md"
		}
		if id == "revoked" {
			checkErr(t, s.DeleteRule(r.ID))
		}
		got, err := s.Ingest(ev)
		checkErr(t, err)
		if got.Suppressed || (got.AlertsAdded == 1) != (id == "hit") {
			t.Fatal(id, got)
		}
	}
	r.MCPBindingID = "a"
	ev.MCPBindingID = "b"
	if MatchRule(r, ev) {
		t.Fatal("cross-binding match")
	}
	ev.MCPBindingID, ev.MCPTool = "a", "Update"
	r.Tools = []string{"update"}
	if MatchRule(r, ev) {
		t.Fatal("different MCP tool with case-only name difference matched")
	}
	ev.MCPTool = "update"
	if !MatchRule(r, ev) {
		t.Fatal("exact MCP tool did not match")
	}
}
