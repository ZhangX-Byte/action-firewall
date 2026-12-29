//go:build !js

package local

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func checkErr(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func setupInd(t *testing.T) (*Store, ActivityEvent) {
	base := t.TempDir()
	a := filepath.Join(base, "A")
	checkErr(t, os.Mkdir(a, 0o700))
	s, err := Open(filepath.Join(base, "data"))
	checkErr(t, err)
	p, err := s.RegisterProject(a, "claude-code", "local.json")
	checkErr(t, err)
	now := s.now()
	return s, ActivityEvent{
		ID: "e1", DedupKey: "key1", ProjectID: p.ID, Source: "claude-code",
		Phase: "post", Outcome: "reported_ok", ActionType: "file_edit",
		ToolName: "Edit", RelativePath: "config/prod.yaml",
		ObservedAt: now, UpdatedAt: now,
	}
}

// P1-3: Deleting a non-existent record must NOT drop pending spool events.
func TestIndependentQueue(t *testing.T) {
	s, e := setupInd(t)
	checkErr(t, EnqueueSpool(s.Dir(), e))
	err := s.DeleteEvent("already_deleted")
	t.Log("delete unrelated stale UI row", err)
	s, err = Open(s.Dir())
	checkErr(t, err)
	snap, err := s.Status()
	checkErr(t, err)
	t.Log("after restart events", snap.EventCount, "remaining spool", snap.SpoolPending)
	if snap.EventCount != 1 {
		t.Error("unrelated queued event lost")
	}
}

// P1-3: Persistence error during DrainSpool must NOT remove spool files.
func TestIndependentFault(t *testing.T) {
	s, e := setupInd(t)
	checkErr(t, EnqueueSpool(s.Dir(), e))
	checkErr(t, os.Chmod(s.Dir(), 0o500))
	n, err := s.DrainSpool()
	checkErr(t, os.Chmod(s.Dir(), 0o700))
	t.Log("drained", n, "write failed", err != nil)
	if err == nil {
		t.Error("expected DrainSpool to fail on read-only data dir")
	}
	s, err = Open(s.Dir())
	checkErr(t, err)
	snap, err := s.Status()
	checkErr(t, err)
	t.Log("after restart events", snap.EventCount, "pending", snap.SpoolPending)
	if snap.EventCount != 1 {
		t.Error("persistence error caused data loss")
	}
}

// P2-1: Health drop/error counters must persist even when spool is empty.
func TestIndependentHealth(t *testing.T) {
	s, _ := setupInd(t)
	checkErr(t, RecordSpoolDrop(s.Dir(), "invalid_payload", "synthetic parse failure"))
	_, err := s.DrainSpool()
	checkErr(t, err)
	st, err := s.Status()
	checkErr(t, err)
	t.Log("health", st.IngestStats.DroppedCount, st.IngestStats.ErrorCount)
	if st.IngestStats.DroppedCount != 1 || st.IngestStats.ErrorCount != 1 {
		t.Error("lost health information")
	}
}

// P1-6: Retention must apply on idle read/restart/DrainSpool without new writes.
func TestIndependentRetention(t *testing.T) {
	s, e := setupInd(t)
	_, err := s.UpdateSettings(func(c *Settings) { c.RetentionDays = 1 })
	checkErr(t, err)
	_, err = s.Ingest(e)
	checkErr(t, err)
	s, err = Open(s.Dir())
	checkErr(t, err)
	s.now = func() time.Time { return e.ObservedAt.Add(48 * time.Hour) }
	_, err = s.DrainSpool()
	checkErr(t, err)
	p, err := s.ListEvents(EventFilter{})
	checkErr(t, err)
	t.Log("events after 48h, retention 1 day, no new writes", p.Total)
	if p.Total != 0 {
		t.Error("retention not applied on idle read/restart")
	}
	// Expired event re-queued in spool must also not reappear.
	checkErr(t, EnqueueSpool(s.Dir(), e))
	p2, err := s.ListEvents(EventFilter{})
	checkErr(t, err)
	if p2.Total != 0 {
		t.Error("expired event resurrected from spool")
	}
}

// P1-6: Storage cap must enforce actual encoded byte size of events.jsonl.
func TestIndependentSize(t *testing.T) {
	s, e := setupInd(t)
	e.RelativePath = strings.Repeat("a", 193) + ".txt"
	e.Summary = "Edit " + e.RelativePath
	n := 1600
	arr := make([]ActivityEvent, n)
	for i := range arr {
		e.ID = fmt.Sprintf("ev%d", i)
		e.DedupKey = fmt.Sprintf("key%d", i)
		arr[i] = e
	}
	checkErr(t, s.saveEventsLocked(arr))
	_, err := s.UpdateSettings(func(c *Settings) { c.MaxBytes = 1 << 20 })
	checkErr(t, err)
	fi, err := os.Stat(filepath.Join(s.Dir(), "events.jsonl"))
	checkErr(t, err)
	t.Log("cap", 1<<20, "actual events.jsonl bytes", fi.Size())
	if fi.Size() > 1<<20 {
		t.Error("over cap")
	}
}

// P1-5: Codex apply_patch extracts structured header paths (without leaking body),
// and unknown tool with null response is "unknown", not "reported_ok".
func TestIndependentCodex(t *testing.T) {
	s, _ := setupInd(t)
	snap, err := s.Status()
	checkErr(t, err)
	root := snap.Projects[0].CanonicalPath
	_, err = s.RegisterProject(root, "codex", "hooks.json")
	checkErr(t, err)
	_, err = s.CreateRule(ReminderRule{Name: "config", Enabled: true, PathPattern: "config/prod.yaml"})
	checkErr(t, err)
	scope, err := LoadScope(s.Dir())
	checkErr(t, err)
	secretLine := "PATCH_SECRET_BODY_MARKER_999"
	for _, tc := range []struct {
		name, cmd string
		res       any
	}{
		{"apply_patch", "*** Begin Patch\n*** Update File: config/prod.yaml\n@@\n-value: false\n+value: " + secretLine + "\n*** End Patch", map[string]any{"status": "ok"}},
		{"Bash", "false", map[string]any{"exit_code": 1}},
		{"custom_tool", "", nil},
	} {
		raw, err := json.Marshal(map[string]any{
			"tool_name": tc.name, "session_id": "sess", "tool_use_id": "call" + tc.name,
			"hook_event_name": "PostToolUse", "cwd": root,
			"tool_input": map[string]any{"command": tc.cmd}, "tool_response": tc.res,
		})
		checkErr(t, err)
		in, err := SanitizeHookPayload("codex", root, raw, false, scope, s.now())
		checkErr(t, err)
		if in.Ignored {
			t.Fatalf("%s unexpectedly ignored: %s", tc.name, in.IgnoreCause)
		}
		out, err := s.Ingest(in.Event)
		checkErr(t, err)
		evJSON, _ := json.Marshal(out.Event)
		if strings.Contains(string(evJSON), secretLine) {
			t.Fatalf("patch diff body leaked into event: %s", string(evJSON))
		}
		t.Log(tc.name, "relative_path", in.Event.RelativePath, "outcome", out.Event.Outcome, "alerts", out.AlertsAdded)
		if tc.name == "apply_patch" && out.AlertsAdded != 1 {
			t.Error("Codex edit did not fire path rule")
		}
		if tc.name == "custom_tool" && out.Event.Outcome != "unknown" {
			t.Error("null response treated as successful")
		}
	}

	// Multi-file + move apply_patch: matches second target without duplicating alert.
	multiPatch := "*** Begin Patch\n*** Add File: docs/a.md\n+hello\n*** Update File: config/old.yaml\n*** Move to: config/prod.yaml\n@@\n+x: 1\n*** Delete File: tmp/junk.txt\n*** End Patch"
	rawMulti, _ := json.Marshal(map[string]any{
		"tool_name": "apply_patch", "session_id": "sess2", "tool_use_id": "call_multi",
		"hook_event_name": "PostToolUse", "cwd": root,
		"tool_input": map[string]any{"command": multiPatch}, "tool_response": map[string]any{"status": "ok"},
	})
	inMulti, err := SanitizeHookPayload("codex", root, rawMulti, false, scope, s.now())
	checkErr(t, err)
	outMulti, err := s.Ingest(inMulti.Event)
	checkErr(t, err)
	if outMulti.AlertsAdded != 1 || len(outMulti.Event.RelativePaths) != 4 {
		t.Fatalf("multi-file apply_patch mismatch: alerts=%d paths=%v", outMulti.AlertsAdded, outMulti.Event.RelativePaths)
	}
}

// P1-5: Default path rule fires on completion/failure with final outcome (not stuck at "started"),
// and explicit "started" rule updates outcome on failure without duplicate notification.
func TestIndependentBeforeAfter(t *testing.T) {
	s, e := setupInd(t)
	notifier := &stubNotifier{status: DesktopDelivered}
	s.SetNotifier(notifier)
	_, err := s.UpdateSettings(func(c *Settings) { c.DesktopNotifyEnabled = true })
	checkErr(t, err)

	_, err = s.CreateRule(ReminderRule{Name: "config", Enabled: true, PathPattern: e.RelativePath, DesktopNotify: true})
	checkErr(t, err)
	_, err = s.CreateRule(ReminderRule{Name: "attempt", Enabled: true, PathPattern: e.RelativePath, Outcomes: []string{"started"}, DesktopNotify: true})
	checkErr(t, err)

	pre := e
	pre.Phase = "pre"
	pre.Outcome = "started"
	_, err = s.Ingest(pre)
	checkErr(t, err)
	e.Phase = "failure"
	e.Outcome = "reported_failed"
	out, err := s.Ingest(e)
	checkErr(t, err)
	a, err := s.ListAlerts(false, "", 100, 0)
	checkErr(t, err)
	if a.Total != 2 {
		t.Fatalf("expected 1 alert per rule (total 2), got %d", a.Total)
	}
	for _, al := range a.Items {
		if al.Outcome != "reported_failed" {
			t.Errorf("alert %s outcome stuck at %q, want reported_failed", al.RuleName, al.Outcome)
		}
	}
	if notifier.calls != 2 {
		t.Errorf("expected 1 desktop notify per rule (2 total, no duplicate), got %d", notifier.calls)
	}
	t.Log("record", out.Event.Outcome, "alerts", a.Total, "alert outcome", a.Items[0].Outcome)
}

// P1-3: PreviewRule must NEVER consume or lose queued spool events or send desktop notifications.
func TestIndependentPreview(t *testing.T) {
	s, e := setupInd(t)
	notifier := &stubNotifier{status: DesktopDelivered}
	s.SetNotifier(notifier)
	_, err := s.UpdateSettings(func(c *Settings) { c.DesktopNotifyEnabled = true })
	checkErr(t, err)

	checkErr(t, EnqueueSpool(s.Dir(), e))
	p, err := s.PreviewRule(ReminderRule{Name: "prod", PathPattern: e.RelativePath, Enabled: true, DesktopNotify: true})
	checkErr(t, err)
	if p.MatchedCount != 1 {
		t.Fatalf("expected preview match 1, got %d", p.MatchedCount)
	}
	if notifier.calls != 0 {
		t.Fatalf("preview must not send desktop notifications, got %d", notifier.calls)
	}
	s, err = Open(s.Dir())
	checkErr(t, err)
	snap, err := s.Status()
	checkErr(t, err)
	t.Log("preview matches", p.MatchedCount, "events after reopen", snap.EventCount, "pending", snap.SpoolPending)
	if snap.EventCount != 1 {
		t.Error("rule preview consumed and lost a pending event")
	}
}
