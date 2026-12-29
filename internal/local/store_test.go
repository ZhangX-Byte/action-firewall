//go:build !js

package local

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubNotifier struct {
	mu      sync.Mutex
	calls   int
	status  string
	errMsg  string
	lastMsg string
}

func (n *stubNotifier) Send(title, body string) (string, string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls++
	n.lastMsg = title + "|" + body
	if n.status == "" {
		return DesktopDelivered, ""
	}
	return n.status, n.errMsg
}

func TestStorePersistenceCorruptionAndSymlinkSafety(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "private-local")
	projDir := filepath.Join(base, "my project 日本語")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}

	st, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("expected 0700 dataDir, got %o", fi.Mode().Perm())
		}
	}

	proj, err := st.RegisterProject(projDir, "claude-code", filepath.Join(projDir, ".claude", "settings.local.json"))
	if err != nil {
		t.Fatalf("RegisterProject: %v", err)
	}
	scope, err := LoadScope(dataDir)
	if err != nil || len(scope.Projects) != 1 || scope.Projects[0].ID != proj.ID {
		t.Fatalf("LoadScope mismatch: %+v err=%v", scope, err)
	}

	// Reopen simulates restart: project persists.
	st2, err := Open(dataDir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	snap, err := st2.Status()
	if err != nil || len(snap.Projects) != 1 {
		t.Fatalf("Status after restart: %+v err=%v", snap, err)
	}

	// Symlink dataDir must be refused.
	if runtime.GOOS != "windows" {
		linkDir := filepath.Join(base, "link-local")
		if err := os.Symlink(dataDir, linkDir); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(linkDir); err == nil {
			t.Fatal("expected symlink dataDir to be refused")
		}
	}

	// Corrupt state.json: Open must return CorruptedError and preserve original bytes untouched!
	statePath := filepath.Join(dataDir, stateFileName)
	corruptContent := []byte(`{"schema_version":1,"sha256":"bad","payload":{"broken":true}}`)
	if err := os.WriteFile(statePath, corruptContent, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Open(dataDir)
	var ce *CorruptedError
	if !errors.As(err, &ce) {
		t.Fatalf("expected CorruptedError, got %v", err)
	}
	preserved, err := os.ReadFile(statePath)
	if err != nil || string(preserved) != string(corruptContent) {
		t.Fatalf("corrupted state.json was modified or deleted: %q err=%v", string(preserved), err)
	}
}

func TestSanitizeLeakPreventionAndScoping(t *testing.T) {
	base := t.TempDir()
	authorizedDir := filepath.Join(base, "allowed app 空间")
	unauthorizedDir := filepath.Join(base, "other app")
	if err := os.MkdirAll(filepath.Join(authorizedDir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(unauthorizedDir, 0o755); err != nil {
		t.Fatal(err)
	}

	st, err := Open(filepath.Join(base, "localdata"))
	if err != nil {
		t.Fatal(err)
	}
	proj, err := st.RegisterProject(authorizedDir, "claude-code", "")
	if err != nil {
		t.Fatal(err)
	}
	scope, err := LoadScope(st.Dir())
	if err != nil {
		t.Fatal(err)
	}

	secretMarker := "SYNTHETIC_SECRET_VALUE_999"
	rawCmd := "export API_KEY=sk-testsecret1234567890 && echo " + secretMarker + " > config/prod.yaml"

	// 1. Terminal event: NEVER leaks raw command or secret, NEVER guessed as file_edit!
	termPayload, _ := json.Marshal(map[string]any{
		"session_id":      "sess_1",
		"cwd":             authorizedDir,
		"hook_event_name": "PostToolUse",
		"tool_name":       "Bash",
		"tool_use_id":     "call_term_1",
		"transcript_path": "/private/transcript.jsonl",
		"prompt":          "please leak " + secretMarker,
		"tool_input":      map[string]any{"command": rawCmd},
		"tool_response":   map[string]any{"exit_code": 0, "stdout": "Bearer supersecrettoken12345 " + secretMarker},
	})
	res, err := SanitizeHookPayload("claude-code", "", termPayload, false, scope, time.Now())
	if err != nil || res.Ignored {
		t.Fatalf("SanitizeHookPayload term: %+v err=%v", res, err)
	}
	if res.Event.ActionType != "terminal" {
		t.Fatalf("expected terminal action_type, got %s", res.Event.ActionType)
	}
	if res.Event.RelativePath != "" {
		t.Fatalf("terminal event must not guess relative_path, got %q", res.Event.RelativePath)
	}
	encoded, _ := json.Marshal(res.Event)
	for _, forbidden := range []string{secretMarker, "sk-testsecret", "supersecrettoken", "transcript.jsonl", "echo"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("leaked %q in sanitized event: %s", forbidden, string(encoded))
		}
	}

	// 2. File edit event inside authorized project: captures relative_path only, discards content/diff!
	editPayload, _ := json.Marshal(map[string]any{
		"session_id":      "sess_1",
		"cwd":             authorizedDir,
		"hook_event_name": "PostToolUse",
		"tool_name":       "Edit",
		"tool_use_id":     "call_edit_1",
		"tool_input": map[string]any{
			"file_path":  filepath.Join(authorizedDir, "config", "prod.yaml"),
			"old_string": "password=" + secretMarker,
			"new_string": "password=NEW_" + secretMarker,
		},
		"tool_response": map[string]any{"status": "success", "diff": secretMarker},
	})
	editRes, err := SanitizeHookPayload("claude-code", "", editPayload, false, scope, time.Now())
	if err != nil || editRes.Ignored {
		t.Fatalf("SanitizeHookPayload edit: %+v err=%v", editRes, err)
	}
	if editRes.Event.ActionType != "file_edit" || editRes.Event.RelativePath != "config/prod.yaml" || editRes.Event.ProjectID != proj.ID {
		t.Fatalf("unexpected edit event: %+v", editRes.Event)
	}
	if editRes.Event.EvidenceTier != EvidenceClient || editRes.Event.VerificationStatus != VerifyUnverified {
		t.Fatalf("missing provenance tags: %+v", editRes.Event)
	}
	editBytes, _ := json.Marshal(editRes.Event)
	if strings.Contains(string(editBytes), secretMarker) {
		t.Fatalf("leaked file content into edit event: %s", string(editBytes))
	}

	// 3. Unauthorized project event is strictly ignored.
	otherPayload, _ := json.Marshal(map[string]any{
		"session_id":      "sess_2",
		"cwd":             unauthorizedDir,
		"hook_event_name": "PostToolUse",
		"tool_name":       "Edit",
		"tool_use_id":     "call_other_1",
		"tool_input":      map[string]any{"file_path": filepath.Join(unauthorizedDir, "a.txt")},
	})
	otherRes, err := SanitizeHookPayload("claude-code", "", otherPayload, false, scope, time.Now())
	if err != nil || !otherRes.Ignored || otherRes.IgnoreCause != "unauthorized_project" {
		t.Fatalf("expected unauthorized_project ignore, got %+v err=%v", otherRes, err)
	}

	// 4. Non-tool conversation event (UserPromptSubmit) is strictly ignored.
	promptPayload, _ := json.Marshal(map[string]any{
		"session_id":      "sess_1",
		"cwd":             authorizedDir,
		"hook_event_name": "UserPromptSubmit",
		"prompt":          secretMarker,
	})
	promptRes, err := SanitizeHookPayload("codex", "", promptPayload, false, scope, time.Now())
	if err != nil || !promptRes.Ignored || promptRes.IgnoreCause != "non_tool_event" {
		t.Fatalf("expected non_tool_event ignore, got %+v err=%v", promptRes, err)
	}

	// 5. Truncated payload WITH verifiable authorized cwd is accepted cleanly without leaking raw body,
	//    while truncated payload WITHOUT verifiable cwd is strictly rejected.
	_, err = st.RegisterProject(authorizedDir, "codex", "")
	if err != nil {
		t.Fatal(err)
	}
	scope, _ = LoadScope(st.Dir())
	cwdJSON, _ := json.Marshal(authorizedDir)
	truncRaw := []byte(`{"hook_event_name":"PostToolUse","tool_name":"Edit","cwd":` + string(cwdJSON) + `,"session_id":"s1","tool_use_id":"c_trunc","tool_input":{"content":"` + secretMarker + strings.Repeat("x", 1024))
	truncRes, err := SanitizeHookPayload("codex", authorizedDir, truncRaw, true, scope, time.Now())
	if err != nil || truncRes.Ignored || !truncRes.Event.Truncated {
		t.Fatalf("expected truncated event with verified cwd, got %+v err=%v", truncRes, err)
	}
	truncBytes, _ := json.Marshal(truncRes.Event)
	if strings.Contains(string(truncBytes), secretMarker) {
		t.Fatalf("leaked secret from truncated payload: %s", string(truncBytes))
	}
	truncNoCWD := []byte(`{"hook_event_name":"PostToolUse","tool_name":"Edit","session_id":"s1","tool_use_id":"c_nocwd","tool_input":{"content":"` + strings.Repeat("x", 1024))
	truncUnverified, err := SanitizeHookPayload("codex", authorizedDir, truncNoCWD, true, scope, time.Now())
	if err != nil || !truncUnverified.Ignored || truncUnverified.IgnoreCause != "truncated_unverified_project" {
		t.Fatalf("expected truncated payload without cwd to be rejected, got %+v err=%v", truncUnverified, err)
	}
}

func TestRulesAlertsDedupOutOfOrderAndTombstones(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "repo")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := Open(filepath.Join(base, "data"))
	if err != nil {
		t.Fatal(err)
	}
	notifier := &stubNotifier{status: DesktopDelivered}
	st.SetNotifier(notifier)

	if _, err := st.UpdateSettings(func(s *Settings) {
		s.DesktopNotifyEnabled = true
	}); err != nil {
		t.Fatal(err)
	}
	proj, err := st.RegisterProject(projDir, "claude-code", "")
	if err != nil {
		t.Fatal(err)
	}
	scope, _ := LoadScope(st.Dir())

	rule, err := st.CreateRule(ReminderRule{
		Name:          "Prod config edit",
		Enabled:       true,
		ProjectID:     proj.ID,
		ActionTypes:   []string{"file_edit"},
		PathPattern:   "config/prod.yaml",
		PathMatch:     "exact",
		DesktopNotify: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	makeEdit := func(session, callID, eventName, file string) ActivityEvent {
		raw, _ := json.Marshal(map[string]any{
			"session_id":      session,
			"cwd":             projDir,
			"hook_event_name": eventName,
			"tool_name":       "Edit",
			"tool_use_id":     callID,
			"tool_input":      map[string]any{"file_path": filepath.Join(projDir, file)},
			"tool_response":   map[string]any{"status": "ok"},
		})
		res, err := SanitizeHookPayload("claude-code", projDir, raw, false, scope, time.Now())
		if err != nil || res.Ignored {
			t.Fatalf("sanitize failed: %+v err=%v", res, err)
		}
		return res.Event
	}

	// L4: Target file edited twice (two distinct calls/sessions), non-target file once, replay same event!
	ev1 := makeEdit("s1", "call_1", "PostToolUse", "config/prod.yaml")
	r1, err := st.Ingest(ev1)
	if err != nil || r1.AlertsAdded != 1 {
		t.Fatalf("ev1 ingest: %+v err=%v", r1, err)
	}

	// Out-of-order late PreToolUse for same (s1, call_1): must NOT downgrade outcome or re-trigger alert!
	ev1Pre := makeEdit("s1", "call_1", "PreToolUse", "config/prod.yaml")
	r1Pre, err := st.Ingest(ev1Pre)
	if err != nil || !r1Pre.Merged || r1Pre.Event.Outcome != "reported_ok" || r1Pre.AlertsAdded != 0 {
		t.Fatalf("late PreToolUse failed: %+v err=%v", r1Pre, err)
	}

	// Replay identical PostToolUse: must NOT create a second record or duplicate notification!
	r1Dup, err := st.Ingest(ev1)
	if err != nil || !r1Dup.Duplicate || r1Dup.AlertsAdded != 0 {
		t.Fatalf("duplicate replay failed: %+v err=%v", r1Dup, err)
	}

	// Non-target file: no alert.
	evOther := makeEdit("s1", "call_2", "PostToolUse", "README.md")
	rOther, err := st.Ingest(evOther)
	if err != nil || rOther.AlertsAdded != 0 {
		t.Fatalf("non-target file triggered alert: %+v err=%v", rOther, err)
	}

	// Second distinct edit to target file (different session, same call_id): MUST NOT falsely merge!
	ev2 := makeEdit("s2", "call_1", "PostToolUse", "config/prod.yaml")
	r2, err := st.Ingest(ev2)
	if err != nil || r2.Merged || r2.AlertsAdded != 1 {
		t.Fatalf("distinct session edit failed: %+v err=%v", r2, err)
	}

	alerts, err := st.ListAlerts(false, rule.ID, 50, 0)
	if err != nil || alerts.Total != 2 || alerts.Unread != 2 {
		t.Fatalf("expected 2 alerts, got %+v err=%v", alerts, err)
	}
	if notifier.calls != 2 {
		t.Fatalf("expected 2 desktop notifications, got %d", notifier.calls)
	}

	// Preview rule matches the 2 prod.yaml edits out of 3 total events.
	prev, err := st.PreviewRule(rule)
	if err != nil || prev.TotalEvaluated != 3 || prev.MatchedCount != 2 {
		t.Fatalf("unexpected preview: %+v err=%v", prev, err)
	}

	// L6: Delete ev1, then enqueue stale spool copy of ev1 and drain -> MUST NOT resurrect ev1!
	if err := st.DeleteEvent(r1.Event.ID); err != nil {
		t.Fatal(err)
	}
	if err := EnqueueSpool(st.Dir(), ev1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DrainSpool(); err != nil {
		t.Fatal(err)
	}
	page, err := st.ListEvents(EventFilter{Limit: 50})
	if err != nil || page.Total != 2 {
		t.Fatalf("deleted event resurrected! total=%d err=%v", page.Total, err)
	}
}

func TestSpoolIPCConcurrencyAndPause(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "work")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := Open(filepath.Join(base, "data"))
	if err != nil {
		t.Fatal(err)
	}
	proj, err := st.RegisterProject(projDir, "codex", "")
	if err != nil {
		t.Fatal(err)
	}

	// Offline spool enqueue before server starts.
	evOffline := ActivityEvent{
		ID:          randomID("loc"),
		DedupKey:    "offline-key-1",
		Source:      "codex",
		ProjectID:   proj.ID,
		ProjectName: proj.Name,
		ToolName:    "apply_patch",
		ActionType:  "file_edit",
		Outcome:     "reported_ok",
		Phase:       "post",
		Summary:     "apply_patch main.go",
	}
	if err := EnqueueSpool(st.Dir(), evOffline); err != nil {
		t.Fatal(err)
	}

	// Start IPC on Unix (best-effort in restricted sandboxes) and concurrently deliver 20 events.
	stopIPC, err := st.StartIngestIPC()
	if err == nil {
		defer func() { _ = stopIPC(context.Background()) }()
	}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ev := ActivityEvent{
				ID:          randomID("loc"),
				DedupKey:    fmt.Sprintf("conc-%d", i),
				Source:      "codex",
				ProjectID:   proj.ID,
				ProjectName: proj.Name,
				ToolName:    "exec_command",
				ActionType:  "terminal",
				Outcome:     "reported_ok",
				Phase:       "post",
				Summary:     "exec_command (terminal command)",
			}
			if _, err := DeliverEvent(st.Dir(), ev); err != nil {
				t.Errorf("DeliverEvent(%d): %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	page, err := st.ListEvents(EventFilter{Limit: 100})
	if err != nil || page.Total != 21 {
		t.Fatalf("expected 21 total events (1 offline + 20 concurrent), got %d err=%v", page.Total, err)
	}

	// Pause project -> subsequent ingests are suppressed.
	if err := st.SetPaused(proj.ID, true); err != nil {
		t.Fatal(err)
	}
	evPaused := evOffline
	evPaused.DedupKey = "after-pause-1"
	res, err := st.Ingest(evPaused)
	if err != nil || !res.Suppressed {
		t.Fatalf("expected paused ingest to be suppressed: %+v err=%v", res, err)
	}
}
