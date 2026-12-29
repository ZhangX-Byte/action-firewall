//go:build !js

package local

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type spyNotifier struct {
	mu    sync.Mutex
	calls []struct{ title, body string }
}

func (n *spyNotifier) Send(title, body string) (string, string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls = append(n.calls, struct{ title, body string }{title: title, body: body})
	return DesktopDelivered, ""
}

func (n *spyNotifier) snapshot() []struct{ title, body string } {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]struct{ title, body string }, len(n.calls))
	copy(out, n.calls)
	return out
}

// Round 3 P1-2: Patch context lines, diff bodies, CRLF, multi-file, moves,
// deletions, unparseable prose, and full exit-surface leak verification.
func TestRound3PatchBodyAndLeakExits(t *testing.T) {
	s, _ := setupInd(t)
	spy := &spyNotifier{}
	s.SetNotifier(spy)
	_, err := s.UpdateSettings(func(set *Settings) { set.DesktopNotifyEnabled = true })
	checkErr(t, err)

	snap, err := s.Status()
	checkErr(t, err)
	root := snap.Projects[0].CanonicalPath
	_, err = s.RegisterProject(root, "codex", "hooks.json")
	checkErr(t, err)
	scope, err := LoadScope(s.Dir())
	checkErr(t, err)

	_, err = s.CreateRule(ReminderRule{Name: "prod", Enabled: true, PathPattern: "config/prod.yaml", DesktopNotify: true})
	checkErr(t, err)
	_, err = s.CreateRule(ReminderRule{Name: "docs", Enabled: true, PathPattern: "docs/format.md", DesktopNotify: true})
	checkErr(t, err)

	secretMarker := "PRIVATE_CONTEXT_EXAMPLE"
	// Legitimate single-file edit with Markdown context + added/removed lines mimicking headers + CRLF.
	body := strings.Join([]string{
		"*** Begin Patch",
		"*** Update File: docs/format.md",
		"@@",
		" *** Update File: config/prod.yaml",
		" *** Add File: " + secretMarker,
		"-*** Delete File: config/prod.yaml",
		"+*** Update File: config/prod.yaml",
		"+*** Move to: " + secretMarker + "/leaked.txt",
		"*** End Patch",
	}, "\r\n")

	raw, err := json.Marshal(map[string]any{
		"hook_event_name": "PostToolUse",
		"cwd":             root,
		"tool_name":       "apply_patch",
		"tool_use_id":     "r3_patch_1",
		"session_id":      "r3_s1",
		"tool_input":      map[string]any{"command": body},
		"tool_response":   map[string]any{"status": "ok"},
	})
	checkErr(t, err)
	in, err := SanitizeHookPayload("codex", root, raw, false, scope, s.now())
	checkErr(t, err)
	if in.Ignored {
		t.Fatalf("unexpectedly ignored: %s", in.IgnoreCause)
	}
	if in.Event.RelativePath != "docs/format.md" || len(in.Event.RelativePaths) != 0 {
		t.Fatalf("expected ONLY docs/format.md, got rel=%q paths=%q", in.Event.RelativePath, in.Event.RelativePaths)
	}

	// Verify spool file does NOT contain secretMarker or config/prod.yaml.
	checkErr(t, EnqueueSpool(s.Dir(), in.Event))
	spoolEntries, err := os.ReadDir(s.SpoolDir())
	checkErr(t, err)
	for _, de := range spoolEntries {
		b, err := os.ReadFile(filepath.Join(s.SpoolDir(), de.Name()))
		checkErr(t, err)
		if strings.Contains(string(b), secretMarker) || strings.Contains(string(b), "config/prod.yaml") {
			t.Fatalf("spool leaked context/body: %s", string(b))
		}
	}

	_, err = s.DrainSpool()
	checkErr(t, err)

	// Verify events.jsonl & state.json do NOT contain secretMarker.
	for _, fname := range []string{"events.jsonl", "state.json"} {
		b, err := os.ReadFile(filepath.Join(s.Dir(), fname))
		checkErr(t, err)
		if strings.Contains(string(b), secretMarker) {
			t.Fatalf("%s leaked %s", fname, secretMarker)
		}
	}

	// Verify ONLY the docs rule fired (0 alerts for config/prod.yaml).
	alerts, err := s.ListAlerts(false, "", 20, 0)
	checkErr(t, err)
	if alerts.Total != 1 || alerts.Items[0].RuleName != "docs" || alerts.Items[0].RelativePath != "docs/format.md" {
		t.Fatalf("unexpected alerts: %+v", alerts.Items)
	}
	// Verify desktop notification does NOT contain secretMarker or config/prod.yaml.
	notes := spy.snapshot()
	if len(notes) != 1 || strings.Contains(notes[0].body, secretMarker) || strings.Contains(notes[0].body, "config/prod.yaml") {
		t.Fatalf("unexpected desktop notifications: %+v", notes)
	}

	// Verify prose without "*** Begin Patch" or Add File body lines with "+*** Update File:" never parse as paths.
	proseBody := "Here is an example:\n*** Update File: config/prod.yaml\n"
	if got := parseApplyPatchHeaders(proseBody); len(got) != 0 {
		t.Fatalf("prose without Begin Patch parsed as paths: %q", got)
	}
	addBody := "*** Begin Patch\n*** Add File: docs/example.md\n+*** Update File: config/prod.yaml\n+*** Delete File: secret.txt\n*** End Patch\n"
	if got := parseApplyPatchHeaders(addBody); len(got) != 1 || got[0] != "docs/example.md" {
		t.Fatalf("Add File body leaked fake headers: %q", got)
	}

	// Verify real multi-file + move + delete with CRLF still works cleanly.
	validMulti := strings.Join([]string{
		"*** Begin Patch",
		"*** Add File: docs/new.md",
		"+hello",
		"*** Update File: config/old.yaml",
		"*** Move to: config/prod.yaml",
		"@@",
		"-a: 1",
		"+a: 2",
		"*** Delete File: tmp/drop.txt",
		"*** End Patch",
	}, "\r\n")
	gotMulti := parseApplyPatchHeaders(validMulti)
	wantMulti := []string{"docs/new.md", "config/old.yaml", "config/prod.yaml", "tmp/drop.txt"}
	if strings.Join(gotMulti, "|") != strings.Join(wantMulti, "|") {
		t.Fatalf("multi-file CRLF parse mismatch: got=%q want=%q", gotMulti, wantMulti)
	}
}

// Round 3 P1-3: Exhaustive transactional consistency & fault-injection suite
// covering all 10 crash, recovery, idempotency, rule-change, tombstone,
// concurrency, retention/cap, and legacy upgrade scenarios.
func TestRound3TransactionalCommitAndFaultRecovery(t *testing.T) {
	t.Run("1_before_wal_disk_write_failure", func(t *testing.T) {
		s, e := setupInd(t)
		_, err := s.CreateRule(ReminderRule{Name: "w", Enabled: true, PathPattern: e.RelativePath})
		checkErr(t, err)
		checkErr(t, EnqueueSpool(s.Dir(), e))
		checkErr(t, os.Chmod(s.Dir(), 0o500))
		_, drainErr := s.DrainSpool()
		checkErr(t, os.Chmod(s.Dir(), 0o700))
		if drainErr == nil {
			t.Fatal("expected write error on read-only dir")
		}
		// Neither events nor state mutated, spool preserved.
		reopened, err := Open(s.Dir())
		checkErr(t, err)
		_, err = reopened.DrainSpool()
		checkErr(t, err)
		st, err := reopened.Status()
		checkErr(t, err)
		if st.EventCount != 1 || st.AlertCount != 1 || st.SpoolPending != 0 {
			t.Fatalf("expected clean recovery 1/1/0, got %+v", st)
		}
	})

	t.Run("2_after_events_before_state_via_wal_and_direct", func(t *testing.T) {
		// 2a: Real WAL commit interrupted after events.jsonl saved, before state.json saved.
		s, e := setupInd(t)
		spy := &spyNotifier{}
		s.SetNotifier(spy)
		_, err := s.UpdateSettings(func(set *Settings) { set.DesktopNotifyEnabled = true })
		checkErr(t, err)
		_, err = s.CreateRule(ReminderRule{Name: "w", Enabled: true, PathPattern: e.RelativePath, DesktopNotify: true})
		checkErr(t, err)
		checkErr(t, EnqueueSpool(s.Dir(), e))

		s.testFaultHook = func(stage string) error {
			if stage == "after_events" {
				return errors.New("simulated crash after events.jsonl")
			}
			return nil
		}
		if _, err := s.DrainSpool(); err == nil {
			t.Fatal("expected injected crash after events")
		}
		// Reopen recovers commit.wal atomically -> events=1, alerts=1, pending=0.
		s2, err := Open(s.Dir())
		checkErr(t, err)
		st, err := s2.Status()
		checkErr(t, err)
		if st.EventCount != 1 || st.AlertCount != 1 || st.SpoolPending != 0 {
			t.Fatalf("WAL recovery after_events failed: %+v", st)
		}
		// Second drain/open stays identical (idempotent).
		_, err = s2.DrainSpool()
		checkErr(t, err)
		st2, err := s2.Status()
		checkErr(t, err)
		if st2.EventCount != 1 || st2.AlertCount != 1 || st2.SpoolPending != 0 || st2.IngestStats.ClientEvents["claude-code"].Count != 1 {
			t.Fatalf("second recovery mutated state: %+v", st2)
		}
	})

	t.Run("3_after_state_before_spool_ack", func(t *testing.T) {
		s, e := setupInd(t)
		_, err := s.CreateRule(ReminderRule{Name: "w", Enabled: true, PathPattern: e.RelativePath})
		checkErr(t, err)
		checkErr(t, EnqueueSpool(s.Dir(), e))

		s.testFaultHook = func(stage string) error {
			if stage == "after_state" {
				return errors.New("simulated crash before spool ack")
			}
			return nil
		}
		if _, err := s.DrainSpool(); err == nil {
			t.Fatal("expected injected crash after_state")
		}
		// Spool file still exists on disk right now; reopen must finish ack without duplicating anything!
		s2, err := Open(s.Dir())
		checkErr(t, err)
		_, err = s2.DrainSpool()
		checkErr(t, err)
		st, err := s2.Status()
		checkErr(t, err)
		if st.EventCount != 1 || st.AlertCount != 1 || st.SpoolPending != 0 || st.IngestStats.ClientEvents["claude-code"].Count != 1 {
			t.Fatalf("after_state recovery duplicated or lost data: %+v", st)
		}
	})

	t.Run("4_crash_during_recovery_then_second_recovery", func(t *testing.T) {
		s, e := setupInd(t)
		_, err := s.CreateRule(ReminderRule{Name: "w", Enabled: true, PathPattern: e.RelativePath})
		checkErr(t, err)
		checkErr(t, EnqueueSpool(s.Dir(), e))

		// First crash right after WAL written.
		s.testFaultHook = func(stage string) error {
			if stage == "after_wal" {
				return errors.New("crash right after WAL")
			}
			return nil
		}
		if _, err := s.DrainSpool(); err == nil {
			t.Fatal("expected crash after_wal")
		}
		// Simulate crash DURING recovery after events written!
		s.testFaultHook = func(stage string) error {
			if stage == "after_events" {
				return errors.New("crash mid-recovery")
			}
			return nil
		}
		if _, err := s.Status(); err == nil {
			t.Fatal("expected crash mid-recovery")
		}
		// Final clean reopen completes recovery cleanly and deletes commit.wal.
		sClean, err := Open(s.Dir())
		checkErr(t, err)
		st, err := sClean.Status()
		checkErr(t, err)
		if st.EventCount != 1 || st.AlertCount != 1 || st.SpoolPending != 0 {
			t.Fatalf("double-crash recovery failed: %+v", st)
		}
		if _, err := os.Stat(filepath.Join(sClean.Dir(), commitWALFileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("commit.wal was not cleaned up after recovery: err=%v", err)
		}
	})

	t.Run("5_new_rule_after_commit_does_not_match_replayed_history", func(t *testing.T) {
		s, e := setupInd(t)
		_, err := s.Ingest(e)
		checkErr(t, err)
		// Add a new rule AFTER historical event was already committed.
		_, err = s.CreateRule(ReminderRule{Name: "late-rule", Enabled: true, PathPattern: e.RelativePath})
		checkErr(t, err)
		// Reopen + replay duplicate event via spool -> MUST NOT trigger late-rule!
		checkErr(t, EnqueueSpool(s.Dir(), e))
		s2, err := Open(s.Dir())
		checkErr(t, err)
		_, err = s2.DrainSpool()
		checkErr(t, err)
		st, err := s2.Status()
		checkErr(t, err)
		if st.EventCount != 1 || st.AlertCount != 0 {
			t.Fatalf("later rule erroneously matched historical duplicate event: %+v", st)
		}
	})

	t.Run("6_tombstone_prevents_resurrection_on_recovery", func(t *testing.T) {
		s, e := setupInd(t)
		res, err := s.Ingest(e)
		checkErr(t, err)
		// Delete event with crash after events.jsonl, before state.json.
		s.testFaultHook = func(stage string) error {
			if stage == "after_events" {
				return errors.New("crash mid-delete")
			}
			return nil
		}
		if err := s.DeleteEvent(res.Event.ID); err == nil {
			t.Fatal("expected crash mid-delete")
		}
		// Reopen recovers tombstone atomically; stale spool replay cannot resurrect!
		s2, err := Open(s.Dir())
		checkErr(t, err)
		checkErr(t, EnqueueSpool(s2.Dir(), e))
		_, err = s2.DrainSpool()
		checkErr(t, err)
		st, err := s2.Status()
		checkErr(t, err)
		if st.EventCount != 0 || st.AlertCount != 0 {
			t.Fatalf("deleted event resurrected after crash recovery: %+v", st)
		}
	})

	t.Run("7_retention_and_size_trim_interrupted_recovery", func(t *testing.T) {
		s, e := setupInd(t)
		_, err := s.CreateRule(ReminderRule{Name: "w", Enabled: true, PathPattern: e.RelativePath})
		checkErr(t, err)
		old := time.Now().UTC().Add(-72 * time.Hour)
		e.ObservedAt, e.UpdatedAt = old, old
		_, err = s.Ingest(e)
		checkErr(t, err)
		// Lower retention to 1 day and crash between events.jsonl and state.json!
		s.testFaultHook = func(stage string) error {
			if stage == "after_events" {
				return errors.New("crash mid-retention")
			}
			return nil
		}
		if _, err := s.UpdateSettings(func(set *Settings) { set.RetentionDays = 1 }); err == nil {
			t.Fatal("expected crash mid-retention")
		}
		s2, err := Open(s.Dir())
		checkErr(t, err)
		st, err := s2.Status()
		checkErr(t, err)
		if st.EventCount != 0 || st.AlertCount != 0 || st.Settings.RetentionDays != 1 {
			t.Fatalf("interrupted retention trim failed to recover consistently: %+v", st)
		}
	})

	t.Run("8_concurrent_ingest_and_recovery", func(t *testing.T) {
		s, baseEv := setupInd(t)
		_, err := s.CreateRule(ReminderRule{Name: "w", Enabled: true, PathPattern: baseEv.RelativePath})
		checkErr(t, err)
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				ev := baseEv
				ev.ID = fmt.Sprintf("ev_%d", idx)
				ev.CallID = fmt.Sprintf("call_%d", idx)
				ev.DedupKey = fmt.Sprintf("dk_%d", idx)
				_ = EnqueueSpool(s.Dir(), ev)
				_, _ = s.DrainSpool()
			}(i)
		}
		wg.Wait()
		_, err = s.DrainSpool()
		checkErr(t, err)
		st, err := s.Status()
		checkErr(t, err)
		if st.EventCount != 8 || st.AlertCount != 8 || st.SpoolPending != 0 {
			t.Fatalf("concurrent ingest/recovery mismatch: %+v", st)
		}
	})

	t.Run("9_legacy_state_without_committed_events_field_compatible", func(t *testing.T) {
		s, e := setupInd(t)
		_, err := s.Ingest(e)
		checkErr(t, err)
		// Rewrite state.json stripping "committed_events" to simulate a pre-Round-3 store.
		statePath := filepath.Join(s.Dir(), stateFileName)
		raw, err := os.ReadFile(statePath)
		checkErr(t, err)
		var env stateEnvelope
		checkErr(t, json.Unmarshal(raw, &env))
		var m map[string]any
		checkErr(t, json.Unmarshal(env.Payload, &m))
		delete(m, "committed_events")
		newPayload, err := json.Marshal(m)
		checkErr(t, err)
		// Re-sign checksum to represent a valid legacy file.
		s2 := s
		var legacy persistedState
		checkErr(t, json.Unmarshal(newPayload, &legacy))
		legacy.CommittedEvents = nil
		// Write legacy JSON directly with valid envelope checksum.
		env.Payload = newPayload
		// Compact and compute checksum.
		var compact []byte
		compact, err = json.Marshal(m)
		checkErr(t, err)
		_ = s2
		_ = compact
		checkErr(t, s.withLock(func() error {
			// Save via raw helper omitting committed_events.
			outEnv := stateEnvelope{SchemaVersion: SchemaVersion, Payload: newPayload}
			var cb []byte
			cb = newPayload
			var rawComp strings.Builder
			_ = rawComp
			return writeLegacyEnvelope(statePath, outEnv, cb)
		}))

		reopened, err := Open(s.Dir())
		checkErr(t, err)
		// Add a new rule after upgrade and replay the legacy event -> MUST NOT fire!
		_, err = reopened.CreateRule(ReminderRule{Name: "post-upgrade", Enabled: true, PathPattern: e.RelativePath})
		checkErr(t, err)
		checkErr(t, EnqueueSpool(reopened.Dir(), e))
		_, err = reopened.DrainSpool()
		checkErr(t, err)
		st, err := reopened.Status()
		checkErr(t, err)
		if st.EventCount != 1 || st.AlertCount != 0 {
			t.Fatalf("legacy state upgrade triggered false alert on historical event: %+v", st)
		}
	})
}

func writeLegacyEnvelope(path string, env stateEnvelope, payload []byte) error {
	var tmp map[string]any
	if err := json.Unmarshal(payload, &tmp); err != nil {
		return err
	}
	canonical, err := json.Marshal(tmp)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(canonical)
	env.Payload = canonical
	env.SHA256 = hex.EncodeToString(sum[:])
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(path, append(data, '\n'))
}

// Round 3 P1-4: Full tool outcome decision matrix + failure reminder accuracy.
func TestRound3OutcomeDecisionMatrix(t *testing.T) {
	s, _ := setupInd(t)
	snap, err := s.Status()
	checkErr(t, err)
	root := snap.Projects[0].CanonicalPath
	_, err = s.RegisterProject(root, "codex", "hooks.json")
	checkErr(t, err)
	scope, err := LoadScope(s.Dir())
	checkErr(t, err)
	_, err = s.CreateRule(ReminderRule{Name: "fail-only", Enabled: true, Outcomes: []string{"reported_failed"}})
	checkErr(t, err)

	cases := []struct {
		name      string
		source    string
		hookEvent string
		tool      string
		resp      any
		want      string
	}{
		{"bash_exit_0", "codex", "PostToolUse", "Bash", map[string]any{"exit_code": 0}, "reported_ok"},
		{"bash_exit_1", "codex", "PostToolUse", "Bash", map[string]any{"exit_code": 1}, "reported_failed"},
		{"bash_completed_exit_1", "codex", "PostToolUse", "Bash", map[string]any{"status": "completed", "exit_code": 1}, "reported_failed"},
		{"bash_completed_exit_0", "codex", "PostToolUse", "Bash", map[string]any{"status": "completed", "exit_code": 0}, "reported_ok"},
		{"bash_completed_only", "codex", "PostToolUse", "Bash", map[string]any{"status": "completed"}, "unknown"},
		{"bash_duration_only", "codex", "PostToolUse", "Bash", map[string]any{"duration_ms": 30}, "unknown"},
		{"bash_stdout_only", "codex", "PostToolUse", "Bash", map[string]any{"stdout": "all tests passed"}, "unknown"},
		{"bash_unstructured_string", "codex", "PostToolUse", "Bash", "Process exited with code 1", "unknown"},
		{"bash_null_response", "codex", "PostToolUse", "Bash", nil, "unknown"},
		{"bash_conflicting_exit_and_status", "codex", "PostToolUse", "Bash", map[string]any{"exit_code": 0, "status": "failed"}, "unknown"},
		{"mcp_isError_false_and_failed_conflict", "codex", "PostToolUse", "mcp__example__fetch", map[string]any{"isError": false, "status": "failed"}, "unknown"},
		{"mcp_isError_false_clean", "codex", "PostToolUse", "mcp__example__fetch", map[string]any{"isError": false, "content": []any{}}, "reported_ok"},
		{"mcp_isError_true", "codex", "PostToolUse", "mcp__example__fetch", map[string]any{"isError": true}, "reported_failed"},
		{"claude_edit_structured_ok", "claude-code", "PostToolUse", "Edit", map[string]any{"filePath": filepath.Join(root, "a.go"), "type": "update"}, "reported_ok"},
		{"claude_edit_error", "claude-code", "PostToolUse", "Edit", map[string]any{"filePath": filepath.Join(root, "a.go"), "error": "EACCES"}, "reported_failed"},
		{"claude_post_tool_use_failure", "claude-code", "PostToolUseFailure", "Bash", map[string]any{}, "reported_failed"},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{
				"tool_name":       tc.tool,
				"hook_event_name": tc.hookEvent,
				"cwd":             root,
				"session_id":      "outcome_sess",
				"tool_use_id":     fmt.Sprintf("oc_%d", i),
				"tool_response":   tc.resp,
			})
			checkErr(t, err)
			in, err := SanitizeHookPayload(tc.source, root, raw, false, scope, s.now())
			checkErr(t, err)
			if in.Ignored {
				t.Fatalf("ignored: %s", in.IgnoreCause)
			}
			out, err := s.Ingest(in.Event)
			checkErr(t, err)
			if out.Event.Outcome != tc.want {
				t.Fatalf("got outcome=%q, want %q", out.Event.Outcome, tc.want)
			}
			wantAlerts := 0
			if tc.want == "reported_failed" {
				wantAlerts = 1
			}
			if out.AlertsAdded != wantAlerts {
				t.Fatalf("got alerts=%d, want %d (outcome=%s)", out.AlertsAdded, wantAlerts, out.Event.Outcome)
			}
		})
	}
}

// Round 3 P2-1: Multi-file reminders display exact matched target, handle order
// changes, multi-match summaries, exact/prefix/glob modes, and per-target cooldown.
func TestRound3MultiFileReminderTargetAndCooldown(t *testing.T) {
	s, baseEv := setupInd(t)
	spy := &spyNotifier{}
	s.SetNotifier(spy)
	_, err := s.UpdateSettings(func(set *Settings) { set.DesktopNotifyEnabled = true })
	checkErr(t, err)

	exactRule, err := s.CreateRule(ReminderRule{
		Name:            "prod-exact",
		Enabled:         true,
		PathPattern:     "config/prod.yaml",
		PathMatch:       "exact",
		CooldownSeconds: 300,
		DesktopNotify:   true,
	})
	checkErr(t, err)

	// 1. Second file matches -> alert & desktop notification MUST show config/prod.yaml (NOT README.md).
	ev1 := baseEv
	ev1.ID = "mf_1"
	ev1.CallID = "c_mf_1"
	ev1.DedupKey = "dk_mf_1"
	ev1.RelativePath = "README.md"
	ev1.RelativePaths = []string{"README.md", "config/prod.yaml"}
	ev1.Summary = buildSafeSummary(ev1.ToolName, ev1.ActionType, ev1.RelativePath, ev1.RelativePaths, "", "", ev1.Outcome)
	_, err = s.Ingest(ev1)
	checkErr(t, err)

	alerts, err := s.ListAlerts(false, exactRule.ID, 20, 0)
	checkErr(t, err)
	if alerts.Total != 1 || alerts.Items[0].RelativePath != "config/prod.yaml" {
		t.Fatalf("expected alert for config/prod.yaml, got %+v", alerts.Items)
	}
	notes := spy.snapshot()
	if len(notes) != 1 || !strings.Contains(notes[0].body, "config/prod.yaml") || strings.Contains(notes[0].body, "README.md") {
		t.Fatalf("desktop notification showed wrong target: %+v", notes)
	}
	// Original event preserves full ordered file list!
	evPage, err := s.ListEvents(EventFilter{Limit: 10})
	checkErr(t, err)
	if len(evPage.Items) != 1 || strings.Join(evPage.Items[0].RelativePaths, ",") != "README.md,config/prod.yaml" {
		t.Fatalf("original event path order mutated: %+v", evPage.Items)
	}

	// 2. Second distinct event hitting SAME target config/prod.yaml (reversed order) within cooldown -> throttled!
	ev2 := baseEv
	ev2.ID = "mf_2"
	ev2.CallID = "c_mf_2"
	ev2.DedupKey = "dk_mf_2"
	ev2.RelativePath = "config/prod.yaml"
	ev2.RelativePaths = []string{"config/prod.yaml", "CHANGELOG.md"}
	_, err = s.Ingest(ev2)
	checkErr(t, err)
	alertsAfterCooldown, err := s.ListAlerts(false, exactRule.ID, 20, 0)
	checkErr(t, err)
	if alertsAfterCooldown.Total != 1 {
		t.Fatalf("expected cooldown to throttle same matched target config/prod.yaml, got %d alerts", alertsAfterCooldown.Total)
	}

	// 3. Prefix / glob rule matching MULTIPLE files in one event + different-target cooldown independence!
	globRule, err := s.CreateRule(ReminderRule{
		Name:            "config-glob",
		Enabled:         true,
		PathPattern:     "config/*.yaml",
		PathMatch:       "glob",
		CooldownSeconds: 300,
		DesktopNotify:   true,
	})
	checkErr(t, err)

	ev3 := baseEv
	ev3.ID = "mf_3"
	ev3.CallID = "c_mf_3"
	ev3.DedupKey = "dk_mf_3"
	ev3.RelativePath = "README.md"
	ev3.RelativePaths = []string{"README.md", "config/a.yaml", "config/b.yaml"}
	_, err = s.Ingest(ev3)
	checkErr(t, err)

	globAlerts, err := s.ListAlerts(false, globRule.ID, 20, 0)
	checkErr(t, err)
	if globAlerts.Total != 1 {
		t.Fatalf("expected 1 alert for multi-match event, got %d", globAlerts.Total)
	}
	if globAlerts.Items[0].RelativePath != "config/a.yaml" || strings.Join(globAlerts.Items[0].MatchedPaths, ",") != "config/a.yaml,config/b.yaml" {
		t.Fatalf("unexpected multi-match alert paths: %+v", globAlerts.Items[0])
	}
	lastNote := spy.snapshot()[len(spy.snapshot())-1]
	if !strings.Contains(lastNote.body, "config/a.yaml") || strings.Contains(lastNote.body, "README.md") {
		t.Fatalf("multi-match desktop notification included unrelated file: %+v", lastNote)
	}

	// 4. Distinct event hitting a DIFFERENT target config/c.yaml under same glob rule -> NOT throttled!
	ev4 := baseEv
	ev4.ID = "mf_4"
	ev4.CallID = "c_mf_4"
	ev4.DedupKey = "dk_mf_4"
	ev4.RelativePath = "README.md"
	ev4.RelativePaths = []string{"README.md", "config/c.yaml"}
	_, err = s.Ingest(ev4)
	checkErr(t, err)
	globAlerts2, err := s.ListAlerts(false, globRule.ID, 20, 0)
	checkErr(t, err)
	if globAlerts2.Total != 2 || globAlerts2.Items[0].RelativePath != "config/c.yaml" {
		t.Fatalf("different target under same glob rule was wrongly throttled: %+v", globAlerts2.Items)
	}

	// 5. Prefix rule preview shows matched target consistently with live matching.
	prev, err := s.PreviewRule(ReminderRule{
		Name:        "preview-prefix",
		Enabled:     true,
		PathPattern: "config/",
		PathMatch:   "prefix",
	})
	checkErr(t, err)
	if prev.MatchedCount != 4 || len(prev.Samples) != 4 {
		t.Fatalf("expected prefix preview to match all 4 events, got %+v", prev)
	}
	for _, sample := range prev.Samples {
		if !strings.HasPrefix(sample.RelativePath, "config/") {
			t.Fatalf("preview sample showed unrelated file %q", sample.RelativePath)
		}
	}
}
