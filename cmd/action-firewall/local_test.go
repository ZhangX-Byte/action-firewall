//go:build !js

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
	"github.com/ZhangX-Byte/action-firewall/internal/localapi"
)

func TestHooksCLIEndToEndFlow(t *testing.T) {
	base := t.TempDir()
	projA := filepath.Join(base, "project-enabled")
	projB := filepath.Join(base, "project-ignored")
	dataDir := filepath.Join(base, "local-data")
	if err := os.MkdirAll(projA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(projB, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Plan hooks for Claude Code in projA (zero disk writes).
	var planOut bytes.Buffer
	if err := run([]string{
		"hooks", "plan",
		"--client", "claude-code",
		"--project", projA,
		"--data-dir", dataDir,
		"--tools", "file,terminal,mcp",
		"--json",
	}, strings.NewReader(""), &planOut); err != nil {
		t.Fatalf("hooks plan: %v", err)
	}
	var planResp struct {
		Applied bool `json:"applied"`
		Plan    struct {
			Confirm    string `json:"confirm"`
			ConfigPath string `json:"config_path"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(planOut.Bytes(), &planResp); err != nil || planResp.Applied || planResp.Plan.Confirm == "" {
		t.Fatalf("unexpected plan output: %s err=%v", planOut.String(), err)
	}
	if _, err := os.Stat(planResp.Plan.ConfigPath); !os.IsNotExist(err) {
		t.Fatal("hooks plan should not write config file")
	}

	// 2. Install hooks with confirm digest.
	var installOut bytes.Buffer
	if err := run([]string{
		"hooks", "install",
		"--client", "claude-code",
		"--project", projA,
		"--data-dir", dataDir,
		"--tools", "file,terminal,mcp",
		"--confirm", planResp.Plan.Confirm,
		"--json",
	}, strings.NewReader(""), &installOut); err != nil {
		t.Fatalf("hooks install: %v", err)
	}

	// 3. Ingest real-shaped events: file edit (ok), terminal (failed), MCP (ok), and unauthorized projB (ignored).
	events := []struct {
		proj string
		body map[string]any
	}{
		{
			proj: projA,
			body: map[string]any{
				"session_id":      "s_e2e",
				"cwd":             projA,
				"hook_event_name": "PostToolUse",
				"tool_name":       "Edit",
				"tool_use_id":     "call_1",
				"tool_input":      map[string]any{"file_path": filepath.Join(projA, "config/prod.yaml"), "new_string": "SECRET=sk-leaked1234567890"},
				"tool_response":   map[string]any{"status": "ok"},
			},
		},
		{
			proj: projA,
			body: map[string]any{
				"session_id":      "s_e2e",
				"cwd":             projA,
				"hook_event_name": "PostToolUseFailure",
				"tool_name":       "Bash",
				"tool_use_id":     "call_2",
				"tool_input":      map[string]any{"command": "rm -rf /tmp/fake && echo sk-leaked1234567890"},
				"error":           "exit status 1",
			},
		},
		{
			proj: projA,
			body: map[string]any{
				"session_id":      "s_e2e",
				"cwd":             projA,
				"hook_event_name": "PostToolUse",
				"tool_name":       "mcp__github__list_issues",
				"tool_use_id":     "call_3",
				"tool_input":      map[string]any{"repo": "demo"},
				"tool_response":   map[string]any{"status": "ok"},
			},
		},
		{
			proj: projB,
			body: map[string]any{
				"session_id":      "s_e2e",
				"cwd":             projB,
				"hook_event_name": "PostToolUse",
				"tool_name":       "Edit",
				"tool_use_id":     "call_4",
				"tool_input":      map[string]any{"file_path": filepath.Join(projB, "secret.txt")},
			},
		},
	}

	for _, e := range events {
		raw, _ := json.Marshal(e.body)
		if err := run([]string{"hooks", "ingest", "--source", "claude-code", "--project", e.proj, "--data-dir", dataDir}, bytes.NewReader(raw), ioDiscard{}); err != nil {
			t.Fatalf("hooks ingest: %v", err)
		}
	}

	st, err := local.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	page, err := st.ListEvents(local.EventFilter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 {
		t.Fatalf("expected 3 events from authorized project only, got %d: %+v", page.Total, page.Items)
	}
	gotTypes := map[string]string{}
	for _, it := range page.Items {
		gotTypes[it.ActionType] = it.Outcome
		if strings.Contains(it.Summary, "sk-leaked") {
			t.Fatalf("secret leaked into summary: %+v", it)
		}
	}
	if gotTypes["file_edit"] != "reported_ok" || gotTypes["terminal"] != "reported_failed" || gotTypes["mcp"] != "reported_ok" {
		t.Fatalf("unexpected action types/outcomes: %+v", gotTypes)
	}

	// 4. Status reflects 3 real events received.
	var statusOut bytes.Buffer
	if err := run([]string{"hooks", "status", "--client", "claude-code", "--project", projA, "--data-dir", dataDir, "--json"}, strings.NewReader(""), &statusOut); err != nil {
		t.Fatalf("hooks status: %v", err)
	}
	if !strings.Contains(statusOut.String(), `"real_events_received": 3`) {
		t.Fatalf("expected real_events_received=3 in status: %s", statusOut.String())
	}

	// 5. Pause stops further collection.
	if err := run([]string{"hooks", "pause", "--project", projA, "--data-dir", dataDir}, strings.NewReader(""), ioDiscard{}); err != nil {
		t.Fatalf("hooks pause: %v", err)
	}
	rawPaused, _ := json.Marshal(map[string]any{
		"session_id": "s_e2e", "cwd": projA, "hook_event_name": "PostToolUse",
		"tool_name": "Edit", "tool_use_id": "call_paused", "tool_input": map[string]any{"file_path": filepath.Join(projA, "a.go")},
	})
	_ = run([]string{"hooks", "ingest", "--source", "claude-code", "--project", projA, "--data-dir", dataDir}, bytes.NewReader(rawPaused), ioDiscard{})
	pageAfterPause, _ := st.ListEvents(local.EventFilter{Limit: 50})
	if pageAfterPause.Total != 3 {
		t.Fatalf("expected paused ingest to be ignored, got total=%d", pageAfterPause.Total)
	}

	// 6. Remove hooks cleanly.
	if err := run([]string{"hooks", "remove", "--client", "claude-code", "--project", projA, "--data-dir", dataDir, "--apply"}, strings.NewReader(""), ioDiscard{}); err != nil {
		t.Fatalf("hooks remove: %v", err)
	}
}

func TestPersonalTeamBookmarks(t *testing.T) {
	for raw, want := range map[string]string{
		"https://TEAM.example:443/": "https://team.example",
		"http://127.0.0.1:8080":     "http://127.0.0.1:8080",
		"http://[::1]:80":           "http://[::1]",
	} {
		if got, err := localapi.TeamOrigin(raw); err != nil || got != want {
			t.Fatalf("unexpected team origin: %s, %v", got, err)
		}
	}
	for _, raw := range []string{"http://team.example", "https://a@team.example", "https://team.example/token",
		"https://team.example:65536", "https://team.example?token", "https://team.example#code", "https://team.example:0"} {
		if _, err := localapi.TeamOrigin(raw); err == nil {
			t.Fatal("unsafe team origin accepted")
		}
	}
	if err := runLocal([]string{"--addr", "127.0.0.1:0", "--data-dir", t.TempDir(), "--team", "http://127.0.0.1:8080"}, ioDiscard{}); err == nil || !strings.Contains(err.Error(), "different hostnames") {
		t.Fatalf("team must not share personal cookie host: %v", err)
	}
}

func TestLocalRejectsNonLoopbackAddr(t *testing.T) {
	if err := run([]string{"local", "--addr", "0.0.0.0:8787"}, strings.NewReader(""), ioDiscard{}); err == nil {
		t.Fatal("expected non-loopback --addr to be refused")
	}
}

// P1-2 & P2-3: Real installed hook command (pinned to --project A) must reject
// project B events, reject oversized B payloads, stop accepting A after remove,
// and honour custom --data-dir & --tools in generated confirm/undo commands.
func TestRealInstalledHookCommandCrossProjectAndRevocation(t *testing.T) {
	base := t.TempDir()
	projA := filepath.Join(base, "projA")
	projB := filepath.Join(base, "projB")
	dataDir := filepath.Join(base, "custom-data")
	_ = os.MkdirAll(projA, 0o755)
	_ = os.MkdirAll(projB, 0o755)

	for _, client := range []string{"claude-code", "codex"} {
		t.Run(client, func(t *testing.T) {
			subData := filepath.Join(dataDir, client)
			var planOut bytes.Buffer
			if err := run([]string{
				"hooks", "plan", "--client", client, "--project", projA,
				"--data-dir", subData, "--tools", "file", "--json",
			}, strings.NewReader(""), &planOut); err != nil {
				t.Fatalf("hooks plan: %v", err)
			}
			var planResp struct {
				Plan struct {
					Confirm      string `json:"confirm"`
					ApplyCommand string `json:"apply_command"`
					UndoCommand  string `json:"undo_command"`
				} `json:"plan"`
			}
			if err := json.Unmarshal(planOut.Bytes(), &planResp); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(planResp.Plan.ApplyCommand, "--data-dir") || !strings.Contains(planResp.Plan.ApplyCommand, "--tools file") {
				t.Fatalf("apply command missing custom flags: %s", planResp.Plan.ApplyCommand)
			}
			if !strings.Contains(planResp.Plan.UndoCommand, "--data-dir") {
				t.Fatalf("undo command missing custom --data-dir: %s", planResp.Plan.UndoCommand)
			}

			// Install with exact confirm digest.
			if err := run([]string{
				"hooks", "install", "--client", client, "--project", projA,
				"--data-dir", subData, "--tools", "file", "--confirm", planResp.Plan.Confirm,
			}, strings.NewReader(""), ioDiscard{}); err != nil {
				t.Fatalf("hooks install: %v", err)
			}

			// Simulate the REAL installed hook command: ALWAYS passes fixed `--project projA`!
			invokeHook := func(raw []byte) {
				if err := run([]string{
					"hooks", "ingest", "--source", client, "--project", projA, "--data-dir", subData,
				}, bytes.NewReader(raw), ioDiscard{}); err != nil {
					t.Fatalf("hooks ingest: %v", err)
				}
			}

			// 1. Valid project A file edit -> ACCEPTED (count = 1).
			okA, _ := json.Marshal(map[string]any{
				"session_id": "s1", "cwd": projA, "hook_event_name": "PostToolUse",
				"tool_name": "Edit", "tool_use_id": "c1",
				"tool_input":    map[string]any{"file_path": filepath.Join(projA, "main.go")},
				"tool_response": map[string]any{"status": "ok"},
			})
			invokeHook(okA)

			// 2. Project A terminal call outside `--tools file` scope -> REJECTED!
			termA, _ := json.Marshal(map[string]any{
				"session_id": "s1", "cwd": projA, "hook_event_name": "PostToolUse",
				"tool_name": "Bash", "tool_use_id": "c_term",
				"tool_input":    map[string]any{"command": "ls"},
				"tool_response": map[string]any{"exit_code": 0},
			})
			invokeHook(termA)

			// 3. Project B normal event sent to A's fixed hook command -> REJECTED!
			otherB, _ := json.Marshal(map[string]any{
				"session_id": "s2", "cwd": projB, "hook_event_name": "PostToolUse",
				"tool_name": "Edit", "tool_use_id": "c2",
				"tool_input":    map[string]any{"file_path": filepath.Join(projB, "other.go")},
				"tool_response": map[string]any{"status": "ok"},
			})
			invokeHook(otherB)

			// 4. Project B oversized (> 256 KiB) truncated event sent to A's fixed hook command -> REJECTED!
			bigB := []byte(`{"hook_event_name":"PostToolUse","tool_name":"Edit","cwd":` + string(mustJSON(projB)) + `,"session_id":"s3","tool_use_id":"c3","tool_input":{"content":"` + strings.Repeat("Z", 300*1024) + `"}}`)
			invokeHook(bigB)

			// 5. Remove hooks for A, then simulate un-reloaded client still invoking A's old hook command -> REJECTED!
			if err := run([]string{
				"hooks", "remove", "--client", client, "--project", projA, "--data-dir", subData, "--apply",
			}, strings.NewReader(""), ioDiscard{}); err != nil {
				t.Fatalf("hooks remove: %v", err)
			}
			afterRemoveA, _ := json.Marshal(map[string]any{
				"session_id": "s4", "cwd": projA, "hook_event_name": "PostToolUse",
				"tool_name": "Edit", "tool_use_id": "c4",
				"tool_input":    map[string]any{"file_path": filepath.Join(projA, "after.go")},
				"tool_response": map[string]any{"status": "ok"},
			})
			invokeHook(afterRemoveA)

			// Exactly 1 event MUST be recorded (only the first valid A file edit)!
			st, err := local.Open(subData)
			if err != nil {
				t.Fatal(err)
			}
			page, err := st.ListEvents(local.EventFilter{Limit: 50})
			if err != nil {
				t.Fatal(err)
			}
			if page.Total != 1 || page.Items[0].RelativePath != "main.go" {
				t.Fatalf("expected ONLY 1 valid event (main.go), got %d: %+v", page.Total, page.Items)
			}

			// Status after remove MUST show config_written=false AND project_authorized=false!
			var stOut bytes.Buffer
			if err := run([]string{
				"hooks", "status", "--client", client, "--project", projA, "--data-dir", subData, "--json",
			}, strings.NewReader(""), &stOut); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(stOut.String(), `"config_written": false`) || !strings.Contains(stOut.String(), `"project_authorized": false`) {
				t.Fatalf("unexpected post-remove status: %s", stOut.String())
			}
		})
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// Round 9 P2-1 & P2-2: Verify CLI `hooks ingest` enforces MaxSpoolFiles under
// concurrency, records each ErrSpoolFull rejection ONCE as spool_full (never
// adding a duplicate deliver_error), and still records real non-quota I/O
// errors accurately as deliver_error.
func TestRound9SpoolFullAndIOErrorCounting(t *testing.T) {
	t.Setenv("AF_LOCAL_DISABLE_DESKTOP_NOTIFY", "1")

	for _, client := range []string{"codex", "claude-code"} {
		t.Run(client+"_spool_full_single_count", func(t *testing.T) {
			root := t.TempDir()
			proj := filepath.Join(root, "proj")
			dataDir := filepath.Join(root, "data")
			if err := os.MkdirAll(proj, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := run([]string{
				"hooks", "install", "--client", client, "--project", proj,
				"--data-dir", dataDir, "--tools", "file", "--apply",
			}, strings.NewReader(""), ioDiscard{}); err != nil {
				t.Fatalf("hooks install: %v", err)
			}

			// Seed 999 spool files via Open + direct JSON files.
			st, err := local.Open(dataDir)
			if err != nil {
				t.Fatal(err)
			}
			snap, err := st.Status()
			if err != nil || len(snap.Projects) != 1 {
				t.Fatalf("unexpected status: %+v err=%v", snap, err)
			}
			now := time.Now().UTC()
			for i := 0; i < local.MaxSpoolFiles-1; i++ {
				ev := local.ActivityEvent{
					ID:           fmt.Sprintf("ev_s_%d", i),
					DedupKey:     fmt.Sprintf("%s|s1|seed-%d", client, i),
					Source:       client,
					ProjectID:    snap.Projects[0].ID,
					ProjectName:  snap.Projects[0].Name,
					SessionID:    "s1",
					CallID:       fmt.Sprintf("seed-%d", i),
					ToolName:     "Edit",
					ActionType:   "file_edit",
					RelativePath: "sample.yml",
					Outcome:      "reported_ok",
					ObservedAt:   now,
					UpdatedAt:    now,
				}
				b, _ := json.Marshal(ev)
				if err := os.WriteFile(filepath.Join(st.SpoolDir(), fmt.Sprintf("seed-%04d.json", i)), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			// Launch 4 concurrent CLI ingests racing for the 1 remaining slot.
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					<-start
					payload, _ := json.Marshal(map[string]any{
						"session_id": "s1", "cwd": proj, "hook_event_name": "PostToolUse",
						"tool_name": "Edit", "tool_use_id": fmt.Sprintf("test-%d", idx),
						"tool_input":    map[string]any{"file_path": filepath.Join(proj, "sample.yml")},
						"tool_response": map[string]any{"status": "ok"},
					})
					if err := run([]string{
						"hooks", "ingest", "--source", client, "--project", proj, "--data-dir", dataDir,
					}, bytes.NewReader(payload), ioDiscard{}); err != nil {
						t.Errorf("hooks ingest %d: %v", idx, err)
					}
				}(i)
			}
			close(start)
			wg.Wait()

			// Verify strictly 1000 spool files and dropped_count == 3, by_reason == {"spool_full": 3}.
			entries, err := os.ReadDir(st.SpoolDir())
			if err != nil {
				t.Fatal(err)
			}
			spoolFiles := 0
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".json") {
					spoolFiles++
				}
			}
			if spoolFiles != local.MaxSpoolFiles {
				t.Fatalf("expected %d spool files, got %d", local.MaxSpoolFiles, spoolFiles)
			}

			// Drain via pause --all and reopen to verify persisted stats stay exact.
			if err := run([]string{"hooks", "pause", "--all", "--data-dir", dataDir}, strings.NewReader(""), ioDiscard{}); err != nil {
				t.Fatal(err)
			}
			reopened, err := local.Open(dataDir)
			if err != nil {
				t.Fatal(err)
			}
			finalSnap, err := reopened.Status()
			if err != nil {
				t.Fatal(err)
			}
			if finalSnap.EventCount != local.MaxSpoolFiles || finalSnap.SpoolPending != 0 {
				t.Fatalf("expected %d events and 0 pending spool, got %d / %d", local.MaxSpoolFiles, finalSnap.EventCount, finalSnap.SpoolPending)
			}
			if finalSnap.IngestStats.DroppedCount != 3 ||
				finalSnap.IngestStats.ByReason["spool_full"] != 3 ||
				finalSnap.IngestStats.ByReason["deliver_error"] != 0 {
				t.Fatalf("unexpected persisted drop stats: dropped=%d by_reason=%v",
					finalSnap.IngestStats.DroppedCount, finalSnap.IngestStats.ByReason)
			}
		})
	}

	t.Run("non_quota_io_error_records_deliver_error_once", func(t *testing.T) {
		root := t.TempDir()
		proj := filepath.Join(root, "proj")
		dataDir := filepath.Join(root, "data")
		if err := os.MkdirAll(proj, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := run([]string{
			"hooks", "install", "--client", "codex", "--project", proj,
			"--data-dir", dataDir, "--tools", "file", "--apply",
		}, strings.NewReader(""), ioDiscard{}); err != nil {
			t.Fatalf("hooks install: %v", err)
		}
		// Replace spool directory with a regular file to trigger a real non-quota I/O error.
		spoolPath := filepath.Join(dataDir, "spool")
		if err := os.RemoveAll(spoolPath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(spoolPath, []byte("not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		payload, _ := json.Marshal(map[string]any{
			"session_id": "s1", "cwd": proj, "hook_event_name": "PostToolUse",
			"tool_name": "Edit", "tool_use_id": "io-err-1",
			"tool_input":    map[string]any{"file_path": filepath.Join(proj, "sample.yml")},
			"tool_response": map[string]any{"status": "ok"},
		})
		if err := run([]string{
			"hooks", "ingest", "--source", "codex", "--project", proj, "--data-dir", dataDir,
		}, bytes.NewReader(payload), ioDiscard{}); err != nil {
			t.Fatalf("hooks ingest: %v", err)
		}
		rawHealth, err := os.ReadFile(filepath.Join(dataDir, "ingest-health.json"))
		if err != nil {
			t.Fatalf("expected ingest-health.json on I/O error: %v", err)
		}
		var h local.IngestHealth
		if err := json.Unmarshal(rawHealth, &h); err != nil {
			t.Fatal(err)
		}
		if h.DroppedCount != 1 || h.ByReason["deliver_error"] != 1 || h.ByReason["spool_full"] != 0 {
			t.Fatalf("expected 1 deliver_error and 0 spool_full, got dropped=%d by_reason=%v", h.DroppedCount, h.ByReason)
		}
	})
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }
