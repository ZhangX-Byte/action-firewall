//go:build !js

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
)

func buildHookStressBinary(t *testing.T) string {
	t.Helper()
	binName := "action-firewall"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-buildvcs=false", "-o", binPath, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build action-firewall binary: %v\n%s", err, string(out))
	}
	return binPath
}

func runHookSubprocess(binPath string, env []string, stdin []byte, args ...string) (int, []byte, error) {
	cmd := exec.Command(binPath, args...)
	cmd.Env = env
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, out, nil
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return exitErr.ExitCode(), out, err
	}
	return -1, out, err
}

func waitForIngestSocket(t *testing.T, dataDir string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		// Send an intentionally incomplete event over the real Unix socket:
		// a live, reachable IPC server replies HTTP 400 ("local ingest socket rejected event"),
		// proving both socket existence and actual Unix-socket connectivity (not EPERM fallback).
		err := local.SendToIngestIPC(dataDir, local.ActivityEvent{})
		if err != nil && strings.Contains(err.Error(), "local ingest socket rejected event") {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for reachable local ingest socket in %s", dataDir)
}

func assertNoSecretLeakInDataDir(t *testing.T, dataDir string, sentinels []string) {
	t.Helper()
	err := filepath.WalkDir(dataDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, lErr := os.Lstat(path)
		if lErr != nil || !info.Mode().IsRegular() {
			return nil
		}
		raw, rErr := os.ReadFile(path)
		if rErr != nil {
			return rErr
		}
		text := string(raw)
		for _, s := range sentinels {
			if strings.Contains(text, s) {
				t.Errorf("sensitive sentinel %q leaked into %s", s, path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s for secret leak check: %v", dataDir, err)
	}
}

func listAllLocalEvents(t *testing.T, st *local.Store) []local.ActivityEvent {
	t.Helper()
	var all []local.ActivityEvent
	for offset := 0; ; offset += 200 {
		page, err := st.ListEvents(local.EventFilter{Limit: 200, Offset: offset})
		if err != nil {
			t.Fatalf("ListEvents(offset=%d): %v", offset, err)
		}
		all = append(all, page.Items...)
		if len(all) >= page.Total || len(page.Items) == 0 {
			break
		}
	}
	return all
}

// TestHooksHighConcurrencyCrossProcess spawns real compiled short-lived
// `action-firewall hooks ingest` OS subprocesses (400 events at concurrency 64)
// across Codex and Claude Code synthetic JSON Hook payloads, both offline
// (spool path) and live (`action-firewall local` Unix IPC path), plus
// concurrent pause, remove, and scope-narrowing enforcement.
//
// Classification: compiled local binary integration + synthetic JSON Hook stdin
// stress test (NOT real Codex / Claude Code client execution).
func TestHooksHighConcurrencyCrossProcess(t *testing.T) {
	binPath := buildHookStressBinary(t)
	baseEnv := append(os.Environ(), "AF_LOCAL_DISABLE_DESKTOP_NOTIFY=1")

	sentinels := []string{
		"PROMPT_SECRET_SENTINEL_9911",
		"FILE_BODY_SENTINEL_8822",
		"RAW_CMD_SENTINEL_7733",
		"sk-live-secret-sentinel-664455",
	}

	const totalHooks = 400
	const maxConcurrency = 64

	type burstCase struct {
		client  string
		useIPC  bool
		subName string
	}
	cases := []burstCase{
		{client: "codex", useIPC: false, subName: "codex_offline_spool_400x64"},
		{client: "claude-code", useIPC: false, subName: "claude_code_offline_spool_400x64"},
		{client: "codex", useIPC: true, subName: "codex_unix_ipc_400x64"},
		{client: "claude-code", useIPC: true, subName: "claude_code_unix_ipc_400x64"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.subName, func(t *testing.T) {
			if tc.useIPC && runtime.GOOS == "windows" {
				t.Skip("Unix IPC socket is Unix-only; Windows uses offline spool")
			}
			// Use short /tmp subdirs so macOS Unix socket sun_path stays <= 96 bytes.
			root, err := os.MkdirTemp("", "af-hc-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(root) })

			proj := filepath.Join(root, "proj")
			dataDir := filepath.Join(root, "data")
			if err := os.MkdirAll(proj, 0o755); err != nil {
				t.Fatal(err)
			}
			if rc, out, err := runHookSubprocess(binPath, baseEnv, nil,
				"hooks", "install",
				"--client", tc.client,
				"--project", proj,
				"--data-dir", dataDir,
				"--tools", "file,terminal,mcp",
				"--apply",
			); err != nil || rc != 0 {
				t.Fatalf("hooks install failed rc=%d err=%v out=%s", rc, err, string(out))
			}

			var localCmd *exec.Cmd
			if tc.useIPC {
				localCmd = exec.Command(binPath, "local", "--addr", "127.0.0.1:0", "--data-dir", dataDir)
				localCmd.Env = baseEnv
				var localBuf bytes.Buffer
				localCmd.Stdout = &localBuf
				localCmd.Stderr = &localBuf
				if err := localCmd.Start(); err != nil {
					t.Fatalf("start action-firewall local: %v", err)
				}
				t.Cleanup(func() {
					if localCmd.Process != nil && localCmd.ProcessState == nil {
						_ = localCmd.Process.Kill()
						_ = localCmd.Wait()
					}
				})
				waitForIngestSocket(t, dataDir, 10*time.Second)
			}

			sem := make(chan struct{}, maxConcurrency)
			var wg sync.WaitGroup
			var nonZero atomic.Int32
			var firstErrMu sync.Mutex
			var firstErr string

			start := time.Now()
			for i := 0; i < totalHooks; i++ {
				wg.Add(1)
				sem <- struct{}{}
				go func(idx int) {
					defer wg.Done()
					defer func() { <-sem }()
					callID := fmt.Sprintf("hc-%s-%04d", tc.client, idx)
					payload, _ := json.Marshal(map[string]any{
						"session_id":      fmt.Sprintf("sess-%d", idx%8),
						"cwd":             proj,
						"hook_event_name": "PostToolUse",
						"prompt":          sentinels[0],
						"tool_name":       "Edit",
						"tool_use_id":     callID,
						"tool_input": map[string]any{
							"file_path":  filepath.Join(proj, fmt.Sprintf("pkg/mod_%03d.go", idx)),
							"new_string": sentinels[1] + " " + sentinels[3],
							"command":    sentinels[2],
						},
						"tool_response": map[string]any{
							"status": "ok",
							"stdout": sentinels[3],
						},
					})
					rc, out, err := runHookSubprocess(binPath, baseEnv, payload,
						"hooks", "ingest",
						"--source", tc.client,
						"--project", proj,
						"--data-dir", dataDir,
					)
					if rc != 0 || err != nil {
						nonZero.Add(1)
						firstErrMu.Lock()
						if firstErr == "" {
							firstErr = fmt.Sprintf("idx=%d rc=%d err=%v out=%s", idx, rc, err, string(out))
						}
						firstErrMu.Unlock()
					}
				}(i)
			}
			wg.Wait()
			elapsed := time.Since(start)

			if nonZero.Load() != 0 {
				t.Fatalf("expected all %d hook subprocesses exit 0, got %d non-zero (first: %s)", totalHooks, nonZero.Load(), firstErr)
			}

			if localCmd != nil {
				// Confirm events arrived directly via Unix IPC (not offline spool fallback)
				// before gracefully shutting down `action-firewall local`.
				if entries, rErr := os.ReadDir(filepath.Join(dataDir, "spool")); rErr == nil {
					spoolFiles := 0
					for _, e := range entries {
						if strings.HasSuffix(e.Name(), ".json") {
							spoolFiles++
						}
					}
					if spoolFiles > 0 {
						t.Fatalf("expected live Unix IPC delivery without spool fallback, found %d spool files before shutdown", spoolFiles)
					}
				}
				// Gracefully stop `action-firewall local` so it completes in-flight IPC batches and final spool drain.
				_ = localCmd.Process.Signal(syscall.SIGTERM)
				doneWait := make(chan error, 1)
				go func() { doneWait <- localCmd.Wait() }()
				select {
				case <-doneWait:
				case <-time.After(15 * time.Second):
					_ = localCmd.Process.Kill()
					t.Fatal("timed out waiting for action-firewall local graceful shutdown")
				}
			}

			st, err := local.Open(dataDir)
			if err != nil {
				t.Fatalf("local.Open: %v", err)
			}
			if _, err := st.DrainSpool(); err != nil {
				t.Fatalf("DrainSpool: %v", err)
			}
			snap, err := st.Status()
			if err != nil {
				t.Fatalf("Status: %v", err)
			}

			// Verify zero drop counters across all tracked reasons.
			for _, reason := range []string{"scope_lock_timeout", "ingest_timeout", "deliver_error", "spool_full"} {
				if got := snap.IngestStats.ByReason[reason]; got != 0 {
					t.Fatalf("expected %s=0, got %d (full by_reason=%v)", reason, got, snap.IngestStats.ByReason)
				}
			}
			if snap.IngestStats.DroppedCount != 0 {
				t.Fatalf("expected DroppedCount=0, got %d (by_reason=%v)", snap.IngestStats.DroppedCount, snap.IngestStats.ByReason)
			}
			if snap.SpoolPending != 0 {
				t.Fatalf("expected SpoolPending=0 after drain, got %d", snap.SpoolPending)
			}
			if snap.EventCount != totalHooks {
				t.Fatalf("expected EventCount=%d, got %d (elapsed=%v)", totalHooks, snap.EventCount, elapsed)
			}

			// Verify exact 1:1 unique call_id persistence without duplicates or gaps.
			allEvents := listAllLocalEvents(t, st)
			if len(allEvents) != totalHooks {
				t.Fatalf("expected %d listed events, got %d", totalHooks, len(allEvents))
			}
			seen := make(map[string]int, totalHooks)
			for _, ev := range allEvents {
				seen[ev.CallID]++
			}
			for i := 0; i < totalHooks; i++ {
				want := fmt.Sprintf("hc-%s-%04d", tc.client, i)
				if seen[want] != 1 {
					t.Fatalf("call_id %s expected count 1, got %d", want, seen[want])
				}
			}

			// Verify no prompt, file content, raw command, or secret leaked anywhere on disk.
			assertNoSecretLeakInDataDir(t, dataDir, sentinels)
			t.Logf("%s: 400/400 persisted uniquely in %v (dropped=0, spool_pending=0)", tc.subName, elapsed.Round(time.Millisecond))
		})
	}
}

// TestHooksConcurrentPermissionTighteningCrossProcess verifies that concurrent
// `hooks pause`, `hooks remove`, and scope narrowing (`--tools file`) cannot be
// bypassed by real concurrent `action-firewall hooks ingest` subprocesses on
// both the offline spool path and the live Unix IPC path.
func TestHooksConcurrentPermissionTighteningCrossProcess(t *testing.T) {
	binPath := buildHookStressBinary(t)
	baseEnv := append(os.Environ(), "AF_LOCAL_DISABLE_DESKTOP_NOTIFY=1")

	makePayload := func(proj, tool, callID, relFile string) []byte {
		input := map[string]any{"file_path": filepath.Join(proj, relFile)}
		if tool == "Bash" {
			input = map[string]any{"command": "echo synthetic_cmd"}
		}
		b, _ := json.Marshal(map[string]any{
			"session_id":      "s-tighten",
			"cwd":             proj,
			"hook_event_name": "PostToolUse",
			"tool_name":       tool,
			"tool_use_id":     callID,
			"tool_input":      input,
			"tool_response":   map[string]any{"status": "ok"},
		})
		return b
	}

	fireWave := func(t *testing.T, client, proj, dataDir, tool, prefix string, count, conc int) {
		t.Helper()
		sem := make(chan struct{}, conc)
		var wg sync.WaitGroup
		for i := 0; i < count; i++ {
			wg.Add(1)
			sem <- struct{}{}
			go func(idx int) {
				defer wg.Done()
				defer func() { <-sem }()
				cid := fmt.Sprintf("%s-%03d", prefix, idx)
				raw := makePayload(proj, tool, cid, fmt.Sprintf("f_%03d.go", idx))
				rc, out, err := runHookSubprocess(binPath, baseEnv, raw,
					"hooks", "ingest", "--source", client, "--project", proj, "--data-dir", dataDir)
				if rc != 0 || err != nil {
					t.Errorf("hook ingest %s failed rc=%d err=%v out=%s", cid, rc, err, string(out))
				}
			}(i)
		}
		wg.Wait()
	}

	t.Run("concurrent_pause_offline_and_ipc", func(t *testing.T) {
		for _, useIPC := range []bool{false, true} {
			if useIPC && runtime.GOOS == "windows" {
				continue
			}
			modeName := "spool"
			if useIPC {
				modeName = "ipc"
			}
			t.Run(modeName, func(t *testing.T) {
				root, err := os.MkdirTemp("", "af-pause-")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(root) })
				proj := filepath.Join(root, "proj")
				dataDir := filepath.Join(root, "data")
				_ = os.MkdirAll(proj, 0o755)

				if rc, out, err := runHookSubprocess(binPath, baseEnv, nil,
					"hooks", "install", "--client", "codex", "--project", proj,
					"--data-dir", dataDir, "--tools", "file", "--apply"); err != nil || rc != 0 {
					t.Fatalf("install: rc=%d err=%v out=%s", rc, err, string(out))
				}

				var localCmd *exec.Cmd
				if useIPC {
					localCmd = exec.Command(binPath, "local", "--addr", "127.0.0.1:0", "--data-dir", dataDir)
					localCmd.Env = baseEnv
					if err := localCmd.Start(); err != nil {
						t.Fatalf("start local: %v", err)
					}
					t.Cleanup(func() {
						if localCmd.Process != nil && localCmd.ProcessState == nil {
							_ = localCmd.Process.Kill()
							_ = localCmd.Wait()
						}
					})
					waitForIngestSocket(t, dataDir, 10*time.Second)
				}

				// Launch concurrent background wave while issuing `hooks pause`.
				var bgWG sync.WaitGroup
				bgWG.Add(1)
				go func() {
					defer bgWG.Done()
					fireWave(t, "codex", proj, dataDir, "Edit", "during-pause", 48, 24)
				}()
				time.Sleep(25 * time.Millisecond)
				if rc, out, err := runHookSubprocess(binPath, baseEnv, nil,
					"hooks", "pause", "--project", proj, "--data-dir", dataDir); err != nil || rc != 0 {
					t.Fatalf("hooks pause failed rc=%d err=%v out=%s", rc, err, string(out))
				}
				bgWG.Wait()

				// Every event submitted strictly AFTER pause succeeded MUST be blocked.
				fireWave(t, "codex", proj, dataDir, "Edit", "after-pause", 64, 32)

				if localCmd != nil {
					_ = localCmd.Process.Signal(syscall.SIGTERM)
					_ = localCmd.Wait()
				}
				st, err := local.Open(dataDir)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := st.DrainSpool(); err != nil {
					t.Fatal(err)
				}
				for _, ev := range listAllLocalEvents(t, st) {
					if strings.HasPrefix(ev.CallID, "after-pause-") {
						t.Fatalf("post-pause event bypassed pause boundary: %+v", ev)
					}
				}
			})
		}
	})

	t.Run("concurrent_remove_blocks_post_remove_events", func(t *testing.T) {
		root, err := os.MkdirTemp("", "af-rem-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(root) })
		proj := filepath.Join(root, "proj")
		dataDir := filepath.Join(root, "data")
		_ = os.MkdirAll(proj, 0o755)

		if rc, out, err := runHookSubprocess(binPath, baseEnv, nil,
			"hooks", "install", "--client", "codex", "--project", proj,
			"--data-dir", dataDir, "--tools", "file", "--apply"); err != nil || rc != 0 {
			t.Fatalf("install: rc=%d err=%v out=%s", rc, err, string(out))
		}

		var bgWG sync.WaitGroup
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			fireWave(t, "codex", proj, dataDir, "Edit", "during-remove", 48, 24)
		}()
		time.Sleep(25 * time.Millisecond)
		if rc, out, err := runHookSubprocess(binPath, baseEnv, nil,
			"hooks", "remove", "--client", "codex", "--project", proj,
			"--data-dir", dataDir, "--apply"); err != nil || rc != 0 {
			t.Fatalf("hooks remove failed rc=%d err=%v out=%s", rc, err, string(out))
		}
		bgWG.Wait()

		fireWave(t, "codex", proj, dataDir, "Edit", "after-remove", 64, 32)

		st, err := local.Open(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.DrainSpool(); err != nil {
			t.Fatal(err)
		}
		for _, ev := range listAllLocalEvents(t, st) {
			if strings.HasPrefix(ev.CallID, "after-remove-") {
				t.Fatalf("post-remove event bypassed revocation boundary: %+v", ev)
			}
		}
	})

	t.Run("concurrent_scope_narrowing_blocks_removed_category", func(t *testing.T) {
		root, err := os.MkdirTemp("", "af-narrow-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(root) })
		proj := filepath.Join(root, "proj")
		dataDir := filepath.Join(root, "data")
		_ = os.MkdirAll(proj, 0o755)

		if rc, out, err := runHookSubprocess(binPath, baseEnv, nil,
			"hooks", "install", "--client", "claude-code", "--project", proj,
			"--data-dir", dataDir, "--tools", "file,terminal", "--apply"); err != nil || rc != 0 {
			t.Fatalf("install: rc=%d err=%v out=%s", rc, err, string(out))
		}

		var bgWG sync.WaitGroup
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			fireWave(t, "claude-code", proj, dataDir, "Bash", "during-narrow-term", 48, 24)
		}()
		time.Sleep(25 * time.Millisecond)
		if rc, out, err := runHookSubprocess(binPath, baseEnv, nil,
			"hooks", "install", "--client", "claude-code", "--project", proj,
			"--data-dir", dataDir, "--tools", "file", "--apply"); err != nil || rc != 0 {
			t.Fatalf("scope narrowing install failed rc=%d err=%v out=%s", rc, err, string(out))
		}
		bgWG.Wait()

		// After narrowing to `--tools file`, terminal calls MUST be blocked while file edits MUST still persist.
		fireWave(t, "claude-code", proj, dataDir, "Bash", "after-narrow-term", 64, 32)
		fireWave(t, "claude-code", proj, dataDir, "Edit", "after-narrow-file", 32, 16)

		st, err := local.Open(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.DrainSpool(); err != nil {
			t.Fatal(err)
		}
		afterFileCount := 0
		for _, ev := range listAllLocalEvents(t, st) {
			if strings.HasPrefix(ev.CallID, "after-narrow-term-") {
				t.Fatalf("post-narrowing terminal event bypassed tool scope: %+v", ev)
			}
			if strings.HasPrefix(ev.CallID, "after-narrow-file-") {
				afterFileCount++
			}
		}
		if afterFileCount != 32 {
			t.Fatalf("expected all 32 post-narrowing file events persisted, got %d", afterFileCount)
		}
	})
}
