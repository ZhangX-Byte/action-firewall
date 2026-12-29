//go:build !js && unix

package local

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestRound8RevokeCrashHelper is a subprocess entrypoint invoked by
// TestRound8SubprocessInterruptedRevoke to exit 73 inside RemoveProject at
// before_state_rename (after scope.json rename, before state.json rename).
func TestRound8RevokeCrashHelper(t *testing.T) {
	mode := os.Getenv("AF_R8_REVOKE_CRASH")
	if mode == "" {
		return
	}
	dir := os.Getenv("AF_R8_REVOKE_DIR")
	projID := os.Getenv("AF_R8_REVOKE_PROJ")
	deleteEvents := mode == "delete_events"

	st, err := Open(dir)
	if err != nil {
		t.Fatalf("helper Open(%s): %v", dir, err)
	}
	st.testFaultHook = func(stage string) error {
		if stage == "before_state_rename" {
			os.Exit(73)
		}
		return nil
	}
	_ = st.RemoveProject(projID, deleteEvents)
	t.Fatalf("RemoveProject(%s, %v) returned without hitting before_state_rename", projID, deleteEvents)
}

// Round 8 P1-2: Real subprocess crash inside RemoveProject at before_state_rename
// for both keep-history and delete-history modes, verifying the resulting non-hook
// revocation commit.wal carries ProjectRevokeVersion > BaseAuthVersion and recovers
// cleanly across 2 consecutive restarts without losing history semantics.
func TestRound8SubprocessInterruptedRevoke(t *testing.T) {
	t.Setenv("AF_LOCAL_DISABLE_DESKTOP_NOTIFY", "1")
	for _, deleteEvents := range []bool{false, true} {
		name := "keep_history"
		mode := "keep_events"
		if deleteEvents {
			name = "delete_history"
			mode = "delete_events"
		}
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "store")
			proj := filepath.Join(t.TempDir(), "proj")
			if err := os.MkdirAll(proj, 0o755); err != nil {
				t.Fatal(err)
			}
			st, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			p, err := st.RegisterProjectScope(proj, "codex", ClientScope{
				ConfigPath: filepath.Join(proj, ".codex", "hooks.json"),
				Categories: []string{"terminal"},
				ManagedHooks: []ManagedHookRecord{
					{Event: "PostToolUse", Matcher: "Bash", Command: "af hooks ingest", CommandSHA256: "h1", EntrySHA256: "e1"},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			if _, err := st.Ingest(ActivityEvent{
				ID:          "ev_before_revoke",
				DedupKey:    "codex|s1|rev-1",
				Source:      "codex",
				ProjectID:   p.ID,
				ProjectName: p.Name,
				SessionID:   "s1",
				CallID:      "rev-1",
				ToolName:    "Bash",
				ActionType:  "terminal",
				Outcome:     "reported_ok",
				ObservedAt:  now,
				UpdatedAt:   now,
			}); err != nil {
				t.Fatal(err)
			}

			cmd := exec.Command(os.Args[0], "-test.run=^TestRound8RevokeCrashHelper$")
			cmd.Env = append(os.Environ(),
				"AF_LOCAL_DISABLE_DESKTOP_NOTIFY=1",
				"AF_R8_REVOKE_CRASH="+mode,
				"AF_R8_REVOKE_DIR="+dir,
				"AF_R8_REVOKE_PROJ="+p.ID,
			)
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 73 {
				t.Fatalf("expected exit 73 from RemoveProject crash, got err=%v output=%s", err, string(out))
			}

			// Verify commit.wal on disk is a non-hook revocation WAL with 0 projects and revoke version > 1.
			rawWAL, err := os.ReadFile(filepath.Join(dir, commitWALFileName))
			if err != nil {
				t.Fatalf("expected commit.wal after RemoveProject crash: %v", err)
			}
			rec, err := parseCommitWALEnvelope(filepath.Join(dir, commitWALFileName), rawWAL)
			if err != nil {
				t.Fatal(err)
			}
			if rec.HookTxID != "" || len(rec.State.Projects) != 0 || rec.State.ProjectRevokeVersion[p.ID] <= 1 {
				t.Fatalf("unexpected revocation WAL record: hookTxID=%q projects=%d revokeVer=%v",
					rec.HookTxID, len(rec.State.Projects), rec.State.ProjectRevokeVersion)
			}

			// Recover across 2 restarts -> stays revoked, InstalledHooks preserved, history matches deleteEvents.
			for restart := 1; restart <= 2; restart++ {
				reopened, err := Open(dir)
				if err != nil {
					t.Fatalf("restart %d Open: %v", restart, err)
				}
				snap, err := reopened.Status()
				if err != nil || len(snap.Projects) != 0 {
					t.Fatalf("restart %d expected 0 projects, got %+v err=%v", restart, snap.Projects, err)
				}
				ro, err := ReadStateReadOnly(dir)
				if err != nil || len(ro.InstalledHooks) != 1 || ro.ProjectRevokeVersion[p.ID] != rec.State.ProjectRevokeVersion[p.ID] {
					t.Fatalf("restart %d unexpected read-only state: hooks=%d revokeVer=%v err=%v",
						restart, len(ro.InstalledHooks), ro.ProjectRevokeVersion, err)
				}
				evPage, err := reopened.ListEvents(EventFilter{Limit: 10})
				if err != nil {
					t.Fatal(err)
				}
				wantEvents := 1
				if deleteEvents {
					wantEvents = 0
				}
				if evPage.Total != wantEvents {
					t.Fatalf("restart %d expected %d events (deleteEvents=%v), got %d", restart, wantEvents, deleteEvents, evPage.Total)
				}
				// Ensure JSON state round-trip is valid.
				if _, err := json.Marshal(snap); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// Round 8 P2-1: When an in-flight IPC delivery fails (disconnect or HTTP 500)
// AFTER a concurrent pause, project/client removal, or scope narrowing has
// already committed, DeliverEvent MUST re-verify the latest effective scope
// under shared read locks before writing to spool/ so ZERO stale spool files
// are created. When authorization is unchanged, disconnect/500 still fall back
// cleanly to spool; HTTP 409 never falls back.
func TestRound8DeliverEventReverifiesScopeOnIPCFailure(t *testing.T) {
	t.Setenv("AF_LOCAL_DISABLE_DESKTOP_NOTIFY", "1")

	for _, client := range []string{"codex", "claude-code"} {
		for _, ipcMode := range []string{"disconnect", "500", "409"} {
			for _, permChange := range []string{"active", "pause", "remove", "narrow"} {
				name := client + "_" + ipcMode + "_" + permChange
				t.Run(name, func(t *testing.T) {
					root, err := os.MkdirTemp("/tmp", "af-r8-fb-")
					if err != nil {
						t.Fatal(err)
					}
					defer os.RemoveAll(root)

					proj := filepath.Join(root, "p")
					dir := filepath.Join(root, "s")
					if err := os.MkdirAll(proj, 0o755); err != nil {
						t.Fatal(err)
					}
					st, err := Open(dir)
					if err != nil {
						t.Fatal(err)
					}
					p, err := st.RegisterProjectScope(proj, client, ClientScope{
						ConfigPath: filepath.Join(proj, "cfg.json"),
						Categories: []string{"file"},
					})
					if err != nil {
						t.Fatal(err)
					}

					sockPath, err := resolveSocketPath(dir)
					if err != nil {
						t.Fatal(err)
					}
					ln, err := net.Listen("unix", sockPath)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						_ = ln.Close()
						_ = os.Remove(sockPath)
					}()

					reqReceived := make(chan struct{})
					releaseIPC := make(chan struct{})
					srvErr := make(chan error, 1)
					go func() {
						conn, err := ln.Accept()
						if err != nil {
							srvErr <- err
							return
						}
						defer conn.Close()
						buf := make([]byte, 8192)
						_, _ = conn.Read(buf)
						close(reqReceived)
						<-releaseIPC
						switch ipcMode {
						case "500":
							_, _ = conn.Write([]byte("HTTP/1.1 500 Internal Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
						case "409":
							_, _ = conn.Write([]byte("HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
						}
						srvErr <- nil
					}()

					now := time.Now().UTC()
					ev := ActivityEvent{
						ID:           "ev_fb_1",
						DedupKey:     client + "|s1|fb-1",
						Source:       client,
						ProjectID:    p.ID,
						ProjectName:  p.Name,
						SessionID:    "s1",
						CallID:       "fb-1",
						ToolName:     "Edit",
						ActionType:   "file_edit",
						RelativePath: "one.yml",
						Outcome:      "reported_ok",
						ObservedAt:   now,
						UpdatedAt:    now,
					}

					deliverDone := make(chan struct {
						mode string
						err  error
					}, 1)
					go func() {
						m, err := DeliverEvent(dir, ev)
						deliverDone <- struct {
							mode string
							err  error
						}{m, err}
					}()

					select {
					case <-reqReceived:
					case <-time.After(3 * time.Second):
						close(releaseIPC)
						t.Fatal("IPC fixture did not receive request")
					}

					// Apply permission change WHILE the IPC request is in flight!
					switch permChange {
					case "pause":
						if err := st.SetPaused(p.ID, true); err != nil {
							close(releaseIPC)
							t.Fatal(err)
						}
					case "remove":
						if err := st.UnregisterClient(proj, client); err != nil {
							close(releaseIPC)
							t.Fatal(err)
						}
					case "narrow":
						if _, err := st.RegisterProjectScope(proj, client, ClientScope{
							ConfigPath: filepath.Join(proj, "cfg.json"),
							Categories: []string{"terminal"},
						}); err != nil {
							close(releaseIPC)
							t.Fatal(err)
						}
					}

					close(releaseIPC)
					res := <-deliverDone
					if err := <-srvErr; err != nil {
						t.Fatal(err)
					}

					entries, _ := os.ReadDir(st.SpoolDir())
					spoolCount := 0
					for _, e := range entries {
						if filepath.Ext(e.Name()) == ".json" {
							spoolCount++
						}
					}

					if ipcMode == "409" {
						if !errors.Is(res.err, ErrPendingTransaction) || spoolCount != 0 {
							t.Fatalf("409 MUST return ErrPendingTransaction with 0 spool, got mode=%q err=%v spool=%d", res.mode, res.err, spoolCount)
						}
						return
					}
					if permChange == "active" {
						if res.err != nil || res.mode != "spool" || spoolCount != 1 {
							t.Fatalf("active fallback MUST enqueue 1 spool file, got mode=%q err=%v spool=%d", res.mode, res.err, spoolCount)
						}
						return
					}
					// For pause / remove / narrow: ZERO spool files MUST be written!
					if res.err != nil || res.mode != "suppressed" || spoolCount != 0 {
						t.Fatalf("%s after IPC %s MUST suppress without writing spool, got mode=%q err=%v spool=%d", permChange, ipcMode, res.mode, res.err, spoolCount)
					}
				})
			}
		}
	}
}
