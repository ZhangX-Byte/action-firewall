//go:build !js

package local

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestRound6CrashHelper is a subprocess entrypoint invoked by
// TestRound6SubprocessCrashRecovery to simulate a real abrupt process exit
// (os.Exit(73)) at before_state_rename (after scope.json is renamed, before
// state.json is renamed).
func TestRound6CrashHelper(t *testing.T) {
	op := os.Getenv("AF_R6_CRASH_OP")
	if op == "" {
		return
	}
	dir := os.Getenv("AF_R6_CRASH_DIR")
	proj := os.Getenv("AF_R6_CRASH_PROJ")
	cfg := os.Getenv("AF_R6_CRASH_CFG")

	if op == "double_crash_recover" {
		// Re-open with fault hook active during recovery itself (do NOT call Open() first!).
		s2 := &Store{
			dir:      dir,
			notifier: defaultDesktopNotifier{},
			now:      func() time.Time { return time.Now().UTC() },
			testFaultHook: func(stage string) error {
				if stage == "before_state_rename" {
					os.Exit(74)
				}
				return nil
			},
		}
		_ = s2.withLock(func() error {
			return s2.recoverCommitWALLocked("")
		})
		t.Fatalf("helper op %q returned without hitting before_state_rename", op)
	}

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
	switch op {
	case "global_pause":
		_ = st.SetPaused("", true)
	case "global_resume":
		_ = st.SetPaused("", false)
	case "project_pause":
		_ = st.SetPaused(proj, true)
	case "project_resume":
		_ = st.SetPaused(proj, false)
	case "register_scope":
		_, _ = st.RegisterProjectScope(proj, "codex", ClientScope{
			ConfigPath: cfg,
			Categories: []string{"file", "terminal"},
			ManagedHooks: []ManagedHookRecord{
				{Event: "PostToolUse", Matcher: "Edit", Command: "af hooks ingest", CommandSHA256: "abc", EntrySHA256: "def"},
			},
		})
	case "unregister_client":
		_ = st.UnregisterClientForConfig(proj, "codex", cfg)
	case "remove_project":
		canon, _ := CanonicalProjectPath(proj)
		_ = st.RemoveProject(ProjectIDForPath(canon), false)
	default:
		t.Fatalf("unknown crash op %q", op)
	}
	t.Fatalf("helper op %q returned without hitting before_state_rename", op)
}

func runCrashHelper(t *testing.T, op, dir, proj, cfg string, wantExit int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestRound6CrashHelper$")
	cmd.Env = append(os.Environ(),
		"AF_LOCAL_DISABLE_DESKTOP_NOTIFY=1",
		"AF_R6_CRASH_OP="+op,
		"AF_R6_CRASH_DIR="+dir,
		"AF_R6_CRASH_PROJ="+proj,
		"AF_R6_CRASH_CFG="+cfg,
	)
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != wantExit {
		t.Fatalf("crash helper %s: expected exit %d, got err=%v output=%s", op, wantExit, err, string(out))
	}
}

func TestRound6SubprocessCrashRecovery(t *testing.T) {
	t.Setenv("AF_LOCAL_DISABLE_DESKTOP_NOTIFY", "1")

	t.Run("global_pause_and_resume_with_double_crash", func(t *testing.T) {
		for _, wantPaused := range []bool{true, false} {
			name := "pause"
			op := "global_pause"
			if !wantPaused {
				name = "resume"
				op = "global_resume"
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
				if _, err := st.RegisterProjectScope(proj, "codex", ClientScope{Categories: []string{"file"}}); err != nil {
					t.Fatal(err)
				}
				if err := st.SetPaused("", !wantPaused); err != nil {
					t.Fatal(err)
				}

				runCrashHelper(t, op, dir, proj, "", 73)

				// Before recovery: ReadStateReadOnly and LoadScope MUST both refuse / pause conservatively.
				if _, err := ReadStateReadOnly(dir); !errors.Is(err, ErrPendingTransaction) {
					t.Fatalf("ReadStateReadOnly before recovery: got %v, want ErrPendingTransaction", err)
				}
				if sc, err := LoadScope(dir); !errors.Is(err, ErrPendingTransaction) || !sc.Paused {
					t.Fatalf("LoadScope before recovery: got paused=%v err=%v, want paused=true ErrPendingTransaction", sc.Paused, err)
				}

				// Simulate a SECOND crash right during recovery!
				runCrashHelper(t, "double_crash_recover", dir, proj, "", 74)

				// Now recover cleanly across 2 consecutive restarts.
				for restart := 1; restart <= 2; restart++ {
					reopened, err := Open(dir)
					if err != nil {
						t.Fatalf("restart %d Open: %v", restart, err)
					}
					status, err := reopened.Status()
					if err != nil {
						t.Fatalf("restart %d Status: %v", restart, err)
					}
					scope, err := LoadScope(dir)
					if err != nil {
						t.Fatalf("restart %d LoadScope: %v", restart, err)
					}
					if status.Settings.Paused != wantPaused || scope.Paused != wantPaused {
						t.Fatalf("restart %d diverged: status.Paused=%v scope.Paused=%v want=%v",
							restart, status.Settings.Paused, scope.Paused, wantPaused)
					}
				}

				// Offline ingest MUST agree with recovered paused state.
				scope, err := LoadScope(dir)
				if err != nil {
					t.Fatal(err)
				}
				raw := []byte(`{"cwd":"` + filepath.ToSlash(proj) + `","tool_name":"Edit","tool_input":{"file_path":"` + filepath.ToSlash(filepath.Join(proj, "a.go")) + `"},"hook_event_name":"PostToolUse","session_id":"s1","tool_use_id":"u1","tool_response":{"status":"ok"}}`)
				res, err := SanitizeHookPayload("codex", proj, raw, false, scope, time.Now().UTC())
				if err != nil {
					t.Fatal(err)
				}
				if wantPaused {
					if !res.Ignored {
						t.Fatalf("expected paused scope to ignore offline event, got %+v", res)
					}
				} else {
					if res.Ignored {
						t.Fatalf("expected active scope to accept offline event, got %+v", res)
					}
					if _, err := DeliverEvent(dir, res.Event); err != nil {
						t.Fatal(err)
					}
					reopened, err := Open(dir)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := reopened.DrainSpool(); err != nil {
						t.Fatal(err)
					}
					page, err := reopened.ListEvents(EventFilter{Limit: 10})
					if err != nil || page.Total != 1 {
						t.Fatalf("expected 1 retained event after resume recovery, got total=%d err=%v", page.Total, err)
					}
				}
			})
		}
	})

	t.Run("per_project_pause_register_unregister_and_revoke", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "store")
		proj := filepath.Join(t.TempDir(), "proj")
		if err := os.MkdirAll(proj, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := filepath.Join(proj, ".codex", "hooks.json")

		// 1. RegisterProjectScope interrupted at before_state_rename -> recovers cleanly!
		runCrashHelper(t, "register_scope", dir, proj, cfg, 73)
		if _, err := ReadStateReadOnly(dir); !errors.Is(err, ErrPendingTransaction) {
			t.Fatalf("expected ErrPendingTransaction after interrupted register_scope, got %v", err)
		}
		st, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		scope, err := LoadScope(dir)
		if err != nil || len(scope.Projects) != 1 {
			t.Fatalf("expected 1 project in scope after register recovery, got %+v err=%v", scope, err)
		}

		// 2. Per-project pause interrupted -> recovers paused=true!
		runCrashHelper(t, "project_pause", dir, proj, cfg, 73)
		st, err = Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := st.Status()
		if err != nil || len(snap.Projects) != 1 || !snap.Projects[0].Paused {
			t.Fatalf("expected project paused=true after recovery, got %+v err=%v", snap.Projects, err)
		}
		scope, err = LoadScope(dir)
		if err != nil || len(scope.Projects) != 1 || !scope.Projects[0].Paused {
			t.Fatalf("expected scope project paused=true after recovery, got %+v err=%v", scope.Projects, err)
		}

		// 3. Per-project resume interrupted -> recovers paused=false!
		runCrashHelper(t, "project_resume", dir, proj, cfg, 73)
		st, err = Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		scope, err = LoadScope(dir)
		if err != nil || len(scope.Projects) != 1 || scope.Projects[0].Paused {
			t.Fatalf("expected scope project paused=false after resume recovery, got %+v err=%v", scope.Projects, err)
		}

		// 4. RemoveProject(deleteEvents=false) interrupted -> revokes authorization while keeping InstalledHooks!
		runCrashHelper(t, "remove_project", dir, proj, cfg, 73)
		st, err = Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		scope, err = LoadScope(dir)
		if err != nil || len(scope.Projects) != 0 {
			t.Fatalf("expected 0 authorized projects after remove_project recovery, got %+v err=%v", scope.Projects, err)
		}
		ro, err := ReadStateReadOnly(dir)
		if err != nil || len(ro.InstalledHooks) != 1 {
			t.Fatalf("expected InstalledHooks preserved after remove_project recovery, got %+v err=%v", ro.InstalledHooks, err)
		}

		// 5. Re-register then interrupt UnregisterClientForConfig -> removes BOTH auth and InstalledHooks!
		if _, err := st.RegisterProjectScope(proj, "codex", ClientScope{
			ConfigPath: cfg,
			Categories: []string{"file"},
			ManagedHooks: []ManagedHookRecord{
				{Event: "PostToolUse", Matcher: "Edit", Command: "af hooks ingest", CommandSHA256: "abc", EntrySHA256: "def"},
			},
		}); err != nil {
			t.Fatal(err)
		}
		runCrashHelper(t, "unregister_client", dir, proj, cfg, 73)
		if _, err := Open(dir); err != nil {
			t.Fatal(err)
		}
		ro, err = ReadStateReadOnly(dir)
		if err != nil || len(ro.InstalledHooks) != 0 {
			t.Fatalf("expected InstalledHooks cleared after unregister recovery, got %+v err=%v", ro.InstalledHooks, err)
		}
		scope, err = LoadScope(dir)
		if err != nil || len(scope.Projects) != 0 {
			t.Fatalf("expected empty scope after unregister recovery, got %+v err=%v", scope.Projects, err)
		}
	})
}
