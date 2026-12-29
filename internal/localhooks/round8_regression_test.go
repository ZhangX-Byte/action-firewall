//go:build !js

package localhooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
)

// Round 8 P1-1: Auth-only re-authorization (FileWillChange=false) MUST verify
// the on-disk client config file (existence + BeforeSHA256) before allowing
// commit.wal replay or authorization grant.
func TestRound8AuthOnlyReauthConfigVerification(t *testing.T) {
	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		t.Run(client, func(t *testing.T) {
			bin := filepath.Join(t.TempDir(), "action-firewall")
			if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}

			setupRevokedWithInterruptedReauth := func(t *testing.T) (proj, dataDir, cfgPath string, opts Options, savedBytes []byte) {
				t.Helper()
				root := t.TempDir()
				proj = filepath.Join(root, "proj")
				dataDir = filepath.Join(root, "store")
				if err := os.MkdirAll(proj, 0o755); err != nil {
					t.Fatal(err)
				}
				opts = Options{Client: client, ProjectDir: proj, DataDir: dataDir, BinaryPath: bin, Tools: []string{"file"}}
				p1, err := ExecuteChange("install", opts, "")
				if err != nil {
					t.Fatal(err)
				}
				cfgPath = p1.ConfigPath
				// Revoke project in store (leaving hooks on disk + InstalledHooks preserved).
				st, err := local.Open(dataDir)
				if err != nil {
					t.Fatal(err)
				}
				if err := st.RemoveProject(p1.ProjectID, false); err != nil {
					t.Fatal(err)
				}
				// Plan explicit re-authorization: FileWillChange MUST be false, AuthWillChange MUST be true!
				pReauth, err := PlanInstall(opts)
				if err != nil {
					t.Fatal(err)
				}
				if pReauth.FileWillChange || !pReauth.AuthWillChange {
					t.Fatalf("expected auth-only reauth (FileWillChange=false, AuthWillChange=true), got %+v", pReauth)
				}
				snapPre, err := local.ReadStateReadOnly(dataDir)
				if err != nil {
					t.Fatal(err)
				}
				txID := local.NewTxID("htx")
				tx := hookTxWALRecord{
					TxID:               txID,
					Operation:          "install",
					Client:             pReauth.Client,
					ProjectID:          pReauth.ProjectID,
					ProjectPath:        pReauth.resolvedProject,
					ConfigPath:         pReauth.ConfigPath,
					BindingPath:        pReauth.bindingPath,
					HasBaseAuthVersion: true,
					BaseAuthVersion:    snapPre.AuthVersion,
					Categories:         pReauth.Categories,
					ManagedRecords:     pReauth.managedRecords,
					FileWillChange:     false,
					ExistedBefore:      true,
					BeforeSHA256:       sha256BytesHex(pReauth.beforeBytes),
				}
				if err := writeHookTxWAL(dataDir, tx); err != nil {
					t.Fatal(err)
				}
				// Also plant the matching hook-owned commit.wal (as created before before_state_rename).
				walRec := map[string]any{
					"tx_id":           local.NewTxID("tx"),
					"hook_tx_id":      txID,
					"hook_project_id": pReauth.ProjectID,
					"write_events":    false,
					"write_state":     true,
					"state": map[string]any{
						"settings":               local.DefaultSettings(),
						"auth_version":           snapPre.AuthVersion + 1,
						"last_hook_tx_id":        txID,
						"project_revoke_version": snapPre.ProjectRevokeVersion,
						"installed_hooks":        snapPre.InstalledHooks,
						"projects": []local.Project{{
							ID:            pReauth.ProjectID,
							Name:          filepath.Base(pReauth.resolvedProject),
							CanonicalPath: pReauth.resolvedProject,
							Clients:       map[string]string{client: pReauth.bindingPath},
							ClientScopes: map[string]local.ClientScope{
								client: {ConfigPath: pReauth.bindingPath, Categories: pReauth.Categories, ManagedHooks: pReauth.managedRecords},
							},
						}},
						"rules":            []any{},
						"alerts":           []any{},
						"ingest_stats":     map[string]any{},
						"committed_events": map[string]any{},
					},
				}
				payload, _ := json.Marshal(walRec)
				var compact bytes.Buffer
				_ = json.Compact(&compact, payload)
				env := map[string]any{
					"schema_version": local.SchemaVersion,
					"sha256":         sha256BytesHex(compact.Bytes()),
					"payload":        json.RawMessage(payload),
				}
				raw, _ := json.Marshal(env)
				if err := os.WriteFile(filepath.Join(dataDir, "commit.wal"), append(raw, '\n'), 0o600); err != nil {
					t.Fatal(err)
				}
				savedBytes, _ = os.ReadFile(cfgPath)
				return proj, dataDir, cfgPath, opts, savedBytes
			}

			t.Run("unchanged_completes_reauthorization", func(t *testing.T) {
				_, dataDir, _, opts, _ := setupRevokedWithInterruptedReauth(t)
				if err := RecoverPending(dataDir); err != nil {
					t.Fatalf("RecoverPending unchanged: %v", err)
				}
				sts, err := InspectStatus(opts)
				if err != nil || !sts[0].ProjectAuthorized || !sts[0].ConfigWritten || len(sts[0].Conflicts) != 0 {
					t.Fatalf("expected authorized & clean after unchanged reauth recovery, got %+v err=%v", sts, err)
				}
			})

			t.Run("edited_blocks_reauthorization_and_preserves_file", func(t *testing.T) {
				_, dataDir, cfgPath, opts, orig := setupRevokedWithInterruptedReauth(t)
				edited := bytes.Replace(orig, []byte(`"timeout": 5`), []byte(`"timeout": 10`), 1)
				if bytes.Equal(edited, orig) {
					t.Fatal("failed to mutate config")
				}
				if err := os.WriteFile(cfgPath, edited, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := RecoverPending(dataDir); !errors.Is(err, ErrManagedHookModified) {
					t.Fatalf("expected ErrManagedHookModified on edited auth-only reauth, got %v", err)
				}
				if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, edited) {
					t.Fatal("user edit was overwritten")
				}
				sts, err := InspectStatus(opts)
				if err != nil || sts[0].ProjectAuthorized || len(sts[0].Conflicts) == 0 {
					t.Fatalf("expected unauthorized + conflict after edited reauth, got %+v err=%v", sts, err)
				}
				if sc, err := local.LoadScope(dataDir); err != nil || len(sc.Projects) != 0 {
					t.Fatalf("expected empty scope after edited reauth, got %+v err=%v", sc, err)
				}
			})

			t.Run("deleted_blocks_reauthorization_and_does_not_recreate_file", func(t *testing.T) {
				_, dataDir, cfgPath, opts, _ := setupRevokedWithInterruptedReauth(t)
				if err := os.Remove(cfgPath); err != nil {
					t.Fatal(err)
				}
				if err := RecoverPending(dataDir); !errors.Is(err, ErrManagedHookModified) {
					t.Fatalf("expected ErrManagedHookModified on deleted auth-only reauth, got %v", err)
				}
				if _, err := os.Lstat(cfgPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("deleted config file was recreated: err=%v", err)
				}
				sts, err := InspectStatus(opts)
				if err != nil || sts[0].ProjectAuthorized || sts[0].ConfigWritten {
					t.Fatalf("expected unauthorized & unwritten after deleted reauth, got %+v err=%v", sts, err)
				}
				if sc, err := local.LoadScope(dataDir); err != nil || len(sc.Projects) != 0 {
					t.Fatalf("expected empty scope after deleted reauth, got %+v err=%v", sc, err)
				}
				// Explicit re-confirming install on the missing file MUST succeed afterward.
				if _, err := ExecuteChange("install", opts, ""); err != nil {
					t.Fatalf("explicit reinstall after deleted conflict failed: %v", err)
				}
				if countPostHooksInFile(cfgPath) != 1 {
					t.Fatalf("expected 1 PostToolUse after explicit reinstall, got %d", countPostHooksInFile(cfgPath))
				}
			})
		})
	}
}

// Round 8 P1-2: When an older hook-tx.wal (either FileWillChange=true scope
// update OR FileWillChange=false auth-only) coexists with a newer non-hook
// revocation commit.wal (created when RemoveProject itself exited at
// before_state_rename), RecoverPending MUST re-check ProjectRevokeVersion and
// AuthVersion AFTER OpenForHookRecovery replays commit.wal so the older
// install NEVER re-activates the revoked project.
func TestRound8InterruptedRevokeWALSupersedesOlderHookInstall(t *testing.T) {
	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		for _, fileChanged := range []bool{true, false} {
			mode := "file_update"
			if !fileChanged {
				mode = "auth_only"
			}
			t.Run(client+"_"+mode, func(t *testing.T) {
				root := t.TempDir()
				projA := filepath.Join(root, "proj-a")
				projB := filepath.Join(root, "proj-b")
				dataDir := filepath.Join(root, "store")
				bin := filepath.Join(root, "action-firewall")
				if err := os.MkdirAll(projA, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(projB, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
					t.Fatal(err)
				}

				optsATerm := Options{Client: client, ProjectDir: projA, DataDir: dataDir, BinaryPath: bin, Tools: []string{"terminal"}}
				optsB := Options{Client: client, ProjectDir: projB, DataDir: dataDir, BinaryPath: bin, Tools: []string{"file"}}
				pA, err := ExecuteChange("install", optsATerm, "")
				if err != nil {
					t.Fatal(err)
				}
				pB, err := ExecuteChange("install", optsB, "")
				if err != nil {
					t.Fatal(err)
				}
				snapPre, err := local.ReadStateReadOnly(dataDir)
				if err != nil {
					t.Fatal(err)
				}

				// Construct older interrupted install hook-tx.wal (BaseAuthVersion = snapPre.AuthVersion).
				optsAFile := Options{Client: client, ProjectDir: projA, DataDir: dataDir, BinaryPath: bin, Tools: []string{"file"}}
				pNext, err := PlanInstall(optsAFile)
				if err != nil {
					t.Fatal(err)
				}
				tx := hookTxWALRecord{
					TxID:               local.NewTxID("htx"),
					Operation:          "install",
					Client:             client,
					ProjectID:          pA.ProjectID,
					ProjectPath:        pA.resolvedProject,
					ConfigPath:         pA.ConfigPath,
					BindingPath:        pA.bindingPath,
					HasBaseAuthVersion: true,
					BaseAuthVersion:    snapPre.AuthVersion,
					Categories:         pNext.Categories,
					ManagedRecords:     pNext.managedRecords,
					FileWillChange:     fileChanged,
					ExistedBefore:      true,
					BeforeSHA256:       sha256BytesHex(pNext.beforeBytes),
				}
				if fileChanged {
					tx.AfterSHA256 = sha256BytesHex(pNext.afterBytes)
					if err := os.WriteFile(pA.ConfigPath, pNext.afterBytes, 0o600); err != nil {
						t.Fatal(err)
					}
				} else {
					tx.ManagedRecords = pA.managedRecords
				}
				if err := writeHookTxWAL(dataDir, tx); err != nil {
					t.Fatal(err)
				}

				// Plant a newer non-hook revocation commit.wal (as written by RemoveProject
				// right before exiting at before_state_rename: HookTxID == "", projA removed,
				// projB preserved, ProjectRevokeVersion[projA] = snapPre.AuthVersion + 2).
				revokeVer := snapPre.AuthVersion + 2
				var keptProjs []local.Project
				for _, pr := range snapPre.Projects {
					if pr.ID != pA.ProjectID {
						keptProjs = append(keptProjs, pr)
					}
				}
				installedHooks := append([]local.ManagedHookBinding{}, snapPre.InstalledHooks...)
				if fileChanged {
					for i := range installedHooks {
						if installedHooks[i].ProjectID == pA.ProjectID {
							installedHooks[i].Hooks = pNext.managedRecords
						}
					}
				}
				revWAL := map[string]any{
					"tx_id":        local.NewTxID("tx"),
					"write_events": false,
					"write_state":  true,
					"state": map[string]any{
						"settings":               local.DefaultSettings(),
						"auth_version":           revokeVer,
						"last_hook_tx_id":        "",
						"project_revoke_version": map[string]uint64{pA.ProjectID: revokeVer},
						"installed_hooks":        installedHooks,
						"projects":               keptProjs,
						"rules":                  []any{},
						"alerts":                 []any{},
						"ingest_stats":           map[string]any{},
						"committed_events":       map[string]any{},
					},
				}
				payload, _ := json.Marshal(revWAL)
				var compact bytes.Buffer
				_ = json.Compact(&compact, payload)
				env := map[string]any{
					"schema_version": local.SchemaVersion,
					"sha256":         sha256BytesHex(compact.Bytes()),
					"payload":        json.RawMessage(payload),
				}
				raw, _ := json.Marshal(env)
				if err := os.WriteFile(filepath.Join(dataDir, "commit.wal"), append(raw, '\n'), 0o600); err != nil {
					t.Fatal(err)
				}

				// Run RecoverPending twice (simulating 2 consecutive restarts).
				for restart := 1; restart <= 2; restart++ {
					if err := RecoverPending(dataDir); err != nil {
						t.Fatalf("restart %d RecoverPending: %v", restart, err)
					}
					stA, err := InspectStatus(optsAFile)
					if err != nil || stA[0].ProjectAuthorized || !stA[0].ConfigWritten {
						t.Fatalf("restart %d projA MUST stay revoked with cleanup ownership: %+v err=%v", restart, stA, err)
					}
					stB, err := InspectStatus(optsB)
					if err != nil || !stB[0].ProjectAuthorized {
						t.Fatalf("restart %d unrelated projB MUST remain authorized: %+v err=%v", restart, stB, err)
					}
				}
				snapAfter, err := local.ReadStateReadOnly(dataDir)
				if err != nil {
					t.Fatal(err)
				}
				if snapAfter.AuthVersion != revokeVer || snapAfter.ProjectRevokeVersion[pA.ProjectID] != revokeVer {
					t.Fatalf("unexpected AuthVersion=%d revokeVer=%d want=%d", snapAfter.AuthVersion, snapAfter.ProjectRevokeVersion[pA.ProjectID], revokeVer)
				}
				if len(snapAfter.Projects) != 1 || snapAfter.Projects[0].ID != pB.ProjectID {
					t.Fatalf("expected only projB authorized, got %+v", snapAfter.Projects)
				}
				// Verify offline ingest for projA is suppressed while projB still works.
				sc, err := local.LoadScope(dataDir)
				if err != nil {
					t.Fatal(err)
				}
				rawEvA, _ := json.Marshal(map[string]any{
					"session_id": "s", "hook_event_name": "PostToolUse", "cwd": projA,
					"tool_name": "Edit", "tool_use_id": "u1",
					"tool_input":    map[string]any{"file_path": filepath.Join(projA, "a.go")},
					"tool_response": map[string]any{"status": "ok"},
				})
				resA, err := local.SanitizeHookPayload(client, projA, rawEvA, false, sc, time.Now().UTC())
				if err != nil || !resA.Ignored {
					t.Fatalf("expected projA event ignored after interrupted revoke recovery, got %+v err=%v", resA, err)
				}
				// Cleanup of projA's on-disk hook file MUST still succeed!
				if _, err := ExecuteChange("remove", optsAFile, ""); err != nil {
					t.Fatalf("remove projA after interrupted revoke recovery: %v", err)
				}
				if countPostHooksInFile(pA.ConfigPath) != 0 {
					t.Fatalf("expected 0 PostToolUse on projA after remove, got %d", countPostHooksInFile(pA.ConfigPath))
				}
			})
		}
	}
}
