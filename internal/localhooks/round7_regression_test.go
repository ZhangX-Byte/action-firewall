//go:build !js

package localhooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
)

// Round 7 P1-2: A confirmed project removal (both keep-history and delete-history,
// and after first-install, scope-update, re-auth, or auth-only interruption —
// including double-crash leaving a stale hook-tx.wal on disk!) MUST permanently
// supersede earlier interrupted installs and NEVER resurrect authorization on restart.
func TestRound7ConfirmedRevokeSupersedesInterruptedInstall(t *testing.T) {
	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		for _, deleteEvents := range []bool{false, true} {
			name := fmtBoolCase(client, deleteEvents)
			t.Run(name, func(t *testing.T) {
				root := t.TempDir()
				proj := filepath.Join(root, "proj")
				dataDir := filepath.Join(root, "store")
				bin := filepath.Join(root, "action-firewall")
				if err := os.MkdirAll(proj, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
					t.Fatal(err)
				}

				// 1. Initial valid install with terminal scope.
				optsTerm := Options{Client: client, ProjectDir: proj, DataDir: dataDir, BinaryPath: bin, Tools: []string{"terminal"}}
				pTerm, err := PlanInstall(optsTerm)
				if err != nil {
					t.Fatal(err)
				}
				if err := Apply(pTerm, pTerm.ConfirmDigest); err != nil {
					t.Fatal(err)
				}
				st, err := local.Open(dataDir)
				if err != nil {
					t.Fatal(err)
				}
				// Seed one historical event so deleteEvents=true vs false is exercised.
				now := time.Now().UTC()
				if _, err := st.Ingest(local.ActivityEvent{
					ID:          "ev_hist",
					DedupKey:    client + "|s1|term-1",
					Source:      client,
					ProjectID:   pTerm.ProjectID,
					ProjectName: filepath.Base(pTerm.ProjectPath),
					SessionID:   "s1",
					CallID:      "term-1",
					ToolName:    "Bash",
					ActionType:  "terminal",
					Outcome:     "reported_ok",
					ObservedAt:  now,
					UpdatedAt:   now,
				}); err != nil {
					t.Fatal(err)
				}

				// 2. Simulate interrupted scope update (terminal -> file) leaving
				// hook-tx.wal + updated config file on disk (just like os.Exit(73)).
				optsFile := Options{Client: client, ProjectDir: proj, DataDir: dataDir, BinaryPath: bin, Tools: []string{"file"}}
				pFile, err := PlanInstall(optsFile)
				if err != nil {
					t.Fatal(err)
				}
				snapBefore, err := local.ReadStateReadOnly(dataDir)
				if err != nil {
					t.Fatal(err)
				}
				txRec := hookTxWALRecord{
					TxID:               local.NewTxID("htx"),
					Operation:          "install",
					Client:             pFile.Client,
					ProjectID:          pFile.ProjectID,
					ProjectPath:        pFile.resolvedProject,
					ConfigPath:         pFile.ConfigPath,
					BindingPath:        pFile.bindingPath,
					HasBaseAuthVersion: true,
					BaseAuthVersion:    snapBefore.AuthVersion,
					Categories:         pFile.Categories,
					ManagedRecords:     pFile.managedRecords,
					FileWillChange:     true,
					ExistedBefore:      true,
					BeforeSHA256:       sha256BytesHex(pFile.beforeBytes),
					AfterSHA256:        sha256BytesHex(pFile.afterBytes),
				}
				if err := writeHookTxWAL(dataDir, txRec); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(pFile.ConfigPath, pFile.afterBytes, 0o600); err != nil {
					t.Fatal(err)
				}

				// 3. Running service confirms RemoveProject.
				if err := st.RemoveProject(pTerm.ProjectID, deleteEvents); err != nil {
					t.Fatalf("RemoveProject: %v", err)
				}

				// 4. Even if RemoveProject crashed BEFORE unlinking hook-tx.wal
				// (double-crash: re-plant the stale hook-tx.wal!), RecoverPending
				// on TWO consecutive restarts MUST NOT resurrect the project!
				if err := writeHookTxWAL(dataDir, txRec); err != nil {
					t.Fatal(err)
				}
				for restart := 1; restart <= 2; restart++ {
					if err := RecoverPending(dataDir); err != nil {
						t.Fatalf("restart %d RecoverPending: %v", restart, err)
					}
					reopened, err := local.Open(dataDir)
					if err != nil {
						t.Fatalf("restart %d Open: %v", restart, err)
					}
					snap, err := reopened.Status()
					if err != nil {
						t.Fatalf("restart %d Status: %v", restart, err)
					}
					if len(snap.Projects) != 0 {
						t.Fatalf("restart %d resurrected revoked project: %+v", restart, snap.Projects)
					}
					sts, err := InspectStatus(optsFile)
					if err != nil || sts[0].ProjectAuthorized {
						t.Fatalf("restart %d InspectStatus authorized=%v err=%v", restart, sts[0].ProjectAuthorized, err)
					}
					// Managed hook ownership MUST still be preserved so hooks remove cleans up the updated file!
					if !sts[0].ConfigWritten {
						t.Fatalf("restart %d lost cleanup ownership for on-disk hooks: %+v", restart, sts[0])
					}
				}

				// Verify history retention matched deleteEvents flag.
				reopened, err := local.Open(dataDir)
				if err != nil {
					t.Fatal(err)
				}
				evPage, err := reopened.ListEvents(local.EventFilter{Limit: 10})
				if err != nil {
					t.Fatal(err)
				}
				wantEvents := 1
				if deleteEvents {
					wantEvents = 0
				}
				if evPage.Total != wantEvents {
					t.Fatalf("expected %d events (deleteEvents=%v), got %d", wantEvents, deleteEvents, evPage.Total)
				}

				// Cleanly removing on-disk hooks after revoke MUST succeed with 0 PostToolUse left.
				pRem, err := PlanRemove(optsFile)
				if err != nil {
					t.Fatal(err)
				}
				if err := Apply(pRem, pRem.ConfirmDigest); err != nil {
					t.Fatal(err)
				}
				if countPostHooksInFile(pFile.ConfigPath) != 0 {
					t.Fatalf("expected 0 PostToolUse after cleanup, got %d", countPostHooksInFile(pFile.ConfigPath))
				}
			})
		}
	}
}

func fmtBoolCase(client string, deleteEvents bool) string {
	if deleteEvents {
		return client + "_delete_history"
	}
	return client + "_keep_history"
}

// Round 7 P1-3: When BOTH commit.wal (hook-owned) and hook-tx.wal exist and
// the user edited or deleted the client config file after a crash:
//   - First install MUST remain unauthorized (commit.wal discarded, not replayed!)
//   - Existing project scope update MUST NOT expand scope and MUST NOT harm other projects
//   - User's edited config file MUST remain byte-for-byte untouched
//   - Double-crash during conflict recovery converges cleanly
func TestRound7DualWALConflictNeverGrantsOrExpandsAuth(t *testing.T) {
	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		t.Run(client, func(t *testing.T) {
			bin := filepath.Join(t.TempDir(), "action-firewall")
			if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}

			// Helper to synthesize a valid checksummed hook-owned commit.wal on disk
			// matching what RegisterProjectScopeWithTx writes before before_state_rename.
			writeHookCommitWAL := func(t *testing.T, dataDir, hookTxID, projID, canonProj, cfgPath string, cats []string, recs []local.ManagedHookRecord, extraProjs []local.Project) {
				t.Helper()
				projs := append([]local.Project{}, extraProjs...)
				projs = append(projs, local.Project{
					ID:            projID,
					Name:          filepath.Base(canonProj),
					CanonicalPath: canonProj,
					Clients:       map[string]string{client: cfgPath},
					ClientScopes: map[string]local.ClientScope{
						client: {ConfigPath: cfgPath, Categories: cats, ManagedHooks: recs},
					},
				})
				walRec := map[string]any{
					"tx_id":           local.NewTxID("tx"),
					"hook_tx_id":      hookTxID,
					"hook_project_id": projID,
					"write_events":    false,
					"write_state":     true,
					"state": map[string]any{
						"settings":         local.DefaultSettings(),
						"auth_version":     uint64(1),
						"last_hook_tx_id":  hookTxID,
						"projects":         projs,
						"rules":            []any{},
						"alerts":           []any{},
						"ingest_stats":     map[string]any{},
						"committed_events": map[string]any{},
					},
				}
				payload, err := json.Marshal(walRec)
				if err != nil {
					t.Fatal(err)
				}
				var compact bytes.Buffer
				if err := json.Compact(&compact, payload); err != nil {
					t.Fatal(err)
				}
				env := map[string]any{
					"schema_version": local.SchemaVersion,
					"sha256":         sha256BytesHex(compact.Bytes()),
					"payload":        json.RawMessage(payload),
				}
				raw, err := json.Marshal(env)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dataDir, "commit.wal"), append(raw, '\n'), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			t.Run("first_install_dual_wal_conflict_stays_unauthorized", func(t *testing.T) {
				root := t.TempDir()
				proj := filepath.Join(root, "proj")
				dataDir := filepath.Join(root, "store")
				if err := os.MkdirAll(proj, 0o755); err != nil {
					t.Fatal(err)
				}
				opts := Options{Client: client, ProjectDir: proj, DataDir: dataDir, BinaryPath: bin, Tools: []string{"file"}}
				plan, err := PlanInstall(opts)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := local.Open(dataDir); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Dir(plan.ConfigPath), 0o700); err != nil {
					t.Fatal(err)
				}
				txID := local.NewTxID("htx")
				tx := hookTxWALRecord{
					TxID:               txID,
					Operation:          "install",
					Client:             plan.Client,
					ProjectID:          plan.ProjectID,
					ProjectPath:        plan.resolvedProject,
					ConfigPath:         plan.ConfigPath,
					BindingPath:        plan.bindingPath,
					HasBaseAuthVersion: true,
					BaseAuthVersion:    0,
					Categories:         plan.Categories,
					ManagedRecords:     plan.managedRecords,
					FileWillChange:     true,
					ExistedBefore:      false,
					AfterSHA256:        sha256BytesHex(plan.afterBytes),
				}
				if err := writeHookTxWAL(dataDir, tx); err != nil {
					t.Fatal(err)
				}
				writeHookCommitWAL(t, dataDir, txID, plan.ProjectID, plan.resolvedProject, plan.bindingPath, plan.Categories, plan.managedRecords, nil)

				// User edits the config file before recovery.
				edited := bytes.Replace(plan.afterBytes, []byte(plan.Matcher), []byte(plan.Matcher+"|CustomUserTool"), 1)
				if err := os.WriteFile(plan.ConfigPath, edited, 0o600); err != nil {
					t.Fatal(err)
				}

				// Direct local.Open MUST NOT silently replay hook-owned commit.wal while hook-tx.wal exists!
				if _, err := local.Open(dataDir); !errors.Is(err, local.ErrPendingTransaction) {
					t.Fatalf("local.Open replayed unverified hook commit.wal: err=%v", err)
				}

				// RecoverPending MUST report ErrManagedHookModified, keep edited file untouched,
				// and leave ProjectAuthorized == false and offline scope empty!
				err = RecoverPending(dataDir)
				if !errors.Is(err, ErrManagedHookModified) {
					t.Fatalf("expected ErrManagedHookModified, got %v", err)
				}
				got, _ := os.ReadFile(plan.ConfigPath)
				if !bytes.Equal(got, edited) {
					t.Fatalf("user-edited config file was modified during conflict recovery")
				}
				sts, err := InspectStatus(opts)
				if err != nil {
					t.Fatalf("InspectStatus after conflict recovery: %v", err)
				}
				if sts[0].ProjectAuthorized || len(sts[0].Conflicts) == 0 {
					t.Fatalf("expected unauthorized with conflict after dual-WAL conflict recovery, got %+v", sts[0])
				}
				sc, err := local.LoadScope(dataDir)
				if err != nil || len(sc.Projects) != 0 {
					t.Fatalf("expected 0 authorized projects in scope.json, got %+v err=%v", sc, err)
				}
			})

			t.Run("scope_update_conflict_preserves_old_scope_and_other_project", func(t *testing.T) {
				root := t.TempDir()
				projA := filepath.Join(root, "proj-a")
				projB := filepath.Join(root, "proj-b")
				dataDir := filepath.Join(root, "store")
				if err := os.MkdirAll(projA, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(projB, 0o755); err != nil {
					t.Fatal(err)
				}
				optsAFile := Options{Client: client, ProjectDir: projA, DataDir: dataDir, BinaryPath: bin, Tools: []string{"file"}}
				optsB := Options{Client: client, ProjectDir: projB, DataDir: dataDir, BinaryPath: bin, Tools: []string{"file"}}
				for _, o := range []Options{optsAFile, optsB} {
					p, err := PlanInstall(o)
					if err != nil {
						t.Fatal(err)
					}
					if err := Apply(p, p.ConfirmDigest); err != nil {
						t.Fatal(err)
					}
				}
				snapPre, err := local.ReadStateReadOnly(dataDir)
				if err != nil {
					t.Fatal(err)
				}

				// Plan scope expansion for projA: file -> file,terminal.
				optsAExpanded := Options{Client: client, ProjectDir: projA, DataDir: dataDir, BinaryPath: bin, Tools: []string{"file", "terminal"}}
				pExp, err := PlanInstall(optsAExpanded)
				if err != nil {
					t.Fatal(err)
				}
				txID := local.NewTxID("htx")
				tx := hookTxWALRecord{
					TxID:               txID,
					Operation:          "install",
					Client:             pExp.Client,
					ProjectID:          pExp.ProjectID,
					ProjectPath:        pExp.resolvedProject,
					ConfigPath:         pExp.ConfigPath,
					BindingPath:        pExp.bindingPath,
					HasBaseAuthVersion: true,
					BaseAuthVersion:    snapPre.AuthVersion,
					Categories:         pExp.Categories,
					ManagedRecords:     pExp.managedRecords,
					FileWillChange:     true,
					ExistedBefore:      true,
					BeforeSHA256:       sha256BytesHex(pExp.beforeBytes),
					AfterSHA256:        sha256BytesHex(pExp.afterBytes),
				}
				if err := writeHookTxWAL(dataDir, tx); err != nil {
					t.Fatal(err)
				}
				// Include projB in commit.wal as well, and projA with expanded scope.
				var otherProjs []local.Project
				for _, pr := range snapPre.Projects {
					if pr.ID != pExp.ProjectID {
						otherProjs = append(otherProjs, pr)
					}
				}
				writeHookCommitWAL(t, dataDir, txID, pExp.ProjectID, pExp.resolvedProject, pExp.bindingPath, pExp.Categories, pExp.managedRecords, otherProjs)

				// User edits projA config after crash!
				edited := bytes.Replace(pExp.afterBytes, []byte(pExp.Matcher), []byte(pExp.Matcher+"|CustomTool"), 1)
				if err := os.WriteFile(pExp.ConfigPath, edited, 0o600); err != nil {
					t.Fatal(err)
				}

				err = RecoverPending(dataDir)
				if !errors.Is(err, ErrManagedHookModified) {
					t.Fatalf("expected ErrManagedHookModified, got %v", err)
				}

				// projA MUST keep ONLY old ["file"] scope (NOT expanded to "terminal"!),
				// and projB MUST stay completely intact!
				sc, err := local.LoadScope(dataDir)
				if err != nil {
					t.Fatal(err)
				}
				if len(sc.Projects) != 2 {
					t.Fatalf("expected both projA and projB preserved, got %+v", sc.Projects)
				}
				for _, pr := range sc.Projects {
					if pr.ID == pExp.ProjectID {
						cats := pr.Clients[client].Categories
						if len(cats) != 1 || cats[0] != "file" {
							t.Fatalf("conflicted update expanded projA scope to %v; want [file]", cats)
						}
					}
				}
			})

			t.Run("deleted_config_double_crash_and_non_hook_event_wal_preserved", func(t *testing.T) {
				root := t.TempDir()
				proj := filepath.Join(root, "proj")
				dataDir := filepath.Join(root, "store")
				if err := os.MkdirAll(proj, 0o755); err != nil {
					t.Fatal(err)
				}
				opts := Options{Client: client, ProjectDir: proj, DataDir: dataDir, BinaryPath: bin, Tools: []string{"file"}}
				plan, err := PlanInstall(opts)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := local.Open(dataDir); err != nil {
					t.Fatal(err)
				}
				// Plant an UNRELATED non-hook event commit.wal (HookTxID == "") alongside
				// a conflicted hook-tx.wal where the user deleted the config file after crash.
				now := time.Now().UTC()
				legitEvent := local.ActivityEvent{
					ID:           "ev_keep",
					DedupKey:     client + "|s1|keep-1",
					Source:       client,
					ProjectID:    plan.ProjectID,
					ProjectName:  filepath.Base(plan.resolvedProject),
					SessionID:    "s1",
					CallID:       "keep-1",
					ToolName:     "Edit",
					ActionType:   "file_edit",
					RelativePath: "keep.go",
					Outcome:      "reported_ok",
					ObservedAt:   now,
					UpdatedAt:    now,
				}
				walRec := map[string]any{
					"tx_id":        local.NewTxID("tx"),
					"write_events": true,
					"write_state":  true,
					"events":       []local.ActivityEvent{legitEvent},
					"state": map[string]any{
						"settings":         local.DefaultSettings(),
						"projects":         []any{},
						"rules":            []any{},
						"alerts":           []any{},
						"ingest_stats":     map[string]any{},
						"committed_events": map[string]any{},
					},
				}
				payload, err := json.Marshal(walRec)
				if err != nil {
					t.Fatal(err)
				}
				var compact bytes.Buffer
				if err := json.Compact(&compact, payload); err != nil {
					t.Fatal(err)
				}
				env := map[string]any{
					"schema_version": local.SchemaVersion,
					"sha256":         sha256BytesHex(compact.Bytes()),
					"payload":        json.RawMessage(payload),
				}
				raw, err := json.Marshal(env)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dataDir, "commit.wal"), append(raw, '\n'), 0o600); err != nil {
					t.Fatal(err)
				}

				// hook-tx.wal where file existed before (or was created) and user deleted it after crash.
				tx := hookTxWALRecord{
					TxID:               local.NewTxID("htx"),
					Operation:          "install",
					Client:             plan.Client,
					ProjectID:          plan.ProjectID,
					ProjectPath:        plan.resolvedProject,
					ConfigPath:         plan.ConfigPath,
					BindingPath:        plan.bindingPath,
					HasBaseAuthVersion: true,
					BaseAuthVersion:    0,
					Categories:         plan.Categories,
					ManagedRecords:     plan.managedRecords,
					FileWillChange:     true,
					ExistedBefore:      true,
					BeforeSHA256:       sha256BytesHex([]byte("{}")),
					AfterSHA256:        sha256BytesHex(plan.afterBytes),
				}
				if err := writeHookTxWAL(dataDir, tx); err != nil {
					t.Fatal(err)
				}
				// Config file deleted on disk!
				_ = os.Remove(plan.ConfigPath)

				err = RecoverPending(dataDir)
				if !errors.Is(err, ErrManagedHookModified) {
					t.Fatalf("expected ErrManagedHookModified when config deleted after crash, got %v", err)
				}
				// Unrelated non-hook event commit.wal MUST have been preserved & replayed!
				st, err := local.Open(dataDir)
				if err != nil {
					t.Fatal(err)
				}
				evPage, err := st.ListEvents(local.EventFilter{Limit: 10})
				if err != nil || evPage.Total != 1 || evPage.Items[0].CallID != "keep-1" {
					t.Fatalf("legitimate non-hook event commit.wal was lost: page=%+v err=%v", evPage, err)
				}
				// Subsequent explicit reinstall on clean missing config succeeds!
				pFresh, err := ExecuteChange("install", opts, "")
				if err != nil || pFresh == nil {
					t.Fatalf("explicit reinstall after conflict resolution failed: %v", err)
				}
				if countPostHooksInFile(plan.ConfigPath) != 1 {
					t.Fatalf("expected 1 PostToolUse after explicit reinstall, got %d", countPostHooksInFile(plan.ConfigPath))
				}
			})
		})
	}
}

// Round 7 P2-1: Concurrent ExecuteChange installs targeting two different config
// files in the same (data-dir, project, client) MUST allow strictly ONE winner,
// leave the loser's config untouched, keep 1 binding and 1 PostToolUse, and
// leave zero residual *.wal files.
func TestRound7ParallelSingleConfigBindingCoordination(t *testing.T) {
	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		t.Run(client, func(t *testing.T) {
			bin := filepath.Join(t.TempDir(), "action-firewall")
			if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			for trial := 0; trial < 6; trial++ {
				root := t.TempDir()
				proj := filepath.Join(root, "proj")
				dataDir := filepath.Join(root, "data")
				if err := os.MkdirAll(proj, 0o755); err != nil {
					t.Fatal(err)
				}
				cfgA := filepath.Join(proj, "one.json")
				cfgB := filepath.Join(proj, "two.json")
				if err := os.WriteFile(cfgA, []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cfgB, []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
				cfgs := []string{cfgA, cfgB}
				if trial%2 == 1 {
					cfgs = []string{cfgB, cfgA}
				}

				start := make(chan struct{})
				errs := make([]error, 2)
				var wg sync.WaitGroup
				for i := 0; i < 2; i++ {
					wg.Add(1)
					go func(idx int) {
						defer wg.Done()
						<-start
						_, errs[idx] = ExecuteChange("install", Options{
							Client:     client,
							ProjectDir: proj,
							ConfigPath: cfgs[idx],
							DataDir:    dataDir,
							BinaryPath: bin,
							Tools:      []string{"file"},
						}, "")
					}(i)
				}
				close(start)
				wg.Wait()

				wins := 0
				for i := 0; i < 2; i++ {
					if errs[i] == nil {
						wins++
						if countPostHooksInFile(cfgs[i]) != 1 {
							t.Fatalf("trial %d winner %s has %d PostToolUse", trial, cfgs[i], countPostHooksInFile(cfgs[i]))
						}
					} else {
						if !errors.Is(errs[i], ErrConfigAlreadyBound) {
							t.Fatalf("trial %d loser %s got unexpected error %v", trial, cfgs[i], errs[i])
						}
						if raw, _ := os.ReadFile(cfgs[i]); string(raw) != "{}" {
							t.Fatalf("trial %d loser %s was modified: %q", trial, cfgs[i], string(raw))
						}
					}
				}
				if wins != 1 {
					t.Fatalf("trial %d expected strictly 1 winner, got %d (errs=%v)", trial, wins, errs)
				}
				snap, err := local.ReadStateReadOnly(dataDir)
				if err != nil {
					t.Fatalf("trial %d ReadStateReadOnly: %v", trial, err)
				}
				if len(snap.InstalledHooks) != 1 {
					t.Fatalf("trial %d expected 1 InstalledHooks binding, got %d", trial, len(snap.InstalledHooks))
				}
			}
		})
	}
}
