//go:build !js

package localhooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
)

func countPostHooksInFile(cfgPath string) int {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return 0
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return 0
	}
	hm, _ := doc["hooks"].(map[string]any)
	arr, _ := hm["PostToolUse"].([]any)
	return len(arr)
}

// Round 5 P1-1: Post-revoke cleanup commands preserve --data-dir, --config,
// spaces, and Unicode paths, and never target a sibling installation.
func TestRound5CleanupCommandTargetPreservation(t *testing.T) {
	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		t.Run(client, func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			proj := filepath.Join(base, "my project 中文")
			defaultData := filepath.Join(base, "default store")
			customData := filepath.Join(base, "custom store 中文")
			customCfg := filepath.Join(proj, "custom cfg 中文.json")
			bin := filepath.Join(base, "af")
			if err := os.MkdirAll(proj, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			defaultCfg, err := resolveConfigPath(client, proj, "")
			if err != nil {
				t.Fatal(err)
			}

			// Install #1 (default config + defaultData) and Install #2 (custom config + customData).
			optsDefault := Options{Client: client, ProjectDir: proj, DataDir: defaultData, BinaryPath: bin}
			optsCustom := Options{Client: client, ProjectDir: proj, DataDir: customData, ConfigPath: customCfg, BinaryPath: bin}
			for _, o := range []Options{optsDefault, optsCustom} {
				p, err := PlanInstall(o)
				if err != nil {
					t.Fatal(err)
				}
				if err := Apply(p, p.ConfirmDigest); err != nil {
					t.Fatal(err)
				}
			}
			if countPostHooksInFile(defaultCfg) != 1 || countPostHooksInFile(customCfg) != 1 {
				t.Fatalf("expected [1,1] hooks, got [%d,%d]", countPostHooksInFile(defaultCfg), countPostHooksInFile(customCfg))
			}

			// Revoke #2 via store RemoveProject (as console UI does).
			stCustom, err := local.Open(customData)
			if err != nil {
				t.Fatal(err)
			}
			if err := stCustom.RemoveProject(local.ProjectIDForPath(proj), false); err != nil {
				t.Fatal(err)
			}

			// Status with explicit customData + customCfg MUST emit CleanupCommand containing BOTH flags.
			sts, err := InspectStatus(optsCustom)
			if err != nil || len(sts) != 1 {
				t.Fatalf("InspectStatus custom: %+v err=%v", sts, err)
			}
			if sts[0].ProjectAuthorized || !sts[0].ConfigWritten {
				t.Fatalf("expected auth=false written=true, got %+v", sts[0])
			}
			if !strings.Contains(sts[0].CleanupCommand, "--data-dir") || !strings.Contains(sts[0].CleanupCommand, "--config") {
				t.Fatalf("CleanupCommand missing --data-dir or --config: %q", sts[0].CleanupCommand)
			}
			if !strings.Contains(sts[0].ClientReadyNote, sts[0].CleanupCommand) {
				t.Fatalf("ClientReadyNote did not include exact CleanupCommand: %q", sts[0].ClientReadyNote)
			}
			argv, ok := splitShellCommand(sts[0].CleanupCommand)
			if !ok {
				t.Fatalf("CleanupCommand failed shell parsing: %q", sts[0].CleanupCommand)
			}
			// Verify parsed flags preserve exact spaces + Unicode paths!
			foundData, foundCfg, foundProj := false, false, false
			for i := 0; i < len(argv)-1; i++ {
				if argv[i] == "--data-dir" && argv[i+1] == customData {
					foundData = true
				}
				if argv[i] == "--config" && argv[i+1] == customCfg {
					foundCfg = true
				}
				if argv[i] == "--project" && argv[i+1] == proj {
					foundProj = true
				}
			}
			if !foundData || !foundCfg || !foundProj {
				t.Fatalf("CleanupCommand parsed args lost paths: %q", argv)
			}

			// Console UI status (ConfigPath empty, DataDir=customData) MUST ALSO resolve bound customCfg!
			uiSts, err := InspectStatus(Options{Client: client, ProjectDir: proj, DataDir: customData, BinaryPath: bin})
			if err != nil || len(uiSts) != 1 || !uiSts[0].ConfigWritten || !strings.Contains(uiSts[0].CleanupCommand, "--config") {
				t.Fatalf("UI InspectStatus did not surface scoped custom CleanupCommand: %+v err=%v", uiSts, err)
			}

			// Execute remove on custom target -> [default, custom] MUST become [1, 0], default auth stays true!
			remCustom, err := PlanRemove(optsCustom)
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(remCustom, remCustom.ConfirmDigest); err != nil {
				t.Fatal(err)
			}
			if countPostHooksInFile(defaultCfg) != 1 || countPostHooksInFile(customCfg) != 0 {
				t.Fatalf("expected [1,0] hooks after custom cleanup, got [%d,%d]", countPostHooksInFile(defaultCfg), countPostHooksInFile(customCfg))
			}
			defSt, err := InspectStatus(optsDefault)
			if err != nil || len(defSt) != 1 || !defSt[0].ProjectAuthorized || !defSt[0].ConfigWritten {
				t.Fatalf("default installation was affected by custom cleanup: %+v err=%v", defSt, err)
			}
		})
	}
}

// Round 5 P1-2: Default project installs MUST refuse symlinked config files or
// symlinked client settings directories, while continuing to support legitimate
// project root aliases and ordinary explicit custom --config files.
func TestRound5SymlinkBoundaryAndProjectAliasProtection(t *testing.T) {
	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		t.Run(client, func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(base, "af")
			if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			cfgSubdir := ".codex"
			cfgName := "hooks.json"
			if client == ClientClaudeCode {
				cfgSubdir = ".claude"
				cfgName = "settings.local.json"
			}
			sharedContents := []byte(`{"unrelated_setting":"sample"}` + "\n")

			// 1. Symlinked default config file -> refused, shared target untouched.
			t.Run("shared_config_file_refused", func(t *testing.T) {
				proj := filepath.Join(base, "p-file")
				shared := filepath.Join(base, "shared-file")
				data := filepath.Join(base, "d-file")
				_ = os.MkdirAll(filepath.Join(proj, cfgSubdir), 0o755)
				_ = os.MkdirAll(shared, 0o755)
				target := filepath.Join(shared, cfgName)
				_ = os.WriteFile(target, sharedContents, 0o600)
				if err := os.Symlink(target, filepath.Join(proj, cfgSubdir, cfgName)); err != nil {
					t.Fatal(err)
				}
				if _, err := PlanInstall(Options{Client: client, ProjectDir: proj, DataDir: data, BinaryPath: bin}); err == nil {
					t.Fatal("expected PlanInstall to refuse symlinked default config file")
				}
				got, _ := os.ReadFile(target)
				if !bytes.Equal(got, sharedContents) {
					t.Fatal("shared target file was modified")
				}
			})

			// 2. Symlinked client settings directory -> refused, shared target untouched.
			t.Run("shared_settings_dir_refused", func(t *testing.T) {
				proj := filepath.Join(base, "p-dir")
				shared := filepath.Join(base, "shared-dir")
				data := filepath.Join(base, "d-dir")
				_ = os.MkdirAll(proj, 0o755)
				_ = os.MkdirAll(shared, 0o755)
				target := filepath.Join(shared, cfgName)
				_ = os.WriteFile(target, sharedContents, 0o600)
				if err := os.Symlink(shared, filepath.Join(proj, cfgSubdir)); err != nil {
					t.Fatal(err)
				}
				if _, err := PlanInstall(Options{Client: client, ProjectDir: proj, DataDir: data, BinaryPath: bin}); err == nil {
					t.Fatal("expected PlanInstall to refuse symlinked settings dir")
				}
				got, _ := os.ReadFile(target)
				if !bytes.Equal(got, sharedContents) {
					t.Fatal("shared target file was modified through symlinked dir")
				}
			})

			// 3. Legitimate project path alias + normal regular config file -> allowed!
			t.Run("project_alias_and_normal_custom_config_allowed", func(t *testing.T) {
				realProj := filepath.Join(base, "real-proj")
				aliasProj := filepath.Join(base, "alias-proj")
				data := filepath.Join(base, "d-alias")
				_ = os.MkdirAll(realProj, 0o755)
				if err := os.Symlink(realProj, aliasProj); err != nil {
					t.Fatal(err)
				}
				opts := Options{Client: client, ProjectDir: aliasProj, DataDir: data, BinaryPath: bin}
				p, err := PlanInstall(opts)
				if err != nil {
					t.Fatalf("legitimate project alias failed PlanInstall: %v", err)
				}
				if err := Apply(p, p.ConfirmDigest); err != nil {
					t.Fatalf("legitimate project alias failed Apply: %v", err)
				}
				if countPostHooksInFile(filepath.Join(realProj, cfgSubdir, cfgName)) != 1 {
					t.Fatal("hook not written into real project via alias")
				}
				rem, err := PlanRemove(opts)
				if err != nil {
					t.Fatal(err)
				}
				if err := Apply(rem, rem.ConfirmDigest); err != nil {
					t.Fatal(err)
				}
				if countPostHooksInFile(filepath.Join(realProj, cfgSubdir, cfgName)) != 0 {
					t.Fatal("hook not removed via project alias")
				}

				// Explicit normal external custom config file -> allowed!
				extCfg := filepath.Join(base, "explicit-custom", "hooks.json")
				_ = os.MkdirAll(filepath.Dir(extCfg), 0o755)
				extOpts := Options{Client: client, ProjectDir: realProj, ConfigPath: extCfg, DataDir: filepath.Join(base, "d-ext"), BinaryPath: bin}
				pExt, err := PlanInstall(extOpts)
				if err != nil {
					t.Fatalf("normal external custom config failed PlanInstall: %v", err)
				}
				if err := Apply(pExt, pExt.ConfirmDigest); err != nil {
					t.Fatalf("normal external custom config failed Apply: %v", err)
				}
				if countPostHooksInFile(extCfg) != 1 {
					t.Fatal("hook not written to explicit custom config")
				}
			})
		})
	}
}

// Round 5 P1-3 & P2-1: Scope write failure leaves config and state strictly
// aligned; re-authorization after UI revoke reports AuthWillChange=true,
// invalidates stale ConfirmDigest, and converges to 1 hook on fresh confirmation.
func TestRound5ScopeFailureRollbackAndReauthConfirmDigest(t *testing.T) {
	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		t.Run(client, func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			proj := filepath.Join(base, "proj")
			data := filepath.Join(base, "data")
			bin := filepath.Join(base, "af")
			_ = os.MkdirAll(proj, 0o755)
			_ = os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755)
			cfgPath, err := resolveConfigPath(client, proj, "")
			if err != nil {
				t.Fatal(err)
			}
			_ = os.MkdirAll(filepath.Dir(cfgPath), 0o755)
			initCfg := []byte(`{"unrelated_setting":"sample"}` + "\n")
			_ = os.WriteFile(cfgPath, initCfg, 0o600)

			opts := Options{Client: client, ProjectDir: proj, DataDir: data, BinaryPath: bin, Tools: []string{"file"}}

			// 1. Scope write failure during install: config rolled back & state stays unauthorized.
			_ = os.MkdirAll(filepath.Join(data, "scope.json"), 0o700)
			pFail, err := PlanInstall(opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(pFail, pFail.ConfirmDigest); err == nil {
				t.Fatal("expected Apply to fail when scope.json is a directory")
			}
			_ = os.Remove(filepath.Join(data, "scope.json"))
			gotCfg, _ := os.ReadFile(cfgPath)
			if !bytes.Equal(gotCfg, initCfg) {
				t.Fatal("config not restored after scope_install failure")
			}
			stAfterFail, err := InspectStatus(opts)
			if err != nil || stAfterFail[0].ProjectAuthorized || stAfterFail[0].ConfigWritten {
				t.Fatalf("state drifted after scope_install failure: %+v err=%v", stAfterFail, err)
			}

			// Clean install succeeds.
			pOK, err := PlanInstall(opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(pOK, pOK.ConfirmDigest); err != nil {
				t.Fatal(err)
			}
			if countPostHooksInFile(cfgPath) != 1 {
				t.Fatalf("expected 1 hook after retry install, got %d", countPostHooksInFile(cfgPath))
			}

			// 2. Scope write failure during remove: config restored & authorization + fingerprints preserved!
			installedBytes, _ := os.ReadFile(cfgPath)
			scopePath := filepath.Join(data, "scope.json")
			savedScope := filepath.Join(data, "scope.saved")
			_ = os.Rename(scopePath, savedScope)
			_ = os.MkdirAll(scopePath, 0o700)
			pRemFail, err := PlanRemove(opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(pRemFail, pRemFail.ConfirmDigest); err == nil {
				t.Fatal("expected Apply remove to fail when scope.json is a directory")
			}
			_ = os.Remove(scopePath)
			_ = os.Rename(savedScope, scopePath)
			gotAfterRemFail, _ := os.ReadFile(cfgPath)
			if !bytes.Equal(gotAfterRemFail, installedBytes) {
				t.Fatal("config not restored after scope_remove failure")
			}
			stAfterRemFail, err := InspectStatus(opts)
			if err != nil || !stAfterRemFail[0].ProjectAuthorized || !stAfterRemFail[0].ConfigWritten {
				t.Fatalf("registration lost after scope_remove failure: %+v err=%v", stAfterRemFail, err)
			}

			// 3. Active no-change preview digest -> revoke -> digest MUST change & stale digest refused!
			activePlan, err := PlanInstall(opts)
			if err != nil {
				t.Fatal(err)
			}
			if activePlan.WillChange || activePlan.FileWillChange || activePlan.AuthWillChange {
				t.Fatalf("expected active repeat plan to have no changes: %+v", activePlan)
			}

			// Ingesting an unrelated event must NOT invalidate activePlan.ConfirmDigest!
			st, err := local.Open(data)
			if err != nil {
				t.Fatal(err)
			}
			_, err = st.Ingest(local.ActivityEvent{
				ID: "ev1", DedupKey: "dk1", Source: client,
				ProjectID: local.ProjectIDForPath(proj), ProjectName: "proj",
				ToolName: "Edit", ActionType: "file_edit", RelativePath: "a.go",
				Outcome: "reported_ok", Phase: "post", Summary: "Edit a.go",
			})
			if err != nil {
				t.Fatal(err)
			}
			activePlanAfterEvent, err := PlanInstall(opts)
			if err != nil {
				t.Fatal(err)
			}
			if activePlanAfterEvent.ConfirmDigest != activePlan.ConfirmDigest {
				t.Fatalf("unrelated event stats invalidated ConfirmDigest: %s != %s", activePlanAfterEvent.ConfirmDigest, activePlan.ConfirmDigest)
			}

			// UI RemoveProject revokes authorization -> next plan MUST report AuthWillChange=true & new digest!
			if err := st.RemoveProject(local.ProjectIDForPath(proj), false); err != nil {
				t.Fatal(err)
			}
			reauthPlan, err := PlanInstall(opts)
			if err != nil {
				t.Fatal(err)
			}
			if reauthPlan.FileWillChange || !reauthPlan.AuthWillChange || !reauthPlan.WillChange {
				t.Fatalf("expected FileWillChange=false AuthWillChange=true WillChange=true, got %+v", reauthPlan)
			}
			if reauthPlan.ConfirmDigest == activePlan.ConfirmDigest {
				t.Fatal("ConfirmDigest did not change after authorization was revoked")
			}
			// Stale pre-revoke digest MUST fail with ErrConfirmMismatch, leaving project unauthorized!
			if err := Apply(reauthPlan, activePlan.ConfirmDigest); !errors.Is(err, ErrConfirmMismatch) {
				t.Fatalf("expected ErrConfirmMismatch on stale digest, got %v", err)
			}
			// Passing stale activePlan directly to Apply MUST fail with ErrConfigChanged (auth drifted)!
			if err := Apply(activePlan, activePlan.ConfirmDigest); !errors.Is(err, ErrConfigChanged) {
				t.Fatalf("expected ErrConfigChanged when applying stale pre-revoke plan, got %v", err)
			}
			stStillRevoked, _ := InspectStatus(opts)
			if stStillRevoked[0].ProjectAuthorized {
				t.Fatal("stale confirmation re-enabled authorization")
			}
			// Fresh digest succeeds and retains exactly 1 hook!
			if err := Apply(reauthPlan, reauthPlan.ConfirmDigest); err != nil {
				t.Fatalf("fresh reauth confirmation failed: %v", err)
			}
			stReauthed, _ := InspectStatus(opts)
			if !stReauthed[0].ProjectAuthorized || countPostHooksInFile(cfgPath) != 1 {
				t.Fatalf("expected authorized=true & 1 hook after fresh reauth, got %+v hooks=%d", stReauthed, countPostHooksInFile(cfgPath))
			}
		})
	}
}
