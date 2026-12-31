//go:build !js

package localhooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
)

func TestWindowsHookArgumentsAreLiteral(t *testing.T) {
	if !safeWindowsHookArgs(`C:\Program Files\Action Firewall\action-firewall.exe`, `D:\项目\Alice's repo (2)`) {
		t.Fatal("ordinary Windows paths must be supported")
	}
	for _, s := range []string{`C:\repo\`, `"`, `%TEMP%`, `!VAR!`, "&", "|", "<", ">", "^", "$", "`", "\t", "\n", "\r", "\x00", "\x7f"} {
		if safeWindowsHookArgs(`C:\safe`, s) {
			t.Errorf("accepted unsafe argument %q", s)
		}
		if runtime.GOOS == "windows" && buildCommand(`C:\safe\af.exe`, ClientCodex, s, `C:\data`) != "" {
			t.Errorf("generated a Windows command with %q", s)
		}
	}
}

func TestOnlyInstalledIngestCommandIsIgnored(t *testing.T) {
	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		t.Run(client, func(t *testing.T) {
			project, data := t.TempDir(), t.TempDir()
			binary := filepath.Join(t.TempDir(), "action-firewall")
			if err := os.WriteFile(binary, []byte("test"), 0o755); err != nil {
				t.Fatal(err)
			}
			plan, err := PlanInstall(Options{Client: client, ProjectDir: project, DataDir: data, BinaryPath: binary, Tools: []string{"terminal", "mcp"}})
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(plan, plan.ConfirmDigest); err != nil {
				t.Fatal(err)
			}
			scope, err := local.LoadScope(data)
			if err != nil {
				t.Fatal(err)
			}
			cmd := plan.managedRecords[0].Command
			tool, key := "exec_command", "cmd"
			if client == ClientClaudeCode {
				tool, key = "Bash", "command"
			}
			for _, tc := range []struct {
				tool   string
				input  map[string]string
				ignore bool
			}{
				{tool, map[string]string{key: cmd}, true},
				{tool, map[string]string{key: `rg -F "action-firewall hooks ingest" docs/local-hooks.md`}, false},
				{tool, map[string]string{key: "echo test # action-firewall hooks ingest"}, false},
				{tool, map[string]string{key: cmd + " && echo test"}, false},
				{tool, map[string]string{key: cmd + "\necho test"}, false},
				{tool, map[string]string{"cmd": cmd, "command": cmd}, false},
				{"mcp__ledger__write", map[string]string{key: cmd}, false},
			} {
				raw, err := json.Marshal(map[string]any{"cwd": project, "hook_event_name": "PostToolUse", "tool_name": tc.tool, "tool_input": tc.input, "call_id": "test-1", "correlation_id": "client-value"})
				if err != nil {
					t.Fatal(err)
				}
				got, err := local.SanitizeHookPayload(client, project, raw, false, scope, time.Now())
				if err != nil || got.Ignored != tc.ignore || tc.ignore && got.IgnoreCause != "self_recursion" {
					t.Fatalf("input %v: %+v, %v", tc.input, got, err)
				}
				b, _ := json.Marshal(got.Event)
				if bytes.Contains(b, []byte("hooks ingest")) || got.Event.CorrelationID != "" {
					t.Fatalf("untrusted input escaped sanitization: %s", b)
				}
			}
		})
	}
}

func TestPlanInstallIdempotentRemoveAndConcurrentEditProtection(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "demo project 中文")
	dataDir := filepath.Join(base, "local-data")
	fakeBin := filepath.Join(base, "action-firewall")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		t.Run(client, func(t *testing.T) {
			cfgPath, err := resolveConfigPath(client, projDir, "")
			if err != nil {
				t.Fatal(err)
			}
			// Pre-populate an existing user hook & custom setting to verify preservation.
			if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
				t.Fatal(err)
			}
			existing := `{"customKey":true,"hooks":{"PostToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"echo user-hook"}]}]}}` + "\n"
			if err := os.WriteFile(cfgPath, []byte(existing), 0o600); err != nil {
				t.Fatal(err)
			}

			opts := Options{
				Client:     client,
				ProjectDir: projDir,
				DataDir:    dataDir,
				BinaryPath: fakeBin,
				Tools:      []string{"file", "terminal", "mcp"},
				MCPTools:   []string{"github"},
			}

			// 1. Plan must NOT modify disk.
			plan, err := PlanInstall(opts)
			if err != nil {
				t.Fatalf("PlanInstall: %v", err)
			}
			if !plan.WillChange || plan.ConfirmDigest == "" {
				t.Fatalf("expected WillChange & digest: %+v", plan)
			}
			afterPlan, _ := os.ReadFile(cfgPath)
			if string(afterPlan) != existing {
				t.Fatal("PlanInstall modified config file on disk!")
			}

			// Wrong confirm digest must be refused.
			if err := Apply(plan, "wrongdigest"); !errors.Is(err, ErrConfirmMismatch) {
				t.Fatalf("expected ErrConfirmMismatch, got %v", err)
			}

			// 2. Apply installs cleanly and preserves existing user hook & customKey.
			if err := Apply(plan, plan.ConfirmDigest); err != nil {
				t.Fatalf("Apply install: %v", err)
			}
			installedBytes, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(installedBytes), "echo user-hook") || !strings.Contains(string(installedBytes), `"customKey": true`) {
				t.Fatalf("lost existing user config: %s", string(installedBytes))
			}
			if strings.Contains(string(installedBytes), "UserPromptSubmit") || strings.Contains(string(installedBytes), "SessionStart") {
				t.Fatalf("must not register conversation/session events: %s", string(installedBytes))
			}

			// 3. Repeat install is idempotent (no duplicate entries!).
			plan2, err := PlanInstall(opts)
			if err != nil {
				t.Fatal(err)
			}
			if plan2.WillChange {
				t.Fatalf("expected second install to be idempotent, diff:\n%s", plan2.DiffPreview)
			}

			// 4. InspectStatus reports config_written & binary_status=current.
			statuses, err := InspectStatus(opts)
			if err != nil || len(statuses) != 1 || !statuses[0].ConfigWritten || statuses[0].BinaryStatus != "current" {
				t.Fatalf("unexpected status: %+v err=%v", statuses, err)
			}

			// 5. Concurrent user edit between plan and apply MUST fail with ErrConfigChanged!
			remPlan, err := PlanRemove(opts)
			if err != nil || !remPlan.WillChange {
				t.Fatalf("PlanRemove: %+v err=%v", remPlan, err)
			}
			if err := os.WriteFile(cfgPath, append(installedBytes, ' '), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := Apply(remPlan, remPlan.ConfirmDigest); !errors.Is(err, ErrConfigChanged) {
				t.Fatalf("expected ErrConfigChanged on concurrent edit, got %v", err)
			}

			// 6. Fresh remove plan succeeds and restores original user hook cleanly.
			remPlan2, err := PlanRemove(opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(remPlan2, remPlan2.ConfirmDigest); err != nil {
				t.Fatalf("Apply remove: %v", err)
			}
			afterRemove, _ := os.ReadFile(cfgPath)
			if strings.Contains(string(afterRemove), "hooks ingest") {
				t.Fatalf("managed hook still present after remove: %s", string(afterRemove))
			}
			var parsed map[string]any
			if err := json.Unmarshal(afterRemove, &parsed); err != nil || parsed["customKey"] != true {
				t.Fatalf("user config damaged after remove: %s", string(afterRemove))
			}
			if !strings.Contains(string(afterRemove), "echo user-hook") {
				t.Fatalf("user hook lost after remove: %s", string(afterRemove))
			}
		})
	}
}

func TestBinaryDriftDetection(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "app")
	dataDir := filepath.Join(base, "data")
	oldBin := filepath.Join(base, "old-bin", "action-firewall")
	newBin := filepath.Join(base, "new-bin", "action-firewall")
	for _, d := range []string{projDir, filepath.Dir(oldBin), filepath.Dir(newBin)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(oldBin, []byte("old"), 0o755)
	_ = os.WriteFile(newBin, []byte("new"), 0o755)

	p, err := PlanInstall(Options{Client: ClientClaudeCode, ProjectDir: projDir, DataDir: dataDir, BinaryPath: oldBin})
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(p, p.ConfirmDigest); err != nil {
		t.Fatal(err)
	}

	// Moved/upgraded binary -> outdated.
	stOutdated, err := InspectStatus(Options{Client: ClientClaudeCode, ProjectDir: projDir, DataDir: dataDir, BinaryPath: newBin})
	if err != nil || len(stOutdated) != 1 || stOutdated[0].BinaryStatus != "outdated" || stOutdated[0].RepairCommand == "" {
		t.Fatalf("expected outdated binary status, got %+v err=%v", stOutdated, err)
	}

	// Uninstalled old binary -> missing.
	_ = os.Remove(oldBin)
	stMissing, err := InspectStatus(Options{Client: ClientClaudeCode, ProjectDir: projDir, DataDir: dataDir, BinaryPath: newBin})
	if err != nil || len(stMissing) != 1 || stMissing[0].BinaryStatus != "missing" {
		t.Fatalf("expected missing binary status, got %+v err=%v", stMissing, err)
	}
}

// P1-1: Preview, install, remove, and JSON outputs must NEVER echo unrelated user
// settings (such as env.EXAMPLE_API_TOKEN) or existing user hook commands.
func TestPreviewNeverLeaksUnrelatedConfigValues(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	dataDir := filepath.Join(base, "data")
	fakeBin := filepath.Join(base, "action-firewall")
	_ = os.MkdirAll(projDir, 0o755)
	_ = os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o755)

	secretEnv := "SYNTH_EXAMPLE_API_TOKEN_DO_NOT_ECHO_777"
	userHookCmd := "echo USER_PRIVATE_HOOK_COMMAND_888"

	for _, client := range []string{ClientClaudeCode, ClientCodex} {
		t.Run(client, func(t *testing.T) {
			cfgPath, err := resolveConfigPath(client, projDir, "")
			if err != nil {
				t.Fatal(err)
			}
			_ = os.MkdirAll(filepath.Dir(cfgPath), 0o700)
			existing := `{"env":{"EXAMPLE_API_TOKEN":"` + secretEnv + `"},"hooks":{"PostToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"` + userHookCmd + `"}]}]}}` + "\n"
			if err := os.WriteFile(cfgPath, []byte(existing), 0o600); err != nil {
				t.Fatal(err)
			}

			opts := Options{
				Client:     client,
				ProjectDir: projDir,
				DataDir:    dataDir,
				BinaryPath: fakeBin,
				Tools:      []string{"file"},
			}
			plan, err := PlanInstall(opts)
			if err != nil {
				t.Fatal(err)
			}
			planJSON, _ := json.Marshal(plan)
			for _, forbidden := range []string{secretEnv, "EXAMPLE_API_TOKEN", userHookCmd} {
				if strings.Contains(plan.DiffPreview, forbidden) || strings.Contains(string(planJSON), forbidden) {
					t.Fatalf("install plan leaked %q:\ndiff=%s\njson=%s", forbidden, plan.DiffPreview, string(planJSON))
				}
			}

			// Verify ApplyCommand preserves custom data-dir and --tools file.
			if !strings.Contains(plan.ApplyCommand, "--data-dir") || !strings.Contains(plan.ApplyCommand, "--tools file") || !strings.Contains(plan.ApplyCommand, plan.ConfirmDigest) {
				t.Fatalf("ApplyCommand missing scope/data-dir/confirm: %s", plan.ApplyCommand)
			}
			if !strings.Contains(plan.UndoCommand, "--data-dir") {
				t.Fatalf("UndoCommand missing --data-dir: %s", plan.UndoCommand)
			}

			if err := Apply(plan, plan.ConfirmDigest); err != nil {
				t.Fatal(err)
			}
			// Original user settings & hooks MUST still be preserved on disk.
			onDisk, _ := os.ReadFile(cfgPath)
			if !strings.Contains(string(onDisk), secretEnv) || !strings.Contains(string(onDisk), userHookCmd) {
				t.Fatalf("existing user config lost on disk: %s", string(onDisk))
			}

			remPlan, err := PlanRemove(opts)
			if err != nil {
				t.Fatal(err)
			}
			remJSON, _ := json.Marshal(remPlan)
			for _, forbidden := range []string{secretEnv, "EXAMPLE_API_TOKEN", userHookCmd} {
				if strings.Contains(remPlan.DiffPreview, forbidden) || strings.Contains(string(remJSON), forbidden) {
					t.Fatalf("remove plan leaked %q:\ndiff=%s\njson=%s", forbidden, remPlan.DiffPreview, string(remJSON))
				}
			}
		})
	}
}

// P1-2: --mcp-tools alone must NOT silently expand scope to file/terminal,
// and removing one client immediately revokes only that client's authorization.
func TestMCPToolsScopeAndClientRevocation(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	dataDir := filepath.Join(base, "data")
	fakeBin := filepath.Join(base, "action-firewall")
	_ = os.MkdirAll(projDir, 0o755)
	_ = os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o755)

	pMCP, err := PlanInstall(Options{
		Client:     ClientClaudeCode,
		ProjectDir: projDir,
		DataDir:    dataDir,
		BinaryPath: fakeBin,
		MCPTools:   []string{"alpha"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pMCP.Categories) != 1 || pMCP.Categories[0] != "mcp" {
		t.Fatalf("expected --mcp-tools alpha to restrict categories to [mcp] only, got %v", pMCP.Categories)
	}
	if strings.Contains(pMCP.Matcher, "Edit") || strings.Contains(pMCP.Matcher, "Bash") {
		t.Fatalf("matcher silently expanded to file/terminal: %s", pMCP.Matcher)
	}
	if err := Apply(pMCP, pMCP.ConfirmDigest); err != nil {
		t.Fatal(err)
	}

	// Also install Codex on same project.
	pCodex, err := PlanInstall(Options{
		Client:     ClientCodex,
		ProjectDir: projDir,
		DataDir:    dataDir,
		BinaryPath: fakeBin,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(pCodex, pCodex.ConfirmDigest); err != nil {
		t.Fatal(err)
	}

	// Remove Claude Code -> Claude Code project_authorized MUST become false, while Codex stays true!
	remClaude, err := PlanRemove(Options{Client: ClientClaudeCode, ProjectDir: projDir, DataDir: dataDir, BinaryPath: fakeBin})
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(remClaude, remClaude.ConfirmDigest); err != nil {
		t.Fatal(err)
	}

	statuses, err := InspectStatus(Options{ProjectDir: projDir, DataDir: dataDir, BinaryPath: fakeBin})
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range statuses {
		if st.Client == ClientClaudeCode && (st.ConfigWritten || st.ProjectAuthorized) {
			t.Fatalf("expected claude-code deauthorized after remove: %+v", st)
		}
		if st.Client == ClientCodex && (!st.ConfigWritten || !st.ProjectAuthorized) {
			t.Fatalf("expected codex to stay authorized after claude-code remove: %+v", st)
		}
	}
}

// Round 3 P1-1: Third-party hooks with similar command tokens, mixed matcher
// groups, binary move/upgrade repair, and manually edited managed hook conflicts.
func TestThirdPartyHookOwnershipPreservationAndConflicts(t *testing.T) {
	base := t.TempDir()
	fakeBinV1 := filepath.Join(base, "bin-v1", "af")
	fakeBinV2 := filepath.Join(base, "bin-v2", "af")
	for _, p := range []string{fakeBinV1, fakeBinV2} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	thirdPartyCmd := "team-audit hooks ingest --source editor --label AF_FIXTURE_TAG"
	sameClientThirdParty := "other-tool hooks ingest --source codex --project /tmp/x --custom-flag keep"

	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		t.Run(client, func(t *testing.T) {
			projDir := filepath.Join(base, "proj-"+client)
			dataDir := filepath.Join(base, "data-"+client)
			if err := os.MkdirAll(projDir, 0o755); err != nil {
				t.Fatal(err)
			}
			cfgPath, err := resolveConfigPath(client, projDir, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
				t.Fatal(err)
			}
			initialCfg := map[string]any{
				"env": map[string]any{"CUSTOM_SECRET": "SYNTH_SECRET_MARKER_919"},
				"hooks": map[string]any{
					"PostToolUse": []any{
						map[string]any{
							"matcher": "Edit",
							"hooks": []any{
								map[string]any{"type": "command", "command": thirdPartyCmd},
								map[string]any{"type": "command", "command": sameClientThirdParty},
							},
						},
					},
				},
			}
			initBytes, _ := json.MarshalIndent(initialCfg, "", "  ")
			if err := os.WriteFile(cfgPath, append(initBytes, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}

			optsV1 := Options{
				Client:     client,
				ProjectDir: projDir,
				DataDir:    dataDir,
				BinaryPath: fakeBinV1,
				Tools:      []string{"file"},
			}

			// 1. Fresh project remove preview MUST NOT claim or echo third-party hooks, and must NOT create dataDir.
			remFresh, err := PlanRemove(optsV1)
			if err != nil {
				t.Fatalf("PlanRemove fresh: %v", err)
			}
			if remFresh.WillChange || len(remFresh.ManagedChanges) != 0 {
				t.Fatalf("fresh remove plan claimed unrelated hooks: %+v", remFresh)
			}
			remFreshJSON, _ := json.Marshal(remFresh)
			for _, forbidden := range []string{thirdPartyCmd, sameClientThirdParty, "AF_FIXTURE_TAG", "SYNTH_SECRET_MARKER_919"} {
				if strings.Contains(remFresh.DiffPreview, forbidden) || strings.Contains(string(remFreshJSON), forbidden) {
					t.Fatalf("fresh remove preview leaked %q", forbidden)
				}
			}
			if _, err := os.Stat(dataDir); err == nil {
				t.Fatalf("PlanRemove created dataDir on disk unexpectedly")
			}

			// 2. Install preserves both third-party hooks in exact order.
			instPlan, err := PlanInstall(optsV1)
			if err != nil {
				t.Fatalf("PlanInstall: %v", err)
			}
			if err := Apply(instPlan, instPlan.ConfirmDigest); err != nil {
				t.Fatalf("Apply install: %v", err)
			}
			afterInst, _ := os.ReadFile(cfgPath)
			if !strings.Contains(string(afterInst), thirdPartyCmd) || !strings.Contains(string(afterInst), sameClientThirdParty) {
				t.Fatalf("third-party hooks lost on install: %s", string(afterInst))
			}

			// 3. Inject a sibling third-party hook into Action Firewall's own matcher group
			// and verify upgrade to fakeBinV2 preserves the sibling while replacing only AF's hook.
			var doc map[string]any
			if err := json.Unmarshal(afterInst, &doc); err != nil {
				t.Fatal(err)
			}
			hooksMap := doc["hooks"].(map[string]any)
			postList := hooksMap["PostToolUse"].([]any)
			afGroup := postList[len(postList)-1].(map[string]any)
			siblingCmd := "echo sibling-inside-same-matcher"
			afGroup["hooks"] = append([]any{map[string]any{"type": "command", "command": siblingCmd}}, afGroup["hooks"].([]any)...)
			mixedBytes, _ := json.MarshalIndent(doc, "", "  ")
			if err := os.WriteFile(cfgPath, append(mixedBytes, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}

			// Status detects binary drift to fakeBinV2 cleanly.
			optsV2 := optsV1
			optsV2.BinaryPath = fakeBinV2
			statuses, err := InspectStatus(optsV2)
			if err != nil || len(statuses) != 1 || statuses[0].BinaryStatus != "outdated" || !statuses[0].ConfigWritten {
				t.Fatalf("expected outdated binary status on mixed matcher config, got %+v err=%v", statuses, err)
			}

			// Upgrade/repair to fakeBinV2 replaces ONLY AF's entry and preserves all 3 third-party hooks.
			upPlan, err := PlanInstall(optsV2)
			if err != nil {
				t.Fatalf("PlanInstall upgrade: %v", err)
			}
			if err := Apply(upPlan, upPlan.ConfirmDigest); err != nil {
				t.Fatalf("Apply upgrade: %v", err)
			}
			afterUp, _ := os.ReadFile(cfgPath)
			for _, mustKeep := range []string{thirdPartyCmd, sameClientThirdParty, siblingCmd, fakeBinV2} {
				if !strings.Contains(string(afterUp), mustKeep) {
					t.Fatalf("upgrade lost %q in config: %s", mustKeep, string(afterUp))
				}
			}
			if strings.Contains(string(afterUp), fakeBinV1) {
				t.Fatalf("old binary path remained after upgrade: %s", string(afterUp))
			}

			// 4. User manually edits Action Firewall's managed command -> MUST detect conflict,
			// preserve untouched, NOT echo edited command in preview, and refuse Apply.
			editedMarker := "USER_EDITED_SECRET_ARG_555"
			targetNeedle := []byte(quoteShellArg(fakeBinV2) + " hooks ingest --source " + client)
			editedBytes := bytes.Replace(afterUp, targetNeedle, append(append([]byte{}, targetNeedle...), []byte(" --extra "+editedMarker)...), 1)
			if bytes.Equal(editedBytes, afterUp) {
				t.Fatalf("test setup failed to locate AF command in config")
			}
			if err := os.WriteFile(cfgPath, editedBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			conflictPlan, err := PlanRemove(optsV2)
			if err != nil {
				t.Fatalf("PlanRemove on edited managed hook: %v", err)
			}
			if len(conflictPlan.Conflicts) == 0 {
				t.Fatalf("expected ManagedConflict when user edited AF hook command, got plan=%+v", conflictPlan)
			}
			conflictJSON, _ := json.Marshal(conflictPlan)
			if strings.Contains(conflictPlan.DiffPreview, editedMarker) || strings.Contains(string(conflictJSON), editedMarker) {
				t.Fatalf("conflict preview echoed user-edited command marker")
			}
			if err := Apply(conflictPlan, conflictPlan.ConfirmDigest); !errors.Is(err, ErrManagedHookModified) {
				t.Fatalf("expected ErrManagedHookModified on Apply, got %v", err)
			}
			stillOnDisk, _ := os.ReadFile(cfgPath)
			if string(stillOnDisk) != string(editedBytes) {
				t.Fatalf("conflicted file was modified despite refusal")
			}

			// Restore unedited upgraded config and verify clean uninstall preserves all 3 third-party hooks
			// and does not echo any raw commands in removal preview.
			if err := os.WriteFile(cfgPath, afterUp, 0o600); err != nil {
				t.Fatal(err)
			}
			remPlan, err := PlanRemove(optsV2)
			if err != nil {
				t.Fatalf("PlanRemove: %v", err)
			}
			remJSON, _ := json.Marshal(remPlan)
			for _, forbidden := range []string{thirdPartyCmd, sameClientThirdParty, siblingCmd, "SYNTH_SECRET_MARKER_919"} {
				if strings.Contains(remPlan.DiffPreview, forbidden) || strings.Contains(string(remJSON), forbidden) {
					t.Fatalf("remove preview leaked %q", forbidden)
				}
			}
			if err := Apply(remPlan, remPlan.ConfirmDigest); err != nil {
				t.Fatalf("Apply remove: %v", err)
			}
			afterRem, _ := os.ReadFile(cfgPath)
			for _, mustKeep := range []string{thirdPartyCmd, sameClientThirdParty, siblingCmd} {
				if !strings.Contains(string(afterRem), mustKeep) {
					t.Fatalf("uninstall lost third-party hook %q: %s", mustKeep, string(afterRem))
				}
			}
			if strings.Contains(string(afterRem), fakeBinV2) {
				t.Fatalf("AF hook still present after uninstall: %s", string(afterRem))
			}
		})
	}
}

// Round 4 P1-1, P1-2, P1-3: Decoupled hook ownership across UI revoke, wrong
// --config binding isolation, corrupted store safety, strictly read-only
// preview with pending spool & pending commit.wal, and safe legacy handling.
func TestRound4HookLifecycleOwnershipAndReadOnlyPreviews(t *testing.T) {
	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		t.Run(client, func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			proj := filepath.Join(base, "proj")
			dataDir := filepath.Join(base, "data")
			bin := filepath.Join(base, "af")
			if err := os.MkdirAll(proj, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			cfgPath, err := resolveConfigPath(client, proj, "")
			if err != nil {
				t.Fatal(err)
			}
			countPost := func() int {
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

			opts := Options{Client: client, ProjectDir: proj, DataDir: dataDir, BinaryPath: bin, Tools: []string{"file", "terminal"}}

			// 1. Install -> UI RemoveProject revokes authorization but keeps ownership fingerprints.
			p, err := PlanInstall(opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(p, p.ConfirmDigest); err != nil {
				t.Fatal(err)
			}
			if countPost() != 1 {
				t.Fatalf("expected 1 PostToolUse after install, got %d", countPost())
			}

			st, err := local.Open(dataDir)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.RemoveProject(local.ProjectIDForPath(proj), false); err != nil {
				t.Fatal(err)
			}

			// Status after UI revoke MUST report project_authorized=false AND config_written=true!
			statuses, err := InspectStatus(opts)
			if err != nil || len(statuses) != 1 {
				t.Fatalf("InspectStatus after revoke: %+v err=%v", statuses, err)
			}
			if statuses[0].ProjectAuthorized || !statuses[0].ConfigWritten {
				t.Fatalf("expected project_authorized=false & config_written=true after UI revoke, got %+v", statuses[0])
			}

			// Direct re-install right after UI revoke MUST replace in place -> exactly 1 PostToolUse!
			pRe, err := PlanInstall(opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(pRe, pRe.ConfirmDigest); err != nil {
				t.Fatal(err)
			}
			if countPost() != 1 {
				t.Fatalf("expected exactly 1 PostToolUse on re-install after revoke, got %d", countPost())
			}

			// Revoke again, then explicit CLI remove -> 0 PostToolUse on disk!
			if err := st.RemoveProject(local.ProjectIDForPath(proj), false); err != nil {
				t.Fatal(err)
			}
			pRem, err := PlanRemove(opts)
			if err != nil || !pRem.WillChange {
				t.Fatalf("expected PlanRemove to detect on-disk hook after revoke: %+v err=%v", pRem, err)
			}
			if err := Apply(pRem, pRem.ConfirmDigest); err != nil {
				t.Fatal(err)
			}
			if countPost() != 0 {
				t.Fatalf("expected 0 PostToolUse after CLI remove, got %d", countPost())
			}

			// 2. Re-install on config A -> remove against unrelated config B MUST keep A bound & intact!
			pA, err := PlanInstall(opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(pA, pA.ConfirmDigest); err != nil {
				t.Fatal(err)
			}
			optsOther := opts
			optsOther.ConfigPath = filepath.Join(proj, "other.json")
			pOther, err := PlanRemove(optsOther)
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(pOther, pOther.ConfirmDigest); err != nil {
				t.Fatal(err)
			}
			stAfterOther, err := InspectStatus(opts)
			if err != nil || !stAfterOther[0].ProjectAuthorized || !stAfterOther[0].ConfigWritten || countPost() != 1 {
				t.Fatalf("removing other config damaged original binding: status=%+v count=%d", stAfterOther, countPost())
			}

			// 3. Strictly read-only preview with queued offline spool + active reminder rule.
			_, err = st.CreateRule(local.ReminderRule{Name: "watch", Enabled: true, PathPattern: "config/prod.yaml"})
			if err != nil {
				t.Fatal(err)
			}
			ev := local.ActivityEvent{
				ID: "ro_1", DedupKey: "dk_ro_1", Source: client,
				ProjectID: local.ProjectIDForPath(proj), ProjectName: filepath.Base(proj),
				ToolName: "Edit", ActionType: "file_edit", RelativePath: "config/prod.yaml",
				Outcome: "reported_ok", Phase: "post", Summary: "Edit config/prod.yaml",
			}
			if err := local.EnqueueSpool(dataDir, ev); err != nil {
				t.Fatal(err)
			}
			// Run PlanInstall, PlanRemove, and InspectStatus -> spool MUST stay 1 and events.jsonl MUST NOT exist!
			if _, err := PlanInstall(opts); err != nil {
				t.Fatal(err)
			}
			if _, err := PlanRemove(opts); err != nil {
				t.Fatal(err)
			}
			if _, err := InspectStatus(opts); err != nil {
				t.Fatal(err)
			}
			spoolEntries, _ := os.ReadDir(filepath.Join(dataDir, "spool"))
			if len(spoolEntries) != 1 {
				t.Fatalf("read-only preview consumed spool: remaining=%d", len(spoolEntries))
			}
			if _, err := os.Stat(filepath.Join(dataDir, "events.jsonl")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("read-only preview created events.jsonl: err=%v", err)
			}
			// Subsequent normal drain processes the event once!
			if _, err := st.DrainSpool(); err != nil {
				t.Fatal(err)
			}
			finalSnap, err := st.Status()
			if err != nil || finalSnap.EventCount != 1 || finalSnap.AlertCount != 1 {
				t.Fatalf("expected 1 event and 1 alert on real drain, got %+v err=%v", finalSnap, err)
			}

			// 4. Corrupted state.json -> PlanInstall fails loudly without modifying config or state.json!
			badData := filepath.Join(base, "bad-data")
			if err := os.MkdirAll(badData, 0o700); err != nil {
				t.Fatal(err)
			}
			badStatePath := filepath.Join(badData, "state.json")
			if err := os.WriteFile(badStatePath, []byte("invalid test store"), 0o600); err != nil {
				t.Fatal(err)
			}
			badCfg := filepath.Join(proj, "fresh-cfg.json")
			initCfg := []byte(`{"other":"preserved"}` + "\n")
			if err := os.WriteFile(badCfg, initCfg, 0o600); err != nil {
				t.Fatal(err)
			}
			badOpts := Options{Client: client, ProjectDir: proj, ConfigPath: badCfg, DataDir: badData, BinaryPath: bin, Tools: []string{"file"}}
			var ce *local.CorruptedError
			if _, err := PlanInstall(badOpts); !errors.As(err, &ce) {
				t.Fatalf("expected CorruptedError from PlanInstall on bad state.json, got %v", err)
			}
			gotCfg, _ := os.ReadFile(badCfg)
			if !bytes.Equal(gotCfg, initCfg) {
				t.Fatalf("failed PlanInstall mutated config file: %s", string(gotCfg))
			}
		})
	}
}

// Round 4 P1-2: Legacy ClientScope without ManagedHooks fingerprints MUST NOT
// auto-claim or delete third-party hooks sharing identical flags.
func TestRound4LegacyFingerprintlessScopePreservesThirdPartyHooks(t *testing.T) {
	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		t.Run(client, func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			proj := filepath.Join(base, "project")
			data := filepath.Join(base, "data")
			cfg := filepath.Join(proj, "config.json")
			if err := os.MkdirAll(proj, 0o700); err != nil {
				t.Fatal(err)
			}
			s, err := local.Open(data)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.RegisterProjectScope(proj, client, local.ClientScope{ConfigPath: cfg, Categories: []string{"file"}}); err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(base, "action-firewall")
			other := filepath.Join(base, "team-audit")
			third := buildCommand(other, client, proj, data)
			bundle := map[string]any{"hooks": map[string]any{"PostToolUse": []any{map[string]any{"matcher": "Edit", "hooks": []any{
				map[string]any{"type": "command", "command": buildCommand(bin, client, proj, data), "timeout": 5},
				map[string]any{"type": "command", "command": third, "timeout": 9},
			}}}}}
			raw, _ := json.Marshal(bundle)
			if err := os.WriteFile(cfg, raw, 0o600); err != nil {
				t.Fatal(err)
			}

			opts := Options{Client: client, ConfigPath: cfg, ProjectDir: proj, DataDir: data, BinaryPath: bin, Tools: []string{"file"}}
			plan, err := PlanRemove(opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(plan.Conflicts) == 0 {
				t.Fatalf("expected explicit conflict for legacy fingerprintless hooks")
			}
			planJSON, _ := json.Marshal(plan)
			if strings.Contains(plan.DiffPreview, "team-audit") || strings.Contains(string(planJSON), "team-audit") {
				t.Fatalf("legacy conflict preview echoed third-party command")
			}
			if err := Apply(plan, plan.ConfirmDigest); !errors.Is(err, ErrManagedHookModified) {
				t.Fatalf("expected ErrManagedHookModified on legacy unverified remove, got %v", err)
			}
			updated, _ := os.ReadFile(cfg)
			if !bytes.Equal(updated, raw) {
				t.Fatalf("legacy config was modified despite unverified ownership")
			}
		})
	}
}
