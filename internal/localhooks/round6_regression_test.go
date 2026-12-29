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

// Round 6 P1: Verify hook-tx.wal + RecoverPending recover cleanly across every
// crash point (before config write, after config write before store commit,
// concurrent user edit after crash, interrupted remove, and corrupted journal)
// without duplicating PostToolUse hooks, leaking third-party config contents,
// or overwriting user edits.
func TestRound6InterruptedHookInstallAndRemoveRecovery(t *testing.T) {
	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		t.Run(client, func(t *testing.T) {
			bin := filepath.Join(t.TempDir(), "action-firewall")
			if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}

			// Helper that builds an existing config with a third-party hook & secret env.
			thirdPartyJSON := func() []byte {
				return []byte(`{
  "env": {
    "SUPER_SECRET_TOKEN": "DO_NOT_LEAK_INTO_WAL_999"
  },
  "hooks": {
    "PostToolUse": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "team-audit hooks ingest --source editor --token SECRET_THIRD_PARTY_HOOK"
          }
        ]
      }
    ]
  }
}
`)
			}

			// Case 1: Crash BEFORE config write (hook-tx.wal written, config still matches BeforeSHA256).
			t.Run("crash_before_config_write", func(t *testing.T) {
				proj := filepath.Join(t.TempDir(), "proj")
				dataDir := filepath.Join(t.TempDir(), "store")
				if err := os.MkdirAll(proj, 0o755); err != nil {
					t.Fatal(err)
				}
				opts := Options{Client: client, ProjectDir: proj, DataDir: dataDir, BinaryPath: bin, Tools: []string{"file"}}
				plan, err := PlanInstall(opts)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Dir(plan.ConfigPath), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(plan.ConfigPath, thirdPartyJSON(), 0o600); err != nil {
					t.Fatal(err)
				}
				plan, err = PlanInstall(opts)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := local.Open(dataDir); err != nil {
					t.Fatal(err)
				}
				tx := hookTxWALRecord{
					TxID:           plan.ConfirmDigest,
					Operation:      "install",
					Client:         plan.Client,
					ProjectID:      plan.ProjectID,
					ProjectPath:    plan.resolvedProject,
					ConfigPath:     plan.ConfigPath,
					BindingPath:    plan.bindingPath,
					Categories:     plan.Categories,
					ManagedRecords: plan.managedRecords,
					FileWillChange: true,
					ExistedBefore:  true,
					BeforeSHA256:   sha256BytesHex(plan.beforeBytes),
					AfterSHA256:    sha256BytesHex(plan.afterBytes),
				}
				if err := writeHookTxWAL(dataDir, tx); err != nil {
					t.Fatal(err)
				}
				// Verify hook-tx.wal NEVER contains third-party secrets or commands.
				walRaw, err := os.ReadFile(filepath.Join(dataDir, local.HookTxWALFileName))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(walRaw), "DO_NOT_LEAK_INTO_WAL_999") || strings.Contains(string(walRaw), "SECRET_THIRD_PARTY_HOOK") {
					t.Fatalf("hook-tx.wal leaked third-party config/secrets: %s", string(walRaw))
				}

				// Read-only status/plan and offline LoadScope MUST report ErrPendingTransaction.
				if _, err := InspectStatus(opts); !errors.Is(err, local.ErrPendingTransaction) {
					t.Fatalf("InspectStatus while pending: got %v, want ErrPendingTransaction", err)
				}
				if _, err := PlanInstall(opts); !errors.Is(err, local.ErrPendingTransaction) {
					t.Fatalf("PlanInstall while pending: got %v, want ErrPendingTransaction", err)
				}
				if sc, err := local.LoadScope(dataDir); !errors.Is(err, local.ErrPendingTransaction) || !sc.Paused {
					t.Fatalf("LoadScope while pending: got paused=%v err=%v", sc.Paused, err)
				}

				// RecoverPending clears journal cleanly without authorizing untouched config.
				if err := RecoverPending(dataDir); err != nil {
					t.Fatalf("RecoverPending: %v", err)
				}
				sts, err := InspectStatus(opts)
				if err != nil || sts[0].ProjectAuthorized || sts[0].ConfigWritten {
					t.Fatalf("expected clean pre-install state after recovery, got %+v err=%v", sts, err)
				}
				// Retry install succeeds with 1 third-party + 1 Action Firewall PostToolUse = 2 total.
				p2, err := PlanInstall(opts)
				if err != nil {
					t.Fatal(err)
				}
				if err := Apply(p2, p2.ConfirmDigest); err != nil {
					t.Fatal(err)
				}
				if countPostHooksInFile(plan.ConfigPath) != 2 {
					t.Fatalf("expected 2 PostToolUse (1 third-party + 1 managed), got %d", countPostHooksInFile(plan.ConfigPath))
				}
			})

			// Case 2: Crash AFTER config write, BEFORE store commit (hook-tx.wal written, config matches AfterSHA256).
			t.Run("crash_after_config_write_converges_and_removes_cleanly", func(t *testing.T) {
				proj := filepath.Join(t.TempDir(), "proj")
				dataDir := filepath.Join(t.TempDir(), "store")
				if err := os.MkdirAll(proj, 0o755); err != nil {
					t.Fatal(err)
				}
				opts := Options{Client: client, ProjectDir: proj, DataDir: dataDir, BinaryPath: bin, Tools: []string{"file"}}
				plan, err := PlanInstall(opts)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Dir(plan.ConfigPath), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(plan.ConfigPath, thirdPartyJSON(), 0o600); err != nil {
					t.Fatal(err)
				}
				plan, err = PlanInstall(opts)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := local.Open(dataDir); err != nil {
					t.Fatal(err)
				}
				// Simulate: hook-tx.wal written, config file written, then process killed before state.json!
				tx := hookTxWALRecord{
					TxID:           plan.ConfirmDigest,
					Operation:      "install",
					Client:         plan.Client,
					ProjectID:      plan.ProjectID,
					ProjectPath:    plan.resolvedProject,
					ConfigPath:     plan.ConfigPath,
					BindingPath:    plan.bindingPath,
					Categories:     plan.Categories,
					ManagedRecords: plan.managedRecords,
					FileWillChange: true,
					ExistedBefore:  true,
					BeforeSHA256:   sha256BytesHex(plan.beforeBytes),
					AfterSHA256:    sha256BytesHex(plan.afterBytes),
				}
				if err := writeHookTxWAL(dataDir, tx); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(plan.ConfigPath, plan.afterBytes, 0o600); err != nil {
					t.Fatal(err)
				}

				// RecoverPending MUST complete RegisterProjectScope idempotently.
				if err := RecoverPending(dataDir); err != nil {
					t.Fatalf("RecoverPending: %v", err)
				}
				// Retry install MUST be idempotent (0 duplicates, third-party hook preserved!).
				pRetry, err := PlanInstall(opts)
				if err != nil {
					t.Fatal(err)
				}
				if pRetry.WillChange {
					t.Fatalf("expected retry after recovery to be no-op, got WillChange=true (%s)", pRetry.DiffPreview)
				}
				if err := Apply(pRetry, pRetry.ConfirmDigest); err != nil {
					t.Fatal(err)
				}
				if countPostHooksInFile(plan.ConfigPath) != 2 {
					t.Fatalf("expected 2 PostToolUse (1 third-party + 1 managed), got %d", countPostHooksInFile(plan.ConfigPath))
				}
				// Remove MUST cleanly remove ONLY Action Firewall hook, leaving the 1 third-party hook intact!
				pRem, err := PlanRemove(opts)
				if err != nil {
					t.Fatal(err)
				}
				if err := Apply(pRem, pRem.ConfirmDigest); err != nil {
					t.Fatal(err)
				}
				if countPostHooksInFile(plan.ConfigPath) != 1 {
					t.Fatalf("expected 1 third-party PostToolUse after remove, got %d", countPostHooksInFile(plan.ConfigPath))
				}
				finalRaw, _ := os.ReadFile(plan.ConfigPath)
				if !strings.Contains(string(finalRaw), "SECRET_THIRD_PARTY_HOOK") {
					t.Fatalf("third-party hook was lost during recovery/remove: %s", string(finalRaw))
				}
			})

			// Case 3: User manually edits config file AFTER crash before recovery ->
			// NEVER overwrite user edits, NEVER authorize silently, record fingerprints so retry flags conflict!
			t.Run("concurrent_user_edit_after_crash_preserved", func(t *testing.T) {
				proj := filepath.Join(t.TempDir(), "proj")
				dataDir := filepath.Join(t.TempDir(), "store")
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
				tx := hookTxWALRecord{
					TxID:           plan.ConfirmDigest,
					Operation:      "install",
					Client:         plan.Client,
					ProjectID:      plan.ProjectID,
					ProjectPath:    plan.resolvedProject,
					ConfigPath:     plan.ConfigPath,
					BindingPath:    plan.bindingPath,
					Categories:     plan.Categories,
					ManagedRecords: plan.managedRecords,
					FileWillChange: true,
					ExistedBefore:  false,
					AfterSHA256:    sha256BytesHex(plan.afterBytes),
				}
				if err := writeHookTxWAL(dataDir, tx); err != nil {
					t.Fatal(err)
				}
				// User edits the newly written hook matcher before recovery runs!
				editedBytes := bytes.Replace(plan.afterBytes, []byte(plan.Matcher), []byte(plan.Matcher+"|CustomUserTool"), 1)
				if err := os.WriteFile(plan.ConfigPath, editedBytes, 0o600); err != nil {
					t.Fatal(err)
				}

				err = RecoverPending(dataDir)
				if !errors.Is(err, ErrManagedHookModified) {
					t.Fatalf("expected ErrManagedHookModified on concurrent edit, got %v", err)
				}
				// User file MUST remain byte-for-byte untouched!
				gotBytes, _ := os.ReadFile(plan.ConfigPath)
				if !bytes.Equal(gotBytes, editedBytes) {
					t.Fatalf("RecoverPending modified user-edited config file!")
				}
				// Collection MUST NOT have been silently authorized!
				sts, err := InspectStatus(opts)
				if err != nil {
					t.Fatalf("InspectStatus after conflict recovery: %v", err)
				}
				if sts[0].ProjectAuthorized {
					t.Fatalf("expected ProjectAuthorized=false after conflict recovery")
				}
				if len(sts[0].Conflicts) == 0 {
					t.Fatalf("expected conflict surfaced in status after conflict recovery, got %+v", sts[0])
				}
				// Subsequent PlanInstall MUST report conflict instead of duplicating!
				pNext, err := PlanInstall(opts)
				if err != nil {
					t.Fatal(err)
				}
				if len(pNext.Conflicts) == 0 {
					t.Fatalf("expected PlanInstall to detect conflict on edited hook")
				}
			})

			// Case 4: Interrupted remove after config write -> RecoverPending completes unregister.
			t.Run("interrupted_remove_recovers_cleanly", func(t *testing.T) {
				proj := filepath.Join(t.TempDir(), "proj")
				dataDir := filepath.Join(t.TempDir(), "store")
				if err := os.MkdirAll(proj, 0o755); err != nil {
					t.Fatal(err)
				}
				opts := Options{Client: client, ProjectDir: proj, DataDir: dataDir, BinaryPath: bin, Tools: []string{"file"}}
				pInst, err := PlanInstall(opts)
				if err != nil {
					t.Fatal(err)
				}
				if err := Apply(pInst, pInst.ConfirmDigest); err != nil {
					t.Fatal(err)
				}
				pRem, err := PlanRemove(opts)
				if err != nil {
					t.Fatal(err)
				}
				tx := hookTxWALRecord{
					TxID:           pRem.ConfirmDigest,
					Operation:      "remove",
					Client:         pRem.Client,
					ProjectID:      pRem.ProjectID,
					ProjectPath:    pRem.resolvedProject,
					ConfigPath:     pRem.ConfigPath,
					BindingPath:    pRem.bindingPath,
					FileWillChange: true,
					ExistedBefore:  true,
					BeforeSHA256:   sha256BytesHex(pRem.beforeBytes),
					AfterSHA256:    sha256BytesHex(pRem.afterBytes),
				}
				if err := writeHookTxWAL(dataDir, tx); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(pRem.ConfigPath, pRem.afterBytes, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := RecoverPending(dataDir); err != nil {
					t.Fatalf("RecoverPending remove: %v", err)
				}
				sts, err := InspectStatus(opts)
				if err != nil || sts[0].ProjectAuthorized || sts[0].ConfigWritten {
					t.Fatalf("expected unauthorized & unwritten after remove recovery, got %+v err=%v", sts, err)
				}
			})

			// Case 5: Corrupted hook-tx.wal -> fails loudly with *local.CorruptedError and preserves file.
			t.Run("corrupted_hook_wal_preserved", func(t *testing.T) {
				dataDir := filepath.Join(t.TempDir(), "store")
				if _, err := local.Open(dataDir); err != nil {
					t.Fatal(err)
				}
				walPath := filepath.Join(dataDir, local.HookTxWALFileName)
				bad := []byte("{corrupted json")
				if err := os.WriteFile(walPath, bad, 0o600); err != nil {
					t.Fatal(err)
				}
				err := RecoverPending(dataDir)
				var cerr *local.CorruptedError
				if !errors.As(err, &cerr) {
					t.Fatalf("expected *local.CorruptedError, got %v", err)
				}
				got, _ := os.ReadFile(walPath)
				if !bytes.Equal(got, bad) {
					t.Fatalf("corrupted hook-tx.wal was modified or deleted")
				}
			})
		})
	}
}

// Round 6 P2: Verify single active config binding per (data-dir, project, client),
// independent data-dirs, project path aliases, clean migration after remove, and
// honest status wording for legacy stores that already had two configs.
func TestRound6SingleActiveConfigBindingAndLegacyStatus(t *testing.T) {
	for _, client := range []string{ClientCodex, ClientClaudeCode} {
		t.Run(client, func(t *testing.T) {
			root := t.TempDir()
			proj := filepath.Join(root, "项目 project")
			if err := os.MkdirAll(proj, 0o755); err != nil {
				t.Fatal(err)
			}
			aliasProj := filepath.Join(root, "alias-link")
			if err := os.Symlink(proj, aliasProj); err != nil {
				t.Fatal(err)
			}
			dataA := filepath.Join(root, "store-a")
			dataB := filepath.Join(root, "store-b")
			bin := filepath.Join(root, "action-firewall")
			if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}

			cfgA := filepath.Join(proj, "one.json")
			cfgB := filepath.Join(proj, "two.json")
			if err := os.WriteFile(cfgA, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfgB, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			// 1. Install config A in dataA.
			optsA := Options{Client: client, ProjectDir: proj, ConfigPath: cfgA, DataDir: dataA, BinaryPath: bin, Tools: []string{"file"}}
			pA, err := PlanInstall(optsA)
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(pA, pA.ConfirmDigest); err != nil {
				t.Fatal(err)
			}

			// 2. Attempt to install config B in SAME (dataA, proj, client) -> MUST refuse with ErrConfigAlreadyBound!
			optsB := Options{Client: client, ProjectDir: proj, ConfigPath: cfgB, DataDir: dataA, BinaryPath: bin, Tools: []string{"file"}}
			_, err = PlanInstall(optsB)
			if !errors.Is(err, ErrConfigAlreadyBound) {
				t.Fatalf("expected ErrConfigAlreadyBound for second config in same store, got %v", err)
			}
			if !strings.Contains(err.Error(), "hooks remove") || !strings.Contains(err.Error(), "one.json") {
				t.Fatalf("expected migration remove command in error, got: %v", err)
			}
			// cfgB MUST be untouched, cfgA MUST stay authorized & intact.
			if rawB, _ := os.ReadFile(cfgB); string(rawB) != "{}\n" {
				t.Fatalf("refused second config B was modified: %q", string(rawB))
			}
			stA, err := InspectStatus(optsA)
			if err != nil || !stA[0].ProjectAuthorized || !stA[0].ConfigWritten || countPostHooksInFile(cfgA) != 1 {
				t.Fatalf("first config A was harmed after refusing B: %+v err=%v", stA, err)
			}

			// 3. Re-installing config A via project path alias MUST succeed (same canonical binding).
			optsAlias := Options{Client: client, ProjectDir: aliasProj, ConfigPath: filepath.Join(aliasProj, "one.json"), DataDir: dataA, BinaryPath: bin, Tools: []string{"file", "terminal"}}
			pAlias, err := PlanInstall(optsAlias)
			if err != nil {
				t.Fatalf("re-install via project alias failed: %v", err)
			}
			if err := Apply(pAlias, pAlias.ConfirmDigest); err != nil {
				t.Fatalf("Apply via project alias failed: %v", err)
			}

			// 4. Installing config B in a SEPARATE --data-dir (dataB) MUST succeed!
			optsBIndependent := Options{Client: client, ProjectDir: proj, ConfigPath: cfgB, DataDir: dataB, BinaryPath: bin, Tools: []string{"file"}}
			pBInd, err := PlanInstall(optsBIndependent)
			if err != nil {
				t.Fatalf("install B in independent dataB failed: %v", err)
			}
			if err := Apply(pBInd, pBInd.ConfirmDigest); err != nil {
				t.Fatalf("Apply B in independent dataB failed: %v", err)
			}
			// Remove B from dataB so cfgB is clean again.
			pBIndRem, err := PlanRemove(optsBIndependent)
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(pBIndRem, pBIndRem.ConfirmDigest); err != nil {
				t.Fatal(err)
			}

			// 5. After removing config A from dataA, installing config B in dataA MUST succeed!
			pRemA, err := PlanRemove(optsA)
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(pRemA, pRemA.ConfirmDigest); err != nil {
				t.Fatal(err)
			}
			pBNow, err := PlanInstall(optsB)
			if err != nil {
				t.Fatalf("install B after removing A failed: %v", err)
			}
			if err := Apply(pBNow, pBNow.ConfirmDigest); err != nil {
				t.Fatalf("Apply B after removing A failed: %v", err)
			}

			// 6. Legacy store with two configs A & B in same data-dir:
			// InspectStatus(A) MUST NOT falsely report "collection stopped"!
			legacyData := filepath.Join(root, "store-legacy")
			legacyCfgA := filepath.Join(proj, "legacy-a.json")
			legacyCfgB := filepath.Join(proj, "legacy-b.json")
			if err := os.WriteFile(legacyCfgA, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(legacyCfgB, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			optsLegA := Options{Client: client, ProjectDir: proj, ConfigPath: legacyCfgA, DataDir: legacyData, BinaryPath: bin, Tools: []string{"file"}}
			pLegA, err := PlanInstall(optsLegA)
			if err != nil {
				t.Fatal(err)
			}
			if err := Apply(pLegA, pLegA.ConfirmDigest); err != nil {
				t.Fatal(err)
			}
			// Simulate legacy upgraded store (pre-Round-6 on-disk state.json) where B
			// overwrote ClientScopes[client].ConfigPath while A still has hooks on disk
			// and its InstalledHooks binding.
			canonLegB, _ := local.CanonicalFilePath(legacyCfgB)
			statePath := filepath.Join(legacyData, "state.json")
			rawState, err := os.ReadFile(statePath)
			if err != nil {
				t.Fatal(err)
			}
			var env struct {
				SchemaVersion int             `json:"schema_version"`
				SHA256        string          `json:"sha256"`
				Payload       json.RawMessage `json:"payload"`
			}
			if err := json.Unmarshal(rawState, &env); err != nil {
				t.Fatal(err)
			}
			var payload map[string]any
			if err := json.Unmarshal(env.Payload, &payload); err != nil {
				t.Fatal(err)
			}
			projs := payload["projects"].([]any)
			p0 := projs[0].(map[string]any)
			p0["clients"].(map[string]any)[client] = canonLegB
			p0["client_scopes"].(map[string]any)[client].(map[string]any)["config_path"] = canonLegB
			newPayload, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			var compact bytes.Buffer
			if err := json.Compact(&compact, newPayload); err != nil {
				t.Fatal(err)
			}
			env.Payload = newPayload
			env.SHA256 = sha256BytesHex(compact.Bytes())
			rewritten, err := json.MarshalIndent(env, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(statePath, append(rewritten, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(legacyCfgB, pLegA.afterBytes, 0o600); err != nil {
				t.Fatal(err)
			}

			stLegacyA, err := InspectStatus(optsLegA)
			if err != nil || len(stLegacyA) != 1 {
				t.Fatalf("InspectStatus legacy A: %+v err=%v", stLegacyA, err)
			}
			if !stLegacyA[0].ProjectAuthorized {
				t.Fatalf("legacy A status falsely claimed ProjectAuthorized=false while collection is active via B: %+v", stLegacyA[0])
			}
			if strings.Contains(strings.ToLower(stLegacyA[0].ClientReadyNote), "collection stopped") {
				t.Fatalf("legacy A status falsely claimed 'collection stopped': %q", stLegacyA[0].ClientReadyNote)
			}
			if !strings.Contains(stLegacyA[0].CleanupCommand, "legacy-a.json") {
				t.Fatalf("legacy A status missing cleanup command for A: %+v", stLegacyA[0])
			}
			// Verify JSON output stays well-formed.
			if _, err := json.Marshal(stLegacyA); err != nil {
				t.Fatal(err)
			}
		})
	}
}
