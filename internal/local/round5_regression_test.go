//go:build !js

package local

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Round 5 P1-3: Verify saveStateLocked keeps state.json and scope.json strictly
// aligned on both pre-flight and post-validation rename failures across install,
// scope change, remove, and UI RemoveProject.
func TestRound5AtomicStateAndScopeFailureRollback(t *testing.T) {
	t.Run("before_scope_rename_leaves_state_and_scope_unchanged", func(t *testing.T) {
		s, _ := setupInd(t)
		projRoot := filepath.Join(t.TempDir(), "proj-b")
		checkErr(t, os.MkdirAll(projRoot, 0o755))

		origState, err := os.ReadFile(filepath.Join(s.Dir(), stateFileName))
		checkErr(t, err)
		origScope, err := os.ReadFile(filepath.Join(s.Dir(), scopeFileName))
		checkErr(t, err)

		boom := errors.New("simulated post-validation scope rename failure")
		s.testFaultHook = func(stage string) error {
			if stage == "before_scope_rename" {
				return boom
			}
			return nil
		}

		// 1. Register new project fails cleanly.
		if _, err := s.RegisterProjectScope(projRoot, "codex", ClientScope{ConfigPath: filepath.Join(projRoot, ".codex", "hooks.json"), Categories: []string{"file"}}); !errors.Is(err, boom) {
			t.Fatalf("expected boom on RegisterProjectScope, got %v", err)
		}
		// 2. Scope change on existing project fails cleanly.
		snap, _ := ReadStateReadOnly(s.Dir())
		existingProj := snap.Projects[0]
		if _, err := s.RegisterProjectScope(existingProj.CanonicalPath, "claude-code", ClientScope{ConfigPath: "local.json", Categories: []string{"terminal"}}); !errors.Is(err, boom) {
			t.Fatalf("expected boom on scope update, got %v", err)
		}
		// 3. UI RemoveProject fails cleanly.
		if err := s.RemoveProject(existingProj.ID, false); !errors.Is(err, boom) {
			t.Fatalf("expected boom on RemoveProject, got %v", err)
		}
		// 4. UnregisterClientForConfig fails cleanly.
		if err := s.UnregisterClientForConfig(existingProj.CanonicalPath, "claude-code", "local.json"); !errors.Is(err, boom) {
			t.Fatalf("expected boom on UnregisterClientForConfig, got %v", err)
		}

		gotState, _ := os.ReadFile(filepath.Join(s.Dir(), stateFileName))
		gotScope, _ := os.ReadFile(filepath.Join(s.Dir(), scopeFileName))
		if string(gotState) != string(origState) || string(gotScope) != string(origScope) {
			t.Fatal("failed scope rename mutated state.json or scope.json")
		}
	})

	t.Run("before_state_rename_rolls_back_scope_json", func(t *testing.T) {
		s, _ := setupInd(t)
		origState, err := os.ReadFile(filepath.Join(s.Dir(), stateFileName))
		checkErr(t, err)
		origScope, err := os.ReadFile(filepath.Join(s.Dir(), scopeFileName))
		checkErr(t, err)

		snap, _ := ReadStateReadOnly(s.Dir())
		existingProj := snap.Projects[0]

		boom := errors.New("simulated state rename failure after scope renamed")
		s.testFaultHook = func(stage string) error {
			if stage == "before_state_rename" {
				return boom
			}
			return nil
		}
		if err := s.RemoveProject(existingProj.ID, false); !errors.Is(err, boom) {
			t.Fatalf("expected boom on RemoveProject, got %v", err)
		}

		gotState, _ := os.ReadFile(filepath.Join(s.Dir(), stateFileName))
		gotScope, _ := os.ReadFile(filepath.Join(s.Dir(), scopeFileName))
		if string(gotState) != string(origState) {
			t.Fatal("state.json changed despite before_state_rename error")
		}
		if string(gotScope) != string(origScope) {
			t.Fatalf("scope.json was NOT rolled back after before_state_rename error:\ngot:  %s\nwant: %s", gotScope, origScope)
		}
	})
}
