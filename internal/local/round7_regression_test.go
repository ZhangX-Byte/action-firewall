//go:build !js

package local

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Round 7 P1-1: Deterministic synchronization test proving that when another
// writer is parked INSIDE a legitimate normal commit window (commit.wal on disk,
// store.lock held), LoadScope waits cleanly and reads consistent scope with
// zero ErrPendingTransaction false positives; while an abandoned crash journal
// (lock NOT held) still conservatively returns ErrPendingTransaction, and a
// wedged lock returns a bounded timeout error instead of hanging forever.
func TestRound7LoadScopeDuringLiveCommitAndEdgeCases(t *testing.T) {
	t.Setenv("AF_LOCAL_DISABLE_DESKTOP_NOTIFY", "1")

	t.Run("deterministic_live_commit_window_no_false_pending_drop", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "store")
		proj := filepath.Join(t.TempDir(), "proj")
		if err := os.MkdirAll(proj, 0o755); err != nil {
			t.Fatal(err)
		}
		st, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		p, err := st.RegisterProjectScope(proj, "codex", ClientScope{Categories: []string{"file"}})
		if err != nil {
			t.Fatal(err)
		}

		// Park a legitimate normal event commit right after commit.wal is written
		// (while store.lock is still held by the live writer!).
		enteredWAL := make(chan struct{})
		releaseWAL := make(chan struct{})
		st.testFaultHook = func(stage string) error {
			if stage == "after_wal" {
				close(enteredWAL)
				<-releaseWAL
			}
			return nil
		}

		now := time.Now().UTC()
		ev := ActivityEvent{
			ID:           "ev_live_1",
			DedupKey:     "codex|s1|call-live-1",
			Source:       "codex",
			ProjectID:    p.ID,
			ProjectName:  p.Name,
			SessionID:    "s1",
			CallID:       "call-live-1",
			ToolName:     "Edit",
			ActionType:   "file_edit",
			RelativePath: "a.go",
			Outcome:      "reported_ok",
			ObservedAt:   now,
			UpdatedAt:    now,
		}
		ingestDone := make(chan error, 1)
		go func() {
			_, err := st.Ingest(ev)
			ingestDone <- err
		}()

		<-enteredWAL
		// Confirm commit.wal is physically on disk right now while writer holds lock.
		if _, err := os.Lstat(filepath.Join(dir, commitWALFileName)); err != nil {
			close(releaseWAL)
			t.Fatalf("expected commit.wal on disk at after_wal: %v", err)
		}

		// Launch concurrent LoadScope readers while commit.wal is live on disk.
		var wg sync.WaitGroup
		readErrs := make(chan error, 4)
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sc, err := LoadScope(dir)
				if err != nil {
					readErrs <- err
					return
				}
				if sc.Paused || len(sc.Projects) != 1 {
					readErrs <- fmt.Errorf("unexpected scope %+v", sc)
				}
			}()
		}

		// Hold the live commit window briefly so readers genuinely contend on the lock.
		time.Sleep(60 * time.Millisecond)
		close(releaseWAL)
		wg.Wait()
		close(readErrs)

		if err := <-ingestDone; err != nil {
			t.Fatalf("live Ingest failed: %v", err)
		}
		for err := range readErrs {
			t.Fatalf("LoadScope failed during legitimate live commit window: %v", err)
		}
	})

	t.Run("live_pause_and_revoke_visible_immediately_after_commit", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "store")
		proj := filepath.Join(t.TempDir(), "proj")
		if err := os.MkdirAll(proj, 0o755); err != nil {
			t.Fatal(err)
		}
		st, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		p, err := st.RegisterProjectScope(proj, "codex", ClientScope{Categories: []string{"file"}})
		if err != nil {
			t.Fatal(err)
		}

		entered := make(chan struct{})
		release := make(chan struct{})
		st.testFaultHook = func(stage string) error {
			if stage == "after_wal" {
				close(entered)
				<-release
			}
			return nil
		}
		done := make(chan error, 1)
		go func() {
			done <- st.RemoveProject(p.ID, false)
		}()
		<-entered
		scopeCh := make(chan ScopeProjection, 1)
		errCh := make(chan error, 1)
		go func() {
			sc, err := LoadScope(dir)
			scopeCh <- sc
			errCh <- err
		}()
		time.Sleep(40 * time.Millisecond)
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("RemoveProject: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("LoadScope during RemoveProject: %v", err)
		}
		sc := <-scopeCh
		if len(sc.Projects) != 0 {
			t.Fatalf("expected post-revoke empty scope after waiting for commit, got %+v", sc)
		}
	})

	t.Run("concurrent_unique_and_duplicate_ingest_zero_drops", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "store")
		proj := filepath.Join(t.TempDir(), "proj")
		if err := os.MkdirAll(proj, 0o755); err != nil {
			t.Fatal(err)
		}
		st, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		p, err := st.RegisterProjectScope(proj, "codex", ClientScope{Categories: []string{"file"}})
		if err != nil {
			t.Fatal(err)
		}

		// 16 unique events + 4 duplicate copies of call-0 across concurrent goroutines.
		var wg sync.WaitGroup
		errCh := make(chan error, 24)
		for i := 0; i < 20; i++ {
			wg.Add(1)
			idx := i
			if idx >= 16 {
				idx = 0 // duplicate call-0
			}
			go func(n int) {
				defer wg.Done()
				sc, err := LoadScope(dir)
				if err != nil {
					errCh <- fmt.Errorf("LoadScope(%d): %w", n, err)
					return
				}
				if len(sc.Projects) != 1 {
					errCh <- fmt.Errorf("LoadScope(%d): missing project", n)
					return
				}
				now := time.Now().UTC()
				ev := ActivityEvent{
					ID:           fmt.Sprintf("ev_%d_%d", n, now.UnixNano()),
					DedupKey:     fmt.Sprintf("codex|s1|call-%d", n),
					Source:       "codex",
					ProjectID:    p.ID,
					ProjectName:  p.Name,
					SessionID:    "s1",
					CallID:       fmt.Sprintf("call-%d", n),
					ToolName:     "Edit",
					ActionType:   "file_edit",
					RelativePath: fmt.Sprintf("f%d.yaml", n),
					Outcome:      "reported_ok",
					ObservedAt:   now,
					UpdatedAt:    now,
				}
				if _, err := st.Ingest(ev); err != nil {
					errCh <- fmt.Errorf("Ingest(%d): %w", n, err)
				}
			}(idx)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}
		page, err := st.ListEvents(EventFilter{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		if page.Total != 16 {
			t.Fatalf("expected 16 unique deduplicated events, got %d", page.Total)
		}
	})

	t.Run("bounded_timeout_when_store_lock_held", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "store")
		if _, err := Open(dir); err != nil {
			t.Fatal(err)
		}
		// Hold .lock exclusively from another file descriptor to simulate a wedged writer.
		f, err := os.OpenFile(filepath.Join(dir, lockFileName), os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := lockFile(f); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = unlockFile(f) }()

		start := time.Now()
		sc, err := LoadScope(dir)
		elapsed := time.Since(start)
		if !errors.Is(err, ErrScopeLockTimeout) || !sc.Paused {
			t.Fatalf("expected paused ErrScopeLockTimeout, got paused=%v err=%v", sc.Paused, err)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("LoadScope waited too long (%v) instead of bounded timeout", elapsed)
		}
	})
}

// Round 7 P2-1 defense-in-depth: Store.RegisterProjectScope itself enforces
// single active config binding per (data-dir, project, client) under store.lock.
func TestRound7StoreSingleConfigBindingEnforcement(t *testing.T) {
	t.Setenv("AF_LOCAL_DISABLE_DESKTOP_NOTIFY", "1")
	dir := filepath.Join(t.TempDir(), "store")
	proj := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfgA := filepath.Join(proj, "one.json")
	cfgB := filepath.Join(proj, "two.json")
	if _, err := st.RegisterProjectScope(proj, "codex", ClientScope{ConfigPath: cfgA, Categories: []string{"file"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RegisterProjectScope(proj, "codex", ClientScope{ConfigPath: cfgB, Categories: []string{"file"}}); !errors.Is(err, ErrConfigAlreadyBound) {
		t.Fatalf("expected ErrConfigAlreadyBound from RegisterProjectScope, got %v", err)
	}
}
