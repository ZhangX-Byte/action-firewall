//go:build !js

package local

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Round 9 P2-1: Concurrent producers racing for the last remaining file slot
// (999 + 8 concurrent) or last remaining byte budget (MaxSpoolBytes) MUST
// strictly enforce MaxSpoolFiles and MaxSpoolBytes atomically without deadlock
// and without duplicating health drop counters inside EnqueueSpool.
func TestRound9SpoolQuotaAtomicConcurrency(t *testing.T) {
	t.Setenv("AF_LOCAL_DISABLE_DESKTOP_NOTIFY", "1")

	t.Run("file_count_boundary_concurrent_race", func(t *testing.T) {
		root := t.TempDir()
		proj := filepath.Join(root, "proj")
		dir := filepath.Join(root, "store")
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

		now := time.Now().UTC()
		makeEv := func(callID string) ActivityEvent {
			return ActivityEvent{
				ID:           "ev_" + callID,
				DedupKey:     "codex|s1|" + callID,
				Source:       "codex",
				ProjectID:    p.ID,
				ProjectName:  p.Name,
				SessionID:    "s1",
				CallID:       callID,
				ToolName:     "Edit",
				ActionType:   "file_edit",
				RelativePath: "sample.yml",
				Outcome:      "reported_ok",
				ObservedAt:   now,
				UpdatedAt:    now,
			}
		}

		// Seed 999 spool files.
		for i := 0; i < MaxSpoolFiles-1; i++ {
			b, err := json.Marshal(makeEv(fmt.Sprintf("seed-%d", i)))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(st.SpoolDir(), fmt.Sprintf("seed-%04d.json", i)), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		const racers = 8
		start := make(chan struct{})
		var okCount, fullCount, otherErrCount atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				mode, err := DeliverEvent(dir, makeEv(fmt.Sprintf("race-%d", idx)))
				switch {
				case err == nil && mode == "spool":
					okCount.Add(1)
				case errors.Is(err, ErrSpoolFull):
					fullCount.Add(1)
				default:
					otherErrCount.Add(1)
					t.Errorf("racer %d unexpected mode=%q err=%v", idx, mode, err)
				}
			}(i)
		}
		close(start)
		wg.Wait()

		if okCount.Load() != 1 || fullCount.Load() != racers-1 || otherErrCount.Load() != 0 {
			t.Fatalf("expected 1 accepted / %d ErrSpoolFull / 0 other, got %d / %d / %d",
				racers-1, okCount.Load(), fullCount.Load(), otherErrCount.Load())
		}
		entries, err := os.ReadDir(st.SpoolDir())
		if err != nil {
			t.Fatal(err)
		}
		jsonFiles := 0
		for _, e := range entries {
			if filepath.Ext(e.Name()) == ".json" {
				jsonFiles++
			}
		}
		if jsonFiles != MaxSpoolFiles {
			t.Fatalf("expected exactly %d spool files, got %d", MaxSpoolFiles, jsonFiles)
		}
		// EnqueueSpool itself MUST NOT write ingest-health.json (single counting layer in CLI caller).
		if _, err := os.Lstat(filepath.Join(dir, healthFileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no hidden sidecar health write from EnqueueSpool, got err=%v", err)
		}
		if _, err := st.DrainSpool(); err != nil {
			t.Fatal(err)
		}
		page, err := st.ListEvents(EventFilter{Limit: 1})
		if err != nil || page.Total != MaxSpoolFiles {
			t.Fatalf("expected %d unique drained events, got total=%d err=%v", MaxSpoolFiles, page.Total, err)
		}
	})

	t.Run("byte_quota_boundary_concurrent_race", func(t *testing.T) {
		root := t.TempDir()
		proj := filepath.Join(root, "proj")
		dir := filepath.Join(root, "store")
		if err := os.MkdirAll(proj, 0o755); err != nil {
			t.Fatal(err)
		}
		st, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		p, err := st.RegisterProjectScope(proj, "claude-code", ClientScope{Categories: []string{"file"}})
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		makeEv := func(callID string) ActivityEvent {
			return ActivityEvent{
				ID:           "ev_" + callID,
				DedupKey:     "claude-code|s1|" + callID,
				Source:       "claude-code",
				ProjectID:    p.ID,
				ProjectName:  p.Name,
				SessionID:    "s1",
				CallID:       callID,
				ToolName:     "Edit",
				ActionType:   "file_edit",
				RelativePath: "sample.yml",
				Outcome:      "reported_ok",
				ObservedAt:   now,
				UpdatedAt:    now,
			}
		}

		sampleBytes, err := json.Marshal(makeEv("race-0"))
		if err != nil {
			t.Fatal(err)
		}
		reserve := int64(len(sampleBytes)) + 32

		// Seed 995 padded valid JSON files leaving exact room for strictly 1 event.
		const seedCount = 995
		var rawList [][]byte
		var rawSum int64
		for i := 0; i < seedCount; i++ {
			b, err := json.Marshal(makeEv(fmt.Sprintf("seed-%d", i)))
			if err != nil {
				t.Fatal(err)
			}
			rawList = append(rawList, b)
			rawSum += int64(len(b))
		}
		needPad := int64(MaxSpoolBytes) - reserve - rawSum
		perFile := needPad / seedCount
		rem := needPad % seedCount
		for i, b := range rawList {
			pad := perFile
			if int64(i) < rem {
				pad++
			}
			padded := append(b, bytes.Repeat([]byte(" "), int(pad))...)
			if err := os.WriteFile(filepath.Join(st.SpoolDir(), fmt.Sprintf("seed-%04d.json", i)), padded, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		const racers = 8
		start := make(chan struct{})
		var okCount, fullCount atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				mode, err := DeliverEvent(dir, makeEv(fmt.Sprintf("race-%d", idx)))
				switch {
				case err == nil && mode == "spool":
					okCount.Add(1)
				case errors.Is(err, ErrSpoolFull):
					fullCount.Add(1)
				default:
					t.Errorf("racer %d unexpected mode=%q err=%v", idx, mode, err)
				}
			}(i)
		}
		close(start)
		wg.Wait()

		if okCount.Load() != 1 || fullCount.Load() != racers-1 {
			t.Fatalf("expected 1 accepted / %d ErrSpoolFull, got %d / %d", racers-1, okCount.Load(), fullCount.Load())
		}
		entries, _ := os.ReadDir(st.SpoolDir())
		var totalBytes int64
		jsonFiles := 0
		for _, e := range entries {
			if filepath.Ext(e.Name()) == ".json" {
				jsonFiles++
				if fi, err := e.Info(); err == nil {
					totalBytes += fi.Size()
				}
			}
		}
		if jsonFiles != seedCount+1 || totalBytes > MaxSpoolBytes {
			t.Fatalf("byte quota violated: files=%d (want %d) bytes=%d (limit %d)", jsonFiles, seedCount+1, totalBytes, MaxSpoolBytes)
		}
	})

	t.Run("concurrent_deliver_and_drain_no_deadlock", func(t *testing.T) {
		root := t.TempDir()
		proj := filepath.Join(root, "proj")
		dir := filepath.Join(root, "store")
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
		now := time.Now().UTC()
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				ev := ActivityEvent{
					ID:           fmt.Sprintf("ev_cd_%d", idx),
					DedupKey:     fmt.Sprintf("codex|s1|cd-%d", idx),
					Source:       "codex",
					ProjectID:    p.ID,
					ProjectName:  p.Name,
					SessionID:    "s1",
					CallID:       fmt.Sprintf("cd-%d", idx),
					ToolName:     "Edit",
					ActionType:   "file_edit",
					RelativePath: fmt.Sprintf("f%d.go", idx),
					Outcome:      "reported_ok",
					ObservedAt:   now,
					UpdatedAt:    now,
				}
				if _, err := DeliverEvent(dir, ev); err != nil {
					t.Errorf("DeliverEvent(%d): %v", idx, err)
				}
			}(i)
		}
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := st.DrainSpool(); err != nil {
					t.Errorf("DrainSpool: %v", err)
				}
			}()
		}
		wg.Wait()
		if _, err := st.DrainSpool(); err != nil {
			t.Fatal(err)
		}
		page, err := st.ListEvents(EventFilter{Limit: 100})
		if err != nil || page.Total != 16 {
			t.Fatalf("expected 16 unique events after concurrent deliver+drain, got total=%d err=%v", page.Total, err)
		}
	})
}
