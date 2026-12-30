//go:build !js

package local

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIngestBatchMixedAuthAndDedup(t *testing.T) {
	t.Setenv("AF_LOCAL_DISABLE_DESKTOP_NOTIFY", "1")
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

	// Create and delete one event to verify tombstoned events in a batch stay suppressed.
	delEv := ActivityEvent{
		ID: "ev_del", DedupKey: "codex|s1|del-1", Source: "codex",
		ProjectID: p.ID, ProjectName: p.Name, SessionID: "s1", CallID: "del-1",
		ToolName: "Edit", ActionType: "file_edit", RelativePath: "a.go",
		Outcome: "reported_ok", ObservedAt: now, UpdatedAt: now,
	}
	if _, err := st.Ingest(delEv); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteEvent("ev_del"); err != nil {
		t.Fatal(err)
	}

	batch := []ActivityEvent{
		{
			ID: "ev_1", DedupKey: "codex|s1|c1", Source: "codex",
			ProjectID: p.ID, ProjectName: p.Name, SessionID: "s1", CallID: "c1",
			ToolName: "Edit", ActionType: "file_edit", RelativePath: "one.go",
			Outcome: "reported_ok", ObservedAt: now, UpdatedAt: now,
		},
		// Duplicate of c1 in the same batch -> merged, no duplicate event.
		{
			ID: "ev_1_dup", DedupKey: "codex|s1|c1", Source: "codex",
			ProjectID: p.ID, ProjectName: p.Name, SessionID: "s1", CallID: "c1",
			ToolName: "Edit", ActionType: "file_edit", RelativePath: "one.go",
			Outcome: "reported_ok", ObservedAt: now, UpdatedAt: now,
		},
		// Outside tool scope (terminal when only file is authorized) -> suppressed.
		{
			ID: "ev_term", DedupKey: "codex|s1|c_term", Source: "codex",
			ProjectID: p.ID, ProjectName: p.Name, SessionID: "s1", CallID: "c_term",
			ToolName: "Bash", ActionType: "terminal",
			Outcome: "reported_ok", ObservedAt: now, UpdatedAt: now,
		},
		// Tombstoned event -> suppressed.
		delEv,
		// Second valid event -> persisted.
		{
			ID: "ev_2", DedupKey: "codex|s1|c2", Source: "codex",
			ProjectID: p.ID, ProjectName: p.Name, SessionID: "s1", CallID: "c2",
			ToolName: "Edit", ActionType: "file_edit", RelativePath: "two.go",
			Outcome: "reported_ok", ObservedAt: now, UpdatedAt: now,
		},
	}

	results, err := st.IngestBatch(batch)
	if err != nil {
		t.Fatalf("IngestBatch: %v", err)
	}
	if len(results) != len(batch) {
		t.Fatalf("expected %d results, got %d", len(batch), len(results))
	}
	if results[0].Suppressed || results[4].Suppressed {
		t.Fatalf("valid events should not be suppressed: %+v", results)
	}
	if !results[1].Duplicate {
		t.Fatalf("expected duplicate flag on second c1: %+v", results[1])
	}
	if !results[2].Suppressed || !results[3].Suppressed {
		t.Fatalf("expected out-of-scope and tombstoned events suppressed: %+v", results)
	}

	page, err := st.ListEvents(EventFilter{Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 2 {
		t.Fatalf("expected exactly 2 persisted events, got %d: %+v", page.Total, page.Items)
	}
}

func TestEnqueueSpoolCleansTempOnFull(t *testing.T) {
	t.Setenv("AF_LOCAL_DISABLE_DESKTOP_NOTIFY", "1")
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
	for i := 0; i < MaxSpoolFiles; i++ {
		ev := ActivityEvent{
			ID: fmt.Sprintf("s_%d", i), DedupKey: fmt.Sprintf("codex|s1|seed-%d", i),
			Source: "codex", ProjectID: p.ID, ProjectName: p.Name,
			SessionID: "s1", CallID: fmt.Sprintf("seed-%d", i),
			ToolName: "Edit", ActionType: "file_edit", RelativePath: "a.go",
			Outcome: "reported_ok", ObservedAt: now, UpdatedAt: now,
		}
		b, _ := json.Marshal(ev)
		if err := os.WriteFile(filepath.Join(st.SpoolDir(), fmt.Sprintf("seed-%04d.json", i)), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	overflow := ActivityEvent{
		ID: "overflow", DedupKey: "codex|s1|overflow", Source: "codex",
		ProjectID: p.ID, ProjectName: p.Name, SessionID: "s1", CallID: "overflow",
		ToolName: "Edit", ActionType: "file_edit", RelativePath: "b.go",
		Outcome: "reported_ok", ObservedAt: now, UpdatedAt: now,
	}
	if err := EnqueueSpool(dir, overflow); !errors.Is(err, ErrSpoolFull) {
		t.Fatalf("expected ErrSpoolFull, got %v", err)
	}
	entries, err := os.ReadDir(st.SpoolDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".af-tmp-") {
			t.Fatalf("expected temp file cleaned up after ErrSpoolFull, found %s", e.Name())
		}
	}
}
