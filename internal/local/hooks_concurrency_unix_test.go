//go:build !js && unix

package local

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProcessHookIngestIPCPendingTxDoesNotFallbackToSpool(t *testing.T) {
	t.Setenv("AF_LOCAL_DISABLE_DESKTOP_NOTIFY", "1")
	root, err := os.MkdirTemp("", "af-ipc-wal-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	proj := filepath.Join(root, "proj")
	dir := filepath.Join(root, "data")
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
	stopIPC, err := st.StartIngestIPC()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = stopIPC(ctx)
	}()

	// Simulate an uncommitted hook-tx.wal journal on disk.
	walPath := filepath.Join(dir, HookTxWALFileName)
	if err := os.WriteFile(walPath, []byte(`{"schema_version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(walPath)

	raw, _ := json.Marshal(map[string]any{
		"session_id":      "s1",
		"cwd":             proj,
		"hook_event_name": "PostToolUse",
		"tool_name":       "Edit",
		"tool_use_id":     "call-wal-1",
		"tool_input":      map[string]any{"file_path": filepath.Join(proj, "a.go")},
		"tool_response":   map[string]any{"status": "ok"},
	})
	_, err = ProcessHookIngest(dir, "codex", proj, raw, false, time.Now().UTC())
	if !errors.Is(err, ErrPendingTransaction) {
		t.Fatalf("expected ErrPendingTransaction from live IPC with pending hook-tx.wal, got %v", err)
	}

	// Spool MUST remain empty (no fallback on ErrPendingTransaction).
	entries, err := os.ReadDir(st.SpoolDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".json" {
			t.Fatalf("expected 0 spool files on ErrPendingTransaction, found %s", e.Name())
		}
	}
}

func TestProcessHookIngestStaleSocketFallbackReChecksPause(t *testing.T) {
	t.Setenv("AF_LOCAL_DISABLE_DESKTOP_NOTIFY", "1")
	root, err := os.MkdirTemp("", "af-ipc-stale-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	proj := filepath.Join(root, "proj")
	dir := filepath.Join(root, "data")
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

	// Create a Unix socket that immediately accepts and closes (simulating a dying daemon
	// right as scope transitions to paused).
	sockPath, err := resolveSocketPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	// Pause project in background as soon as connection arrives, then drop connection
	// so SendToIngestIPC fails and triggers fallback recheck.
	connected := make(chan struct{})
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		close(connected)
		_ = st.SetPaused(proj, true)
		_ = conn.Close()
	}()

	raw, _ := json.Marshal(map[string]any{
		"session_id":      "s1",
		"cwd":             proj,
		"hook_event_name": "PostToolUse",
		"tool_name":       "Edit",
		"tool_use_id":     "call-stale-1",
		"tool_input":      map[string]any{"file_path": filepath.Join(proj, "a.go")},
		"tool_response":   map[string]any{"status": "ok"},
	})
	out, err := ProcessHookIngest(dir, "codex", proj, raw, false, time.Now().UTC())
	if err != nil {
		t.Fatalf("expected clean suppression on fallback recheck, got err=%v", err)
	}
	select {
	case <-connected:
	default:
		t.Fatal("IPC socket did not receive connection before fallback")
	}
	if out.Mode != "suppressed" {
		t.Fatalf("expected Mode=suppressed after pause during IPC disconnect, got %+v", out)
	}

	entries, err := os.ReadDir(st.SpoolDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".json" {
			t.Fatalf("expected 0 spool files after suppressed fallback, found %s", e.Name())
		}
	}
}
