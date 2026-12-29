//go:build unix

package local

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func resolveSocketPath(dataDir string) (string, error) {
	direct := filepath.Join(dataDir, socketFileName)
	// macOS sockaddr_un.sun_path is limited to 104 bytes.
	if len(direct) <= 96 {
		return direct, nil
	}
	sum := sha256.Sum256([]byte(dataDir))
	shortDir := filepath.Join("/tmp", fmt.Sprintf("af-loc-%d", os.Getuid()))
	if err := SafeDir(shortDir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(shortDir, 0o700); err != nil {
		return "", err
	}
	_ = os.Chmod(shortDir, 0o700)
	return filepath.Join(shortDir, hex.EncodeToString(sum[:8])+".sock"), nil
}

// StartIngestIPC exposes a write-only 0600 Unix domain socket inside the
// private data directory. Write access to this socket never grants read,
// settings, rule, or delete access.
func (s *Store) StartIngestIPC() (func(context.Context) error, error) {
	sockPath, err := resolveSocketPath(s.dir)
	if err != nil {
		return nil, err
	}
	// Remove stale socket if it is an actual socket file (never unlink a symlink or regular file).
	if info, err := os.Lstat(sockPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("refusing non-socket at ingest socket path")
		}
		if err := os.Remove(sockPath); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /ingest", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
		var ev ActivityEvent
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			http.Error(w, `{"error":"invalid_event"}`, http.StatusBadRequest)
			return
		}
		if err := ValidateEventInput(&ev); err != nil {
			http.Error(w, `{"error":"invalid_event"}`, http.StatusBadRequest)
			return
		}
		res, err := s.Ingest(ev)
		if err != nil {
			if errors.Is(err, ErrPendingTransaction) {
				http.Error(w, `{"error":"pending_transaction"}`, http.StatusConflict)
				return
			}
			http.Error(w, `{"error":"ingest_failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":           true,
			"merged":       res.Merged,
			"duplicate":    res.Duplicate,
			"suppressed":   res.Suppressed,
			"alerts_added": res.AlertsAdded,
		})
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()

	stop := func(ctx context.Context) error {
		err := srv.Shutdown(ctx)
		_ = os.Remove(sockPath)
		return err
	}
	return stop, nil
}

// SendToIngestIPC attempts to deliver one sanitized event to a running
// `action-firewall local` process over the write-only Unix socket.
func SendToIngestIPC(dataDir string, ev ActivityEvent) error {
	sockPath, err := resolveSocketPath(dataDir)
	if err != nil {
		return err
	}
	info, err := os.Lstat(sockPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return os.ErrNotExist
	}
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 1200 * time.Millisecond,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
	req, err := http.NewRequest(http.MethodPost, "http://local-ingest/ingest", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		return ErrPendingTransaction
	}
	if resp.StatusCode != http.StatusOK {
		return errors.New("local ingest socket rejected event")
	}
	return nil
}
