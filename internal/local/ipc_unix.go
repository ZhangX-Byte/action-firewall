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
	"sync"
	"time"
)

const (
	ipcMaxBatchSize   = 64
	ipcBatchQueueSize = 256
)

type ipcIngestResp struct {
	res IngestResult
	err error
}

type ipcIngestReq struct {
	ev   ActivityEvent
	resp chan ipcIngestResp
}

type ipcBatcher struct {
	store  *Store
	mu     sync.RWMutex
	closed bool
	ch     chan ipcIngestReq
	done   chan struct{}
}

func newIPCBatcher(s *Store) *ipcBatcher {
	b := &ipcBatcher{
		store: s,
		ch:    make(chan ipcIngestReq, ipcBatchQueueSize),
		done:  make(chan struct{}),
	}
	go b.run()
	return b
}

func (b *ipcBatcher) submit(ctx context.Context, ev ActivityEvent) (IngestResult, error) {
	req := ipcIngestReq{
		ev:   ev,
		resp: make(chan ipcIngestResp, 1),
	}
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return IngestResult{}, errors.New("local ingest socket shutting down")
	}
	select {
	case b.ch <- req:
		b.mu.RUnlock()
	case <-ctx.Done():
		b.mu.RUnlock()
		return IngestResult{}, ctx.Err()
	}
	select {
	case r := <-req.resp:
		return r.res, r.err
	case <-ctx.Done():
		return IngestResult{}, ctx.Err()
	}
}

func (b *ipcBatcher) run() {
	defer close(b.done)
	batch := make([]ipcIngestReq, 0, ipcMaxBatchSize)
	evs := make([]ActivityEvent, 0, ipcMaxBatchSize)
	for first := range b.ch {
		batch = append(batch[:0], first)
		evs = append(evs[:0], first.ev)
	drain:
		for len(batch) < ipcMaxBatchSize {
			select {
			case req, ok := <-b.ch:
				if !ok {
					break drain
				}
				batch = append(batch, req)
				evs = append(evs, req.ev)
			default:
				break drain
			}
		}
		results, err := b.store.IngestBatch(evs)
		for i, req := range batch {
			if err != nil {
				req.resp <- ipcIngestResp{err: err}
				continue
			}
			var r IngestResult
			if i < len(results) {
				r = results[i]
			}
			req.resp <- ipcIngestResp{res: r}
		}
	}
}

func (b *ipcBatcher) closeAndWait() {
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		close(b.ch)
	}
	b.mu.Unlock()
	<-b.done
}

func hasLiveIngestIPC(absDir string) bool {
	sockPath, err := resolveSocketPath(absDir)
	if err != nil {
		return false
	}
	info, err := os.Lstat(sockPath)
	return err == nil && info.Mode()&os.ModeSocket != 0
}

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
// settings, rule, or delete access. Concurrent POST /ingest calls coalesce
// through an in-process group-commit batcher so high-concurrency hook bursts
// share atomic WAL commits without adding delay to single events.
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

	batcher := newIPCBatcher(s)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /ingest", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
		var ev ActivityEvent
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			http.Error(w, `{"error":"invalid_event"}`, http.StatusBadRequest)
			return
		}
		if err := ValidateEventInput(&ev); err != nil || ev.ProjectID == "" || ev.DedupKey == "" {
			http.Error(w, `{"error":"invalid_event"}`, http.StatusBadRequest)
			return
		}
		res, err := batcher.submit(r.Context(), ev)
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
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       8 * time.Second,
		WriteTimeout:      8 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()

	stop := func(ctx context.Context) error {
		err := srv.Shutdown(ctx)
		if err != nil {
			_ = srv.Close()
		}
		batcher.closeAndWait()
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
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 1 * time.Second}).DialContext(ctx, "unix", sockPath)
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
