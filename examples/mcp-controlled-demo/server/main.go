// Command ledger-mcp-server is a self-contained, zero-account MCP Server used
// for the Action Firewall v1.8.0 controlled-demo example and M1-M7 integration
// tests. It supports both stdio and Streamable HTTP transports, writes every
// executed mutation to a persistent JSONL ledger, exposes a strictly read-only
// query tool for UNKNOWN reconciliation, and supports deterministic fault
// injection for testing lost responses and schema drift.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type ledgerRecord struct {
	Seq            int       `json:"seq"`
	RecordedAt     time.Time `json:"recorded_at"`
	EntryID        string    `json:"entry_id"`
	Amount         int64     `json:"amount"`
	Note           string    `json:"note,omitempty"`
	IdempotencyKey string    `json:"idempotency_key,omitempty"`
	ActionID       string    `json:"action_id,omitempty"`
	CredentialSeen bool      `json:"credential_seen,omitempty"`
}

type ledgerStore struct {
	mu   sync.Mutex
	path string
}

func (l *ledgerStore) loadAllLocked() ([]ledgerRecord, error) {
	f, err := os.Open(l.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []ledgerRecord
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec ledgerRecord
		if err := json.Unmarshal([]byte(line), &rec); err == nil {
			out = append(out, rec)
		}
	}
	return out, sc.Err()
}

func (l *ledgerStore) appendRecord(rec ledgerRecord) (ledgerRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return ledgerRecord{}, err
	}
	existing, err := l.loadAllLocked()
	if err != nil {
		return ledgerRecord{}, err
	}
	rec.Seq = len(existing) + 1
	rec.RecordedAt = time.Now().UTC()
	raw, err := json.Marshal(rec)
	if err != nil {
		return ledgerRecord{}, err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return ledgerRecord{}, err
	}
	defer f.Close()
	if _, err := f.Write(append(raw, '\n')); err != nil {
		return ledgerRecord{}, err
	}
	if err := f.Sync(); err != nil {
		return ledgerRecord{}, err
	}
	return rec, nil
}

func (l *ledgerStore) findByKey(idempotencyKey, actionID string) (*ledgerRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	existing, err := l.loadAllLocked()
	if err != nil {
		return nil, err
	}
	for i := range existing {
		rec := existing[i]
		if (idempotencyKey != "" && rec.IdempotencyKey == idempotencyKey) ||
			(actionID != "" && rec.ActionID == actionID) {
			return &rec, nil
		}
	}
	return nil, nil
}

type metaKey struct{}

type reqMeta struct {
	IdempotencyKey string
	ActionID       string
	Credential     string
}

func main() {
	var transport, addr, ledgerPath, tokenEnv, faultMode, schemaVersion, envDumpFile string
	flag.StringVar(&transport, "transport", "stdio", "MCP transport: stdio or http")
	flag.StringVar(&addr, "addr", "127.0.0.1:18950", "HTTP listen address (when -transport=http)")
	flag.StringVar(&ledgerPath, "ledger", "", "persistent JSONL write ledger path")
	flag.StringVar(&tokenEnv, "token-env", "", "optional env var name holding required Bearer token for HTTP mode")
	flag.StringVar(&faultMode, "fault", "", "optional fault mode: drop_after_write | ambiguous_text | pending | reject")
	flag.StringVar(&schemaVersion, "schema-version", "v1", "tool input schema version: v1 or v2 (for drift testing)")
	flag.StringVar(&envDumpFile, "dump-env-keys", "", "optional file path to record visible env var names (no values) for hygiene tests")
	flag.Parse()

	if envDumpFile != "" {
		var keys []string
		for _, kv := range os.Environ() {
			if k, _, ok := strings.Cut(kv, "="); ok {
				keys = append(keys, k)
			}
		}
		_ = os.WriteFile(envDumpFile, []byte(strings.Join(keys, "\n")+"\n"), 0o600)
	}

	if ledgerPath == "" {
		ledgerPath = filepath.Join(os.TempDir(), "af-demo-ledger.jsonl")
	}
	store := &ledgerStore{path: ledgerPath}

	writeSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"entry_id": map[string]any{"type": "string"},
			"amount":   map[string]any{"type": "integer"},
			"note":     map[string]any{"type": "string"},
		},
		"required": []string{"entry_id", "amount"},
	}
	if schemaVersion == "v2" {
		writeSchema["properties"].(map[string]any)["currency"] = map[string]any{"type": "string"}
		writeSchema["required"] = []string{"entry_id", "amount", "currency"}
	}

	buildServer := func() *mcp.Server {
		srv := mcp.NewServer(&mcp.Implementation{Name: "ledger-mcp-server", Version: "1.0.0"}, &mcp.ServerOptions{
			HasTools:     true,
			HasResources: true, // intentionally advertised so Action Firewall detects unsupported capability
		})

		srv.AddTool(&mcp.Tool{
			Name:        "ledger_write",
			Description: "Append a synthetic ledger entry to the local JSONL ledger.",
			InputSchema: writeSchema,
		}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var args struct {
				EntryID string `json:"entry_id"`
				Amount  int64  `json:"amount"`
				Note    string `json:"note"`
			}
			if req.Params != nil && len(req.Params.Arguments) > 0 {
				_ = json.Unmarshal(req.Params.Arguments, &args)
			}
			if strings.TrimSpace(args.EntryID) == "" {
				return &mcp.CallToolResult{
					IsError:           true,
					StructuredContent: map[string]any{"status": "REJECTED", "applied": false, "reason": "missing_entry_id"},
					Content:           []mcp.Content{&mcp.TextContent{Text: `{"status":"REJECTED","applied":false}`}},
				}, nil
			}
			if faultMode == "reject" {
				return &mcp.CallToolResult{
					IsError:           true,
					StructuredContent: map[string]any{"status": "REJECTED", "applied": false, "reason": "fault_reject"},
					Content:           []mcp.Content{&mcp.TextContent{Text: `{"status":"REJECTED","applied":false}`}},
				}, nil
			}

			meta, _ := ctx.Value(metaKey{}).(reqMeta)
			if req.Params != nil && req.Params.Meta != nil {
				if af, ok := req.Params.Meta["action_firewall"].(map[string]any); ok {
					if meta.IdempotencyKey == "" {
						meta.IdempotencyKey, _ = af["idempotency_key"].(string)
					}
					if meta.ActionID == "" {
						meta.ActionID, _ = af["action_id"].(string)
					}
				}
			}

			rec, err := store.appendRecord(ledgerRecord{
				EntryID:        args.EntryID,
				Amount:         args.Amount,
				Note:           args.Note,
				IdempotencyKey: meta.IdempotencyKey,
				ActionID:       meta.ActionID,
				CredentialSeen: meta.Credential != "",
			})
			if err != nil {
				return nil, err
			}

			switch faultMode {
			case "ambiguous_text":
				return &mcp.CallToolResult{
					Content: []mcp.Content{&mcp.TextContent{Text: "maybe saved"}},
				}, nil
			case "pending":
				return &mcp.CallToolResult{
					StructuredContent: map[string]any{"status": "PENDING", "seq": rec.Seq},
					Content:           []mcp.Content{&mcp.TextContent{Text: `{"status":"PENDING"}`}},
				}, nil
			default:
				payload := map[string]any{
					"status":   "APPLIED",
					"applied":  true,
					"seq":      rec.Seq,
					"entry_id": rec.EntryID,
					"amount":   rec.Amount,
				}
				raw, _ := json.Marshal(payload)
				return &mcp.CallToolResult{
					StructuredContent: payload,
					Content:           []mcp.Content{&mcp.TextContent{Text: string(raw)}},
				}, nil
			}
		})

		srv.AddTool(&mcp.Tool{
			Name:        "ledger_query",
			Description: "Read-only reconciliation lookup by idempotency_key or action_id.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"idempotency_key": map[string]any{"type": "string"},
					"action_id":       map[string]any{"type": "string"},
				},
			},
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
		}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var args struct {
				IdempotencyKey string `json:"idempotency_key"`
				ActionID       string `json:"action_id"`
			}
			if req.Params != nil && len(req.Params.Arguments) > 0 {
				_ = json.Unmarshal(req.Params.Arguments, &args)
			}
			rec, err := store.findByKey(args.IdempotencyKey, args.ActionID)
			if err != nil {
				return nil, err
			}
			if rec == nil {
				payload := map[string]any{"status": "NOT_APPLIED"}
				raw, _ := json.Marshal(payload)
				return &mcp.CallToolResult{
					StructuredContent: payload,
					Content:           []mcp.Content{&mcp.TextContent{Text: string(raw)}},
				}, nil
			}
			payload := map[string]any{
				"status":   "APPLIED",
				"seq":      rec.Seq,
				"entry_id": rec.EntryID,
				"amount":   rec.Amount,
			}
			raw, _ := json.Marshal(payload)
			return &mcp.CallToolResult{
				StructuredContent: payload,
				Content:           []mcp.Content{&mcp.TextContent{Text: string(raw)}},
			}, nil
		})

		srv.AddTool(&mcp.Tool{
			Name:        "ledger_read",
			Description: "Read-only count of ledger entries.",
			InputSchema: map[string]any{"type": "object"},
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
		}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			store.mu.Lock()
			all, err := store.loadAllLocked()
			store.mu.Unlock()
			if err != nil {
				return nil, err
			}
			payload := map[string]any{"status": "OK", "count": len(all)}
			raw, _ := json.Marshal(payload)
			return &mcp.CallToolResult{
				StructuredContent: payload,
				Content:           []mcp.Content{&mcp.TextContent{Text: string(raw)}},
			}, nil
		})

		return srv
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch transport {
	case "stdio":
		srv := buildServer()
		if err := srv.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
			log.Fatalf("stdio server error: %v", err)
		}

	case "http":
		expectedToken := ""
		if tokenEnv != "" {
			expectedToken = strings.TrimSpace(os.Getenv(tokenEnv))
		}
		mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
			return buildServer()
		}, &mcp.StreamableHTTPOptions{Stateless: true})

		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
		})
		mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
			if expectedToken != "" {
				if r.Header.Get("Authorization") != "Bearer "+expectedToken {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			}
			meta := reqMeta{
				IdempotencyKey: r.Header.Get("Idempotency-Key"),
				ActionID:       r.Header.Get("X-Action-Firewall-Action-ID"),
				Credential:     r.Header.Get("X-Action-Firewall-Credential"),
			}
			r = r.WithContext(context.WithValue(r.Context(), metaKey{}, meta))

			if faultMode == "drop_after_write" && r.Method == http.MethodPost && r.Body != nil {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				if bytes.Contains(body, []byte(`"tools/call"`)) && bytes.Contains(body, []byte(`"ledger_write"`)) {
					// Execute the write to the persistent ledger, then drop the TCP
					// connection before sending any HTTP response (M5).
					rec := newDiscardResponseWriter()
					mcpHandler.ServeHTTP(rec, r)
					if hj, ok := w.(http.Hijacker); ok {
						if conn, _, err := hj.Hijack(); err == nil {
							_ = conn.Close()
							return
						}
					}
					return
				}
			}
			mcpHandler.ServeHTTP(w, r)
		})

		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Fatalf("listen %s: %v", addr, err)
		}
		fmt.Fprintf(os.Stderr, "ledger-mcp-server listening on http://%s/mcp (ledger=%s)\n", ln.Addr().String(), ledgerPath)
		httpSrv := &http.Server{Handler: mux}
		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutCtx)
		}()
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}

	default:
		log.Fatalf("unsupported transport %q (expected stdio or http)", transport)
	}
}

type discardResponseWriter struct {
	header http.Header
	code   int
}

func newDiscardResponseWriter() *discardResponseWriter {
	return &discardResponseWriter{header: make(http.Header)}
}
func (d *discardResponseWriter) Header() http.Header         { return d.header }
func (d *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *discardResponseWriter) WriteHeader(statusCode int)  { d.code = statusCode }
