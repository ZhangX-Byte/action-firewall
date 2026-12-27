package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	actionfirewall "github.com/ZhangX-Byte/action-firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/api"
	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
	"github.com/ZhangX-Byte/action-firewall/internal/webui"
)

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func randomBytesHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

type resettableAuditFile struct {
	mu     sync.Mutex
	path   string
	writer *audit.Writer
	closer func() error
}

func newResettableAuditFile(path string) (*resettableAuditFile, error) {
	w, c, err := audit.NewFile(path)
	if err != nil {
		return nil, err
	}
	return &resettableAuditFile{path: path, writer: w, closer: c}, nil
}

func (r *resettableAuditFile) Append(ev audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.writer == nil {
		return errors.New("audit file is closed")
	}
	return r.writer.Append(ev)
}

func (r *resettableAuditFile) Reset() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closer != nil {
		_ = r.closer()
		r.closer = nil
	}
	if err := os.WriteFile(r.path, nil, 0o600); err != nil {
		return fmt.Errorf("truncate demo audit file: %w", err)
	}
	w, c, err := audit.NewFile(r.path)
	if err != nil {
		return err
	}
	r.writer = w
	r.closer = c
	return nil
}

// For the private temporary demo mirror only, sync the ten initial
// submissions together before exposing the round. The same JSONL writer
// formats every event. Explicit audit files keep per-event durability.
func (r *resettableAuditFile) writeSamples(run func() error) error {
	f, err := os.OpenFile(r.path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	r.mu.Lock()
	original := r.writer
	r.writer = audit.New(f)
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.writer = original
		r.mu.Unlock()
		_ = f.Close()
	}()
	return errors.Join(run(), f.Sync())
}

func (r *resettableAuditFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closer != nil {
		err := r.closer()
		r.closer = nil
		r.writer = nil
		return err
	}
	return nil
}

func registerEmbeddedRefund(svc *firewall.Service, factEndpoint, factToken, execEndpoint string) error {
	defBytes, err := actionfirewall.DefaultAssets.ReadFile("examples/refund-demo/action-definition.yaml")
	if err != nil {
		return fmt.Errorf("read embedded action definition: %w", err)
	}
	def, err := envelope.LoadActionDefinition(defBytes, staging.IsKnownCounter)
	if err != nil {
		return fmt.Errorf("parse embedded action definition: %w", err)
	}
	polBytes, err := actionfirewall.DefaultAssets.ReadFile("policies/refund.yaml")
	if err != nil {
		return fmt.Errorf("read embedded refund policy: %w", err)
	}
	engine, err := policy.Compile(polBytes, def)
	if err != nil {
		return fmt.Errorf("compile embedded refund policy: %w", err)
	}
	reg := firewall.ActionRegistration{
		Engine:     engine,
		PolicyPath: "embedded:policies/refund.yaml",
		PolicyYAML: polBytes,
		Facts: demoFacts{facts.HTTPProvider{
			Endpoint: factEndpoint,
			Token:    factToken,
			Rules:    facts.Rules{MaxAge: 2 * time.Minute, MaxSkew: 5 * time.Second, RequireAll: true},
		}},
		Executor: executor.HTTPExecutor{
			Endpoint: execEndpoint,
		},
	}
	if svc.DemoMode() {
		watchEng, err := watch.Compile([]byte(demoRefundWatchesYAML), def)
		if err != nil {
			return fmt.Errorf("compile embedded refund watches: %w", err)
		}
		reg.Watches = watchEng
		reg.WatchesPath = "builtin:demo-refund-watches"
		reg.WatchesYAML = []byte(demoRefundWatchesYAML)
	}
	return svc.RegisterAction(reg)
}

type demoRuntime struct {
	console    *demoConsole
	handler    http.Handler
	auditPath  string
	apiVersion string
	backendURL string
	factToken  string
	store      *memory.Store
	svc        *firewall.Service
	close      func()
}

// buildDemoRuntime constructs the complete standalone in-memory demo runtime:
//   - isolated demo-only token maps (never reads ACTION_FIREWALL_*_TOKENS env vars)
//   - loopback HTTP demobackend on 127.0.0.1:0
//   - outermost sync.RWMutex serializing POST /api/v1/demo/reset exclusively
//     against all normal requests without re-entrant RLocking on internal
//     demo dispatch.
func buildDemoRuntime(auditPath string) (*demoRuntime, error) {
	credHex, err := randomBytesHex(32)
	if err != nil {
		return nil, err
	}
	factToken, err := randomBytesHex(16)
	if err != nil {
		return nil, err
	}

	resolvedAudit := strings.TrimSpace(auditPath)
	var tempDir string
	if resolvedAudit == "" {
		tempDir, err = os.MkdirTemp("", "action-firewall-demo-*")
		if err != nil {
			return nil, fmt.Errorf("create temp demo dir: %w", err)
		}
		resolvedAudit = filepath.Join(tempDir, "audit.jsonl")
	}
	auditMgr, err := newResettableAuditFile(resolvedAudit)
	if err != nil {
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return nil, fmt.Errorf("open demo audit log: %w", err)
	}

	backend := demobackend.New(factToken, []byte(credHex))
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = auditMgr.Close()
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return nil, fmt.Errorf("listen demo backend: %w", err)
	}
	backendSrv := &http.Server{
		Handler:           backend.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := backendSrv.Serve(backendLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("demo backend error", "error", err)
		}
	}()
	cleanup := func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = backendSrv.Shutdown(shutCtx)
		_ = auditMgr.Close()
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
	}
	uiHandler, err := webui.Handler()
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("init web ui: %w", err)
	}

	rt, err := assembleDemo("http://"+backendLn.Addr().String(), factToken, credHex, auditMgr, api.Options{
		UI: uiHandler,
	})
	if err != nil {
		cleanup()
		return nil, err
	}
	if tempDir != "" {
		rt.console.tempAudit = auditMgr
	}
	rt.auditPath, rt.close = resolvedAudit, cleanup
	return rt, nil
}

type demoAudit interface {
	audit.Sink
	Reset() error
}

// assembleDemo wires both the standalone and per-tab browser demos to the
// same policies, approval pipeline, memory store and reset boundary. The store
// holds the audit log; auditMgr is an optional copy.
func assembleDemo(backendURL, factToken, credHex string, auditMgr demoAudit, opts api.Options) (*demoRuntime, error) {
	idemHex, err := randomBytesHex(32)
	if err != nil {
		return nil, err
	}
	approvalHex, err := randomBytesHex(32)
	if err != nil {
		return nil, err
	}
	// Strictly use isolated local demo identities (ignore production token env vars).
	callerTokens, approverTokens, demoRoles := newDemoTokenMaps()
	callerAuth, err := identity.NewStaticAPIKeys(callerTokens)
	if err != nil {
		return nil, err
	}
	approverAuth, err := identity.NewStaticApproverTokens(approverTokens)
	if err != nil {
		return nil, err
	}

	previewNotify, err := notify.NewPreviewDispatcherWithConfig(demoChannelConfigs())
	if err != nil {
		return nil, err
	}
	memStore := memory.New()
	svc, err := firewall.New(firewall.Config{
		Store:             memStore,
		Audit:             auditMgr,
		IdempotencySecret: []byte(idemHex),
		ApprovalSecret:    []byte(approvalHex),
		CredentialSecret:  []byte(credHex),
		ExecutorID:        "action-firewall-demo",
		FactMaxAge:        2 * time.Minute,
		DemoMode:          true,
		ChannelNotifier:   previewNotify,
	})
	if err != nil {
		return nil, err
	}

	factEndpoint := backendURL + "/facts"
	execEndpoint := backendURL + "/execute"
	downstream := executor.HTTPExecutor{Endpoint: execEndpoint}
	if err := registerDemoSQL(svc, factEndpoint, factToken, downstream); err != nil {
		return nil, err
	}
	if err := registerDemoCIMerge(svc, factEndpoint, factToken, downstream); err != nil {
		return nil, err
	}
	if err := registerEmbeddedRefund(svc, factEndpoint, factToken, execEndpoint); err != nil {
		return nil, err
	}
	if err := registerDemoSettlement(svc, factEndpoint, factToken, downstream); err != nil {
		return nil, err
	}

	var apiServer *api.Server
	demoHandler := &httpDemoHandler{
		backendURL: backendURL,
		factToken:  factToken,
		roles:      demoRoles,
		client:     &http.Client{Timeout: 10 * time.Second},
		// Internal demo dispatch calls the raw apiServer.Handler()
		// directly to avoid a second acquisition of the demo guard.
		selfHandle: func() http.Handler { return apiServer.Handler() },
		onReset: func() error {
			memStore.Reset()
			svc.ResetGates()
			svc.ResetEvalStats("")
			if auditMgr == nil {
				return nil
			}
			return auditMgr.Reset()
		},
	}

	apiVer := api.Version
	if version != "" && version != "dev" {
		apiVer = strings.TrimPrefix(version, "v")
	}
	opts.Service = svc
	opts.CallerAuth = callerAuth
	opts.ApproverAuth = approverAuth
	opts.Version = apiVer
	opts.StorageMode = "memory"
	opts.DemoMode = true
	opts.Demo = demoHandler
	opts.Readiness = func(context.Context) error { return nil }
	opts.Fixtures = loadBuiltinFixture
	apiServer, err = api.New(opts)
	if err != nil {
		return nil, err
	}

	dc := &demoConsole{Handler: guardDemo(apiServer.Handler()), demo: demoHandler, svc: svc}
	return &demoRuntime{
		console: dc, handler: dc,
		apiVersion: apiVer,
		backendURL: backendURL,
		factToken:  factToken,
		store:      memStore,
		svc:        svc,
	}, nil
}

func runDemo(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("demo", flag.ContinueOnError)
	addr := flags.String("addr", "127.0.0.1:8080", "HTTP listen address (must be loopback unless --allow-remote is set)")
	allowRemote := flags.Bool("allow-remote", false, "allow binding demo mode to a non-loopback address (NOT recommended)")
	auditPath := flags.String("audit-path", "", "optional JSONL audit log path (defaults to a temporary file removed on exit)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	listenAddr := strings.TrimSpace(*addr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8080"
	}
	if !isLoopbackAddr(listenAddr) {
		if !*allowRemote {
			return fmt.Errorf("refusing to bind demo mode to non-loopback address %q (pass --allow-remote to override)", listenAddr)
		}
		fmt.Fprintf(out, "WARNING: binding in-memory demo mode to non-loopback address %q. Demo mode is NOT for production!\n", listenAddr)
	}

	rt, err := buildDemoRuntime(*auditPath)
	if err != nil {
		return err
	}
	defer rt.close()
	if err := rt.console.start(context.Background()); err != nil {
		return err
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	httpSrv := newHTTPServer(rt.handler, rt.svc.ExecutionBudget())

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	actualURL := "http://" + ln.Addr().String()
	fmt.Fprintf(out, "\n")
	fmt.Fprintf(out, "  Action Firewall %s\n", rt.apiVersion)
	fmt.Fprintf(out, "  In-memory trial mode — no Docker/MySQL required, not for production\n")
	fmt.Fprintf(out, "\n")
	fmt.Fprintf(out, "  Web UI:     %s\n", actualURL)
	fmt.Fprintf(out, "  MCP HTTP:   %s/mcp\n", actualURL)
	fmt.Fprintf(out, "  REST API:   %s/v1/actions/submit\n", actualURL)
	fmt.Fprintf(out, "  Audit Log:  %s\n", rt.auditPath)
	fmt.Fprintf(out, "\n")
	fmt.Fprintf(out, "  Press Ctrl+C to stop and clean up temporary state.\n\n")

	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("demo server error", "error", err)
			cancel()
		}
	}()

	<-ctx.Done()
	cancel() // a second signal ends the process without waiting
	return shutdown(httpSrv, rt.svc, nil, rt.svc.ExecutionBudget()+shutdownMargin)
}
