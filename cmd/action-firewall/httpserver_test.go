package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/worker"
)

func TestHTTPServerLimits(t *testing.T) {
	srv := newHTTPServer(http.NotFoundHandler(), 40*time.Second)
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.IdleTimeout <= 0 || srv.MaxHeaderBytes != 64<<10 {
		t.Fatalf("missing limits: %+v", srv)
	}
	// An approval re-reads facts before it executes, so the budget alone is not enough.
	if srv.WriteTimeout < 40*time.Second+30*time.Second {
		t.Fatalf("WriteTimeout %s is shorter than an approval with a 40s execution budget", srv.WriteTimeout)
	}
}

// serveWithTimeouts shortens the timeouts so a test can outlast them.
func serveWithTimeouts(t *testing.T, h http.Handler, read, write time.Duration) string {
	t.Helper()
	srv := newHTTPServer(h, time.Second)
	srv.ReadTimeout, srv.WriteTimeout = read, write
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// Executions outlast ReadTimeout, so it must stop counting once the body is in.
// net/http does that today; this test is here because we depend on it.
func TestReadTimeoutCoversOnlyTheBody(t *testing.T) {
	const timeout = 200 * time.Millisecond
	canceled := make(chan bool, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.Copy(io.Discard, r.Body)
		if err == nil {
			select {
			case <-r.Context().Done():
			case <-time.After(3 * timeout):
			}
		}
		canceled <- err != nil || r.Context().Err() != nil
	})
	addr := serveWithTimeouts(t, h, timeout, time.Minute)

	for _, tc := range []struct {
		name, request string
		canceled      bool
	}{
		{"complete body", "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\n{}", false},
		{"chunked body", "POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", false},
		{"no body", "GET /x HTTP/1.1\r\nHost: a\r\n\r\n", false},
		{"stalled body", "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 20\r\n\r\n{", true},
	} {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, tc.request); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-canceled:
			if got != tc.canceled {
				t.Errorf("%s: request canceled = %v, want %v", tc.name, got, tc.canceled)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the handler is still blocked", tc.name)
		}
		_ = conn.Close()
	}
}

func TestWriteTimeoutDoesNotCutMCPStreams(t *testing.T) {
	const timeout = 200 * time.Millisecond
	addr := serveWithTimeouts(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for i := range 3 {
			_, _ = fmt.Fprintf(w, "data: %d\n\n", i)
			_ = http.NewResponseController(w).Flush()
			time.Sleep(timeout)
		}
	}), timeout, timeout)
	read := func(path string) (string, error) {
		res, err := http.Get("http://" + addr + path)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		return string(b), err
	}
	if body, err := read("/mcp"); err != nil || strings.Count(body, "data:") != 3 {
		t.Fatalf("MCP stream was cut: %q %v", body, err)
	}
	if body, err := read("/v1/actions/submit"); err == nil && strings.Count(body, "data:") == 3 {
		t.Fatal("WriteTimeout is not applied to ordinary requests")
	}
}

func TestOversizedHeadersAreRefused(t *testing.T) {
	addr := serveWithTimeouts(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), time.Second, time.Second)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() {
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a\r\nX-Big: "+strings.Repeat("a", 80<<10)+"\r\n\r\n")
	}()
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("status = %d, want 431", res.StatusCode)
	}
}

type executorFunc func(context.Context, executor.Request) (json.RawMessage, error)

func (f executorFunc) Execute(ctx context.Context, r executor.Request) (json.RawMessage, error) {
	return f(ctx, r)
}

func changeEngine(t *testing.T) *policy.Engine {
	t.Helper()
	def, err := envelope.LoadActionDefinition([]byte(`
tool: {name: run_change, version: "1"}
target_type: database
arguments: {required: [amount], properties: {amount: {type: integer, minimum: 1}}}
idempotency: {key_arguments: [amount]}
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(`
tool: {name: run_change, version: "1"}
policies:
  - {id: ok, condition: 'action.arguments["amount"] > 0', decision: allow, reason_code: OK}
`), def)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func changeRequest(actionID string) firewall.SubmitRequest {
	return firewall.SubmitRequest{
		ActionID: actionID,
		Binding:  identity.Binding{TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool: envelope.ToolRef{Name: "run_change"}, Target: envelope.TargetRef{Type: "database", ID: "db_" + actionID},
			Arguments: json.RawMessage(`{"amount":1}`),
		},
	}
}

// The client is gone, so the HTTP server has nothing left to wait for. Shutdown
// still has to wait for the execution.
func TestShutdownWaitsForExecutionsWithoutAClient(t *testing.T) {
	engine := changeEngine(t)
	store := memory.New()
	svc, err := firewall.New(firewall.Config{Store: store, Audit: &audit.Memory{}, IdempotencySecret: []byte(strings.Repeat("s", 32))})
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	if err := svc.RegisterAction(firewall.ActionRegistration{Engine: engine, Executor: executorFunc(
		func(context.Context, executor.Request) (json.RawMessage, error) {
			close(started)
			<-release
			return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
		})}); err != nil {
		t.Fatal(err)
	}
	ctx, disconnect := context.WithCancel(context.Background())
	go func() {
		_, _ = svc.Submit(ctx, changeRequest("act_1"))
	}()
	<-started
	disconnect()

	srv := newHTTPServer(http.NotFoundHandler(), svc.ExecutionBudget())
	if err := shutdown(srv, svc, nil, 50*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shutdown did not report the running execution: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- shutdown(srv, svc, nil, time.Minute) }()
	select {
	case err := <-done:
		t.Fatalf("shutdown returned during an execution: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	it, err := store.GetIntent(context.Background(), "t1", "act_1")
	if err != nil || it.State != staging.Succeeded {
		t.Fatalf("state = %s, err = %v", it.State, err)
	}
}

// An open request waits for the worker, so the worker must not stop first. An
// action that nobody waits for stays in the queue for the next process.
func TestShutdownAnswersOpenRequestsFirst(t *testing.T) {
	store := memory.New()
	svc, err := firewall.New(firewall.Config{Store: store, IdempotencySecret: []byte(strings.Repeat("s", 32)), Queued: true})
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	if err := svc.RegisterAction(firewall.ActionRegistration{Engine: changeEngine(t), Executor: executorFunc(
		func(context.Context, executor.Request) (json.RawMessage, error) {
			close(started)
			<-release
			return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
		})}); err != nil {
		t.Fatal(err)
	}
	w, err := worker.New(worker.Config{Engine: svc})
	if err != nil {
		t.Fatal(err)
	}
	stop := startWorker(w)
	srv := newHTTPServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		sub, err := svc.Submit(r.Context(), changeRequest("act_1"))
		_, _ = fmt.Fprintf(rw, "%s %v", sub.Intent.State, err)
	}), svc.ExecutionBudget())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	answer := make(chan string, 1)
	go func() {
		res, err := http.Get("http://" + ln.Addr().String())
		if err != nil {
			answer <- err.Error()
			return
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		answer <- string(b)
	}()
	<-started
	done := make(chan error, 1)
	go func() { done <- shutdown(srv, svc, stop, time.Minute) }()
	select {
	case err := <-done:
		t.Fatalf("shutdown returned during an execution: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if got := <-answer; got != "SUCCEEDED <nil>" {
		t.Fatalf("the open request got %q", got)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	none := time.Duration(0)
	late := changeRequest("act_2")
	late.Wait = &none
	if _, err := svc.Submit(t.Context(), late); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if it, err := store.GetIntent(t.Context(), "t1", "act_2"); err != nil || it.State != staging.Approved || it.ClaimCount != 0 {
		t.Fatalf("after the shutdown: %s claimed %d times, %v", it.State, it.ClaimCount, err)
	}
}

func TestSweepIntervalSetting(t *testing.T) {
	for value, want := range map[string]time.Duration{"": 15 * time.Second, "30s": 30 * time.Second, " 2m ": 2 * time.Minute} {
		t.Setenv("ACTION_FIREWALL_SWEEP_INTERVAL", value)
		if got, err := sweepInterval(); err != nil || got != want {
			t.Errorf("%q: %s, %v; want %s", value, got, err, want)
		}
	}
	for _, value := range []string{"0", "-5s", "15", "soon"} {
		t.Setenv("ACTION_FIREWALL_SWEEP_INTERVAL", value)
		if _, err := sweepInterval(); err == nil {
			t.Errorf("%q was accepted", value)
		}
	}
}
