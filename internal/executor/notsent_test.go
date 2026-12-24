package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

const succeededBody = `{"status":"SUCCEEDED"}`

func dialError() error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func wantOutcome(t *testing.T, name string, got Outcome, state staging.State, reason string, sent bool) {
	t.Helper()
	if got.State != state || got.FailureReason != reason || got.Sent() != sent {
		t.Errorf("%s: state=%s class=%s reason=%s sent=%t, want %s %s sent=%t",
			name, got.State, got.FailureClass, got.FailureReason, got.Sent(), state, reason, sent)
	}
	if !sent && (got.FailureClass != staging.FailurePreExecution || !staging.ReleasesIdempotencySlot(got.State, got.FailureClass) || got.Definite()) {
		t.Errorf("%s: class=%s definite=%t for an action that was not sent", name, got.FailureClass, got.Definite())
	}
}

func TestFailedDialIsNotSent(t *testing.T) {
	refused := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, dialError() }}
	unresolved := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "nobody.invalid", IsNotFound: true}}
	}}
	proxied := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "proxy.test:3128"}), DialContext: refused.DialContext}
	for name, ex := range map[string]HTTPExecutor{
		"closed port":        {Endpoint: "http://" + freePort(t)},
		"refused":            {Endpoint: "https://downstream.test/execute", Client: &http.Client{Transport: refused}},
		"proxy is down":      {Endpoint: "https://downstream.test/execute", Client: &http.Client{Transport: proxied}},
		"unresolvable name":  {Endpoint: "http://nobody.invalid/execute", Client: &http.Client{Transport: unresolved}},
		"with a small limit": {Endpoint: "http://downstream.test", Client: &http.Client{Transport: refused, Timeout: time.Minute}},
	} {
		wantOutcome(t, name, Run(context.Background(), ex, redirectRequest()), staging.Failed, "DOWNSTREAM_UNREACHABLE", false)
	}
}

// A host that swallows packets is noticed only by the deadline of the call.
func TestDeadlineDuringTheDialIsNotSent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	release := make(chan struct{})
	defer close(release)
	silent := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		cancel()
		<-release
		return nil, dialError()
	}}
	out := Run(ctx, HTTPExecutor{Endpoint: "http://downstream.test", Client: &http.Client{Transport: silent}}, redirectRequest())
	wantOutcome(t, "deadline while dialing", out, staging.Failed, "DOWNSTREAM_UNREACHABLE", false)
}

func TestEverythingAfterTheConnectionIsAmbiguous(t *testing.T) {
	untrusted := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { t.Error("reached") }))
	defer untrusted.Close()
	untrusted.Config.ErrorLog = quiet

	closing, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closing.Close()
	go func() {
		for {
			conn, err := closing.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	refusingProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer refusingProxy.Close()
	proxyURL, _ := url.Parse(refusingProxy.URL)

	for name, ex := range map[string]HTTPExecutor{
		"tls handshake":        {Endpoint: untrusted.URL},
		"closed after connect": {Endpoint: "http://" + closing.Addr().String()},
		"proxy refuses":        {Endpoint: "https://downstream.test", Client: &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}},
		// An unknown transport may have sent the request before it dialed again.
		"opaque transport": {Endpoint: "http://downstream.test", Client: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, dialError() })}},
	} {
		out := Run(context.Background(), ex, redirectRequest())
		wantOutcome(t, name, out, staging.Unknown, "DOWNSTREAM_TIMEOUT", true)
		if out.Definite() {
			t.Errorf("%s: an unknown result is not definite", name)
		}
	}
}

func TestUnusableRequestIsNotSent(t *testing.T) {
	badHeader := redirectRequest()
	badHeader.FactSourceVersion = "v1\nX-Injected: 1"
	for _, tc := range []struct {
		name string
		ex   HTTPExecutor
		req  Request
	}{
		{"no endpoint", HTTPExecutor{}, redirectRequest()},
		{"malformed endpoint", HTTPExecutor{Endpoint: "http://bad host/"}, redirectRequest()},
		{"other scheme", HTTPExecutor{Endpoint: "ftp://downstream.test/x"}, redirectRequest()},
		{"header with a line break", HTTPExecutor{Endpoint: "http://downstream.test"}, badHeader},
	} {
		wantOutcome(t, tc.name, Run(context.Background(), tc.ex, tc.req), staging.Failed, "REQUEST_NOT_SENT", false)
	}
}

func TestRunNeverCallsTheExecutorAfterTheDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	out := Run(ctx, executorFunc(func() (json.RawMessage, error) { called = true; return nil, nil }), Request{})
	wantOutcome(t, "expired context", out, staging.Failed, "EXECUTION_DEADLINE_PASSED", false)
	if called {
		t.Error("the executor was called")
	}
}

func TestNotSentClassification(t *testing.T) {
	for _, tc := range []struct {
		err    error
		state  staging.State
		reason string
		sent   bool
	}{
		{ErrNotSent, staging.Failed, "REQUEST_NOT_SENT", false},
		{fmt.Errorf("%w: pool closed", ErrUnreachable), staging.Failed, "DOWNSTREAM_UNREACHABLE", false},
		// Contradicting errors: the doubt wins.
		{errors.Join(ErrNotSent, ErrUnknownResult), staging.Unknown, "DOWNSTREAM_TIMEOUT", true},
		{dialError(), staging.Unknown, "DOWNSTREAM_AMBIGUOUS", true},
	} {
		wantOutcome(t, tc.err.Error(), Run(context.Background(), fakeExecutor{err: tc.err}, Request{}), tc.state, tc.reason, tc.sent)
	}
	if out := Run(context.Background(), nil, Request{}); out.Sent() {
		t.Error("nothing is sent without an executor")
	}
	for _, out := range []Outcome{
		Run(context.Background(), fakeExecutor{result: json.RawMessage(succeededBody)}, Request{}),
		Run(context.Background(), fakeExecutor{err: ErrRejected}, Request{}),
	} {
		if !out.Sent() || !out.Definite() {
			t.Errorf("%s/%s: sent=%t definite=%t, want both", out.State, out.FailureClass, out.Sent(), out.Definite())
		}
	}
	if (Outcome{}).Definite() || !(Outcome{}).Sent() {
		t.Error("the zero outcome must claim nothing")
	}
}

func TestEveryExecutionOpensItsOwnConnection(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		var opened atomic.Int32
		var proto atomic.Value
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			proto.Store(r.Proto)
			// It must not stay open either: nobody would use it again.
			if r.Method == http.MethodPost && r.ProtoMajor == 1 && !r.Close {
				t.Error("the connection of an execution is kept alive")
			}
			_, _ = w.Write([]byte(succeededBody))
		}))
		srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
			if s == http.StateNew {
				opened.Add(1)
			}
		}
		srv.EnableHTTP2 = http2
		if http2 {
			srv.StartTLS()
		} else {
			srv.Start()
		}
		client := srv.Client()
		// Somebody else leaves an idle connection to the same host behind.
		res, err := client.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		for range 2 {
			if out := Run(context.Background(), HTTPExecutor{Endpoint: srv.URL, Client: client}, redirectRequest()); out.State != staging.Succeeded {
				t.Fatalf("%v: %+v", proto.Load(), out)
			}
		}
		if n := opened.Load(); n != 3 || (proto.Load() == "HTTP/2.0") != http2 {
			t.Errorf("%v: %d connections, want 3", proto.Load(), n)
		}
		srv.Close()
	}
}

// A transport the executor cannot copy may keep connections alive. Even then a
// lost connection must not make net/http send the action again.
func TestOpaquePooledTransportNeverResends(t *testing.T) {
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if posts.Add(1) > 1 {
			panic(http.ErrAbortHandler)
		}
		_, _ = w.Write([]byte(succeededBody))
	}))
	defer srv.Close()
	pooled := &http.Transport{}
	defer pooled.CloseIdleConnections()
	ex := HTTPExecutor{Endpoint: srv.URL, Client: &http.Client{Transport: roundTripFunc(pooled.RoundTrip)}}
	if out := Run(context.Background(), ex, redirectRequest()); out.State != staging.Succeeded {
		t.Fatalf("first call: %+v", out)
	}
	if out := Run(context.Background(), ex, redirectRequest()); out.State != staging.Unknown || posts.Load() != 2 {
		t.Fatalf("state = %s after %d requests, want UNKNOWN after 2", out.State, posts.Load())
	}
}

func TestSuppliedClientWithoutATimeoutIsBounded(t *testing.T) {
	bounded := false
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		_, bounded = r.Context().Deadline()
		return makeHTTPResponse(200, succeededBody), nil
	})}
	Run(context.Background(), HTTPExecutor{Endpoint: "http://downstream.test", Client: client}, redirectRequest())
	if !bounded || client.Timeout != 0 {
		t.Fatalf("bounded = %t, caller's timeout = %s", bounded, client.Timeout)
	}
}

type executorFunc func() (json.RawMessage, error)

func (f executorFunc) Execute(context.Context, Request) (json.RawMessage, error) { return f() }
