package executor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func redirectRequest() Request {
	return Request{
		Envelope: envelope.ActionEnvelope{
			ActionID:       "act_1",
			TrustedContext: envelope.TrustedContext{TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "u1"}},
		},
		IdempotencyKey: strings.Repeat("b", 64), AttemptID: "att_1", Credential: "cred_1",
	}
}

func TestHTTPExecutorNeverFollowsRedirects(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		_, _ = w.Write([]byte(`{"status":"SUCCEEDED"}`))
	}))
	defer other.Close()

	for _, status := range []int{301, 302, 303, 307, 308, 304} {
		for name, client := range map[string]*http.Client{"default client": nil, "supplied client": {}} {
			var posts atomic.Int32
			first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer cred_1" {
					t.Errorf("credential missing on the registered endpoint")
				}
				posts.Add(1)
				w.Header().Set("Location", other.URL+"/execute")
				w.WriteHeader(status)
			}))
			out := Run(context.Background(), HTTPExecutor{Endpoint: first.URL, Client: client}, redirectRequest())
			first.Close()
			if out.State != staging.Unknown || out.FailureReason != "DOWNSTREAM_AMBIGUOUS" {
				t.Fatalf("%s, HTTP %d: state=%s reason=%s, want UNKNOWN/DOWNSTREAM_AMBIGUOUS", name, status, out.State, out.FailureReason)
			}
			if posts.Load() != 1 || reached.Load() != 0 {
				t.Fatalf("%s, HTTP %d: endpoint calls=%d, redirect target calls=%d", name, status, posts.Load(), reached.Load())
			}
		}
	}
}

func TestHTTPExecutorDoesNotModifySuppliedClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"SUCCEEDED"}`))
	}))
	defer srv.Close()
	client := &http.Client{}
	if out := Run(context.Background(), HTTPExecutor{Endpoint: srv.URL, Client: client}, redirectRequest()); out.State != staging.Succeeded {
		t.Fatalf("state = %s", out.State)
	}
	if client.CheckRedirect != nil {
		t.Fatal("the caller's client was changed")
	}
}

// net/http repeats a request on its own when a kept-alive connection dies and
// the request carries an Idempotency-Key. The downstream may already have acted.
func TestHTTPExecutorNeverResendsAfterALostConnection(t *testing.T) {
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if posts.Add(1) == 1 {
			_, _ = w.Write([]byte(`{"status":"SUCCEEDED"}`))
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}))
	defer srv.Close()
	ex := HTTPExecutor{Endpoint: srv.URL, Client: srv.Client()}
	if out := Run(context.Background(), ex, redirectRequest()); out.State != staging.Succeeded {
		t.Fatalf("first call: %+v", out)
	}
	out := Run(context.Background(), ex, redirectRequest())
	if out.State != staging.Unknown || posts.Load() != 2 {
		t.Fatalf("state = %s after %d requests, want UNKNOWN after 2", out.State, posts.Load())
	}
}

func TestHTTPExecutorUsesTheExecutionDeadline(t *testing.T) {
	var got time.Time
	previous := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		got, _ = r.Context().Deadline()
		return makeHTTPResponse(200, `{"status":"SUCCEEDED"}`), nil
	})
	defer func() { http.DefaultTransport = previous }()

	want := time.Now().Add(45 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), want)
	defer cancel()
	Run(ctx, HTTPExecutor{Endpoint: "http://downstream.test"}, redirectRequest())
	if !got.Equal(want) {
		t.Fatalf("call is limited to %s, want the configured 45s", time.Until(got))
	}
	Run(context.Background(), HTTPExecutor{Endpoint: "http://downstream.test"}, redirectRequest())
	if got.IsZero() || got.Equal(want) {
		t.Fatal("a call without a deadline must still be bounded")
	}
}
