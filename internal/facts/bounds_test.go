package facts

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
)

func TestHTTPProviderNeverFollowsRedirects(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer other.Close()
	for _, status := range []int{301, 302, 303, 307, 308} {
		for name, client := range map[string]*http.Client{"default client": nil, "supplied client": {}} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer tok_1" {
					t.Error("the registered endpoint got no token")
				}
				// The same host: net/http would keep the token.
				if r.URL.Path == "/elsewhere" {
					reached.Add(1)
				}
				target := "/elsewhere"
				if status == 307 {
					target = other.URL
				}
				w.Header().Set("Location", target)
				w.WriteHeader(status)
			}))
			_, err := HTTPProvider{Client: client, Endpoint: srv.URL + "/facts", Token: "tok_1"}.Fetch(context.Background(), Query{})
			srv.Close()
			if err == nil || reached.Load() != 0 {
				t.Errorf("%s, HTTP %d: err = %v, redirect target reached %d times", name, status, err, reached.Load())
			}
			if client != nil && (client.CheckRedirect != nil || client.Timeout != 0) {
				t.Error("the caller's client was changed")
			}
		}
	}
}

func TestHTTPProviderIsBounded(t *testing.T) {
	var limit time.Duration
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		limit = 0
		if deadline, ok := r.Context().Deadline(); ok {
			limit = time.Until(deadline)
		}
		return nil, errors.New("stop here")
	})
	provider := HTTPProvider{Client: &http.Client{Transport: transport}, Endpoint: "http://facts.test/facts", Token: "tok_1"}
	_, _ = provider.Fetch(context.Background(), Query{})
	if limit <= 0 || limit > DefaultTimeout {
		t.Errorf("a client without a timeout runs for %s", limit)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	_, _ = provider.Fetch(ctx, Query{})
	if limit < 59*time.Minute {
		t.Errorf("the caller's deadline was replaced: %s", limit)
	}

	// An endless answer is cut off, and it is an error, not a shorter answer.
	endless := &endlessBody{}
	provider.Client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: endless}, nil
	})
	provider.MaxBytes = 4096
	if _, err := provider.Fetch(context.Background(), Query{}); err == nil || !strings.Contains(err.Error(), "too large") || endless.read > 1<<20 || !endless.closed {
		t.Errorf("err = %v after %d bytes, closed = %t", err, endless.read, endless.closed)
	}
}

type endlessBody struct {
	read   int
	closed bool
}

func (b *endlessBody) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	b.read += len(p)
	return len(p), nil
}

func (b *endlessBody) Close() error { b.closed = true; return nil }

var _ io.ReadCloser = (*endlessBody)(nil)

type providerFunc func(Query) (Snapshot, error)

func (f providerFunc) Fetch(_ context.Context, q Query) (Snapshot, error) { return f(q) }

func TestFetchTurnsPanicsIntoErrors(t *testing.T) {
	q := Query{TenantID: "tenant_a", ActionID: "act_1", Target: envelope.TargetRef{Type: "order", ID: "o1"}}
	snap, err := Fetch(context.Background(), providerFunc(func(Query) (Snapshot, error) { panic("password=hunter2") }), q)
	if err == nil || snap.Facts != nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("panic: %+v, %v", snap, err)
	}
	if _, err := Fetch(context.Background(), nil, q); err == nil {
		t.Error("a missing provider must be an error")
	}
	want := errors.New("down")
	if _, err := Fetch(context.Background(), providerFunc(func(Query) (Snapshot, error) { return Snapshot{}, want }), q); !errors.Is(err, want) {
		t.Errorf("err = %v, want the provider's own", err)
	}
	snap, err = Fetch(context.Background(), providerFunc(func(q Query) (Snapshot, error) { return Snapshot{TenantID: q.TenantID}, nil }), q)
	if err != nil || snap.TenantID != "tenant_a" {
		t.Errorf("snapshot = %+v, %v", snap, err)
	}
}

// The error is stored in the audit log and shown to approvers, who must not learn the
// endpoint: its path and query may be secrets.
func TestErrorsDoNotNameTheEndpoint(t *testing.T) {
	quit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer quit.Close()
	cut := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("{"))
	}))
	defer cut.Close()
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	expired, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	for name, tc := range map[string]struct {
		ctx            context.Context
		endpoint, want string
	}{
		"nobody listens":       {t.Context(), gone.URL, "fact provider cannot be reached"},
		"connection closed":    {t.Context(), quit.URL, "fact provider cannot be reached"},
		"answer cut off":       {t.Context(), cut.URL, "fact provider cannot be reached"},
		"too late":             {expired, gone.URL, "fact provider did not answer in time"},
		"an unusable endpoint": {t.Context(), "http://secret host", "fact provider cannot be reached"},
	} {
		p := HTTPProvider{Endpoint: tc.endpoint + "/hook/PATHSECRET?sig=QUERYSECRET", Token: "t"}
		if _, err := p.Fetch(tc.ctx, Query{}); err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}
