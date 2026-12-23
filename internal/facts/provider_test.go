package facts

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func handlerClient(h http.Handler) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}
}

func TestHTTPProviderVerifiesBindingWhitelistAndFreshness(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 10, 0, time.UTC)
	target := envelope.TargetRef{Type: "project", ID: "proj_1"}
	query := Query{
		TenantID:       "tenant_a",
		Target:         target,
		RequestedFacts: []string{"owner_id", "active"},
		ActionID:       "act_1",
	}

	var mode string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /facts", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok_1" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "ok":
			_, _ = w.Write([]byte(`{"tenant_id":"tenant_a","target":{"type":"project","id":"proj_1"},"facts":{"owner_id":"u1","active":true},"source_version":"v1","observed_at":"2026-12-18T10:00:08Z"}`))
		case "wrong-target":
			_, _ = w.Write([]byte(`{"tenant_id":"tenant_a","target":{"type":"project","id":"proj_2"},"facts":{"owner_id":"u1","active":true},"source_version":"v1","observed_at":"2026-12-18T10:00:08Z"}`))
		case "extra-fact":
			_, _ = w.Write([]byte(`{"tenant_id":"tenant_a","target":{"type":"project","id":"proj_1"},"facts":{"owner_id":"u1","active":true,"secret":1},"source_version":"v1","observed_at":"2026-12-18T10:00:08Z"}`))
		case "stale":
			_, _ = w.Write([]byte(`{"tenant_id":"tenant_a","target":{"type":"project","id":"proj_1"},"facts":{"owner_id":"u1","active":true},"source_version":"v1","observed_at":"2026-12-18T09:50:00Z"}`))
		case "oversized":
			_, _ = w.Write([]byte(`{"tenant_id":"` + strings.Repeat("x", 2048) + `"}`))
		}
	})

	provider := HTTPProvider{
		Client:   handlerClient(mux),
		Endpoint: "https://facts.customer.internal/facts",
		Token:    "tok_1",
		MaxBytes: 1024,
		Rules:    Rules{MaxAge: 30 * time.Second, MaxSkew: 5 * time.Second, RequireAll: true},
		Now:      func() time.Time { return now },
	}

	mode = "ok"
	snap, err := provider.Fetch(context.Background(), query)
	if err != nil {
		t.Fatalf("valid snapshot failed: %v", err)
	}
	if snap.SnapshotHash == "" || snap.Facts["owner_id"] != "u1" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	for _, bad := range []string{"wrong-target", "extra-fact", "stale", "oversized"} {
		mode = bad
		if _, err := provider.Fetch(context.Background(), query); err == nil {
			t.Fatalf("case %q was unexpectedly accepted", bad)
		}
	}
}
