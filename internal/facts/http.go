package facts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	DefaultMaxResponseBytes = 256 << 10
	DefaultTimeout          = 5 * time.Second
)

// HTTPProvider calls a customer-owned POST /facts endpoint.
type HTTPProvider struct {
	Client   *http.Client
	Endpoint string // full URL ending in /facts
	Token    string // short-lived bearer token
	MaxBytes int64
	Rules    Rules
	Now      func() time.Time
}

func (p HTTPProvider) Fetch(ctx context.Context, q Query) (Snapshot, error) {
	if p.Endpoint == "" || p.Token == "" {
		return Snapshot{}, errors.New("fact provider is not configured")
	}
	payload, err := json.Marshal(q)
	if err != nil {
		return Snapshot{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return Snapshot{}, err
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: DefaultTimeout}
	if p.Client != nil {
		client = *p.Client
		if _, bounded := ctx.Deadline(); !bounded && client.Timeout <= 0 {
			client.Timeout = DefaultTimeout
		}
	}
	// Only the configured endpoint may see the token and say what is true.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return Snapshot{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return Snapshot{}, fmt.Errorf("fact provider returned HTTP %d", res.StatusCode)
	}
	limit := p.MaxBytes
	if limit <= 0 {
		limit = DefaultMaxResponseBytes
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return Snapshot{}, err
	}
	if int64(len(body)) > limit {
		return Snapshot{}, errors.New("fact provider response too large")
	}
	var s Snapshot
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(&s); err != nil {
		return Snapshot{}, fmt.Errorf("decode fact snapshot: %w", err)
	}
	if dec.More() {
		return Snapshot{}, errors.New("trailing data in fact snapshot")
	}
	if s.Facts, err = Normalize(s.Facts); err != nil {
		return Snapshot{}, err
	}
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	return Verify(q, s, now(), p.Rules)
}

// Handler adapts a lookup function into a POST /facts endpoint implementing
// the same protocol. It is intended for customer-side services and tests.
func Handler(token string, lookup func(context.Context, Query) (Snapshot, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var q Query
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&q); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s, err := lookup(r.Context(), q)
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s)
	})
}
