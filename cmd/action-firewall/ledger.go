package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sync"

	"action-firewall/internal/demobackend"
	"action-firewall/internal/facts"
	"action-firewall/internal/identity"
)

// Read the current tenant from the isolated downstream, never from the caller.
// Only the built-in demo identities participate in round switching.
type roundAuth struct {
	callers   identity.Authenticator
	approvers identity.ApproverAuthenticator
	demo      *httpDemoHandler
}

func (a roundAuth) Authenticate(ctx context.Context, credential string) (identity.Binding, error) {
	b, err := a.callers.Authenticate(ctx, credential)
	if err == nil && b.TenantID == "demo" {
		b.TenantID, err = a.demo.currentTenant(ctx)
	}
	return b, err
}

func (a roundAuth) AuthenticateApprover(ctx context.Context, credential string) (identity.ApproverIdentity, error) {
	b, err := a.approvers.AuthenticateApprover(ctx, credential)
	if err == nil && b.TenantID == "demo" {
		b.TenantID, err = a.demo.currentTenant(ctx)
	}
	return b, err
}

func (d *httpDemoHandler) readBackend(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.backendURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+d.factToken)
	res, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("demo backend unavailable")
	}
	return json.NewDecoder(io.LimitReader(res.Body, 128<<10)).Decode(out)
}

var roundTenant = regexp.MustCompile(`^demo_[0-9a-f]{24}_r[1-9][0-9]*$`)

func (d *httpDemoHandler) currentTenant(ctx context.Context) (string, error) {
	if d.onReset != nil {
		return "demo", nil
	}
	var round struct {
		TenantID string `json:"tenant_id"`
	}
	if err := d.readBackend(ctx, "/demo/round", &round); err != nil {
		return "", err
	}
	if !roundTenant.MatchString(round.TenantID) {
		return "", errors.New("invalid demo round")
	}
	return round.TenantID, nil
}

func (d *httpDemoHandler) ledger(ctx context.Context, tenant string) (demobackend.Ledger, error) {
	var s demobackend.Ledger
	if err := d.readBackend(ctx, "/demo/state", &s); err != nil {
		return s, err
	}
	if s.TenantID != tenant {
		return demobackend.Ledger{}, errors.New("demo round mismatch")
	}
	return s, nil
}

func (d *httpDemoHandler) State(ctx context.Context, tenant string) (any, error) {
	return d.ledger(ctx, tenant)
}

// Internal Playground dispatch goes straight to the unguarded API mux. Never
// acquire this lock twice. Long-lived GET /mcp streams do not mutate the demo.
func guardDemo(next http.Handler) http.Handler {
	var gate sync.RWMutex
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A scenario owns its Before/After interval, including fault injection.
		if r.Method == http.MethodPost && (r.URL.Path == "/api/v1/demo/reset" || r.URL.Path == "/api/v1/demo/trigger") {
			gate.Lock()
			defer gate.Unlock()
		} else if r.URL.Path != "/mcp" || r.Method == http.MethodPost {
			gate.RLock()
			defer gate.RUnlock()
		}
		next.ServeHTTP(w, r)
	})
}

// Capture the actual provider response during this one submission. Never
// reconstruct a policy-time fact from the (possibly newer) ledger.
type factCaptureKey struct{}
type checkedFacts struct {
	Version string         `json:"source_version"`
	Hash    string         `json:"snapshot_hash"`
	Values  map[string]any `json:"facts"`
}
type demoFacts struct{ facts.Provider }

func (f demoFacts) Fetch(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
	snap, err := f.Provider.Fetch(ctx, q)
	if c, ok := ctx.Value(factCaptureKey{}).(*checkedFacts); ok && err == nil {
		c.Version = snap.SourceVersion
		c.Hash = snap.SnapshotHash
		c.Values = make(map[string]any)
		for _, key := range []string{"owner_id", "return_received", "currency", "paid_amount", "refunded_amount", "legacy_available_minor", "new_available_minor", "in_monthly_payee_list", "account_frozen"} {
			if v, ok := snap.Facts[key]; ok {
				c.Values[key] = v
			}
		}
	}
	return snap, err
}
