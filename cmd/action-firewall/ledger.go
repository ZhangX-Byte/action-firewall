package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
)

// Read the current round-scoped tenant from the isolated downstream, never from
// the caller. Only the built-in demo workspaces participate in round switching,
// and each token remains strictly bound to its own workspace.
type roundAuth struct {
	callers   identity.Authenticator
	approvers identity.ApproverAuthenticator
	demo      *httpDemoHandler
}

func isDemoWorkspace(id string) bool {
	return id == demobackend.WorkspaceCompany || id == demobackend.WorkspaceEngineering || id == demobackend.WorkspaceCommerce
}

func (a roundAuth) Authenticate(ctx context.Context, credential string) (identity.Binding, error) {
	b, err := a.callers.Authenticate(ctx, credential)
	if err == nil && isDemoWorkspace(b.TenantID) {
		b.TenantID, err = a.demo.resolveTenant(ctx, b.TenantID)
	}
	return b, err
}

func (a roundAuth) AuthenticateApprover(ctx context.Context, credential string) (identity.ApproverIdentity, error) {
	b, err := a.approvers.AuthenticateApprover(ctx, credential)
	if err == nil && isDemoWorkspace(b.TenantID) {
		b.TenantID, err = a.demo.resolveTenant(ctx, b.TenantID)
	}
	return b, err
}

// Approvers implements identity.Directory: the people of a round are those of its workspace.
func (a roundAuth) Approvers(tenant string) ([]identity.ApproverIdentity, bool) {
	directory, ok := a.approvers.(identity.Directory)
	if !ok {
		return nil, false
	}
	of := tenant
	if roundTenant.MatchString(tenant) {
		of = a.demo.WorkspaceForTenant(tenant)
	}
	known, complete := directory.Approvers(of)
	for i := range known {
		known[i].TenantID = tenant
	}
	return known, complete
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

var roundTenant = regexp.MustCompile(`^demo_[0-9a-f]{24}_r[1-9][0-9]*_(eng|com|org)$`)

func (d *httpDemoHandler) resolveTenant(ctx context.Context, workspace string) (string, error) {
	if !isDemoWorkspace(workspace) {
		return "", errors.New("unknown demo workspace")
	}
	if d.onReset != nil {
		return workspace, nil
	}
	var round struct {
		Tenants map[string]string `json:"tenants"`
	}
	if err := d.readBackend(ctx, "/demo/round", &round); err != nil {
		return "", err
	}
	tid := round.Tenants[workspace]
	if !roundTenant.MatchString(tid) || d.WorkspaceForTenant(tid) != workspace {
		return "", errors.New("invalid demo round")
	}
	return tid, nil
}

func (d *httpDemoHandler) isActiveTenant(ctx context.Context, tenant string) bool {
	ws := d.WorkspaceForTenant(tenant)
	resolved, err := d.resolveTenant(ctx, ws)
	return err == nil && resolved == tenant
}

func (d *httpDemoHandler) WorkspaceForTenant(tenantID string) string {
	if tenantID == demobackend.WorkspaceCompany || strings.HasSuffix(tenantID, "_org") {
		return demobackend.WorkspaceCompany
	}
	if tenantID == demobackend.WorkspaceEngineering || strings.HasSuffix(tenantID, "_eng") {
		return demobackend.WorkspaceEngineering
	}
	if tenantID == demobackend.WorkspaceCommerce || strings.HasSuffix(tenantID, "_com") {
		return demobackend.WorkspaceCommerce
	}
	return ""
}

func (d *httpDemoHandler) ledger(ctx context.Context, tenant string) (demobackend.Ledger, error) {
	var s demobackend.Ledger
	if err := d.readBackend(ctx, "/demo/state?tenant_id="+url.QueryEscape(tenant), &s); err != nil {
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
		for _, key := range []string{
			"owner_id", "return_received", "currency", "paid_amount", "refunded_amount", "amount_refundable",
			"legacy_available_minor", "new_available_minor", "in_monthly_payee_list", "account_frozen",
			"environment", "database_write_allowed", "row_estimate_available", "estimated_rows",
			"ci_passed", "security_scan_passed", "touches_sensitive_path", "ai_authored", "changed_lines", "recent_merges_1h",
		} {
			if v, ok := snap.Facts[key]; ok {
				c.Values[key] = v
			}
		}
	}
	return snap, err
}
