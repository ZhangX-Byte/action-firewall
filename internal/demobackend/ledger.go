package demobackend

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Ledger contains only synthetic, display-safe records scoped strictly to one
// tenant workspace. Monetary amounts are integer minor units (cents).
type Ledger struct {
	TenantID     string            `json:"tenant_id"`
	Workspace    string            `json:"workspace"`
	Round        uint64            `json:"round"`
	Orders       []OrderView       `json:"orders,omitempty"`
	Payees       []PayeeView       `json:"payees,omitempty"`
	Databases    []DatabaseView    `json:"databases,omitempty"`
	PullRequests []PullRequestView `json:"pull_requests,omitempty"`
}

type OrderView struct {
	ID        string `json:"order_id"`
	Currency  string `json:"currency"`
	Paid      int64  `json:"paid_minor"`
	Refunded  int64  `json:"refunded_minor"`
	Remaining int64  `json:"remaining_refundable_minor"`
	Status    string `json:"status"`
	Version   int    `json:"version"`
}

type PayeeView struct {
	ID       string `json:"payee_id"`
	Currency string `json:"currency"`
	Legacy   int64  `json:"legacy_available_minor"`
	New      int64  `json:"new_available_minor"`
	Version  int    `json:"version"`
}

type DatabaseView struct {
	ID                   string `json:"database_id"`
	Environment          string `json:"environment"`
	EstimatedRows        int64  `json:"estimated_rows"`
	RowEstimateAvailable bool   `json:"row_estimate_available"`
	RowsUpdated          int64  `json:"rows_updated"`
	Version              int    `json:"version"`
}

type PullRequestView struct {
	ID                   string `json:"pr_id"`
	Title                string `json:"title"`
	BaseBranch           string `json:"base_branch"`
	HeadSHA              string `json:"head_sha"`
	AIAuthored           bool   `json:"ai_authored"`
	ChangedLines         int64  `json:"changed_lines"`
	TouchesSensitivePath bool   `json:"touches_sensitive_path"`
	Status               string `json:"status"`
	CIExitCode           int    `json:"ci_exit_code"`
	Version              int    `json:"version"`
}

// NewWithRounds gives a standalone downstream its own epoch. Restarting only
// the firewall keeps these round-scoped tenants. Replacing the in-memory
// downstream can never pair a fresh ledger with an old MySQL idempotency slot.
func NewWithRounds(factToken string, secret []byte) *Backend {
	var epoch [12]byte
	_, _ = rand.Read(epoch[:])
	b := &Backend{factToken: factToken, credentials: singleKey(secret), now: time.Now, prefix: fmt.Sprintf("demo_%x_r", epoch)}
	b.Reset()
	return b
}

// Snapshot returns the commerce workspace ledger for backward compatibility.
func (b *Backend) Snapshot() Ledger {
	b.mu.Lock()
	com := b.comTenant
	b.mu.Unlock()
	return b.SnapshotFor(com)
}

// SnapshotFor returns ONLY the synthetic resources belonging to tenantID so
// workspaces are strictly isolated in Live Ledger responses.
func (b *Backend) SnapshotFor(tenantID string) Ledger {
	b.mu.Lock()
	defer b.mu.Unlock()

	if tenantID == "" {
		tenantID = b.comTenant
	}
	s := Ledger{TenantID: tenantID, Round: b.round}
	switch tenantID {
	case b.companyTenant:
		s.Workspace = WorkspaceCompany
	case b.engTenant:
		s.Workspace = WorkspaceEngineering
	case b.comTenant:
		s.Workspace = WorkspaceCommerce
	default:
		return Ledger{}
	}
	prefix := key(tenantID, "")
	if tenantID != b.comTenant {
		for k, d := range b.databases {
			if !strings.HasPrefix(k, prefix) {
				continue
			}
			s.Databases = append(s.Databases, DatabaseView{
				ID:                   strings.TrimPrefix(k, prefix),
				Environment:          d.Environment,
				EstimatedRows:        d.EstimatedRows,
				RowEstimateAvailable: d.RowEstimateAvailable,
				RowsUpdated:          d.RowsUpdated,
				Version:              d.Version,
			})
		}
		for k, pr := range b.pullRequests {
			if !strings.HasPrefix(k, prefix) {
				continue
			}
			s.PullRequests = append(s.PullRequests, PullRequestView{
				ID:                   strings.TrimPrefix(k, prefix),
				Title:                pr.Title,
				BaseBranch:           pr.BaseBranch,
				HeadSHA:              pr.HeadSHA,
				AIAuthored:           pr.AIAuthored,
				ChangedLines:         pr.ChangedLines,
				TouchesSensitivePath: pr.TouchesSensitivePath,
				Status:               pr.Status,
				CIExitCode:           pr.CIExitCode,
				Version:              pr.Version,
			})
		}
		sort.Slice(s.Databases, func(i, j int) bool { return s.Databases[i].ID < s.Databases[j].ID })
		sort.Slice(s.PullRequests, func(i, j int) bool { return s.PullRequests[i].ID < s.PullRequests[j].ID })
	}
	if tenantID != b.engTenant {
		for k, o := range b.orders {
			if !strings.HasPrefix(k, prefix) {
				continue
			}
			status := "PAID"
			if o.RefundedAmount == o.PaidAmount {
				status = "REFUNDED"
			} else if o.RefundedAmount > 0 {
				status = "PARTIALLY_REFUNDED"
			}
			s.Orders = append(s.Orders, OrderView{
				ID: strings.TrimPrefix(k, prefix), Currency: o.Currency, Paid: o.PaidAmount * 100,
				Refunded: o.RefundedAmount * 100, Remaining: (o.PaidAmount - o.RefundedAmount) * 100, Status: status, Version: o.Version,
			})
		}
		for k, p := range b.payees {
			if !strings.HasPrefix(k, prefix) {
				continue
			}
			s.Payees = append(s.Payees, PayeeView{
				ID: strings.TrimPrefix(k, prefix), Currency: p.Currency,
				Legacy: p.LegacyAvailableMinor, New: p.NewAvailableMinor, Version: p.Version,
			})
		}
		sort.Slice(s.Orders, func(i, j int) bool { return s.Orders[i].ID < s.Orders[j].ID })
		sort.Slice(s.Payees, func(i, j int) bool { return s.Payees[i].ID < s.Payees[j].ID })
	}
	return s
}

// ActiveTenants returns the active round-scoped tenant IDs for all workspaces.
func (b *Backend) ActiveTenants() map[string]string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return map[string]string{
		WorkspaceCompany:     b.companyTenant,
		WorkspaceEngineering: b.engTenant,
		WorkspaceCommerce:    b.comTenant,
	}
}

func (b *Backend) handleState(w http.ResponseWriter, r *http.Request) {
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	snap := b.SnapshotFor(tenantID)
	if snap.TenantID == "" {
		http.Error(w, "unknown demo tenant", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (b *Backend) control(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if b.factToken == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+b.factToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		fn(w, r)
	}
}

func (b *Backend) handleRound(w http.ResponseWriter, _ *http.Request) {
	b.mu.Lock()
	com := b.comTenant
	eng := b.engTenant
	company := b.companyTenant
	round := b.round
	b.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"tenant_id": com,
		"round":     round,
		"tenants": map[string]string{
			WorkspaceCompany:     company,
			WorkspaceEngineering: eng,
			WorkspaceCommerce:    com,
		},
	})
}
