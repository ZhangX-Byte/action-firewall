package demobackend

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Ledger contains only synthetic, display-safe records. Amounts are cents.
type Ledger struct {
	TenantID string      `json:"tenant_id"`
	Round    uint64      `json:"round"`
	Orders   []OrderView `json:"orders"`
	Payees   []PayeeView `json:"payees"`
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

// NewWithRounds gives a standalone downstream its own epoch. Restarting only
// the firewall keeps this tenant. Replacing the in-memory downstream can never
// pair a fresh ledger with an old MySQL idempotency slot.
func NewWithRounds(factToken string, secret []byte) *Backend {
	var epoch [12]byte
	rand.Read(epoch[:])
	b := &Backend{factToken: factToken, credSecret: append([]byte(nil), secret...), prefix: fmt.Sprintf("demo_%x_r", epoch)}
	b.Reset()
	return b
}

func (b *Backend) Snapshot() Ledger {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := Ledger{TenantID: b.tenant, Round: b.round}
	for k, o := range b.orders {
		status := "PAID"
		if o.RefundedAmount == o.PaidAmount {
			status = "REFUNDED"
		} else if o.RefundedAmount > 0 {
			status = "PARTIALLY_REFUNDED"
		}
		s.Orders = append(s.Orders, OrderView{
			ID: strings.TrimPrefix(k, key(b.tenant, "")), Currency: o.Currency, Paid: o.PaidAmount * 100,
			Refunded: o.RefundedAmount * 100, Remaining: (o.PaidAmount - o.RefundedAmount) * 100, Status: status, Version: o.Version,
		})
	}
	for k, p := range b.payees {
		s.Payees = append(s.Payees, PayeeView{ID: strings.TrimPrefix(k, key(b.tenant, "")), Currency: p.Currency, Legacy: p.LegacyAvailableMinor, New: p.NewAvailableMinor, Version: p.Version})
	}
	sort.Slice(s.Orders, func(i, j int) bool { return s.Orders[i].ID < s.Orders[j].ID })
	sort.Slice(s.Payees, func(i, j int) bool { return s.Payees[i].ID < s.Payees[j].ID })
	return s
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
	id := b.tenant
	b.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"tenant_id": id})
}
