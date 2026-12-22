// Package demobackend provides the isolated, in-memory downstream business
// service reused by both `cmd/demo-backend` (Docker Compose) and
// `action-firewall demo` (single-binary zero-dependency trial).
//
// It implements two demo tools:
//   - refund_order: customer order refunds with ownership, return & version checks
//   - settle_payee_balance: cross-system partial settlement with balance guards
//
// It is strictly a demo helper and is never imported by any core kernel package.
package demobackend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"action-firewall/internal/executor"
	"action-firewall/internal/facts"
)

// OrderRecord represents one demo order target.
type OrderRecord struct {
	OwnerID        string `json:"owner_id"`
	Currency       string `json:"currency"`
	PaidAmount     int64  `json:"paid_amount"`
	RefundedAmount int64  `json:"refunded_amount"`
	ReturnReceived bool   `json:"return_received"`
	Version        int    `json:"version"`
}

// PayeeAccount represents one demo payee balance target.
type PayeeAccount struct {
	OwnerID              string `json:"owner_id"`
	Currency             string `json:"currency"`
	InMonthlyPayeeList   bool   `json:"in_monthly_payee_list"`
	LegacyAvailableMinor int64  `json:"legacy_available_minor"`
	NewAvailableMinor    int64  `json:"new_available_minor"`
	AccountFrozen        bool   `json:"account_frozen"`
	Version              int    `json:"version"`
}

// Backend serves POST /facts, POST /execute (with If-Match 409 conflict checks),
// and demo control endpoints over HTTP.
type Backend struct {
	factToken  string
	credSecret []byte

	mu              sync.Mutex
	prefix, tenant  string
	round           uint64
	orders          map[string]OrderRecord
	payees          map[string]PayeeAccount
	receipts        map[string]json.RawMessage
	attempts        map[string]bool
	simulateTimeout map[string]bool
	bumpAfterFacts  map[string]bool
}

// New constructs a Backend pre-populated with demo orders and payees.
func New(factToken string, credSecret []byte) *Backend {
	b := &Backend{
		factToken:  factToken,
		credSecret: append([]byte(nil), credSecret...),
	}
	b.Reset()
	return b
}

func key(tenantID, id string) string { return tenantID + "\x00" + id }

// Reset restores all demo targets, receipts, attempts, and fault injections.
func (b *Backend) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.round++
	b.tenant = "demo"
	if b.prefix != "" {
		b.tenant = fmt.Sprintf("%s%d", b.prefix, b.round)
	}
	tenant := b.tenant
	b.orders = map[string]OrderRecord{
		key(tenant, "order_ok"): {
			OwnerID: "user_alice", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		},
		key(tenant, "order_other"): {
			OwnerID: "user_bob", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		},
		key(tenant, "order_approve"): {
			OwnerID: "user_alice", Currency: "CNY", PaidAmount: 2000, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		},
		key(tenant, "order_conflict"): {
			OwnerID: "user_alice", Currency: "CNY", PaidAmount: 2000, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		},
		key(tenant, "order_dual"): {
			OwnerID: "user_alice", Currency: "CNY", PaidAmount: 8000, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		},
		key(tenant, "order_timeout"): {
			OwnerID: "user_alice", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		},
		key(tenant, "order_freq_1"): {OwnerID: "user_freq", Currency: "CNY", PaidAmount: 500, ReturnReceived: true, Version: 1},
		key(tenant, "order_freq_2"): {OwnerID: "user_freq", Currency: "CNY", PaidAmount: 500, ReturnReceived: true, Version: 1},
		key(tenant, "order_freq_3"): {OwnerID: "user_freq", Currency: "CNY", PaidAmount: 500, ReturnReceived: true, Version: 1},
		key(tenant, "order_freq_4"): {OwnerID: "user_freq", Currency: "CNY", PaidAmount: 500, ReturnReceived: true, Version: 1},
		key(tenant, "order_freq_5"): {OwnerID: "user_freq", Currency: "CNY", PaidAmount: 500, ReturnReceived: true, Version: 1},
		key(tenant, "order_freq_6"): {OwnerID: "user_freq", Currency: "CNY", PaidAmount: 500, ReturnReceived: true, Version: 1},
	}
	b.payees = map[string]PayeeAccount{
		key(tenant, "payee_ok"): {
			OwnerID: "finance_ops", Currency: "CNY", InMonthlyPayeeList: true,
			LegacyAvailableMinor: 30000, NewAvailableMinor: 70000, Version: 1,
		},
		key(tenant, "payee_over"): {
			OwnerID: "finance_ops", Currency: "CNY", InMonthlyPayeeList: true,
			LegacyAvailableMinor: 30000, NewAvailableMinor: 20000, Version: 1,
		},
	}
	b.receipts = make(map[string]json.RawMessage)
	b.attempts = make(map[string]bool)
	b.simulateTimeout = make(map[string]bool)
	b.bumpAfterFacts = make(map[string]bool)
}

// Handler returns the HTTP mux exposing facts, execute, health, and demo control routes.
func (b *Backend) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.Handle("POST /facts", facts.Handler(b.factToken, b.lookupFacts))
	mux.HandleFunc("POST /execute", b.handleExecute)
	mux.HandleFunc("GET /demo/state", b.control(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, b.Snapshot()) }))
	mux.HandleFunc("GET /demo/round", b.control(b.handleRound))
	mux.HandleFunc("POST /demo/reset", b.control(b.handleReset))
	mux.HandleFunc("POST /demo/bump-version", b.control(b.handleBumpVersion))
	mux.HandleFunc("POST /demo/bump-after-facts", b.control(b.handleBumpAfterFacts))
	mux.HandleFunc("POST /demo/simulate-timeout", b.control(b.handleSimulateTimeout))
	return mux
}

func (b *Backend) lookupFacts(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := key(q.TenantID, q.Target.ID)
	var all map[string]any
	var srcVersion string
	switch q.Target.Type {
	case "order":
		o, ok := b.orders[k]
		if !ok {
			return facts.Snapshot{}, errors.New("order not found")
		}
		all = map[string]any{
			"owner_id":        o.OwnerID,
			"currency":        o.Currency,
			"paid_amount":     o.PaidAmount,
			"refunded_amount": o.RefundedAmount,
			"return_received": o.ReturnReceived,
		}
		srcVersion = fmt.Sprintf("orders-api-v%d", o.Version)
		if b.bumpAfterFacts[q.Target.ID] {
			delete(b.bumpAfterFacts, q.Target.ID)
			o.Version++
			b.orders[k] = o
		}
	case "payee_balance":
		p, ok := b.payees[k]
		if !ok {
			return facts.Snapshot{}, errors.New("payee not found")
		}
		all = map[string]any{
			"owner_id":               p.OwnerID,
			"currency":               p.Currency,
			"in_monthly_payee_list":  p.InMonthlyPayeeList,
			"legacy_available_minor": p.LegacyAvailableMinor,
			"new_available_minor":    p.NewAvailableMinor,
			"account_frozen":         p.AccountFrozen,
		}
		srcVersion = fmt.Sprintf("settlement-api-v%d", p.Version)
		if b.bumpAfterFacts[q.Target.ID] {
			delete(b.bumpAfterFacts, q.Target.ID)
			p.Version++
			b.payees[k] = p
		}
	default:
		return facts.Snapshot{}, fmt.Errorf("unsupported target type %q", q.Target.Type)
	}
	selected := make(map[string]any, len(q.RequestedFacts))
	for _, name := range q.RequestedFacts {
		v, ok := all[name]
		if !ok {
			return facts.Snapshot{}, fmt.Errorf("unknown fact %q", name)
		}
		selected[name] = v
	}
	snap := facts.Snapshot{
		TenantID:      q.TenantID,
		Target:        q.Target,
		Facts:         selected,
		SourceVersion: srcVersion,
		ObservedAt:    time.Now().UTC(),
	}
	hash, err := facts.Hash(snap)
	if err != nil {
		return facts.Snapshot{}, err
	}
	snap.SnapshotHash = hash
	return snap, nil
}

func (b *Backend) handleExecute(w http.ResponseWriter, r *http.Request) {
	scope, err := executor.VerifyCredential(b.credSecret, r.Header.Get("Authorization"), time.Now().UTC())
	if err != nil {
		http.Error(w, "invalid execution credential", http.StatusUnauthorized)
		return
	}
	var req executor.HTTPRequestBody
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if scope.TenantID != req.TenantID || scope.ActionID != req.ActionID || scope.AttemptID != req.AttemptID ||
		scope.Tool != req.Tool.Name || scope.Target != req.Target || scope.ActionHash != req.ActionHash {
		http.Error(w, "credential scope mismatch", http.StatusForbidden)
		return
	}
	idemHeader := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemHeader == "" || idemHeader != req.IdempotencyKey {
		http.Error(w, "missing or mismatched Idempotency-Key", http.StatusBadRequest)
		return
	}
	ifMatch := strings.TrimSpace(r.Header.Get("If-Match"))
	if ifMatch == "" {
		http.Error(w, "missing If-Match precondition", http.StatusBadRequest)
		return
	}

	b.mu.Lock()
	if req.TenantID != b.tenant {
		b.mu.Unlock()
		http.Error(w, "inactive demo round", http.StatusForbidden)
		return
	}
	if b.attempts[req.AttemptID] {
		b.mu.Unlock()
		http.Error(w, "one-time execution credential replayed", http.StatusForbidden)
		return
	}
	b.attempts[req.AttemptID] = true

	if b.simulateTimeout[req.Target.ID] {
		b.mu.Unlock()
		// Return 504 Gateway Timeout to deterministically trigger UNKNOWN on the firewall.
		http.Error(w, "downstream gateway timeout", http.StatusGatewayTimeout)
		return
	}
	receiptKey := req.TenantID + "\x00" + req.IdempotencyKey
	if existing, ok := b.receipts[receiptKey]; ok {
		b.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(existing)
		return
	}

	var receipt json.RawMessage
	switch req.Tool.Name {
	case "refund_order":
		receipt, err = b.applyRefundLocked(req, ifMatch)
	case "settle_payee_balance":
		receipt, err = b.applySettlementLocked(req, ifMatch)
	default:
		b.mu.Unlock()
		http.Error(w, "unsupported tool", http.StatusBadRequest)
		return
	}
	if err != nil {
		b.mu.Unlock()
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	b.receipts[receiptKey] = receipt
	b.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(receipt)
}

func (b *Backend) applyRefundLocked(req executor.HTTPRequestBody, ifMatch string) (json.RawMessage, error) {
	k := key(req.TenantID, req.Target.ID)
	o, ok := b.orders[k]
	if !ok {
		return nil, errors.New("order not found")
	}
	curVer := fmt.Sprintf("orders-api-v%d", o.Version)
	if ifMatch != curVer {
		return nil, fmt.Errorf("If-Match %q does not match %q", ifMatch, curVer)
	}
	var args struct {
		Amount   int64  `json:"amount"`
		Currency string `json:"currency"`
	}
	if err := json.Unmarshal(req.Arguments, &args); err != nil || args.Amount <= 0 {
		return nil, errors.New("invalid refund arguments")
	}
	if o.RefundedAmount > 0 || args.Amount > o.PaidAmount || args.Currency != o.Currency {
		return nil, errors.New("refund violates order state")
	}
	o.RefundedAmount = args.Amount
	o.Version++
	b.orders[k] = o
	return json.Marshal(map[string]any{
		"status":          "SUCCEEDED",
		"refund_id":       "rf_" + req.ActionID,
		"order_id":        req.Target.ID,
		"amount":          args.Amount,
		"currency":        args.Currency,
		"new_version":     fmt.Sprintf("orders-api-v%d", o.Version),
		"idempotency_key": req.IdempotencyKey,
	})
}

func (b *Backend) applySettlementLocked(req executor.HTTPRequestBody, ifMatch string) (json.RawMessage, error) {
	k := key(req.TenantID, req.Target.ID)
	p, ok := b.payees[k]
	if !ok {
		return nil, errors.New("payee not found")
	}
	curVer := fmt.Sprintf("settlement-api-v%d", p.Version)
	if ifMatch != curVer {
		return nil, fmt.Errorf("If-Match %q does not match %q", ifMatch, curVer)
	}
	var args struct {
		LegacyClearMinor int64  `json:"legacy_clear_minor"`
		NewClearMinor    int64  `json:"new_clear_minor"`
		TotalMinor       int64  `json:"total_minor"`
		Currency         string `json:"currency"`
	}
	if err := json.Unmarshal(req.Arguments, &args); err != nil || args.TotalMinor <= 0 {
		return nil, errors.New("invalid settlement arguments")
	}
	if args.LegacyClearMinor+args.NewClearMinor != args.TotalMinor {
		return nil, errors.New("settlement clear amounts do not sum to total")
	}
	if args.LegacyClearMinor > p.LegacyAvailableMinor || args.NewClearMinor > p.NewAvailableMinor {
		return nil, errors.New("settlement exceeds available balance")
	}
	p.LegacyAvailableMinor -= args.LegacyClearMinor
	p.NewAvailableMinor -= args.NewClearMinor
	p.Version++
	b.payees[k] = p
	return json.Marshal(map[string]any{
		"status":                 "SUCCEEDED",
		"settlement_id":          "st_" + req.ActionID,
		"payee_id":               req.Target.ID,
		"legacy_remaining_minor": p.LegacyAvailableMinor,
		"new_remaining_minor":    p.NewAvailableMinor,
		"new_version":            fmt.Sprintf("settlement-api-v%d", p.Version),
		"idempotency_key":        req.IdempotencyKey,
	})
}

func (b *Backend) handleReset(w http.ResponseWriter, _ *http.Request) {
	b.Reset()
	writeJSON(w, http.StatusOK, map[string]any{"status": "reset"})
}

func (b *Backend) handleBumpVersion(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID   string `json:"tenant_id"`
		TargetType string `json:"target_type"`
		TargetID   string `json:"target_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil || body.TargetID == "" {
		http.Error(w, "target_id is required", http.StatusBadRequest)
		return
	}

	if body.TargetType == "" {
		body.TargetType = "order"
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if body.TenantID == "" {
		body.TenantID = b.tenant
	}
	k := key(body.TenantID, body.TargetID)
	switch body.TargetType {
	case "order":
		o, ok := b.orders[k]
		if !ok {
			http.Error(w, "order not found", http.StatusNotFound)
			return
		}
		o.Version++
		b.orders[k] = o
		writeJSON(w, http.StatusOK, map[string]any{"target_id": body.TargetID, "version": fmt.Sprintf("orders-api-v%d", o.Version)})
	case "payee_balance":
		p, ok := b.payees[k]
		if !ok {
			http.Error(w, "payee not found", http.StatusNotFound)
			return
		}
		p.Version++
		b.payees[k] = p
		writeJSON(w, http.StatusOK, map[string]any{"target_id": body.TargetID, "version": fmt.Sprintf("settlement-api-v%d", p.Version)})
	default:
		http.Error(w, "unsupported target_type", http.StatusBadRequest)
	}
}

func (b *Backend) handleBumpAfterFacts(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TargetID string `json:"target_id"`
		Enabled  bool   `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil || body.TargetID == "" {
		http.Error(w, "target_id is required", http.StatusBadRequest)
		return
	}
	b.mu.Lock()
	b.bumpAfterFacts[body.TargetID] = body.Enabled
	b.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"target_id": body.TargetID, "bump_after_facts": body.Enabled})
}

func (b *Backend) handleSimulateTimeout(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TargetID string `json:"target_id"`
		Enabled  bool   `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil || body.TargetID == "" {
		http.Error(w, "target_id is required", http.StatusBadRequest)
		return
	}
	b.mu.Lock()
	b.simulateTimeout[body.TargetID] = body.Enabled
	b.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"target_id": body.TargetID, "simulate_timeout": body.Enabled})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
