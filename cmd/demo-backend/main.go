// Command demo-backend runs an isolated, in-memory downstream business service
// for local and Docker Compose demonstrations of Action Firewall v0.2.0.
// It supports two demo tools:
//   - refund_order: customer order refunds with ownership, return & version checks
//   - settle_payee_balance: cross-system partial settlement with balance guards
//
// It is strictly a demo helper and is never imported by internal/.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"action-firewall/internal/executor"
	"action-firewall/internal/facts"
)

type OrderRecord struct {
	OwnerID        string `json:"owner_id"`
	Currency       string `json:"currency"`
	PaidAmount     int64  `json:"paid_amount"`
	RefundedAmount int64  `json:"refunded_amount"`
	ReturnReceived bool   `json:"return_received"`
	Version        int    `json:"version"`
}

type PayeeAccount struct {
	OwnerID              string `json:"owner_id"`
	Currency             string `json:"currency"`
	InMonthlyPayeeList   bool   `json:"in_monthly_payee_list"`
	LegacyAvailableMinor int64  `json:"legacy_available_minor"`
	NewAvailableMinor    int64  `json:"new_available_minor"`
	AccountFrozen        bool   `json:"account_frozen"`
	Version              int    `json:"version"`
}

type DemoBackend struct {
	factToken  string
	credSecret []byte

	mu              sync.Mutex
	orders          map[string]OrderRecord
	payees          map[string]PayeeAccount
	receipts        map[string]json.RawMessage
	attempts        map[string]bool
	simulateTimeout map[string]bool
	bumpAfterFacts  map[string]bool
}

func NewDemoBackend(factToken string, credSecret []byte) *DemoBackend {
	var b *DemoBackend
	b = &DemoBackend{
		factToken:  factToken,
		credSecret: append([]byte(nil), credSecret...),
	}
	b.Reset()
	return b
}

func key(tenantID, id string) string { return tenantID + "\x00" + id }

func (b *DemoBackend) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	const tenant = "demo"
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

func (b *DemoBackend) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.Handle("POST /facts", facts.Handler(b.factToken, b.lookupFacts))
	mux.HandleFunc("POST /execute", b.handleExecute)
	mux.HandleFunc("POST /demo/reset", b.handleReset)
	mux.HandleFunc("POST /demo/bump-version", b.handleBumpVersion)
	mux.HandleFunc("POST /demo/bump-after-facts", b.handleBumpAfterFacts)
	mux.HandleFunc("POST /demo/simulate-timeout", b.handleSimulateTimeout)
	return mux
}

func (b *DemoBackend) lookupFacts(_ context.Context, q facts.Query) (facts.Snapshot, error) {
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

func (b *DemoBackend) handleExecute(w http.ResponseWriter, r *http.Request) {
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

func (b *DemoBackend) applyRefundLocked(req executor.HTTPRequestBody, ifMatch string) (json.RawMessage, error) {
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
		"refund_id":       "rf_" + req.ActionID,
		"order_id":        req.Target.ID,
		"amount":          args.Amount,
		"currency":        args.Currency,
		"new_version":     fmt.Sprintf("orders-api-v%d", o.Version),
		"idempotency_key": req.IdempotencyKey,
	})
}

func (b *DemoBackend) applySettlementLocked(req executor.HTTPRequestBody, ifMatch string) (json.RawMessage, error) {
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
		"settlement_id":          "st_" + req.ActionID,
		"payee_id":               req.Target.ID,
		"legacy_remaining_minor": p.LegacyAvailableMinor,
		"new_remaining_minor":    p.NewAvailableMinor,
		"new_version":            fmt.Sprintf("settlement-api-v%d", p.Version),
		"idempotency_key":        req.IdempotencyKey,
	})
}

func (b *DemoBackend) handleReset(w http.ResponseWriter, _ *http.Request) {
	b.Reset()
	writeJSON(w, http.StatusOK, map[string]any{"status": "reset"})
}

func (b *DemoBackend) handleBumpVersion(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID   string `json:"tenant_id"`
		TargetType string `json:"target_type"`
		TargetID   string `json:"target_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil || body.TargetID == "" {
		http.Error(w, "target_id is required", http.StatusBadRequest)
		return
	}
	if body.TenantID == "" {
		body.TenantID = "demo"
	}
	if body.TargetType == "" {
		body.TargetType = "order"
	}
	b.mu.Lock()
	defer b.mu.Unlock()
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

func (b *DemoBackend) handleBumpAfterFacts(w http.ResponseWriter, r *http.Request) {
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

func (b *DemoBackend) handleSimulateTimeout(w http.ResponseWriter, r *http.Request) {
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

func main() {
	addr := envOr("DEMO_BACKEND_ADDR", ":8090")
	factToken := strings.TrimSpace(os.Getenv("DEMO_FACT_TOKEN"))
	credSecret := []byte(os.Getenv("ACTION_FIREWALL_CREDENTIAL_SECRET"))
	if len(factToken) < 16 {
		slog.Error("DEMO_FACT_TOKEN must be configured with at least 16 characters")
		os.Exit(1)
	}
	if len(credSecret) < 32 {
		slog.Error("ACTION_FIREWALL_CREDENTIAL_SECRET must be configured with at least 32 bytes")
		os.Exit(1)
	}

	backend := NewDemoBackend(factToken, credSecret)
	srv := &http.Server{
		Addr:              addr,
		Handler:           backend.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		slog.Info("demo-backend listening", "addr", addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("demo-backend failed", "error", err)
			os.Exit(1)
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}
