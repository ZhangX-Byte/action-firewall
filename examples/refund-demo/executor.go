package refunddemo

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/executor"
)

type RefundReceipt struct {
	Status         string `json:"status"`
	RefundID       string `json:"refund_id"`
	OrderID        string `json:"order_id"`
	Amount         int64  `json:"amount"`
	Currency       string `json:"currency"`
	IdempotencyKey string `json:"idempotency_key"`
}

// RefundBackend is a synthetic customer refund API. It validates the firewall's
// one-time execution credential and enforces downstream idempotency by
// Idempotency-Key.
type RefundBackend struct {
	ledger           *OrderLedger
	credentialSecret []byte
	now              func() time.Time

	mu       sync.Mutex
	receipts map[string]RefundReceipt
	attempts map[string]bool
	calls    atomic.Int64
}

func NewRefundBackend(ledger *OrderLedger, credentialSecret []byte, now func() time.Time) *RefundBackend {
	if now == nil {
		now = time.Now
	}
	return &RefundBackend{
		ledger:           ledger,
		credentialSecret: append([]byte(nil), credentialSecret...),
		now:              now,
		receipts:         make(map[string]RefundReceipt),
		attempts:         make(map[string]bool),
	}
}

func (b *RefundBackend) Calls() int64 { return b.calls.Load() }

func (b *RefundBackend) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /refunds", b.handleRefund)
	return mux
}

func (b *RefundBackend) handleRefund(w http.ResponseWriter, r *http.Request) {
	scope, err := executor.VerifyCredential(b.credentialSecret, r.Header.Get("Authorization"), b.now().UTC())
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
		scope.Tool != "refund_order" || scope.Target != req.Target || scope.ActionHash != req.ActionHash ||
		req.Target.Type != "order" {
		http.Error(w, "credential scope mismatch", http.StatusForbidden)
		return
	}
	idemHeader := r.Header.Get("Idempotency-Key")
	if idemHeader == "" || idemHeader != req.IdempotencyKey {
		http.Error(w, "missing idempotency key", http.StatusBadRequest)
		return
	}
	ifMatch := strings.TrimSpace(r.Header.Get("If-Match"))
	if ifMatch == "" {
		http.Error(w, "missing If-Match precondition", http.StatusBadRequest)
		return
	}
	var args struct {
		Amount   int64  `json:"amount"`
		Currency string `json:"currency"`
	}
	if err := json.Unmarshal(req.Arguments, &args); err != nil || args.Amount <= 0 {
		http.Error(w, "invalid refund arguments", http.StatusBadRequest)
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	// A repeated request gets the original receipt. A refusal would be read as
	// "nothing happened".
	receiptKey := req.TenantID + "\x00" + req.IdempotencyKey
	if existing, ok := b.receipts[receiptKey]; ok {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(existing)
		return
	}
	if b.attempts[req.AttemptID] {
		http.Error(w, "one-time execution credential replayed", http.StatusForbidden)
		return
	}
	b.attempts[req.AttemptID] = true

	if err := b.ledger.Mutate(req.TenantID, req.Target.ID, func(o *Order) error {
		currentSourceVersion := fmt.Sprintf("orders-api-v%d", o.Version)
		if ifMatch != currentSourceVersion {
			return fmt.Errorf("If-Match %q does not match current %q", ifMatch, currentSourceVersion)
		}
		if o.RefundedAmount > 0 {
			return errors.New("order already refunded")
		}
		if args.Amount > o.PaidAmount || args.Currency != o.Currency {
			return errors.New("refund exceeds paid amount or currency mismatch")
		}
		o.RefundedAmount = args.Amount
		return nil
	}); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	b.calls.Add(1)
	receipt := RefundReceipt{
		Status:         "SUCCEEDED",
		RefundID:       "rf_" + req.ActionID,
		OrderID:        req.Target.ID,
		Amount:         args.Amount,
		Currency:       args.Currency,
		IdempotencyKey: req.IdempotencyKey,
	}
	b.receipts[receiptKey] = receipt
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(receipt)
}
