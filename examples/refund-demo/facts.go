// Package refunddemo implements a synthetic customer order system for the
// refund_order demonstration. All refund-specific models live here rather than
// in internal/.
package refunddemo

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/facts"
)

type Order struct {
	OwnerID        string
	Currency       string
	PaidAmount     int64
	RefundedAmount int64
	ReturnReceived bool
	Version        int
}

// OrderLedger is an in-memory customer order store backing both the L2 Fact
// Provider endpoint (POST /facts) and the synthetic refund execution endpoint.
type OrderLedger struct {
	mu     sync.RWMutex
	orders map[string]Order
	now    func() time.Time
}

func NewOrderLedger(now func() time.Time) *OrderLedger {
	if now == nil {
		now = time.Now
	}
	return &OrderLedger{orders: make(map[string]Order), now: now}
}

func orderKey(tenantID, orderID string) string { return tenantID + "\x00" + orderID }

func (l *OrderLedger) Put(tenantID, orderID string, o Order) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if o.Version <= 0 {
		o.Version = 1
	}
	l.orders[orderKey(tenantID, orderID)] = o
}

func (l *OrderLedger) Get(tenantID, orderID string) (Order, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	o, ok := l.orders[orderKey(tenantID, orderID)]
	return o, ok
}

func (l *OrderLedger) Mutate(tenantID, orderID string, fn func(*Order) error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := orderKey(tenantID, orderID)
	o, ok := l.orders[k]
	if !ok {
		return errors.New("order not found")
	}
	if err := fn(&o); err != nil {
		return err
	}
	o.Version++
	l.orders[k] = o
	return nil
}

// Fetch implements facts.Provider directly for unit tests, while Handler
// exposes the same logic over HTTP POST /facts.
func (l *OrderLedger) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	if q.Target.Type != "order" {
		return facts.Snapshot{}, fmt.Errorf("unsupported target type %q", q.Target.Type)
	}
	o, ok := l.Get(q.TenantID, q.Target.ID)
	if !ok {
		return facts.Snapshot{}, errors.New("order not found")
	}
	all := map[string]any{
		"owner_id":        o.OwnerID,
		"currency":        o.Currency,
		"paid_amount":     o.PaidAmount,
		"refunded_amount": o.RefundedAmount,
		"return_received": o.ReturnReceived,
	}
	selected := make(map[string]any, len(q.RequestedFacts))
	for _, name := range q.RequestedFacts {
		v, exists := all[name]
		if !exists {
			return facts.Snapshot{}, fmt.Errorf("unknown fact %q", name)
		}
		selected[name] = v
	}
	snap := facts.Snapshot{
		TenantID:      q.TenantID,
		Target:        q.Target,
		Facts:         selected,
		SourceVersion: fmt.Sprintf("orders-api-v%d", o.Version),
		ObservedAt:    l.now().UTC(),
	}
	hash, err := facts.Hash(snap)
	if err != nil {
		return facts.Snapshot{}, err
	}
	snap.SnapshotHash = hash
	return snap, nil
}

// FactHandler mounts the generic POST /facts webhook on an http.ServeMux.
func (l *OrderLedger) FactHandler(token string) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /facts", facts.Handler(token, l.Fetch))
	return mux
}
