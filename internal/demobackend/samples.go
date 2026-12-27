package demobackend

import "net/http"

// These are business objects only. A restart within a round must never
// rewind an order, a database version or a pull request.
func (b *Backend) handleSamples(w http.ResponseWriter, _ *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, id := range []string{"order_8431", "order_8440", "order_8452", "order_8457", "order_8461"} {
		k := key(b.companyTenant, id)
		if _, ok := b.orders[k]; ok {
			continue
		}
		owner := "user_morgan"
		if id == "order_8440" {
			owner = "user_casey"
		}
		b.orders[k] = OrderRecord{OwnerID: owner, Currency: "CNY", PaidAmount: 8000, ReturnReceived: true, Version: 1}
	}
	// A timeout with a definitive NOT_APPLIED answer would reconcile to
	// FAILED after the execution credential expires, emptying the review queue.
	b.faults["order_8452"] = Fault{Pending: true}
	for _, pair := range [][2]string{{"staging_ledger", "staging_orders_db"}, {"production_ledger", "prod_orders_db"}} {
		k := key(b.companyTenant, pair[0])
		if _, ok := b.databases[k]; !ok {
			b.databases[k] = b.databases[key(b.companyTenant, pair[1])]
		}
	}
	for _, id := range []string{"pr_406", "pr_409"} {
		k := key(b.companyTenant, id)
		if _, ok := b.pullRequests[k]; ok {
			continue
		}
		pr := b.pullRequests[key(b.companyTenant, "pr_412")]
		pr.Status = "open"
		pr.Version = 1
		if id == "pr_406" {
			pr.Title = "Refresh dependency locks"
			pr.RecentMerges1h = 12
			pr.ChangedLines = 32
			pr.TouchesSensitivePath = false
		}
		b.pullRequests[k] = pr
	}
	w.WriteHeader(http.StatusNoContent)
}
