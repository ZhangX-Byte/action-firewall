package demobackend

import (
	"net/http/httptest"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
)

func TestSnapshotAndRoundControl(t *testing.T) {
	b := NewWithRounds("synthetic", nil)
	h := b.Handler()
	for method, path := range map[string]string{"GET": "/demo/state", "POST": "/demo/reset"} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(method, path, nil))
		if r.Code != 401 {
			t.Fatalf("unprotected %s", path)
		}
	}
	old := b.Snapshot()
	old.Orders[0].Paid = 0
	if b.Snapshot().Orders[0].Paid == 0 || old.Round != 1 {
		t.Fatal("mutable snapshot or unauthorized reset")
	}
	q := facts.Query{TenantID: old.TenantID, Target: envelope.TargetRef{Type: "order", ID: "order_ok"}}
	if _, err := b.lookupFacts(t.Context(), q); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	if _, err := b.lookupFacts(t.Context(), q); err == nil {
		t.Fatal("old tenant can access new facts")
	}
	next := b.Snapshot()
	if next.Round != 2 || next.TenantID == old.TenantID || next.TenantID == NewWithRounds("synthetic", nil).Snapshot().TenantID {
		t.Fatal("reused demo round")
	}
}
