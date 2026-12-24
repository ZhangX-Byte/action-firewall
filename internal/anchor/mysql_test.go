package anchor

import (
	"database/sql"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

func openStore(t *testing.T) (*mysql.Store, *sql.DB) {
	t.Helper()
	db, err := mysql.Open(t.Context(), mysqltest.Database(t, "../../migrations"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return mysql.New(db), db
}

// What the memory test does with a forged store, with the statements of an attacker.
func TestVerifyFindsWhatIsForgedInMySQL(t *testing.T) {
	s, db := openStore(t)
	dir := openDir(t)
	history(t, s, dir)
	now := closing(4)
	if found, compared, missing := check(t, s, dir); len(found) > 0 || compared != 5 || missing != "" {
		t.Fatalf("before: %q, %d, %q", found, compared, missing)
	}
	if err := (Verifier{Store: s, Owner: "w1", Now: func() time.Time { return now }}).Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if v, _, err := s.LastVerification(t.Context()); err != nil || v.Breaks != 0 || !v.Complete || v.Events != 6 || !v.Through.Equal(at(4)) {
		t.Fatalf("verified: %+v, %v", v, err)
	}

	do := func(statement string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	do(`DELETE FROM audit_events WHERE action_id = 'act_a' AND seq = 3`)
	do(`DELETE FROM audit_events WHERE action_id = 'act_c'`)
	old, err := s.AuditChain(t.Context(), "acme", "act_b", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rewrite(t, old) {
		do(`UPDATE audit_events SET payload = ?, prev_hash = ?, event_hash = ? WHERE action_id = 'act_b' AND seq = ?`, string(r.Payload), r.PrevHash, r.EventHash, r.Seq)
	}
	forgedChains := []string{"act_a was cut", "act_c is gone", "act_b was written anew"}
	if found, _, _ := check(t, s, dir); !says(found, forgedChains...) {
		t.Errorf("chains: %q", found)
	}

	// Then the anchors are computed again from what is left. Only the copy can tell.
	f := forge(t, s)
	f.again()
	do(`DELETE FROM audit_anchor_chains`)
	for _, a := range f.anchors {
		do(`UPDATE audit_anchors SET root = ?, previous_root = ?, chains = ?, events = ? WHERE hour = ?`, a.Root, a.PreviousRoot, a.Chains, a.Events, a.Hour)
		for _, l := range f.lines[a.Hour] {
			do(`INSERT INTO audit_anchor_chains (tenant_id, action_id, last_seq, hour, last_hash, events) VALUES (?, ?, ?, ?, ?, ?)`, l.TenantID, l.ActionID, l.Seq, l.Hour, l.Hash, l.Events)
		}
	}
	if found, _, _ := check(t, s, nil); len(found) != 0 {
		t.Errorf("a perfect forgery is found without a copy: %q", found)
	}
	if found, _, _ := check(t, s, dir); len(found) != 4 { // from hour 1 on
		t.Errorf("a perfect forgery against the copy: %q", found)
	}
}

func TestWorkersShareAnchorsAndADirectoryInMySQL(t *testing.T) {
	s, _ := openStore(t)
	dir := openDir(t)
	happen(t, s, at(0), "act_a", "one")
	closeUntil(t, s, nil, closing(0))
	var workers, callers sync.WaitGroup
	for range 3 {
		workers.Go(func() {
			for hour := range 30 {
				_ = Closer{Store: s, Dir: dir, Now: func() time.Time { return closing(hour) }}.Close(t.Context())
			}
		})
	}
	callers.Go(func() {
		for i := range 60 {
			happen(t, s, at(i/2), []string{"act_a", "act_b", "act_c"}[i%3], "more") // some are late
			if found, _, _ := check(t, s, dir); len(found) > 0 {
				t.Errorf("a running system: %q", found)
			}
		}
	})
	callers.Wait()
	workers.Wait()
	closeUntil(t, s, dir, closing(31))
	if found, compared, missing := check(t, s, dir); len(found) > 0 || compared != 32 || missing != "" {
		t.Errorf("%q, compared %d, missing %q", found, compared, missing)
	}
	var anchored uint64
	anchors, err := s.ListAnchors(t.Context(), time.Time{}, ports.MaxBatch)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range anchors {
		anchored += a.Events
	}
	heads, err := s.AuditHeads(t.Context(), audit.ChainHead{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	var stored uint64
	for _, h := range heads {
		stored += h.Seq
	}
	if stored != 61 || anchored != stored || !slices.IsSortedFunc(anchors, func(a, b ports.Anchor) int { return a.Hour.Compare(b.Hour) }) {
		t.Errorf("%d events stored, %d anchored", stored, anchored)
	}
}
