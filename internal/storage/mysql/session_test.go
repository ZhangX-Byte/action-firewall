package mysql

import "testing"

// A host that disappears during a transaction leaves its row locks behind until
// MySQL gives up on the session. Every sweep skips locked rows, so with the default
// of the server the action would be stuck for eight hours.
func TestSessionsOfLostClientsEndSoon(t *testing.T) {
	dsn := NewEmptyDatabase(t)
	for _, c := range []struct {
		dsn  string
		want int
	}{{dsn, 60}, {dsn + "&wait_timeout=90", 90}} {
		db := OpenTestDB(t, c.dsn)
		var got int
		if err := db.QueryRow("SELECT @@SESSION.wait_timeout").Scan(&got); err != nil || got != c.want {
			t.Errorf("wait_timeout = %d (%v), want %d", got, err, c.want)
		}
	}
}
