package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
)

// Whatever ends a policy change, the pool gets its connection back with the time limits
// that it had, or not at all. While the change runs it has its own.
func TestAPolicyChangeGivesItsConnectionBackAsItWas(t *testing.T) {
	s := loadedStore(t)
	stageRow(t, s, true) // creates the head
	limits := func(q interface {
		QueryRowContext(context.Context, string, ...any) *sql.Row
	}) (lock, usual, idle int) {
		t.Helper()
		if err := q.QueryRowContext(context.Background(), `SELECT @@SESSION.innodb_lock_wait_timeout, @@GLOBAL.innodb_lock_wait_timeout, @@SESSION.wait_timeout`).Scan(&lock, &usual, &idle); err != nil {
			t.Error(err)
		}
		return lock, usual, idle
	}
	conn, err := s.Actions.DB.(database).impatient(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if lock, _, idle := limits(conn); lock != int(ports.PolicyLockWait/time.Second) || fmt.Sprint(idle) != policyIdle {
		t.Errorf("a policy change waits %ds for a lock and may be idle for %ds", lock, idle)
	}
	if _, err := conn.ExecContext(t.Context(), `SET SESSION innodb_lock_wait_timeout = @af_lock_wait, SESSION wait_timeout = @af_idle`); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	check := func(when string) {
		t.Helper()
		var conns []*sql.Conn
		for range 5 {
			c, err := s.db.Conn(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			conns = append(conns, c)
			if lock, usual, idle := limits(c); lock != usual || fmt.Sprint(idle) != sessionTimeout {
				t.Errorf("%s: a connection of the pool waits %ds for a lock instead of %ds and may be idle for %ds", when, lock, usual, idle)
			}
		}
		for _, c := range conns {
			_ = c.Close()
		}
	}
	announce := func(ctx context.Context, version string) error {
		_, _, err := s.SetCurrentVersion(ctx, ports.CurrentVersionInput{ToolName: "refund", Version: version, Now: testTime})
		return err
	}
	if err := announce(t.Context(), "p1"); err != nil {
		t.Fatal(err)
	}
	check("after a change")

	holder, err := s.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err := holder.Exec(headQuery+` FOR SHARE`, "refund"); err != nil {
		t.Fatal(err)
	}
	ends := map[string]int{}
	var mu sync.Mutex
	var all sync.WaitGroup
	for i, patience := range []time.Duration{time.Millisecond, 20 * time.Millisecond, 300 * time.Millisecond, time.Minute} {
		all.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), patience)
			defer cancel()
			err := announce(ctx, fmt.Sprint("p", i+2))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case errors.Is(err, ports.ErrPolicyBusy):
				ends["busy"]++
			case err != nil:
				ends["cancelled"]++
			default:
				ends["done"]++
			}
		})
	}
	all.Wait()
	if ends["busy"] != 1 || ends["cancelled"] != 3 {
		t.Errorf("ends: %v", ends)
	}
	check("after cancelled and refused changes")
}

// A renewal waits for its row as long as its caller lets it: innodb_lock_wait_timeout is
// longer than a whole poll of all tools. So firewall has to bound the wait.
func TestALockedRenewalNeedsABound(t *testing.T) {
	s := loadedStore(t)
	stageRow(t, s, true)
	if _, _, err := s.SetCurrentVersion(t.Context(), ports.CurrentVersionInput{ToolName: "refund", Version: "p1", Now: testTime}); err != nil {
		t.Fatal(err)
	}
	holder, err := s.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err := holder.Exec(`SELECT * FROM policy_versions FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	began := time.Now()
	_, err = s.RenewCurrentVersion(ctx, "refund", ports.SignOfLife{Version: "p1", Beat: 0})
	t.Logf("a renewal of a locked row ended after %s: %v", time.Since(began).Round(100*time.Millisecond), err)
	if err == nil {
		t.Error("the row was not locked")
	}
}
