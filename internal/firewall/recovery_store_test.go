package firewall

import (
	"context"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

func privateMySQL(t *testing.T) Store {
	t.Helper()
	return openMySQL(t, mysqltest.Database(t, "../../migrations"))
}

func openMySQL(t *testing.T, dsn string) Store {
	t.Helper()
	db, err := mysql.Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return mysql.New(db)
}

// The process dies right after a commit. Whatever it left behind is picked up by
// the sweep of the next one, in every store.
func TestSweepClosesWhatACrashLeftBehind(t *testing.T) {
	logBuffer(t)
	for name, open := range map[string]func(*testing.T) Store{
		"memory": func(*testing.T) Store { return memory.New() },
		"mysql":  privateMySQL,
	} {
		t.Run(name, func(t *testing.T) {
			exec := &countingExec{}
			r := newRig(t, exec, nil, func(c *Config) { c.Queued, c.SyncWait = true, -1 })
			r.store.Store = open(t)
			start := time.Now().UTC()
			at := func(offset time.Duration) { r.svc.now = func() time.Time { return start.Add(offset) } }
			ctx := t.Context()
			submit := func(target, amount string) {
				t.Helper()
				if _, err := r.svc.Submit(ctx, rigRequest(target, amount)); err != nil {
					t.Fatal(err)
				}
			}
			process := func(want string) {
				t.Helper()
				claimed, err := r.svc.Claim(ctx, 1)
				if err != nil || len(claimed) != 1 || claimed[0].ActionID != want {
					t.Fatalf("claimed %v (%v), want %s", claimed, err, want)
				}
				_, _ = r.svc.Process(ctx, claimed[0])
			}
			lease := r.svc.executionTimeout + ports.ExecutionLeaseMargin
			at(-lease - time.Second)
			submit("dead", "10")
			r.crash("SettleExecution")
			process("act_dead")
			submit("rechecking", "10")
			r.crash("BeginExecution")
			process("act_rechecking")
			submit("overdue", "500")
			if name == "mysql" { // as v0.3 left it
				submit("old", "10")
				r.crash("SettleExecution")
				process("act_old")
				if _, err := r.store.Store.(*mysql.Store).DB().Exec(
					"UPDATE action_intents SET lease_owner = NULL, lease_until = NULL WHERE action_id = 'act_old'"); err != nil {
					t.Fatal(err)
				}
			}
			at(-lease + 10*time.Second)
			r.crash("SettleExecution")
			submit("live", "10")
			process("act_live")
			submit("window", "10")
			submit("waiting", "500")

			at(0)
			r.store.hook = nil
			r.svc.Sweep(ctx)
			want := map[string]staging.State{
				"act_dead": staging.Unknown, "act_live": staging.Executing, "act_rechecking": staging.Approved,
				"act_overdue": staging.PendingApproval, "act_waiting": staging.PendingApproval, "act_window": staging.Approved,
			}
			if name == "mysql" {
				want["act_old"] = staging.Unknown
			}
			check := func() {
				t.Helper()
				for id, state := range want {
					if got := r.intent(t, id); got.State != state {
						t.Errorf("%s = %s, want %s", id, got.State, state)
					}
				}
			}
			check()
			at(-lease - time.Second + 30*time.Minute) // the end of the first approval
			r.svc.Sweep(ctx)
			want["act_live"], want["act_overdue"] = staging.Unknown, staging.Expired
			want["act_rechecking"], want["act_window"] = staging.Expired, staging.Expired // nobody claimed them
			check()

			chain, err := r.store.AuditChain(ctx, "acme", "act_dead", 0, 100)
			if err != nil || len(chain) != 5 {
				t.Fatalf("%d events, %v", len(chain), err)
			}
			if ev, err := chain[4].Event(); err != nil || ev.EventType != "action.execution_interrupted" || ev.State != "UNKNOWN" || ev.Reason != ports.ReasonExecutionLeaseExpired ||
				ev.Details["attempt_id"] != r.intent(t, "act_dead").ExecutionAttemptID {
				t.Fatalf("event = %+v", ev)
			}
			if exec.calls != len(want)-4 { // dead, live and old
				t.Fatalf("%d calls", exec.calls)
			}
		})
	}
}
