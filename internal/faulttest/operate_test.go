package faulttest

import (
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

// Three replicas migrate an empty database at once. In the second round one of them
// is killed while it holds the lock and a migration is half done.
func TestConcurrentMigration(t *testing.T) {
	t.Parallel()
	files, err := os.ReadDir(migrations)
	if err != nil {
		t.Fatal(err)
	}
	for _, killed := range []bool{false, true} {
		t.Run(fmt.Sprintf("killed=%v", killed), func(t *testing.T) {
			t.Parallel()
			dsn := mysqltest.Empty(t)
			migrate := func(dsn string) *process {
				return launch(t, "migrate", append(os.Environ(), "ACTION_FIREWALL_MYSQL_DSN="+dsn), "migrate", "-migrations", migrations)
			}
			var running []*process
			if killed {
				link := newProxy(t, dsn)
				f := link.add(fault{at: "CREATE TABLE IF NOT EXISTS outbox_events", freeze: true})
				first := migrate(link.dsn(t, dsn))
				happens(t, "the last statement of migration 005", f.hit)
				running = append(running, migrate(dsn), migrate(dsn))
				time.Sleep(200 * time.Millisecond) // they wait for the lock now, or will soon
				first.kill()
			} else {
				for range 3 {
					running = append(running, migrate(dsn))
				}
			}
			var applied []string
			for _, p := range running {
				select {
				case <-p.exited:
				case <-time.After(time.Minute):
					t.Fatal("a replica does not finish")
				}
				if code := p.cmd.ProcessState.ExitCode(); code != 0 {
					t.Errorf("exit code %d", code)
				}
				for line := range strings.Lines(p.logs.String()) {
					if name, ok := strings.CutPrefix(line, "applied "); ok {
						applied = append(applied, strings.TrimSpace(name))
					}
				}
			}
			want := []string{}
			for _, f := range files {
				want = append(want, f.Name())
			}
			if killed { // the ones before 005 were recorded already
				want = want[slices.Index(want, "005_reliable_execution_mysql.sql"):]
			}
			if slices.Sort(applied); !slices.Equal(applied, want) {
				t.Errorf("applied %v, want each of %v once", applied, want)
			}
			db, err := mysql.Open(t.Context(), dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := mysql.New(db).Ready(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
}

// A worker that is asked to stop finishes the execution it is in and takes no new
// one. The next worker does the rest.
func TestGracefulStop(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_EXECUTION_TIMEOUT=20s", "ACTION_FIREWALL_CREDENTIAL_TTL=40s")
	api := in.serve("api", nil)
	hold := make(chan struct{})
	in.backend.SetFault("order_running", demobackend.Fault{Hold: hold})
	worker := in.serve("worker", nil)
	runs := in.order("order_running", 100, 0).mustSubmit(t, api, 0, http.StatusAccepted).id()
	in.arrives("order_running")
	if err := terminate(worker.cmd.Process.Pid); err != nil {
		close(hold)
		t.Fatalf("cannot ask the process to stop: %v", err)
	}
	eventually(t, 5*time.Second, "the worker closes its listener", func() error {
		if res, err := http.Get(worker.base + "/healthz"); err == nil {
			_ = res.Body.Close()
			return fmt.Errorf("it answers %s", res.Status)
		}
		return nil
	})
	waits := in.order("order_waiting", 100, 0).mustSubmit(t, api, 1, http.StatusAccepted).id()
	select {
	case <-worker.exited:
		t.Error("the worker left its execution")
	default:
	}
	if a, b := in.intent(runs).State, in.intent(waits).State; a != staging.Executing || b != staging.Approved {
		t.Errorf("while it stops: %s and %s", a, b)
	}
	close(hold)
	happens(t, "the exit", worker.exited)
	if code := worker.cmd.ProcessState.ExitCode(); code != 0 {
		t.Errorf("exit code %d", code)
	}
	if it := in.intent(runs); it.State != staging.Succeeded {
		t.Errorf("after the stop: %s", it.State)
	}
	in.serve("worker", nil)
	in.settle(15 * time.Second)
	if it := in.intent(waits); it.State != staging.Succeeded {
		t.Errorf("the next worker left it %s", it.State)
	}
	in.verify()
}

// The process dies after a receiver got a message and before that is stored, so the
// message has to come again. This one runs everything in one process.
func TestDeliveryAfterACrash(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{})
	got, hold := make(chan string, 1), make(chan struct{})
	in.inbox.block = func(id string) <-chan struct{} {
		select {
		case got <- id:
			return hold
		default:
			return nil
		}
	}
	all := in.serve("all", nil)
	in.order("order_message", 100, 0).mustSubmit(t, all, 20, http.StatusOK)
	var id string
	select {
	case id = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("no message")
	}
	all.kill()
	close(hold)
	in.serve("all", nil)
	in.settle(recoveryTime) // the lease of a delivery is a minute
	if n := in.inbox.times(id); n != 2 {
		t.Errorf("the message came %d times", n)
	}
	in.verify()
}
