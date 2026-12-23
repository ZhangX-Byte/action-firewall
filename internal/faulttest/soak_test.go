package faulttest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"action-firewall/internal/demobackend"
)

// TestSoak breaks everything at random for the time in ACTION_FIREWALL_SOAK, for
// example 3m, and then waits up to 8 minutes until the rest has recovered.
func TestSoak(t *testing.T) {
	length, err := time.ParseDuration(os.Getenv("ACTION_FIREWALL_SOAK"))
	if err != nil {
		t.Skip("ACTION_FIREWALL_SOAK is not set to a duration such as 3m")
	}
	in := newInstall(t, rules{perActor: 60_000, approvalTTL: 20 * time.Second}, "ACTION_FIREWALL_SYNC_WAIT=5s")
	in.inbox.refuse = func(string, int) bool { return rand.IntN(5) == 0 }

	type server struct {
		role string
		link *proxy
		mu   sync.Mutex
		now  *process
	}
	var servers []*server
	for _, role := range []string{"api", "api", "worker", "worker", "worker"} {
		s := &server{role: role, link: newProxy(t, in.dsn)}
		s.now = in.serve(role, s.link)
		servers = append(servers, s)
	}
	api := func() *process {
		s := servers[rand.IntN(2)]
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.now
	}

	ctx, stop := context.WithTimeout(t.Context(), length)
	defer stop()
	var clients sync.WaitGroup
	var orders atomic.Int64
	for range 6 {
		clients.Go(func() {
			for ctx.Err() == nil {
				in.careless(ctx, api, int(orders.Add(1)))
				time.Sleep(rand.N(200 * time.Millisecond))
			}
		})
	}

	// Only this goroutine starts and stops processes. No fault lasts, so there is
	// always somebody who can work.
	did := map[string]int{}
	points := []string{"COMMIT", "action.evaluated", "approval.granted", "action.claimed", "recheck.allowed", "action.executed",
		"action.reconciled", "UPDATE outbox_events", "INSERT INTO usage_ledger", "FROM usage_ledger", "UPDATE usage_ledger", "UPDATE usage_ledger"}
	for ctx.Err() == nil {
		s := servers[rand.IntN(len(servers))]
		switch what := rand.IntN(10); {
		case what < 6:
			f := fault{at: points[rand.IntN(len(points))], after: rand.IntN(2) == 0}
			s.link.add(f)
			did["cut at "+f.at]++
		case what == 6:
			s.link.cutAll()
			did["all connections cut"]++
		case what < 9:
			s.now.kill()
			s.link.clear() // or it might not start
			next := in.serve(s.role, s.link)
			s.mu.Lock()
			s.now = next
			s.mu.Unlock()
			did["killed "+s.role]++
		case s.role == "worker":
			if err := suspend(s.now.cmd.Process.Pid); err != nil {
				t.Fatal(err)
			}
			time.Sleep(rand.N(35 * time.Second)) // the lease of an execution is 23s
			if err := resume(s.now.cmd.Process.Pid); err != nil {
				t.Fatal(err)
			}
			did["suspended"]++
		}
		time.Sleep(rand.N(1500 * time.Millisecond))
	}
	clients.Wait()
	for _, s := range servers {
		s.link.clear()
	}
	t.Logf("faults: %v", did)
	in.settle(8 * time.Minute)
	eventually(t, time.Minute, "nothing waits for an approval any more", func() error {
		if n := in.number(`SELECT COUNT(*) FROM action_intents WHERE state = 'PENDING_APPROVAL'`); n > 0 {
			return fmt.Errorf("%d actions do", n)
		}
		return nil
	})
	in.settle(time.Minute) // the messages about them

	states := map[string]int{}
	for _, it := range in.allIntents() {
		states[fmt.Sprintf("%s %s %s", it.State, it.FailureClass, it.FailureReason)]++
	}
	journal := in.backend.Journal()
	t.Logf("%d orders, %d requests received, %d applied; actions: %v", orders.Load(), len(journal.Received), len(journal.Applied), states)
	if in.number(`SELECT COUNT(*) FROM action_intents WHERE state = 'EXPIRED'`) == 0 {
		t.Error("nothing has expired")
	}
	in.verify()
}

// careless submits a refund, repeats whatever fails, and sometimes does not wait
// for the answer.
func (in *install) careless(ctx context.Context, api func() *process, i int) {
	order := fmt.Sprintf("order_%d", i)
	amount := []int{100, 100, 100, 600, 5200, 66}[rand.IntN(6)]
	switch rand.IntN(8) {
	case 0:
		in.backend.SetFault(order, demobackend.Fault{DropResponse: true})
	case 1:
		in.backend.SetFault(order, demobackend.Fault{DropRequest: true})
	case 2: // some of them longer than the execution timeout
		in.backend.SetFault(order, demobackend.Fault{Delay: rand.N(5 * time.Second)})
	}
	r := in.order(order, amount, i/12%callerCount) // about as much as the limit allows, and at the same time
	repeat := func(call func(context.Context) (answer, error)) (a answer) {
		for range 6 {
			callCtx, cancel := context.WithTimeout(ctx, rand.N(8*time.Second))
			a, err := call(callCtx)
			cancel()
			if err == nil && a.status < http.StatusInternalServerError || ctx.Err() != nil {
				return a
			}
		}
		return answer{}
	}
	id := ""
	for range 1 + rand.IntN(3) {
		if a := repeat(func(ctx context.Context) (answer, error) { return r.submit(ctx, api(), rand.IntN(4)) }); a.id() != "" {
			id = a.id()
		}
	}
	if id == "" {
		return
	}
	switch {
	case amount == 66:
		repeat(func(ctx context.Context) (answer, error) {
			return review(ctx, api(), id, "release-quarantine")
		})
	case amount > 500 && rand.IntN(6) == 0: // nobody decides, so it expires
	case amount > 500 && rand.IntN(6) == 0:
		repeat(func(ctx context.Context) (answer, error) {
			return in.cancel(ctx, api(), r, id)
		})
	case amount > 500:
		for who, route := range map[string]string{"fin_1": "finance", "fin_2": "finance", "sec_1": "security"} {
			repeat(func(ctx context.Context) (answer, error) { return approve(ctx, api(), id, who, route) })
		}
	}
}
