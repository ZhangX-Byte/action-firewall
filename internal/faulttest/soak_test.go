package faulttest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
)

// TestSoak breaks everything at random for the time in ACTION_FIREWALL_SOAK, for
// example 3m, and then waits up to 8 minutes until the rest has recovered.
func TestSoak(t *testing.T) {
	length, err := time.ParseDuration(os.Getenv("ACTION_FIREWALL_SOAK"))
	if err != nil {
		t.Skip("ACTION_FIREWALL_SOAK is not set to a duration such as 3m")
	}
	in := newInstall(t, rules{perActor: 60_000, approvalTTL: 20 * time.Second}, "ACTION_FIREWALL_SYNC_WAIT=5s")
	// Not more often: the pause after the seventh time is longer than this test waits at the end.
	in.inbox.refuse = func(_ string, times int) bool { return times <= 3 && rand.IntN(5) == 0 }
	// The same tool with other policies, as files and as texts for releases.
	files, texts := [][]string{in.config}, []string{}
	for _, r := range []rules{{perActor: 60_000, free: 10_000}, {perActor: 40_000}, {perActor: 60_000, free: 25_000}} {
		r.approvalTTL = 20 * time.Second
		in.deploy(r)
		files = append(files, in.config)
	}
	for _, config := range files {
		texts = append(texts, in.read(filepath.Join(config[1], "refund", "policy.yaml")))
	}
	in.config = files[0]
	before, after := in.present[0], newSecret()

	type server struct {
		role    string
		link    *proxy
		mu      sync.Mutex
		now     *process
		secrets []string
	}
	var servers []*server
	for _, role := range []string{"api", "api", "worker", "worker", "worker"} {
		s := &server{role: role, link: newProxy(t, in.dsn), secrets: in.present}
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

	governed := map[string]int{}
	clients.Go(func() {
		for ctx.Err() == nil {
			in.govern(ctx, api, texts, governed)
			time.Sleep(rand.N(4 * time.Second))
		}
	})

	// Only this goroutine starts and stops processes. No fault lasts, so there is
	// always somebody who can work.
	did := map[string]int{}
	points := []string{"COMMIT", "action.evaluated", "approval.granted", "action.claimed", "recheck.allowed", "action.executed",
		"action.reconciled", "UPDATE outbox_events", "INSERT INTO usage_ledger", "FROM usage_ledger", "UPDATE usage_ledger", "UPDATE usage_ledger",
		"FROM policy_heads", "policy.reevaluated", "INSERT INTO policy_activations", "INSERT INTO idempotency_slots", "SET current_action_id"}
	restart := func(s *server) {
		s.now.kill()
		s.link.clear() // or it might not start
		next := in.serve(s.role, s.link)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.now, s.secrets = next, in.present
	}
	// Whoever is killed comes back with the present secrets. Those that were lucky are
	// replaced before the next step.
	rotation, started := 0, time.Now()
	everybody := func() {
		for _, s := range servers {
			if !slices.Equal(s.secrets, in.present) {
				restart(s)
				did["replaced "+s.role]++
			}
		}
	}
	rotate := func() {
		if time.Since(started) < time.Duration(rotation+1)*length/5 {
			return
		}
		switch rotation++; rotation {
		case 1:
			in.useSecrets(after, before)
		case 2:
			everybody()
			link := newProxy(t, in.dsn)
			f := link.add(fault{at: "COMMIT", skip: 20, freeze: true})
			died := in.rekey(link)
			happens(t, "a commit of rekey-slots", f.hit)
			died.kill()
			eventually(t, time.Minute, "rekey-slots finishes", func() error { // which may lose its connection as well
				p := in.rekey(servers[0].link)
				happens(t, "the end of rekey-slots", p.exited)
				if code := p.cmd.ProcessState.ExitCode(); code != 0 {
					return fmt.Errorf("exit code %d: %s", code, p.logs)
				}
				t.Logf("rekey-slots: %s", p.logs)
				return nil
			})
			in.useSecrets(after, "")
		case 3:
			everybody()
		}
	}
	for ctx.Err() == nil {
		rotate()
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
			if rand.IntN(3) == 0 {
				in.config = files[rand.IntN(len(files))]
				did["other files"]++
			}
			restart(s)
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
	t.Logf("faults: %v; policies: %v", did, governed)
	if rotation < 3 {
		t.Errorf("only %d steps of the rotation", rotation)
	}
	if length >= time.Minute && governed["activated"]+governed["rolled back"]+governed["back to the files"] == 0 {
		t.Error("no policy has changed")
	}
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
		// Whoever has refunded an order holds its slot, so no repetition gets as far as the rules.
		if it.FailureReason == "ALREADY_REFUNDED" || it.FailureReason == "DUPLICATE_REFUND" {
			t.Errorf("only the rules have stopped %s: %s", it.ActionID, it.FailureReason)
		}
	}
	t.Logf("%d activations, up to %d approval rounds, %d new evaluations", in.number(`SELECT COUNT(*) FROM policy_activations`),
		in.number(`SELECT COALESCE(MAX(approval_round), 0) FROM action_intents`), in.number(`SELECT COUNT(*) FROM audit_events WHERE event_type = 'policy.reevaluated'`))
	journal := in.backend.Journal()
	t.Logf("%d orders, %d requests received, %d applied; actions: %v", orders.Load(), len(journal.Received), len(journal.Applied), states)
	if in.number(`SELECT COUNT(*) FROM action_intents WHERE state = 'EXPIRED'`) == 0 {
		t.Error("nothing has expired")
	}
	in.verify()
}

// govern publishes one of the texts, rolls back or returns to the files. Any step may be
// lost in a fault, and then the rest is not done.
func (in *install) govern(ctx context.Context, api func() *process, texts []string, did map[string]int) {
	post := func(who, path string, body map[string]any) (view map[string]any, ok bool) {
		callCtx, cancel := context.WithTimeout(ctx, 40*time.Second) // a validation may take 30s
		defer cancel()
		a, err := request(callCtx, "POST", api().base+releases+path, approverToken(who), "", toJSON(body))
		if err != nil || a.status/100 != 2 {
			did["failed"]++
			return nil, false
		}
		view, ok = a.body["release"].(map[string]any)
		return view, ok
	}
	heads, err := in.store.PolicyHeads(ctx, []string{"refund_order"})
	if err != nil {
		return
	}
	seq := heads[0].Seq
	switch rand.IntN(4) {
	case 0:
		var id string
		if in.db.QueryRowContext(ctx, `SELECT release_id FROM policy_releases WHERE state = 'RETIRED' ORDER BY RAND() LIMIT 1`).Scan(&id) != nil {
			return
		}
		if _, ok := post("ann", "/refund_order/"+id+"/rollback", map[string]any{"replaces_seq": seq, "reason": "it was better"}); ok {
			did["rolled back"]++
		}
	case 1:
		if heads[0].ReleaseID == "" {
			return
		}
		p := launch(in.t, "policy use-file", append(os.Environ(), "ACTION_FIREWALL_MYSQL_DSN="+in.dsn), "policy", "use-file", "refund_order", "-reason", "soak")
		if <-p.exited; p.cmd.ProcessState.ExitCode() == 0 {
			did["back to the files"]++
		}
	default:
		view, ok := post("ann", "", map[string]any{"tool": "refund_order", "yaml": texts[rand.IntN(len(texts))]})
		steps := []string{"validate", "approve"}
		if rand.IntN(2) == 0 {
			steps = []string{"validate", "shadow", "approve"}
		}
		for _, step := range steps {
			if !ok {
				return
			}
			who, body := "ann", map[string]any{"expected_revision": view["revision"]}
			if step == "approve" {
				who, body["acknowledged_report"], body["reason"] = "ben", view["report_hash"], "soak"
			}
			view, ok = post(who, fmt.Sprintf("/refund_order/%v/%s", view["release_id"], step), body)
		}
		if ok {
			if _, ok = post("ben", fmt.Sprintf("/refund_order/%v/activate", view["release_id"]), map[string]any{"replaces_seq": seq}); ok {
				did["activated"]++
			}
		}
	}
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
