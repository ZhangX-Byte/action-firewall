package faulttest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"action-firewall/internal/staging"
)

// Two API processes and two workers get other files, one after the other and in every
// order. Next to it an old one crashes and comes back, at another point each time. The
// version of whoever has started last is current, and nobody is asked more often than it
// has changed.
func TestRollingRestartsInEveryOrder(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	type server struct {
		role    string
		now     *process
		version string
	}
	servers := []*server{{role: "api"}, {role: "api"}, {role: "worker"}, {role: "worker"}}
	files := map[string][]string{} // by version
	config := func(above int) []string {
		in.deploy(rules{above: above})
		return in.config
	}
	start := func(s *server, config []string) {
		t.Helper()
		if s.now != nil {
			s.now.kill()
		}
		in.config = config
		s.now = in.serve(s.role, nil)
		s.version = in.current() // it was announced before it was ready
		if known := files[s.version]; known != nil && &known[0] != &config[0] {
			t.Fatalf("the version %s is not that of the process that has just started", s.version)
		}
		files[s.version] = config
	}
	present := config(100)
	for _, s := range servers {
		start(s, present)
	}
	waiting := in.order("order_waiting", 600, 0).mustSubmit(t, servers[0].now, 0, 202).id()
	version, round := in.current(), uint32(1)
	submitted := 0
	// after checks what one start has led to.
	after := func(what string) {
		t.Helper()
		current := in.current()
		if current != version && slices.ContainsFunc(servers, func(s *server) bool { return s.role == "worker" && s.version == current }) {
			version = current
			round++
		}
		eventually(t, 20*time.Second, what+": the waiting action follows the current version", func() error { return in.isAt(waiting, version) })
		for _, s := range servers[:2] { // both go on, each with its own files
			submitted++
			r := in.order(fmt.Sprintf("order_%d", submitted), 40, 1+submitted%25)
			if it := in.intent(r.mustSubmit(t, s.now, 0, 202).id()); it.PolicyVersion != s.version {
				t.Errorf("%s: submitted under %s", what, it.PolicyVersion)
			}
		}
		if it := in.intent(waiting); it.ApprovalRound != round {
			t.Fatalf("%s: round %d, want %d", what, it.ApprovalRound, round)
		}
	}
	after("the first start")

	const a1, a2, w1, w2 = 0, 1, 2, 3
	orders := [][]int{{a1, a2, w1, w2}, {a1, w1, a2, w2}, {a1, w1, w2, a2}, {w1, a1, a2, w2}, {w1, a1, w2, a2}, {w1, w2, a1, a2}}
	starts := 0
	for i, order := range orders {
		next := config(101 + i)
		for step, at := range order {
			what := fmt.Sprintf("restart %v, step %d", order, step)
			start(servers[at], next)
			starts++
			after(what)
			if step == len(order)-1 || step != i%3 && step != (i+1)%3 {
				continue
			}
			// The old ones that are left crash, and one of them is the first to be back.
			for _, old := range order[step+1:] {
				start(servers[old], present)
				starts++
				after(fmt.Sprintf("%s, an old %s is back", what, servers[old].role))
			}
		}
		present = next
	}
	time.Sleep(7 * time.Second) // more than one poll
	after("in the end")
	if n := in.asked(waiting); n != int(round) {
		t.Errorf("%d approval requests in %d rounds", n, round)
	}
	t.Logf("%d starts, %d rounds", starts, round)
	in.decided("approve", http.StatusOK)(approve(t.Context(), servers[0].now, waiting, "fin_1", "finance"))
	in.reaches(waiting, 20*time.Second, staging.Succeeded)
	in.settle(recoveryTime)
	in.verify()
}

// Everything at once: actions of every kind, people who decide, a policy that changes
// all the time, and processes that are killed whatever they do.
func TestPoliciesUnderLoad(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	type server struct {
		role string
		link *proxy
		now  atomic.Pointer[process]
	}
	servers := []*server{{role: "api"}, {role: "api"}, {role: "worker"}, {role: "worker"}}
	for _, s := range servers {
		s.link = newProxy(t, in.dsn)
		s.now.Store(in.serve(s.role, s.link))
	}
	api := func() *process { return servers[rand.IntN(2)].now.Load() }
	pair := in.pair(api(), in.policyText(rules{above: 50}), in.policyText(rules{above: 300}))

	ctx, stop := context.WithTimeout(t.Context(), 40*time.Second)
	defer stop()
	var all sync.WaitGroup
	var submitted, changes, unsure, outdated atomic.Int64
	// try repeats a request until some process answers it.
	try := func(call func(*process) (answer, error)) answer {
		for t.Context().Err() == nil {
			if a, err := call(api()); err == nil && a.status < http.StatusInternalServerError {
				return a
			}
			time.Sleep(20 * time.Millisecond)
		}
		return answer{}
	}
	decide := func(ctx context.Context, id string) {
		it, err := in.store.GetIntent(ctx, tenant, id)
		if err != nil {
			return
		}
		var a answer
		switch it.State {
		case staging.PendingApproval:
			a = try(func(p *process) (answer, error) {
				return approveRound(ctx, p, id, fmt.Sprint(it.ApprovalRound))
			})
			if a.body["error"] == "policy_changed" {
				outdated.Add(1)
			}
		case staging.Quarantined:
			a = try(func(p *process) (answer, error) { return review(ctx, p, id, "release-quarantine") })
		default:
			return
		}
		if a.status != http.StatusOK && a.status != http.StatusConflict {
			t.Errorf("a decision about %s = %+v", id, a)
		}
	}
	for client := range 6 {
		all.Go(func() {
			var mine []string
			for ctx.Err() == nil {
				n := submitted.Add(1)
				r := in.order(fmt.Sprintf("order_%d", n), []int{40, 100, 100, 600, 66}[rand.IntN(5)], int(n)%callerCount)
				a := try(func(p *process) (answer, error) { return r.submit(t.Context(), p, 0) })
				if a.id() == "" || a.status != http.StatusAccepted && a.status != http.StatusOK {
					t.Errorf("client %d: submit %s = %+v", client, r.order, a)
					return
				}
				mine = append(mine, a.id())
				decide(t.Context(), mine[rand.IntN(len(mine))])
				time.Sleep(rand.N(150 * time.Millisecond))
			}
		})
	}
	all.Go(func() { // the admin
		for ctx.Err() == nil {
			time.Sleep(rand.N(1200 * time.Millisecond))
			seq := in.seq()
			a, err := pair[seq%2].ask(t.Context(), api(), "rollback", seq)
			switch {
			case err == nil && a.status == http.StatusOK:
				changes.Add(1)
			case err != nil || a.status == http.StatusServiceUnavailable: // it has happened or not
				unsure.Add(1)
			default:
				t.Errorf("rollback after %d = %+v", seq, a)
			}
		}
	})
	kills := map[string]int{}
	points := []string{headForChange, headForDecision, "INSERT INTO policy_activations", "INSERT INTO policy_versions", "policy.reevaluated", "recheck.allowed", "ix_intents_policy"}
	for ctx.Err() == nil {
		s := servers[rand.IntN(len(servers))]
		if rand.IntN(3) > 0 { // at a point that has to do with policies
			f := s.link.add(fault{sent: []string{points[rand.IntN(len(points))]}, at: "COMMIT", after: rand.IntN(2) == 0, freeze: true})
			select {
			case <-f.hit:
				kills["at "+f.sent[0]]++
			case <-time.After(2 * time.Second):
				kills["at any point"]++
			}
		} else {
			kills["at any point"]++
			time.Sleep(rand.N(2 * time.Second))
		}
		s.now.Load().kill()
		s.link.clear()
		s.now.Store(in.serve(s.role, s.link))
	}
	all.Wait()
	for _, s := range servers {
		s.link.clear()
	}

	// Now people decide about everything that is left.
	eventually(t, 2*recoveryTime, "nothing waits any more", func() error {
		for _, it := range in.allIntents() {
			if it.State == staging.Unknown && it.NextRunAt != nil {
				in.queryIsDue(it.ActionID)
			}
			decide(t.Context(), it.ActionID)
		}
		if n := in.number(`SELECT COUNT(*) FROM action_intents WHERE state NOT IN ('SUCCEEDED', 'FAILED')`); n > 0 {
			return fmt.Errorf("%d actions do", n)
		}
		return nil
	})
	in.settle(recoveryTime)
	reevaluated := in.number(`SELECT COUNT(*) FROM audit_events WHERE event_type = 'policy.reevaluated'`)
	var states []string
	for _, it := range in.allIntents() {
		if it.State == staging.Failed && it.FailureClass != staging.FailureNotApplied {
			t.Errorf("%s is %s %s", it.ActionID, it.FailureClass, it.FailureReason)
		}
		states = append(states, string(it.State))
	}
	slices.Sort(states)
	t.Logf("%d actions (%d succeeded), %d changes and %d without an answer, seq %d, %d new evaluations, %d approvals of an outdated version, kills %v",
		len(states), strings.Count(strings.Join(states, " "), "SUCCEEDED"), changes.Load(), unsure.Load(), in.seq(), reevaluated, outdated.Load(), kills)
	if changes.Load() < 10 || reevaluated < 20 || len(states) < 200 {
		t.Error("too little has happened")
	}
	if len(states) != int(submitted.Load()) {
		t.Errorf("%d actions are stored for %d orders", len(states), submitted.Load())
	}
	in.verify()
}
