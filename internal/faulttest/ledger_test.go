package faulttest

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func (in *install) wantSums(what string, by int, want usageSums) {
	in.t.Helper()
	if got := in.sums(actorLimit, by); got != want {
		in.t.Errorf("%s: the ledger has %+v, want %+v", what, got, want)
	}
}

// The next four change a deadline of an action, as if time had passed.

func (in *install) expires(id string) {
	in.set("action_intents", "expires_at = UTC_TIMESTAMP(6) - INTERVAL 1 SECOND", id, "")
}

func (in *install) leaseEnds(id string) {
	in.set("action_intents", "lease_until = UTC_TIMESTAMP(6) - INTERVAL 1 SECOND", id, "AND state IN ('RECHECKING', 'EXECUTING')")
}

func (in *install) queryIsDue(id string) {
	in.set("action_intents", "next_run_at = UTC_TIMESTAMP(6) - INTERVAL 1 SECOND", id, "AND state = 'UNKNOWN' AND next_run_at > UTC_TIMESTAMP(6)")
}

func (in *install) credentialExpires(id string) {
	in.set("execution_attempts", "credential_expires_at = UTC_TIMESTAMP(6) - INTERVAL 1 MINUTE", id, "")
}

func (in *install) set(table, change, id, condition string) {
	in.t.Helper()
	eventually(in.t, 10*time.Second, "a deadline is changed", func() error { // unless a sweep causes a deadlock
		_, err := in.db.Exec(fmt.Sprintf("UPDATE %s SET %s WHERE tenant_id = ? AND action_id = ? %s", table, change, condition), tenant, id)
		return err
	})
}

func (in *install) reaches(id string, limit time.Duration, want staging.State) {
	in.t.Helper()
	eventually(in.t, limit, id+" is "+string(want), func() error {
		if it := in.intent(id); it.State != want {
			return fmt.Errorf("%s %s %s", it.State, it.FailureClass, it.FailureReason)
		}
		return nil
	})
}

// A submission, or a decision that an API process stores, breaks at every statement
// from the first lock of the ledger to the answer of the COMMIT. The sums have to
// follow the action exactly.
func TestLedgerCutsInTheAPI(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	link := newProxy(t, in.dsn)
	api := in.serve("api", link)
	type point struct {
		at          string
		after, kill bool
	}
	// during breaks one call. Its caller gets an error, or nothing if the process dies.
	during := func(what string, p point, sent []string, call func(context.Context) (answer, error)) {
		t.Helper()
		f := link.add(fault{sent: append(sent, "usage_ledger"), at: p.at, after: p.after, freeze: p.kill})
		if !p.kill {
			if a, err := call(t.Context()); err != nil || a.status != http.StatusServiceUnavailable {
				t.Errorf("%s = %+v (%v)", what, a, err)
			}
			happens(t, what, f.hit)
			return
		}
		died := make(chan error, 1)
		go func() {
			_, err := call(t.Context())
			died <- err
		}()
		happens(t, what, f.hit)
		api.kill()
		if err := <-died; err == nil {
			t.Errorf("%s: a killed process has answered", what)
		}
		api = in.serve("api", link)
	}

	by := -1 // everybody has the own row in the ledger
	for _, p := range []point{
		{at: "INSERT INTO usage_ledger"}, {at: "FROM usage_ledger"}, {at: "UPDATE usage_ledger"}, {at: "INSERT INTO action_intents"},
		{at: "UPDATE idempotency_slots"}, {at: "INSERT INTO audit_events"}, {at: "COMMIT"}, {at: "COMMIT", after: true},
		{at: "INSERT INTO action_intents", kill: true}, {at: "COMMIT", after: true, kill: true},
	} {
		by++
		what := fmt.Sprintf("submission, %+v", p)
		r := in.order(fmt.Sprintf("order_submit_%d", by), 100, by)
		during(what, p, nil, func(ctx context.Context) (answer, error) { return r.submit(ctx, api, 0) })
		want := usageSums{}
		if p.after {
			want.reserved = 100
		}
		in.wantSums(what, by, want)
		if a := r.mustSubmit(t, api, 0, 202); a.body["replayed"] != p.after {
			t.Errorf("%s, repeated = %+v", what, a)
		}
		in.wantSums(what+", repeated", by, usageSums{reserved: 100})
	}

	// Nobody sweeps here, so the next submission lets go of what an overdue one holds.
	for _, p := range []point{{at: "UPDATE usage_ledger"}, {at: "INSERT INTO action_intents"}, {at: "COMMIT"}, {at: "COMMIT", after: true}} {
		by++
		what := fmt.Sprintf("overdue holder, %+v", p)
		r := in.order(fmt.Sprintf("order_overdue_%d", by), 600, by)
		first := r.mustSubmit(t, api, 0, 202).id()
		in.expires(first)
		during(what, p, []string{first}, func(ctx context.Context) (answer, error) { return r.submit(ctx, api, 0) })
		want := staging.PendingApproval
		if p.after {
			want = staging.Expired
		}
		if it := in.intent(first); it.State != want {
			t.Errorf("%s: it is %s", what, it.State)
		}
		in.wantSums(what, by, usageSums{reserved: 600})
		if a := r.mustSubmit(t, api, 0, 202); a.id() == first || a.body["replayed"] != p.after || in.intent(first).State != staging.Expired {
			t.Errorf("%s, repeated = %+v", what, a)
		}
		in.wantSums(what+", repeated", by, usageSums{reserved: 600})
	}

	decisions := map[string]func(context.Context, refund, string) (answer, error){
		"cancel": func(ctx context.Context, r refund, id string) (answer, error) { return in.cancel(ctx, api, r, id) },
		"reject": func(ctx context.Context, _ refund, id string) (answer, error) { return review(ctx, api, id, "reject") },
	}
	for name, decide := range decisions {
		for _, p := range []point{{at: "UPDATE usage_ledger"}, {at: "UPDATE action_intents"}, {at: "COMMIT"}, {at: "COMMIT", after: true}, {at: "UPDATE action_intents", kill: true}} {
			by++
			what := fmt.Sprintf("%s, %+v", name, p)
			r := in.order(fmt.Sprintf("order_%s_%d", name, by), 600, by)
			id := r.mustSubmit(t, api, 0, 202).id()
			during(what, p, []string{id}, func(ctx context.Context) (answer, error) { return decide(ctx, r, id) })
			state, want, status := staging.PendingApproval, usageSums{reserved: 600}, http.StatusOK
			if p.after {
				state, want, status = staging.Rejected, usageSums{}, http.StatusConflict
			}
			if it := in.intent(id); it.State != state {
				t.Errorf("%s: it is %s", what, it.State)
			}
			in.wantSums(what, by, want)
			if a, err := decide(t.Context(), r, id); err != nil || a.status != status {
				t.Errorf("%s, repeated = %+v (%v)", what, a, err)
			}
			in.wantSums(what+", repeated", by, usageSums{})
		}
	}

	in.serve("worker", nil)
	in.settle(recoveryTime)
	in.verify()
}

// The same for every way in which a worker settles or releases an amount. A cut leaves
// the change to another try of the process, a kill to another process.
func TestLedgerCutsInTheWorker(t *testing.T) {
	t.Parallel()
	type end struct {
		state   staging.State
		class   string
		settled bool
	}
	// Each way brings an action to the point where only that change is left, and
	// returns what starts it.
	type way func(in *install, api *process, r refund) (id string, change func())
	arrived := func(in *install, api *process, r refund) (id string, answer func()) {
		hold := make(chan struct{})
		in.backend.SetFault(r.order, demobackend.Fault{Hold: hold})
		id = r.mustSubmit(in.t, api, 0, 202).id()
		in.arrives(r.order)
		return id, func() { close(hold) }
	}
	unknown := func(f demobackend.Fault) way {
		return func(in *install, api *process, r refund) (string, func()) {
			in.backend.SetFault(r.order, f)
			id := r.mustSubmit(in.t, api, 0, 202).id()
			in.reaches(id, 10*time.Second, staging.Unknown)
			return id, func() {
				in.credentialExpires(id)
				in.queryIsDue(id)
			}
		}
	}
	for _, c := range []struct {
		name   string
		amount int // more than 500 waits for an approval
		way    way
		want   end
	}{
		{"executed", 100, arrived, end{staging.Succeeded, "", true}},
		{"refused", 100, func(in *install, api *process, r refund) (string, func()) {
			id, answer := arrived(in, api, r)
			return id, func() {
				in.backend.AddOrder(r.order, caller(r.by), 0) // nothing to refund
				answer()
			}
		}, end{staging.Failed, staging.FailureDownstreamRejected, false}},
		{"denied", 600, func(in *install, api *process, r refund) (string, func()) {
			id := r.mustSubmit(in.t, api, 0, 202).id()
			in.backend.AddOrder(r.order, "somebody else", 10_000)
			return id, func() {
				if a, err := approve(in.t.Context(), api, id, "fin_1", "finance"); err != nil || a.status != http.StatusOK {
					in.t.Errorf("approve = %+v (%v)", a, err)
				}
			}
		}, end{staging.Rejected, "", false}},
		{"expired", 600, func(in *install, api *process, r refund) (string, func()) {
			id := r.mustSubmit(in.t, api, 0, 202).id()
			return id, func() { in.expires(id) }
		}, end{staging.Expired, "", false}},
		{"query_applied", 100, unknown(demobackend.Fault{DropResponse: true}), end{staging.Succeeded, "", true}},
		{"query_not_applied", 100, unknown(demobackend.Fault{DropRequest: true}), end{staging.Failed, staging.FailureNotApplied, false}},
		{"late_result", 100, func(in *install, api *process, r refund) (string, func()) {
			id, answer := arrived(in, api, r)
			in.leaseEnds(id)
			in.reaches(id, 10*time.Second, staging.Unknown)
			return id, answer
		}, end{staging.Succeeded, "", true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
			link := newProxy(t, in.dsn)
			api, worker := in.serve("api", nil), in.serve("worker", link)
			for by, p := range []struct {
				at          string
				after, kill bool
			}{
				{at: "FROM usage_ledger"}, {at: "UPDATE action_intents"}, {at: "COMMIT", after: true},
				{at: "UPDATE action_intents", kill: true}, {at: "COMMIT", after: true, kill: true},
			} {
				what := fmt.Sprintf("%s, %+v", c.name, p)
				id, change := c.way(in, api, in.order(fmt.Sprintf("order_%d", by), c.amount, by))
				in.wantSums(what+", before", by, usageSums{reserved: int64(c.amount)})
				f := link.add(fault{sent: []string{id, "usage_ledger"}, at: p.at, after: p.after, freeze: p.kill})
				change()
				happens(t, what, f.hit)
				if p.kill {
					worker.kill()
					if done := in.intent(id).State == c.want.state; done != p.after {
						t.Errorf("%s: it is %s", what, in.intent(id).State)
					}
					in.verifyLedger(in.allIntents())
					in.leaseEnds(id)
					worker = in.serve("worker", link)
				} else if in.intent(id).State == staging.Rechecking { // nobody tries this again before
					in.leaseEnds(id)
				}
				eventually(t, 30*time.Second, what+": the end", func() error {
					in.queryIsDue(id)
					if it := in.intent(id); it.State != c.want.state || it.FailureClass != c.want.class {
						return fmt.Errorf("%s %s %s", it.State, it.FailureClass, it.FailureReason)
					}
					return nil
				})
				want := usageSums{}
				if c.want.settled {
					want.settled = int64(c.amount)
				}
				in.wantSums(what, by, want)
			}
			in.settle(recoveryTime)
			in.verify()
		})
	}
}

// A host disappears while it holds rows of the ledger. MySQL notices that after
// wait_timeout. Until then the whole tenant waits, because one limit is by tenant, but
// an action that was sent meanwhile still gets its result.
func TestHostLostWithTheLedger(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{})
	link := newProxy(t, in.dsn)
	lost, api := in.serve("api", link), in.serve("api", nil)
	in.serve("worker", nil)
	hold := make(chan struct{})
	in.backend.SetFault("order_running", demobackend.Fault{Hold: hold})
	id := in.order("order_running", 100, 0).mustSubmit(t, api, 0, 202).id()
	in.arrives("order_running")

	f := link.add(fault{sent: []string{"usage_ledger"}, at: "INSERT INTO action_intents", freeze: true, vanish: true})
	r := in.order("order_lost", 100, 1)
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		_, _ = r.submit(t.Context(), lost, 0)
	}()
	happens(t, "the loss", f.hit)
	lost.kill()
	<-gone
	since := time.Now()
	close(hold)

	eventually(t, 100*time.Second, "the caller gets through", func() error {
		if a, err := r.submit(t.Context(), api, 0); err != nil || a.status != http.StatusAccepted {
			return fmt.Errorf("%+v (%v)", a, err)
		}
		return nil
	})
	t.Logf("a submission of the tenant waited %s", time.Since(since).Round(time.Second))
	in.reaches(id, 2*recoveryTime, staging.Succeeded)
	t.Logf("the running action was settled after %s", time.Since(since).Round(time.Second))
	in.settle(recoveryTime)
	in.wantSums("the running action", 0, usageSums{settled: 100})
	in.wantSums("the repeated submission", 1, usageSums{settled: 100})
	in.verify()
}

// told is what the audit log says about the sum that the rules were told when the
// action was submitted.
func (in *install) told(id, limit string) int64 {
	in.t.Helper()
	var payload []byte
	if err := in.db.QueryRow(`SELECT payload FROM audit_events WHERE action_id = ? AND event_type = 'action.evaluated'`, id).Scan(&payload); err != nil {
		in.t.Fatal(err)
	}
	var ev struct {
		Details struct{ Limits []reserved }
	}
	if err := json.Unmarshal(payload, &ev); err != nil {
		in.t.Fatal(err)
	}
	for _, l := range ev.Details.Limits {
		if l.Name == limit {
			return l.Before
		}
	}
	in.t.Fatalf("%s was not told about %s: %s", id, limit, payload)
	return 0
}

// Hundreds of submissions at once through two API processes have to share one limit:
// it is used up, but never exceeded, and what it has permitted once stays permitted.
func TestConcurrentSubmissionsShareALimit(t *testing.T) {
	// Not parallel: each process opens up to 16 connections, and MySQL allows 151 by default.
	const most, times = 3000, 100
	in := newInstall(t, rules{perActor: most, perTenant: 120})
	apis := []*process{in.serve("api", newProxy(t, in.dsn)), in.serve("api", newProxy(t, in.dsn))}
	in.serve("worker", nil)
	in.serve("worker", nil)

	// storm submits all orders at once. It returns those that were permitted.
	storm := func(t *testing.T, orders []refund, reason string) (permitted []answer) {
		t.Helper()
		answers, errs := make([]answer, len(orders)), make([]error, len(orders))
		together(len(orders), func(i int) { answers[i], errs[i] = orders[i].submit(t.Context(), apis[i%2], 20) })
		for i, a := range answers {
			switch {
			case errs[i] != nil:
				t.Errorf("%s: %v", orders[i].order, errs[i])
			case a.state() == "SUCCEEDED" || a.state() == "PENDING_APPROVAL":
				permitted = append(permitted, a)
			case a.state() != "REJECTED" || a.body["reason_code"] != reason:
				t.Errorf("%s = %+v", orders[i].order, a)
			case reason == "DAILY_AMOUNT_EXCEEDED":
				if before := in.told(a.id(), actorLimit); before+int64(orders[i].amount) <= most {
					t.Errorf("%d was refused after %d", orders[i].amount, before)
				}
			}
		}
		return permitted
	}
	orders := func(name string, amount func() int, by func(i int) int) (out []refund) {
		for i := range times {
			out = append(out, in.order(fmt.Sprintf("order_%s_%d", name, i), amount(), by(i)))
		}
		return out
	}
	is := func(n int) func() int { return func() int { return n } }
	of := func(by int) func(int) int { return func(int) int { return by } }

	t.Run("equal amounts", func(t *testing.T) {
		permitted := storm(t, orders("equal", is(100), of(0)), "DAILY_AMOUNT_EXCEEDED")
		var before []int64
		for _, a := range permitted {
			_, limits := in.reservations(in.intent(a.id()))
			before = append(before, limits[actorLimit].Before)
		}
		slices.Sort(before)
		for i, n := range before {
			if n != int64(i)*100 {
				t.Fatalf("they were told %v", before)
			}
		}
		if len(permitted) != most/100 {
			t.Errorf("%d were permitted", len(permitted))
		}
		in.wantSums("equal amounts", 0, usageSums{settled: most})
	})

	t.Run("different amounts", func(t *testing.T) {
		storm(t, orders("different", func() int { return 100 + rand.IntN(400) }, of(1)), "DAILY_AMOUNT_EXCEEDED")
		if got := in.sums(actorLimit, 1); got.reserved != 0 || got.settled <= most-500 || got.settled > most {
			t.Errorf("the ledger has %+v", got)
		}
	})

	// Those that wait for people have reserved everything. The recheck must not count
	// them against each other.
	t.Run("approvals", func(t *testing.T) {
		waiting := storm(t, orders("approved", is(600), of(2)), "DAILY_AMOUNT_EXCEEDED")
		if len(waiting) != most/600 {
			t.Fatalf("%d were permitted", len(waiting))
		}
		in.wantSums("waiting", 2, usageSums{reserved: most})
		if a, err := review(t.Context(), apis[0], waiting[0].id(), "reject"); err != nil || a.status != http.StatusOK {
			t.Errorf("reject = %+v (%v)", a, err)
		}
		again := in.order("order_instead", 600, 2).mustSubmit(t, apis[1], 0, 202)
		in.order("order_too_much", 1, 2).refused(t, apis[1], "DAILY_AMOUNT_EXCEEDED")
		waiting[0] = again
		together(len(waiting), func(i int) {
			if a, err := approve(t.Context(), apis[i%2], waiting[i].id(), "fin_1", "finance"); err != nil || a.body["executed"] != true {
				t.Errorf("approve = %+v (%v)", a, err)
			}
		})
		in.wantSums("approved", 2, usageSums{settled: most})
	})

	// One of the processes dies in the middle, and its clients go to the other one.
	t.Run("a process dies", func(t *testing.T) {
		link := newProxy(t, in.dsn)
		victim := in.serve("api", link)
		f := link.add(fault{sent: []string{"usage_ledger", "order_dying_50"}, at: "COMMIT", freeze: true})
		go func() {
			<-f.hit
			victim.kill()
		}()
		var permitted, moved atomic.Int64
		all := orders("dying", is(100), of(3))
		together(len(all), func(i int) {
			a, err := all[i].submit(t.Context(), []*process{apis[0], victim}[(i+1)%2], 20)
			if err != nil {
				moved.Add(1)
				a, err = all[i].submit(t.Context(), apis[1], 20)
			}
			if err != nil {
				t.Errorf("%s: %v", all[i].order, err)
			}
			if a.state() == "SUCCEEDED" {
				permitted.Add(1)
			}
		})
		if t.Logf("%d clients had to move", moved.Load()); moved.Load() == 0 {
			t.Error("the kill interrupted nothing")
		}
		if permitted.Load() != most/100 {
			t.Errorf("%d were permitted", permitted.Load())
		}
		in.wantSums("a process dies", 3, usageSums{settled: most})
	})

	t.Run("different actors", func(t *testing.T) {
		used := in.sums(tenantLimit, 0)
		if used.reserved != 0 || used.settled >= 120 {
			t.Fatalf("the ledger has %+v", used)
		}
		permitted := storm(t, orders("tenant", is(1), func(i int) int { return 4 + i%(callerCount-4) }), "DAILY_ACTIONS_EXCEEDED")
		if int64(len(permitted)) != 120-used.settled {
			t.Errorf("%d were permitted after %d", len(permitted), used.settled)
		}
		if got := in.sums(tenantLimit, 0); got != (usageSums{settled: 120}) {
			t.Errorf("the ledger has %+v", got)
		}
	})

	in.settle(recoveryTime)
	in.verify()
}

// Without limits only the lock for counters makes the submissions of an actor wait for
// each other. verify finds two that have missed each other.
func TestConcurrentSubmissionsAreCounted(t *testing.T) {
	// Not parallel, see TestConcurrentSubmissionsShareALimit.
	in := newInstall(t, rules{})
	in.useFiles()
	apis := []*process{in.serve("api", newProxy(t, in.dsn)), in.serve("api", newProxy(t, in.dsn))}
	in.serve("worker", nil)
	together(100, func(i int) {
		if a, err := in.order(fmt.Sprintf("order_%d", i), 100, 0).submit(t.Context(), apis[i%2], 0); err != nil || a.status != http.StatusAccepted {
			t.Errorf("submit %d = %+v (%v)", i, a, err)
		}
	})
	in.settle(recoveryTime)
	in.verify()
}

// Above a sum people have to approve. A submission that comes later must not take the
// permit of an earlier one away, although the sum is above it at the recheck.
func TestLaterSubmissionsDoNotCount(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{free: 500})
	api := in.serve("api", nil)
	first := in.order("order_first", 400, 0).mustSubmit(t, api, 0, 202)
	second := in.order("order_second", 400, 0).mustSubmit(t, api, 0, 202)
	if first.state() != "APPROVED" || second.state() != "PENDING_APPROVAL" || second.body["reason_code"] != "LARGE_DAILY_AMOUNT" {
		t.Fatalf("submitted = %+v, %+v", first, second)
	}
	in.serve("worker", nil)
	in.reaches(first.id(), 10*time.Second, staging.Succeeded)
	in.wantSums("only the first", 0, usageSums{reserved: 400, settled: 400})
	if a, err := approve(t.Context(), api, second.id(), "fin_1", "finance"); err != nil || a.body["executed"] != true {
		t.Errorf("approve = %+v (%v)", a, err)
	}
	in.settle(recoveryTime)
	in.wantSums("both", 0, usageSums{settled: 800})
	in.verify()
}

func (r refund) refused(t *testing.T, api *process, reason string) {
	t.Helper()
	if a, err := r.submit(t.Context(), api, 0); err != nil || a.state() != "REJECTED" || a.body["reason_code"] != reason {
		t.Errorf("submit %s = %+v (%v), want %s", r.order, a, err, reason)
	}
}
