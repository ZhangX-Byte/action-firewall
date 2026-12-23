package faulttest

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// left is one action of every kind that waits while the processes are stopped. Each
// has an actor of its own.
type left struct {
	permitted, pending, abandoned, quarantined, running, unknown string
	orders                                                       map[string]refund
}

const (
	byPermitted = iota
	byPending
	byAbandoned // waits for an approval that never comes
	byQuarantined
	byRunning // its worker dies while the downstream works
	byUnknown // the downstream has done it, but the answer was lost
)

// leave starts the actions under the present rules and kills all processes.
func (in *install) leave() left {
	t := in.t
	api, worker := in.serve("api", nil), in.serve("worker", nil)
	l := left{orders: map[string]refund{}}
	submit := func(name string, amount, by int) string {
		r := in.order("order_"+name, amount, by)
		id := r.mustSubmit(t, api, 0, 202).id()
		l.orders[id] = r
		return id
	}
	l.pending, l.abandoned = submit("pending", 600, byPending), submit("abandoned", 600, byAbandoned)
	l.quarantined = submit("quarantined", 66, byQuarantined)
	in.backend.SetFault("order_unknown", demobackend.Fault{DropResponse: true})
	l.unknown = submit("unknown", 100, byUnknown)
	in.reaches(l.unknown, 10*time.Second, staging.Unknown)
	hold := make(chan struct{})
	in.backend.SetFault("order_running", demobackend.Fault{Hold: hold})
	l.running = submit("running", 100, byRunning)
	in.arrives("order_running")
	worker.kill()
	close(hold)
	l.permitted = submit("permitted", 100, byPermitted)
	api.kill()
	in.leaseEnds(l.running)
	return l
}

func (in *install) wantEnd(id string, state staging.State, reason string, by int, sums usageSums) {
	in.t.Helper()
	in.reaches(id, 30*time.Second, state)
	if it := in.intent(id); it.FailureReason != reason {
		in.t.Errorf("%s is %s %s, want %s", id, it.State, it.FailureReason, reason)
	}
	in.wantSums(id, by, sums)
}

func (in *install) decided(what string, status int) func(answer, error) {
	return func(a answer, err error) {
		in.t.Helper()
		if err != nil || a.status != status {
			in.t.Errorf("%s = %+v (%v), want %d", what, a, err, status)
		}
	}
}

func (in *install) sentTimes(id string) (n int) {
	for _, e := range in.backend.Journal().Received {
		if e.ActionID == id {
			n++
		}
	}
	return n
}

// The processes come back with another limit, which is another policy version. What still
// waits is evaluated again under it (ADR 0001 section 11), but what was sent already is
// settled where it was reserved.
func TestRestartWithAnotherLimit(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{perActor: 5000})
	l := in.leave()
	in.deploy(rules{perActor: 200})
	api, worker := in.serve("api", nil), in.serve("worker", nil)

	in.wantEnd(l.permitted, staging.Succeeded, "", byPermitted, usageSums{settled: 100})
	in.wantEnd(l.pending, staging.Rejected, "DAILY_AMOUNT_EXCEEDED", byPending, usageSums{})
	in.wantEnd(l.abandoned, staging.Rejected, "DAILY_AMOUNT_EXCEEDED", byAbandoned, usageSums{})
	in.decided("approve", http.StatusConflict)(approve(t.Context(), api, l.pending, "fin_1", "finance"))
	// The reviewer has seen the rules of the old version, so the new ones ask once more.
	in.decided("release", http.StatusOK)(review(t.Context(), api, l.quarantined, "release-quarantine"))
	in.wantEnd(l.quarantined, staging.Quarantined, "ODD_AMOUNT", byQuarantined, usageSums{reserved: 66})
	in.decided("release", http.StatusOK)(review(t.Context(), api, l.quarantined, "release-quarantine"))
	in.wantEnd(l.quarantined, staging.Succeeded, "", byQuarantined, usageSums{settled: 66})
	in.queryIsDue(l.unknown)
	in.wantEnd(l.unknown, staging.Succeeded, "", byUnknown, usageSums{settled: 100})
	in.reaches(l.running, 10*time.Second, staging.Unknown)
	in.queryIsDue(l.running)
	in.wantEnd(l.running, staging.Succeeded, "", byRunning, usageSums{settled: 100})

	// The sum goes on, since it means the same as before.
	in.order("order_200", 200, byUnknown).refused(t, api, "DAILY_AMOUNT_EXCEEDED")
	in.order("order_100", 100, byUnknown).mustSubmit(t, api, 20, 200)
	in.order("order_1", 1, byUnknown).refused(t, api, "DAILY_AMOUNT_EXCEEDED")
	in.wantSums("the limit is reached", byUnknown, usageSums{settled: 200})
	// What was refused may be submitted again.
	if a, err := l.orders[l.pending].submit(t.Context(), api, 0); err != nil || a.id() == l.pending || a.state() != "REJECTED" {
		t.Errorf("submitted again = %+v, %v", a, err)
	}

	// Days of another zone are another sum, which starts at zero.
	api.kill()
	worker.kill()
	in.deploy(rules{perActor: 200, zone: "Asia/Shanghai"})
	api = in.serve("api", nil)
	in.serve("worker", nil)
	in.order("order_150", 150, byUnknown).mustSubmit(t, api, 20, 200)
	in.order("order_51", 51, byUnknown).refused(t, api, "DAILY_AMOUNT_EXCEEDED")
	in.wantSums("two definitions", byUnknown, usageSums{settled: 350})
	in.settle(recoveryTime)
	in.verify()
}

// The processes come back without the bundle. Nothing can be checked, so nothing is sent
// and nothing is let go, except for what has expired. Then the bundle is back.
func TestRestartWithoutTheBundle(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{perActor: 5000})
	l := in.leave()
	in.deploy(rules{missing: true})
	api, worker := in.serve("api", nil), in.serve("worker", nil)

	const reason = "RECHECK_UNKNOWN_TOOL"
	in.reaches(l.permitted, 3*time.Minute, staging.Quarantined) // until then another process may have the bundle
	in.wantEnd(l.permitted, staging.Quarantined, reason, byPermitted, usageSums{reserved: 100})
	in.decided("approve", http.StatusBadGateway)(approve(t.Context(), api, l.pending, "fin_1", "finance"))
	in.wantEnd(l.pending, staging.Quarantined, reason, byPending, usageSums{reserved: 600})
	in.decided("release", http.StatusBadGateway)(review(t.Context(), api, l.quarantined, "release-quarantine"))
	in.wantEnd(l.quarantined, staging.Quarantined, reason, byQuarantined, usageSums{reserved: 66})
	in.expires(l.abandoned)
	in.wantEnd(l.abandoned, staging.Expired, "APPROVAL_EXPIRED", byAbandoned, usageSums{})
	for id, by := range map[string]int{l.unknown: byUnknown, l.running: byRunning} {
		in.reaches(id, 10*time.Second, staging.Unknown)
		in.queryIsDue(id)
		eventually(t, 20*time.Second, "a query is given up", func() error {
			if n := in.number(`SELECT COUNT(*) FROM audit_events WHERE action_id = ? AND event_type = 'action.reconcile_deferred'`, id); n == 0 {
				return errors.New("it was not")
			}
			return nil
		})
		in.wantSums("not asked about", by, usageSums{reserved: 100})
	}
	a, err := l.orders[l.permitted].submit(t.Context(), api, 0)
	in.decided("submit", http.StatusNotFound)(a, err)
	for _, id := range []string{l.permitted, l.pending, l.quarantined} {
		if n := in.sentTimes(id); n != 0 {
			t.Errorf("%s was sent without a bundle", id)
		}
	}
	in.verifyLedger(in.allIntents())
	api.kill()
	worker.kill()

	in.deploy(rules{perActor: 5000})
	api = in.serve("api", nil)
	in.serve("worker", nil)
	if a := l.orders[l.permitted].mustSubmit(t, api, 0, 202); a.id() != l.permitted || a.body["replayed"] != true {
		t.Errorf("its slot was lost: %+v", a)
	}
	for id, by := range map[string]int{l.permitted: byPermitted, l.pending: byPending, l.quarantined: byQuarantined} {
		in.decided("release", http.StatusOK)(review(t.Context(), api, id, "release-quarantine"))
		in.wantEnd(id, staging.Succeeded, "", by, usageSums{settled: int64(l.orders[id].amount)})
	}
	for id, by := range map[string]int{l.unknown: byUnknown, l.running: byRunning} {
		in.queryIsDue(id)
		in.wantEnd(id, staging.Succeeded, "", by, usageSums{settled: 100})
	}
	in.settle(recoveryTime)
	in.verify()
}

// The processes come back with an access list that names other callers.
func TestRestartWithoutAccess(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{perActor: 5000})
	l := in.leave()
	in.deploy(rules{perActor: 5000, callers: []string{caller(byAbandoned)}})
	api := in.serve("api", nil)
	in.serve("worker", nil)

	const reason = "ACCESS_REVOKED"
	in.wantEnd(l.permitted, staging.Rejected, reason, byPermitted, usageSums{})
	in.decided("approve", http.StatusOK)(approve(t.Context(), api, l.pending, "fin_1", "finance"))
	in.wantEnd(l.pending, staging.Rejected, reason, byPending, usageSums{})
	in.decided("release", http.StatusOK)(review(t.Context(), api, l.quarantined, "release-quarantine"))
	in.wantEnd(l.quarantined, staging.Rejected, reason, byQuarantined, usageSums{})
	in.decided("approve", http.StatusOK)(approve(t.Context(), api, l.abandoned, "fin_1", "finance"))
	in.wantEnd(l.abandoned, staging.Succeeded, "", byAbandoned, usageSums{settled: 600})
	// These were sent while their callers had access.
	for id, by := range map[string]int{l.unknown: byUnknown, l.running: byRunning} {
		in.reaches(id, 10*time.Second, staging.Unknown)
		in.queryIsDue(id)
		in.wantEnd(id, staging.Succeeded, "", by, usageSums{settled: 100})
	}
	for _, id := range []string{l.permitted, l.pending, l.quarantined} {
		if n := in.sentTimes(id); n != 0 {
			t.Errorf("%s was sent without access", id)
		}
	}
	a, err := l.orders[l.permitted].submit(t.Context(), api, 0)
	in.decided("submit", http.StatusNotFound)(a, err)
	in.settle(recoveryTime)
	in.verify()
}
