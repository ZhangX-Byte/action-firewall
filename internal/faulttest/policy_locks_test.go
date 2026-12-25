package faulttest

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Submissions and rechecks have been evaluated when an activation takes the head. They
// have to wait for its COMMIT and must notice then that they are outdated.
func TestDecisionsWaitForAnActivation(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	adminLink, apiLink, workerLink := newProxy(t, in.dsn), newProxy(t, in.dsn), newProxy(t, in.dsn)
	admin, api := in.serve("api", adminLink), in.serve("api", apiLink)
	release := in.publish(admin, in.policyText(rules{above: 50}))
	courier := in.serve("worker", nil)
	submit := func(name string, amount, by int) string {
		return in.order("order_"+name, amount, by).mustSubmit(t, api, 0, 202).id()
	}
	approved, waiting := submit("approved", 600, 0), submit("waiting", 600, 1)
	in.settle(20 * time.Second) // the approval requests
	courier.kill()
	in.decided("approve", http.StatusOK)(approve(t.Context(), api, approved, "fin_1", "finance"))
	large, small, denied := submit("large", 100, 2), submit("small", 45, 3), submit("denied", 100, 4)
	in.backend.AddOrder("order_denied", "somebody else", 10_000)

	// Everybody stops right before the first lock.
	decide, commit := make(chan struct{}), make(chan struct{})
	var stopped []*fault
	for _, id := range []string{approved, large, small, denied} {
		stopped = append(stopped, workerLink.add(fault{sent: []string{id, "FROM action_intents"}, nth: 1, wait: decide}))
	}
	stopped = append(stopped, apiLink.add(fault{sent: []string{headForDecision}, nth: 1, wait: decide}))
	in.serve("worker", workerLink)
	fresh := in.order("order_fresh", 100, 5)
	answers := make(chan answer, 1)
	go func() {
		a, err := fresh.submit(t.Context(), api, 0)
		if err != nil {
			t.Error(err)
		}
		answers <- a
	}()
	for _, f := range stopped {
		happens(t, "a decision", f.hit)
	}
	held := adminLink.add(fault{sent: []string{"INSERT INTO policy_activations"}, at: "COMMIT", wait: commit})
	activated := make(chan struct{})
	go func() {
		defer close(activated)
		in.decided("activate", http.StatusOK)(release.ask(t.Context(), admin, "activate", 0))
	}()
	happens(t, "the activation", held.hit)
	close(decide)
	in.waitsForLock(len(stopped))
	time.Sleep(time.Second)
	if n := len(in.backend.Journal().Received); n > 0 {
		t.Errorf("%d actions were sent while the activation had the lock", n)
	}
	began := time.Now()
	if a := in.order("order_waiting", 600, 1).mustSubmit(t, api, 0, 202); a.id() != waiting || time.Since(began) > time.Second {
		t.Errorf("a repeated submission took %s: %+v", time.Since(began), a)
	}
	close(commit)
	<-activated
	a := <-answers
	t.Logf("the submission was answered %s after the COMMIT", time.Since(began).Round(time.Millisecond))
	if a.state() != "PENDING_APPROVAL" {
		t.Errorf("submitted meanwhile = %+v", a)
	}
	in.reachesRound(approved, 2)
	in.reachesRound(large, 2)
	// settle cannot see a pending action until reevaluation queues its next
	// approval. Wait for that round before comparing intents and outbox rows.
	in.reachesRoundAnd(waiting, 2, in.current())
	in.reaches(small, 20*time.Second, staging.Succeeded)
	in.reaches(denied, 20*time.Second, staging.Rejected)
	for _, id := range []string{a.id(), approved, large, small, denied} {
		if it := in.intent(id); it.PolicyVersion != in.current() {
			t.Errorf("%s has the version %s", id, it.PolicyVersion)
		}
	}
	if n := len(in.backend.Journal().Received); n != 1 {
		t.Errorf("%d actions were sent, want one", n)
	}
	in.settle(recoveryTime)
	in.verify()
}

// stream submits orders one after the other until stop is called, which returns the
// longest time that one of them took.
func (in *install) stream(api *process, name string) (stop func() time.Duration) {
	end, longest := make(chan struct{}), make(chan time.Duration, 1)
	go func() {
		var most time.Duration
		for i := 0; ; i++ {
			select {
			case <-end:
				longest <- most
				return
			case <-time.After(100 * time.Millisecond):
			}
			r := in.order(fmt.Sprintf("order_%s_%d", name, i), 10, 10+i%20)
			began := time.Now()
			if a, err := r.submit(in.t.Context(), api, 0); err != nil || a.status != http.StatusAccepted {
				in.t.Errorf("submit %s after %s = %+v, %v", r.order, time.Since(began), a, err)
			}
			most = max(most, time.Since(began))
		}
	}()
	var once sync.Once
	var most time.Duration
	return func() time.Duration {
		once.Do(func() { close(end); most = <-longest })
		return most
	}
}

// A host disappears at the COMMIT of an execution, which has the head locked. Others go
// on deciding. A change of the policy is refused until MySQL gives the connection up, and
// whoever waits behind it waits no longer than it does.
func TestHostLostDuringADecision(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	link := newProxy(t, in.dsn)
	api, admin := in.serve("api", nil), in.serve("api", nil)
	in.publish(admin, in.policyText(rules{above: 400})).becomes(admin, "activate", 0)
	next := in.publish(admin, in.policyText(rules{above: 300}))
	lost := in.serve("worker", link)
	f := link.add(fault{sent: []string{"recheck.allowed"}, at: "COMMIT", freeze: true, vanish: true})
	id := in.order("order_lost", 100, 0).mustSubmit(t, api, 0, 202).id()
	happens(t, "the loss", f.hit)
	lost.kill()
	since := time.Now()
	in.serve("worker", nil)

	quiet := in.stream(api, "quiet")
	time.Sleep(2 * time.Second)
	if most := quiet(); most > time.Second {
		t.Errorf("without a policy change a submission took %s", most)
	}
	stop := in.stream(api, "busy")
	defer stop()
	refused := 0
	for {
		began := time.Now()
		a, err := next.ask(t.Context(), admin, "activate", 1)
		took := time.Since(began)
		if err == nil && a.status == http.StatusOK {
			break
		}
		refused++
		if err != nil || a.status != http.StatusServiceUnavailable || a.body["error"] != "policy_busy" || took < ports.PolicyLockWait-time.Second || took > ports.PolicyLockWait+2*time.Second {
			t.Fatalf("activate after %s = %+v, %v", took, a, err)
		}
		if n := in.seq(); n != 1 {
			t.Errorf("refused, but the seq is %d", n)
		}
		if refused == 1 {
			if out, code := in.command("policy", "use-file", "refund_order", "-reason", "it hangs"); code == 0 || in.seq() != 1 || !strings.Contains(out, "locked") {
				t.Errorf("use-file = %d %s", code, out)
			}
		}
		if time.Since(since) > 90*time.Second {
			t.Fatal("the lock never ends")
		}
		time.Sleep(5 * time.Second)
	}
	waited, most := time.Since(since), stop()
	t.Logf("%d activations were refused in %s; next to them a submission took up to %s", refused, waited.Round(time.Second), most.Round(time.Millisecond))
	if refused < 2 || waited > 75*time.Second {
		t.Errorf("%d refusals, %s", refused, waited)
	}
	// MySQL looks for waits that are over once a second. The rest is for a busy machine: without
	// the limit it would be the 50s of the server, or the minute until the lost host is noticed.
	if most > 2*ports.PolicyLockWait {
		t.Errorf("a submission took %s", most)
	}
	in.reaches(id, 2*recoveryTime, staging.Succeeded)
	in.settle(recoveryTime)
	in.verify()
}

// The same for a host that disappears at the COMMIT of an activation. Nobody can decide
// anything about the tool then, because nobody knows whether its policy is still valid.
func TestHostLostDuringAnActivation(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	link := newProxy(t, in.dsn)
	api, admin := in.serve("api", nil), in.serve("api", link)
	in.serve("worker", nil)
	next := in.publish(admin, in.policyText(rules{above: 400}))
	f := link.add(fault{sent: []string{"INSERT INTO policy_activations"}, at: "COMMIT", freeze: true, vanish: true})
	go func() { _, _ = next.ask(t.Context(), admin, "activate", 0) }()
	happens(t, "the loss", f.hit)
	admin.kill()
	began := time.Now()
	in.order("order_waits", 100, 0).mustSubmit(t, api, 0, 202)
	took := time.Since(began)
	t.Logf("a submission took %s", took.Round(time.Second))
	if took > 15*time.Second {
		t.Errorf("a submission took %s", took)
	}
	if n := in.seq(); n != 0 {
		t.Errorf("the seq is %d", n)
	}
	next.becomes(api, "activate", 0)
	in.settle(recoveryTime)
	in.verify()
}
