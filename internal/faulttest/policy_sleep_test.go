package faulttest

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// sleeps suspends a process. link is what stands between it and MySQL, or nil. A process
// that is suspended within a transaction keeps its locks, and nobody could activate a
// policy (TestHostLostDuringADecision has that). So it gets a bit further then.
func (in *install) sleeps(p *process, link *proxy) {
	in.t.Helper()
	eventually(in.t, 20*time.Second, "the process is between two transactions", func() error {
		if err := suspend(p.cmd.Process.Pid); err != nil {
			in.t.Fatal(err)
		}
		if link == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond) // the proxy sees what was sent before
		if n := link.within(); n > 0 {
			in.wakes(p)
			return fmt.Errorf("%d are open", n)
		}
		return nil
	})
}

func (in *install) wakes(p *process) {
	in.t.Helper()
	if err := resume(p.cmd.Process.Pid); err != nil {
		in.t.Fatal(err)
	}
}

// stopsAt holds a worker back when it is about to store its decision on an action, until
// the channel is closed. The messages about the action have to be delivered before.
func (p *proxy) stopsAt(id string, until <-chan struct{}) *fault {
	return p.add(fault{sent: []string{id, "FROM action_intents"}, nth: 1, wait: until})
}

// claimTime is enough for the one worker that may decide about an action. Any other claims it
// as often, and then it is given back for 5s.
const claimTime = 90 * time.Second

// signs watches the current version. What it returns ends that and says when a process with
// this version gave the last sign of life.
func (in *install) signs() (last func() time.Time) {
	ctx, end := context.WithCancel(in.t.Context())
	in.t.Cleanup(end)
	seen := make(chan time.Time, 1)
	go func() {
		was, at := "", time.Now()
		for ctx.Err() == nil {
			var now string
			err := in.db.QueryRowContext(ctx, `SELECT CONCAT(policy_version, ' ', beats) FROM policy_versions ORDER BY current_since DESC LIMIT 1`).Scan(&now)
			if err == nil && now != was {
				was, at = now, time.Now()
			}
			time.Sleep(100 * time.Millisecond)
		}
		seen <- at
	}()
	return func() time.Time {
		end()
		return <-seen
	}
}

func approveRound(ctx context.Context, api *process, id string, round string) (answer, error) {
	return request(ctx, "POST", api.base+"/api/v1/intents/"+id+"/approve", approverToken("fin_1"), "", `{"route_id":"finance","expected_round":`+round+`}`)
}

func (in *install) unchanged(before staging.Intent) {
	in.t.Helper()
	if it := in.intent(before.ActionID); it.Version != before.Version || it.PolicyVersion != before.PolicyVersion {
		in.t.Errorf("%s was %s in round %d under %s, now it is %s in round %d under %s", it.ActionID,
			before.State, before.ApprovalRound, before.PolicyVersion, it.State, it.ApprovalRound, it.PolicyVersion)
	}
}

// An API process and a worker have decided under one policy and are suspended. When they
// wake up, another one is active and none of their decisions may count.
func TestWakingUpWithAnOldPolicy(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	apiLink, workerLink := newProxy(t, in.dsn), newProxy(t, in.dsn)
	awake, api := in.serve("api", nil), in.serve("api", apiLink)
	courier := in.serve("worker", nil)
	pending := in.order("order_pending", 600, 0).mustSubmit(t, awake, 0, 202).id()
	approved := in.order("order_approved", 600, 1).mustSubmit(t, awake, 0, 202).id()
	in.settle(20 * time.Second)
	courier.kill()
	in.decided("approve", http.StatusOK)(approve(t.Context(), awake, approved, "fin_1", "finance"))
	large := in.order("order_large", 100, 2).mustSubmit(t, awake, 0, 202).id()
	release := in.publish(awake, in.policyText(rules{above: 50}))

	first := make(chan struct{})
	stopped := []*fault{workerLink.stopsAt(approved, first), workerLink.stopsAt(large, first),
		apiLink.add(fault{sent: []string{headForDecision}, nth: 1, wait: first})}
	worker := in.serve("worker", workerLink)
	fresh, seenRound := make(chan answer, 1), make(chan answer, 1)
	go func() {
		a, err := in.order("order_fresh", 100, 3).submit(t.Context(), api, 0)
		if err != nil {
			t.Error(err)
		}
		fresh <- a
	}()
	for _, f := range stopped {
		happens(t, "a decision", f.hit)
	}
	in.sleeps(api, apiLink)
	in.sleeps(worker, workerLink)
	release.becomes(awake, "activate", 0)
	go func() { // the page of this person is from before
		a, err := approveRound(t.Context(), api, pending, "1")
		if err != nil {
			t.Error(err)
		}
		seenRound <- a
	}()
	other := in.serve("worker", nil)
	in.reachesRoundAnd(pending, 2, in.current())
	close(first)
	in.wakes(api)
	in.wakes(worker)
	a := <-fresh
	if a.state() != "PENDING_APPROVAL" {
		t.Errorf("submitted = %+v", a)
	}
	if a := <-seenRound; a.status != http.StatusConflict {
		t.Errorf("an approval of the first round = %+v", a)
	}
	in.reachesRoundAnd(approved, 2, in.current())
	in.reachesRoundAnd(large, 2, in.current())

	// The worker sleeps in the middle of a new evaluation, and the policy changes again.
	in.settle(20 * time.Second)
	other.kill()
	before := in.intent(pending)
	second := make(chan struct{})
	f := workerLink.stopsAt(pending, second)
	in.publish(awake, in.policyText(rules{above: 40})).becomes(awake, "activate", 1)
	happens(t, "a new evaluation", f.hit)
	in.sleeps(worker, workerLink)
	in.publish(awake, in.policyText(rules{above: 30})).becomes(awake, "activate", 2)
	in.serve("worker", nil)
	close(second)
	in.wakes(worker)
	time.Sleep(3 * time.Second)
	in.unchanged(before)
	eventually(t, 60*time.Second, "all are evaluated under the last policy", func() error {
		for _, id := range []string{pending, approved, large, a.id()} {
			if it := in.intent(id); it.PolicyVersion != in.current() {
				return errVersion(it)
			}
		}
		return nil
	})
	if it := in.intent(pending); it.ApprovalRound != 3 {
		t.Errorf("round %d", it.ApprovalRound)
	}
	if n := len(in.backend.Journal().Received); n > 0 {
		t.Errorf("%d actions were sent", n)
	}
	in.settle(recoveryTime)
	in.verify()
}

type errVersion staging.Intent

func (e errVersion) Error() string {
	return e.ActionID + " is " + string(e.State) + " under " + e.PolicyVersion
}

// The same without a release: a worker with the current files is suspended, and a process
// with others is started. The sleeper has lost the right to replace versions.
func TestWakingUpAfterADeployment(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	link := newProxy(t, in.dsn)
	api, courier := in.serve("api", nil), in.serve("worker", nil)
	pending := in.order("order_pending", 600, 0).mustSubmit(t, api, 0, 202).id()
	in.settle(20 * time.Second)
	courier.kill()
	permitted := in.order("order_permitted", 100, 1).mustSubmit(t, api, 0, 202).id()
	before := in.intent(pending)

	in.deploy(rules{above: 200})
	wait := make(chan struct{})
	stopped := []*fault{link.stopsAt(pending, wait), link.stopsAt(permitted, wait)}
	sleeper := in.serve("worker", link)
	for _, f := range stopped {
		happens(t, "a decision", f.hit)
	}
	in.sleeps(sleeper, link)
	in.deploy(rules{above: 150})
	in.serve("worker", nil)
	current := in.current()
	close(wait)
	in.wakes(sleeper)
	in.reaches(permitted, claimTime, staging.Succeeded)
	if it := in.intent(permitted); it.PolicyVersion != current {
		t.Errorf("sent under %s", it.PolicyVersion)
	}
	if n := in.number(`SELECT COUNT(*) FROM audit_events WHERE action_id = ? AND event_type = 'action.claim_returned'`, permitted); n == 0 {
		t.Error("the sleeper has not given it back")
	}
	in.unchanged(before)
	eventually(t, 60*time.Second, "it is evaluated again", func() error { return in.isAt(pending, current) })
	time.Sleep(7 * time.Second) // everybody has looked again
	in.reachesRoundAnd(pending, 2, current)
	in.settle(recoveryTime)
	in.verify()
}

func (in *install) isAt(id, version string) error {
	if it := in.intent(id); it.PolicyVersion != version {
		return errVersion(it)
	}
	return nil
}

// The processes with the current version sleep for longer than others wait for a sign of
// life. Two other versions want to take over at the same time, and one of them may. When
// the sleepers wake up they are not current any more.
func TestSleepingThroughATakeover(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("takes three minutes")
	}
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	winner, loser, link := newProxy(t, in.dsn), newProxy(t, in.dsn), newProxy(t, in.dsn)
	api := in.serve("api", winner)
	in.serve("worker", winner)
	own := in.current()
	shown := in.order("order_shown", 600, 0).mustSubmit(t, api, 0, 202).id()
	in.deploy(rules{above: 200})
	in.serve("worker", loser)
	in.reachesRoundAnd(shown, 2, in.current())

	in.deploy(rules{above: 150})
	sleepers := []*process{in.serve("api", nil), in.serve("worker", link)}
	slept := in.current()
	in.reachesRoundAnd(shown, 3, slept)
	added := in.order("order_added", 600, 1).mustSubmit(t, sleepers[0], 0, 202).id()
	in.settle(20 * time.Second)
	lastSign, wake := in.signs(), make(chan struct{})
	recheck := link.stopsAt("WHERE tenant_id = ? AND action_id = ?", wake) // of any action
	claimed := in.order("order_running", 100, 2).mustSubmit(t, sleepers[0], 0, 202).id()
	happensWithin(t, claimTime, "the recheck", recheck.hit)
	in.sleeps(sleepers[0], nil)
	in.sleeps(sleepers[1], link)
	since := lastSign()
	left := []staging.Intent{in.intent(shown), in.intent(added)}

	// A try is given up after 10s and the next one comes with the next poll.
	win, lose := make(chan struct{}), make(chan struct{})
	var wins, loses []*fault
	for range 20 {
		wins = append(wins, winner.add(fault{sent: []string{headForChange}, nth: 1, wait: win}))
		loses = append(loses, loser.add(fault{sent: []string{headForChange}, nth: 1, wait: lose}))
	}
	for _, f := range []*fault{wins[0], loses[0]} {
		select {
		case <-f.hit:
		case <-time.After(150 * time.Second):
			t.Fatal("nobody takes over")
		}
		if took := time.Since(since); took < 119*time.Second || took > 145*time.Second {
			t.Errorf("a try after %s", took)
		}
	}
	for _, it := range left {
		in.unchanged(it)
	}
	if in.current() != slept {
		t.Error("somebody else is current")
	}
	next := 0 // the first try of the loser that begins from now on
	for ; next < len(loses); next++ {
		select {
		case <-loses[next].hit:
			continue
		default:
		}
		break
	}
	happens(t, "another try", loses[next].hit)
	began := time.Now()
	close(win)
	eventually(t, 9*time.Second, "one version has taken over", func() error {
		if v := in.current(); v != own {
			return errVersion{PolicyVersion: v}
		}
		return nil
	})
	t.Logf("a version took over %s after the last sign of life", time.Since(since).Round(time.Second))
	close(lose)
	if took := time.Since(began); took > 9*time.Second {
		t.Fatalf("the loser has given up already, %s is too long", took)
	}
	in.reachesRoundAnd(shown, 4, own)
	in.reachesRoundAnd(added, 2, own)
	in.reaches(claimed, claimTime, staging.Succeeded)
	if err := in.isAt(claimed, own); err != nil {
		t.Error(err)
	}
	in.settle(20 * time.Second)
	left = []staging.Intent{in.intent(shown), in.intent(added), in.intent(claimed)}

	close(wake)
	for _, p := range sleepers {
		in.wakes(p)
	}
	time.Sleep(12 * time.Second) // more than two polls of everybody
	if v := in.current(); v != own {
		t.Errorf("%s is current", v)
	}
	for _, it := range left {
		in.unchanged(it)
	}
	in.decided("approve in a process that has slept", http.StatusConflict)(approve(t.Context(), sleepers[0], shown, "fin_1", "finance"))
	in.decided("approve", http.StatusOK)(approve(t.Context(), api, shown, "fin_1", "finance"))
	in.reaches(shown, claimTime, staging.Succeeded)
	in.settle(recoveryTime)
	in.verify()
}
