package faulttest

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// One worker after another meets a fault at an exact point of an action: it is
// killed, suspended or loses MySQL. Then a healthy worker has to bring every
// action to the right end.
func TestRecovery(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{})
	apiLink, workerLink := newProxy(t, in.dsn), newProxy(t, in.dsn)
	api := in.serve("api", apiLink)

	// The connection breaks while a submission is stored. The caller sees an error
	// and has to repeat it.
	for _, answerLost := range []bool{false, true} {
		r := in.order(fmt.Sprintf("order_submit_%v", answerLost), 100, 0)
		f := apiLink.add(fault{sent: []string{r.order, "action.evaluated"}, at: "COMMIT", after: answerLost})
		if a := r.mustSubmit(t, api, 0, 503); a.body["error"] != "temporarily_unavailable" {
			t.Errorf("a failed submission = %+v", a)
		}
		happens(t, "the cut", f.hit)
		if a := r.mustSubmit(t, api, 0, 202); a.body["replayed"] != answerLost {
			t.Errorf("answer lost = %v, repeated = %+v", answerLost, a)
		}
	}

	type outcome struct {
		state    staging.State
		class    string
		received int
		claims   uint32
	}
	succeeded := func(claims uint32) outcome { return outcome{staging.Succeeded, "", 1, claims} }
	notApplied := outcome{staging.Failed, staging.FailureNotApplied, 0, 1}
	const (
		cut = iota
		kill
		vanish
	)
	cases := []struct {
		name  string
		event string // what the broken transaction writes to the audit log
		at    string // "COMMIT", or else the insert of that event
		after bool
		how   int
		want  outcome
	}{
		{"claim_audit", "action.claimed", "", false, cut, succeeded(1)},
		{"claim", "action.claimed", "COMMIT", false, cut, succeeded(1)},
		{"claim_unheard", "action.claimed", "COMMIT", true, cut, succeeded(2)},
		{"begin_audit", "recheck.allowed", "", false, cut, succeeded(2)},
		{"begin", "recheck.allowed", "COMMIT", false, cut, succeeded(2)},
		// Nobody knows whether it was committed, so nothing may be sent.
		{"begin_unheard", "recheck.allowed", "COMMIT", true, cut, notApplied},
		{"settle_audit", "action.executed", "", false, cut, succeeded(1)},
		{"settle", "action.executed", "COMMIT", false, cut, succeeded(1)},
		{"settle_unheard", "action.executed", "COMMIT", true, cut, succeeded(1)},
		{"killed_after_claim", "action.claimed", "COMMIT", true, kill, succeeded(2)},
		{"killed_before_sending", "recheck.allowed", "COMMIT", true, kill, notApplied},
		{"killed_before_write_back", "action.executed", "", false, kill, succeeded(1)},
		{"host_lost_during_claim", "action.claimed", "COMMIT", false, vanish, succeeded(1)},
	}
	refunds, ids := map[string]refund{}, map[string]string{}
	submit := func(name string) string {
		refunds[name] = in.order("order_"+name, 100, 0)
		ids[name] = refunds[name].mustSubmit(t, api, 0, 202).id()
		return ids[name]
	}

	// One action at a time, in the order of their submission.
	var worker *process
	start := func() { worker = in.serve("worker", workerLink, "ACTION_FIREWALL_WORKER_CONCURRENCY=1") }
	for _, c := range cases {
		id := submit(c.name)
		if c.at == "" {
			c.at = c.event
		}
		f := workerLink.add(fault{sent: []string{id, c.event}, at: c.at, after: c.after, freeze: c.how != cut, vanish: c.how == vanish})
		if worker == nil {
			start()
		}
		happens(t, c.name, f.hit)
		if c.how != cut {
			worker.kill()
			worker = nil
		}
	}

	// A worker that sleeps longer than its lease, and then finds the answer of the
	// downstream. Somebody else has given up on it meanwhile.
	id := submit("suspended")
	hold := make(chan struct{})
	in.backend.SetFault("order_suspended", demobackend.Fault{Hold: hold})
	sleeper := in.serve("worker", nil, "ACTION_FIREWALL_WORKER_CONCURRENCY=1")
	received := func(id string) (n int) {
		for _, e := range in.backend.Journal().Received {
			if e.ActionID == id {
				n++
			}
		}
		return n
	}
	eventually(t, 10*time.Second, "the request arrives", func() error {
		if received(id) == 0 {
			return errors.New("nothing arrived")
		}
		return nil
	})
	if err := suspend(sleeper.cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	close(hold)
	if it := in.intent(id); it.State != staging.Executing {
		t.Fatalf("suspended too late: %s", it.State)
	}

	in.serve("worker", nil)
	// The downstream applies these but the answer is lost.
	submit("answer_lost")
	in.backend.SetFault("order_answer_lost", demobackend.Fault{DropResponse: true})
	// While nobody knows the result, the caller gets the original, not another try.
	for _, name := range []string{"killed_before_write_back", "suspended", "answer_lost"} {
		if a := refunds[name].mustSubmit(t, api, 0, 202); a.id() != ids[name] || a.body["replayed"] != true {
			t.Errorf("%s submitted again = %+v", name, a)
		}
	}

	eventually(t, recoveryTime, "the lease of the suspended worker ends", func() error {
		if it := in.intent(id); it.State != staging.Unknown {
			return errors.New(string(it.State))
		}
		return nil
	})
	if err := resume(sleeper.cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "the late answer is recorded", func() error {
		if a := in.attempts(id); len(a) != 1 || !a[0].Late {
			return fmt.Errorf("%+v", a)
		}
		return nil
	})

	in.settle(recoveryTime)
	check := func(name string, want outcome) {
		it := in.intent(ids[name])
		if got := (outcome{it.State, it.FailureClass, received(it.ActionID), it.ClaimCount}); got != want {
			t.Errorf("%s = %+v, want %+v", name, got, want)
		}
	}
	for _, c := range cases {
		check(c.name, c.want)
	}
	check("suspended", succeeded(1))
	check("answer_lost", succeeded(1))
	in.verify()

	// Nothing happened, so the caller may try again, and now it works.
	for _, name := range []string{"begin_unheard", "killed_before_sending"} {
		a := refunds[name].mustSubmit(t, api, 20, 200)
		if a.state() != "SUCCEEDED" || a.id() == ids[name] || a.body["replayed"] != false {
			t.Errorf("%s submitted again = %+v", name, a)
		}
	}
	in.settle(recoveryTime)
	in.verify()
	if n := len(in.backend.Journal().Applied); n != len(refunds)+2 {
		t.Errorf("%d refunds were applied, want every order once", n)
	}
}
