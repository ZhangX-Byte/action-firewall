package faulttest

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Many clients at once, on two API processes and two workers.
func TestConcurrentClients(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{})
	link := newProxy(t, in.dsn) // which looks at the order of the locks
	apis := []*process{in.serve("api", link), in.serve("api", link)}
	in.serve("worker", link)
	in.serve("worker", link)

	t.Run("the same action 100 times", func(t *testing.T) {
		const times = 100
		r := in.order("order_storm", 100, 0)
		answers, errs := make([]answer, times), make([]error, times)
		together(times, func(i int) { answers[i], errs[i] = r.submit(t.Context(), apis[i%2], 20) })
		originals := 0
		for i, a := range answers {
			if errs[i] != nil || a.status != http.StatusOK || a.state() != "SUCCEEDED" || a.id() != answers[0].id() {
				t.Fatalf("answer %d = %+v (%v), the first is %+v", i, a, errs[i], answers[0])
			}
			if a.body["replayed"] == false {
				originals++
			}
		}
		if originals != 1 {
			t.Errorf("%d answers claim to be the original", originals)
		}
	})

	t.Run("two approvers on one route", func(t *testing.T) {
		for i := range 20 {
			r := in.order(fmt.Sprintf("order_race_%d", i), 600, 0)
			id := r.mustSubmit(t, apis[0], 0, http.StatusAccepted).id()
			var got [2]answer
			var errs [2]error
			together(2, func(n int) {
				got[n], errs[n] = approve(t.Context(), apis[n], id, []string{"fin_1", "fin_2"}[n], "finance")
			})
			if err := errors.Join(errs[:]...); err != nil {
				t.Fatal(err)
			}
			winner, loser := got[0], got[1]
			if loser.status == http.StatusOK {
				winner, loser = loser, winner
			}
			if winner.status != http.StatusOK || winner.body["executed"] != true || loser.status != http.StatusConflict || loser.body["error"] != "state_conflict" {
				t.Fatalf("answers = %+v", got)
			}
			if n := in.number("SELECT COUNT(*) FROM approval_grants WHERE action_id = ?", id); n != 1 {
				t.Errorf("%d grants", n)
			}
		}
	})

	t.Run("two routes at once", func(t *testing.T) {
		for i := range 20 {
			r := in.order(fmt.Sprintf("order_routes_%d", i), 5200, 0)
			id := r.mustSubmit(t, apis[0], 0, http.StatusAccepted).id()
			routes := []string{"finance", "security"}
			var got [2]answer
			var errs [2]error
			together(2, func(n int) {
				got[n], errs[n] = approve(t.Context(), apis[n], id, []string{"fin_1", "sec_1"}[n], routes[n])
			})
			if errors.Join(errs[:]...) != nil || got[0].status != http.StatusOK || got[1].status != http.StatusOK {
				t.Fatalf("answers = %+v %v", got, errs)
			}
			if (got[0].body["executed"] == true) == (got[1].body["executed"] == true) {
				t.Errorf("only the second approval executes: %+v", got)
			}
		}
	})

	t.Run("the client leaves", func(t *testing.T) {
		pending := in.order("order_leave_approve", 600, 0)
		id := pending.mustSubmit(t, apis[0], 0, http.StatusAccepted).id()
		direct := in.order("order_leave_submit", 100, 0)
		for order, call := range map[string]func(context.Context) (answer, error){
			direct.order:  func(ctx context.Context) (answer, error) { return direct.submit(ctx, apis[0], 20) },
			pending.order: func(ctx context.Context) (answer, error) { return approve(ctx, apis[1], id, "fin_1", "finance") },
		} {
			hold := make(chan struct{})
			in.backend.SetFault(order, demobackend.Fault{Hold: hold})
			ctx, leave := context.WithCancel(t.Context())
			left := make(chan error, 1)
			go func() {
				_, err := call(ctx)
				left <- err
			}()
			in.arrives(order)
			leave()
			if err := <-left; !errors.Is(err, context.Canceled) {
				t.Errorf("%s: the client got an answer: %v", order, err)
			}
			close(hold)
		}
		eventually(t, 10*time.Second, "both are executed", func() error {
			if n := in.number(`SELECT COUNT(*) FROM action_intents WHERE state = 'SUCCEEDED' AND JSON_EXTRACT(action_payload, '$.untrusted_action.target.id')
IN ('order_leave_approve', 'order_leave_submit')`); n != 2 {
				return fmt.Errorf("%d are", n)
			}
			return nil
		})
	})
	in.settle(recoveryTime)
	in.verify()
}

func together(n int, do func(i int)) {
	var all sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		all.Go(func() {
			<-start
			do(i)
		})
	}
	close(start)
	all.Wait()
}

// arrives waits until the downstream has received the refund of an order.
func (in *install) arrives(order string) {
	in.t.Helper()
	eventually(in.t, 10*time.Second, "the request for "+order+" arrives", func() error {
		for _, e := range in.backend.Journal().Received {
			if e.TargetID == order {
				return nil
			}
		}
		return errors.New("it did not")
	})
}

// 200 actions of every kind, while one of two workers is killed. Installations without
// a bundle go on as before.
func TestMixedLoad(t *testing.T) {
	t.Parallel()
	for _, bundled := range []bool{true, false} {
		t.Run(fmt.Sprintf("bundled=%v", bundled), func(t *testing.T) {
			t.Parallel()
			in := newInstall(t, rules{})
			if !bundled {
				in.useFiles()
			}
			in.mixedLoad()
		})
	}
}

func (in *install) mixedLoad() {
	t := in.t
	in.inbox.refuse = func(_ string, times int) bool { return times == 1 && rand.IntN(5) == 0 }
	apis := []*process{in.serve("api", nil), in.serve("api", nil)}
	victim := in.serve("worker", nil, "ACTION_FIREWALL_EXECUTOR_ID=victim")
	in.serve("worker", nil)

	const total = 200
	killAt := 20 + rand.IntN(total-60)
	t.Logf("a worker is killed at action %d", killAt)
	want := make([]staging.State, total)
	ids := make([]string, total)
	next := make(chan int)
	var clients sync.WaitGroup
	for range 10 {
		clients.Go(func() {
			for i := range next {
				ids[i], want[i] = in.mixed(t, apis, i)
			}
		})
	}
	for i := range total {
		if i == killAt {
			eventually(t, 10*time.Second, "the victim executes something", func() error {
				if in.number(`SELECT COUNT(*) FROM action_intents WHERE state = 'EXECUTING' AND executor_id = 'victim'`) == 0 {
					return errors.New("it is idle")
				}
				return nil
			})
			victim.kill()
		}
		next <- i
	}
	close(next)
	clients.Wait()
	in.settle(recoveryTime)
	for i, id := range ids {
		if id == "" {
			continue // already reported
		}
		it := in.intent(id)
		// The worker may have died just before it sent the action.
		lost := want[i] == staging.Succeeded && it.State == staging.Failed && it.FailureClass == staging.FailureNotApplied
		if it.State != want[i] && !lost {
			t.Errorf("action %d is %s %s, want %s", i, it.State, it.FailureReason, want[i])
		}
	}
	claims := in.number(`SELECT COUNT(*) FROM audit_events WHERE event_type = 'action.lease_released'`)
	executions := in.number(`SELECT COUNT(*) FROM audit_events WHERE event_type = 'action.execution_interrupted'`)
	if t.Logf("the killed worker left %d claims and %d executions behind", claims, executions); claims+executions == 0 {
		t.Error("the kill interrupted nothing")
	}
	if n := len(in.allIntents()); n != total {
		t.Errorf("%d actions are stored, want %d", n, total)
	}
	in.verify()
}

// mixed takes one action through a kind of life that follows from its number, and
// returns the state in which it has to end.
func (in *install) mixed(t *testing.T, apis []*process, i int) (id string, want staging.State) {
	ctx, api := t.Context(), apis[i%2]
	order := fmt.Sprintf("order_%03d", i)
	amount, want := 100, staging.Succeeded
	kind := i % 10
	in.backend.SetFault(order, demobackend.Fault{Delay: 200*time.Millisecond + rand.N(300*time.Millisecond)})
	switch kind {
	case 5, 6, 7:
		amount = 600
	case 8:
		amount = 66
	case 9:
		in.backend.SetFault(order, demobackend.Fault{DropResponse: true})
	}
	r := in.order(order, amount, i%callerCount)
	a, err := r.submit(ctx, api, 0)
	if err != nil || a.status != http.StatusAccepted {
		t.Errorf("submit %s = %+v (%v)", order, a, err)
		return "", ""
	}
	id = a.id()
	if i%3 == 0 { // an impatient client
		if again, err := r.submit(ctx, apis[(i+1)%2], 0); err != nil || again.id() != id || again.body["replayed"] != true {
			t.Errorf("submit %s again = %+v (%v)", order, again, err)
		}
	}
	switch kind {
	case 5:
		a, err = approve(ctx, api, id, "fin_2", "finance")
	case 6:
		want = staging.Rejected
		a, err = review(ctx, api, id, "reject")
	case 7:
		want = staging.Rejected
		a, err = in.cancel(ctx, api, r, id)
	case 8:
		a, err = review(ctx, api, id, "release-quarantine")
	default:
		return id, want
	}
	if err != nil || a.status != http.StatusOK {
		t.Errorf("action %d: %+v (%v)", i, a, err)
	}
	return id, want
}
