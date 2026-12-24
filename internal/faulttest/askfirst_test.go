package faulttest

import (
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// After a restore a worker asks before every execution. It dies between the question and
// the request, or nobody answers. Without a clear no nothing is sent, and what was not sent
// may be submitted again.
func TestAskFirst(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_ASK_FIRST=true", "ACTION_FIREWALL_SYNC_WAIT=0s")
	api, worker := in.serve("api", nil), in.serve("worker", nil)
	orders := map[string]refund{}
	submit := func(name string) string {
		orders[name] = in.order("order_"+name, 100, 0)
		return orders[name].mustSubmit(t, api, 0, 202).id()
	}
	in.reaches(submit("healthy"), 20*time.Second, staging.Succeeded)

	in.queries.watch(func(string) bool { return false })
	unheard := submit("unheard")
	in.reaches(unheard, 20*time.Second, staging.Unknown)
	if it := in.intent(unheard); it.FailureReason != "ASKED_FIRST_INDETERMINATE" {
		t.Errorf("without an answer: %s", it.FailureReason)
	}

	asked, answer := make(chan string, 1), make(chan struct{})
	in.queries.watch(func(action string) bool {
		if action != unheard { // which the worker asks about, too
			select {
			case asked <- action:
				<-answer
			default:
			}
		}
		return true
	})
	killed := submit("killed")
	select {
	case id := <-asked:
		if id != killed {
			t.Errorf("asked about %s", id)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("nobody asks")
	}
	worker.kill()
	close(answer)
	in.queries.watch(nil)
	if it := in.intent(killed); it.State != staging.Executing {
		t.Errorf("while it was asked about: %s", it.State)
	}
	in.leaseEnds(killed)
	in.serve("worker", nil)
	in.reaches(killed, 20*time.Second, staging.Unknown)

	for name, id := range map[string]string{"unheard": unheard, "killed": killed} {
		if a := orders[name].mustSubmit(t, api, 0, 202); a.id() != id || a.body["replayed"] != true {
			t.Errorf("%s submitted again while nobody knows = %+v", name, a)
		}
		in.credentialExpires(id)
		in.queryIsDue(id)
		in.reaches(id, 30*time.Second, staging.Failed)
		if it := in.intent(id); it.FailureClass != staging.FailureNotApplied || in.sentTimes(id) != 0 {
			t.Errorf("%s is %s and was sent %d times", name, it.FailureClass, in.sentTimes(id))
		}
		again := orders[name].mustSubmit(t, api, 0, 202).id()
		in.reaches(again, 20*time.Second, staging.Succeeded)
		if again == id || in.sentTimes(again) != 1 {
			t.Errorf("%s submitted again: %s was sent %d times", name, again, in.sentTimes(again))
		}
	}
	in.settle(recoveryTime)
	in.verify()
}
