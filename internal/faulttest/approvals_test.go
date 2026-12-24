package faulttest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// reminders is the channel ops-room. It counts by action.
type reminders struct {
	mu    sync.Mutex
	got   map[string]int
	other int
}

// remind returns the channel and the setting that names it.
func remind(t *testing.T) (*reminders, string) {
	r := &reminders{got: map[string]int{}}
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return r, `ACTION_FIREWALL_NOTIFY_CHANNELS={"ops-room":{"type":"generic","url":"` + srv.URL + `"}}`
}

func (r *reminders) ServeHTTP(_ http.ResponseWriter, req *http.Request) {
	var m struct {
		ActionID string `json:"action_id"`
		Reminder bool
	}
	err := json.NewDecoder(req.Body).Decode(&m)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil || !m.Reminder {
		r.other++
		return
	}
	r.got[m.ActionID]++
}

func (r *reminders) times(id string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.got[id]
}

// waited makes all present rounds older than the 10 minutes after which these tests remind.
func (in *install) waited() {
	in.t.Helper()
	eventually(in.t, 10*time.Second, "the rounds are older", func() error { // unless there is a deadlock
		_, err := in.db.Exec(`UPDATE action_intents SET round_started_at = UTC_TIMESTAMP(6) - INTERVAL 11 MINUTE WHERE state = 'PENDING_APPROVAL' AND escalated_at IS NULL`)
		return err
	})
}

// waiting checks how many rounds are not escalated yet.
func (in *install) waiting(want int) error {
	if n := in.number(`SELECT COUNT(*) FROM action_intents WHERE state = 'PENDING_APPROVAL' AND escalated_at IS NULL`); n != want {
		return fmt.Errorf("%d rounds are not escalated, want %d", n, want)
	}
	return nil
}

func (in *install) allReminded() {
	in.t.Helper()
	eventually(in.t, time.Minute, "every waiting round is escalated", func() error { return in.waiting(0) })
	in.settle(time.Minute)
}

// Workers escalate 600 waiting rounds and die again and again in the middle of it. Every
// round has exactly one message and one event, and all arrive.
func TestEscalationsWhileAWorkerDies(t *testing.T) {
	t.Parallel()
	channel, setting := remind(t)
	in := newInstall(t, rules{escalate: 10 * time.Minute}, setting, "ACTION_FIREWALL_SYNC_WAIT=0s")
	api := in.serve("api", nil)
	const count, batch = 600, 100 // one transaction escalates that many
	var ids [count]string
	together(count, func(i int) {
		a, err := in.order(fmt.Sprintf("order_%d", i), 600, i%callerCount).submit(t.Context(), api, 0)
		if err != nil || a.status != http.StatusAccepted {
			t.Errorf("submit %d = %+v, %v", i, a, err)
		}
		ids[i] = a.id()
	})
	in.waited()

	link := newProxy(t, in.dsn)
	left := count
	for i, f := range []fault{{}, {after: true}, {skip: 1}, {skip: 1, after: true}, {}} {
		f.sent, f.at, f.freeze = []string{"SET escalated_at"}, "COMMIT", true
		hit := link.add(f).hit
		victim := in.begin("worker", link)
		happens(t, "an escalation", hit)
		if left -= f.skip * batch; f.after {
			left -= batch
		}
		if i == 4 { // two others do not wait for the rows that it holds, and take them when it is dead
			in.serve("worker", nil)
			in.serve("worker", nil)
			left = batch
			eventually(t, 20*time.Second, "the others escalate the rest", func() error { return in.waiting(left) })
		}
		if err := in.waiting(left); err != nil {
			t.Error(err)
		}
		victim.kill()
		link.clear()
	}
	in.allReminded()
	for _, id := range ids {
		messages := in.number(`SELECT COUNT(*) FROM outbox_events WHERE action_id = ? AND kind = 'channel'`, id)
		events := in.number(`SELECT COUNT(*) FROM audit_events WHERE action_id = ? AND event_type = 'approval.escalated'`, id)
		if messages != 1 || events != 1 || channel.times(id) < 1 {
			t.Errorf("%s has %d messages and %d events, and %d reminders arrived", id, messages, events, channel.times(id))
		}
	}
	if channel.other > 0 {
		t.Errorf("%d messages were no reminders", channel.other)
	}
	in.verify()
}

// A new round is another one to wait for, so it is escalated again.
func TestEveryRoundIsEscalated(t *testing.T) {
	t.Parallel()
	channel, setting := remind(t)
	in := newInstall(t, rules{escalate: 10 * time.Minute}, setting, "ACTION_FIREWALL_SYNC_WAIT=0s")
	api, worker := in.serve("api", nil), in.serve("worker", nil)
	id := in.order("order_waiting", 600, 0).mustSubmit(t, api, 0, 202).id()
	in.waited()
	in.allReminded()
	worker.kill()
	api.kill()
	in.deploy(rules{above: 400, escalate: 10 * time.Minute})
	api = in.serve("api", nil)
	in.serve("worker", nil)
	in.reachesRound(id, 2)
	if it := in.intent(id); it.EscalatedAt != nil {
		t.Error("the new round counts as escalated")
	}
	in.waited()
	in.allReminded()
	if n := channel.times(id); n != 2 {
		t.Errorf("%d reminders in two rounds", n)
	}
	for round := 1; round <= 2; round++ {
		if n := in.number(`SELECT COUNT(*) FROM audit_events WHERE action_id = ? AND event_type = 'approval.escalated' AND JSON_EXTRACT(payload, '$.details.round') = ?`, id, round); n != 1 {
			t.Errorf("%d events of round %d", n, round)
		}
	}
	in.decided("approve", http.StatusOK)(approve(t.Context(), api, id, "fin_1", "finance"))
	in.reaches(id, 20*time.Second, staging.Succeeded)
	in.settle(recoveryTime)
	in.verify()
}

// A delegation ends while a process that has checked it stores a grant. The process is slow,
// or dies at the COMMIT. The grant is stored before the end, or not at all, and no lock stays.
func TestADelegationEndsDuringAGrant(t *testing.T) {
	t.Parallel()
	goOn, granted := make(chan struct{}), []string{"approval.granted"}
	for name, cut := range map[string]fault{
		"slow":              {at: "INSERT INTO approval_grants", wait: goOn},
		"before the COMMIT": {sent: granted, at: "COMMIT", freeze: true},
		"after the COMMIT":  {sent: granted, at: "COMMIT", freeze: true, after: true},
	} {
		slow := cut.wait != nil
		committed := cut.after || slow
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
			link := newProxy(t, in.dsn)
			lost, api := in.serve("api", link), in.serve("api", nil)
			in.serve("worker", nil)
			post := func(p *process, who, path, body string) (answer, error) {
				return request(t.Context(), "POST", p.base+"/api/v1/"+path, approverToken(who), "", body)
			}
			lent, err := post(api, "fin_1", "delegations", `{"route_id":"finance","delegate":"sec_1","ends_at":"`+time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+`","reason":"a holiday"}`)
			if err != nil || lent.status != http.StatusCreated {
				t.Fatalf("delegate = %+v, %v", lent, err)
			}
			delegation, _ := lent.body["delegation"].(map[string]any)
			lender, _ := delegation["delegation_id"].(string)
			id := in.order("order_lent", 600, 0).mustSubmit(t, api, 0, 202).id()
			use := fmt.Sprintf(`{"route_id":"finance","delegation_id":%q}`, lender)

			f := link.add(cut)
			go func() { _, _ = post(lost, "sec_1", "intents/"+id+"/approve", use) }()
			happens(t, "the grant", f.hit)
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				in.decided("end", http.StatusOK)(post(api, "fin_1", "delegations/"+lender+"/end", "{}"))
			}()
			if !cut.after {
				in.waitsForLock(1)
			}
			if slow {
				close(goOn)
			} else {
				lost.kill()
			}
			happens(t, "the end of the delegation", ended)
			grants := in.number(`SELECT COUNT(*) FROM approval_grants WHERE action_id = ? AND approved_by = 'sec_1' AND on_behalf_of = 'fin_1'`, id)
			if committed {
				if grants != 1 {
					t.Errorf("%d grants", grants)
				}
			} else {
				if it := in.intent(id); grants != 0 || it.State != staging.PendingApproval {
					t.Errorf("%d grants, and the action is %s", grants, it.State)
				}
				a, err := post(api, "sec_1", "intents/"+id+"/approve", use)
				if err != nil || a.status != http.StatusConflict || a.body["error"] != "delegation_ended" {
					t.Errorf("approve after the end = %+v, %v", a, err)
				}
				in.decided("approve", http.StatusOK)(approve(t.Context(), api, id, "fin_2", "finance"))
			}
			in.reaches(id, 20*time.Second, staging.Succeeded)
			in.settle(recoveryTime)
			in.verify()
		})
	}
}
