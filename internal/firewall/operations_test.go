package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

// countingMeter remembers everything except durations.
type countingMeter struct {
	NopMeter
	seen map[string]int
}

func (m *countingMeter) add(parts ...string) {
	key := ""
	for _, p := range parts {
		key += p + " "
	}
	m.seen[key[:len(key)-1]]++
}
func (m *countingMeter) Submitted(tool, decision string) { m.add("submitted", tool, decision) }
func (m *countingMeter) Reviewed(tool, what string)      { m.add("reviewed", tool, what) }
func (m *countingMeter) Reevaluated(tool, d string)      { m.add("reevaluated", tool, d) }
func (m *countingMeter) Escalated(tool string)           { m.add("escalated", tool) }
func (m *countingMeter) Expired(tool string)             { m.add("expired", tool) }
func (m *countingMeter) Delivered(kind, result string)   { m.add("delivered", kind, result) }
func (m *countingMeter) Executed(tool string, s staging.State, sent bool, took time.Duration) {
	if sent && took >= 0 {
		m.add("executed", tool, string(s))
	}
}

// escalationRig has two channels and reminds after ten minutes.
func escalationRig(t *testing.T, store Store) (*fleet, *rig, *countingMeter) {
	t.Helper()
	channels, err := notify.NewRegistry(map[string]notify.ChannelConfig{
		"ops-room": {Type: "generic", URL: "http://127.0.0.1:1/a"}, "managers": {Type: "generic", URL: "http://127.0.0.1:1/b"}})
	if err != nil {
		t.Fatal(err)
	}
	meter := &countingMeter{seen: map[string]int{}}
	f := newFleet(t)
	r := newRig(t, &countingExec{}, nil, func(c *Config) {
		queuedMode(c)
		c.Meter = meter
		c.ChannelNotifier = notify.NewDispatcher(notify.DispatcherConfig{Registry: channels})
	})
	f.add(r)
	if store != nil {
		r.store.Store = store
	}
	r.useBundle(t, twoRoutePolicy, policy.Options{}, &countingExec{}, func(b *bundle.Bundle) {
		b.Escalation = bundle.Escalation{After: 10 * time.Minute, Notify: []string{"ops-room", "managers"}}
	})
	return f, r, meter
}

// channelOutbox returns the messages to channels that wait for delivery.
func (r *rig) channelOutbox(t *testing.T) (out []notify.Message, ids []string) {
	t.Helper()
	due, err := r.svc.ClaimMessages(t.Context(), MessageChannel, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range due {
		var p struct {
			ChannelID string         `json:"channel_id"`
			Message   notify.Message `json:"message"`
		}
		if err := json.Unmarshal(m.Payload, &p); err != nil {
			t.Fatal(err)
		}
		out, ids = append(out, p.Message), append(ids, p.ChannelID)
	}
	slices.Sort(ids)
	return out, ids
}

func TestEscalationOncePerRound(t *testing.T) {
	t.Run("memory", func(t *testing.T) { testEscalation(t, nil) })
	t.Run("mysql", func(t *testing.T) {
		db, err := mysql.Open(t.Context(), mysqltest.Database(t, "../../migrations"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		testEscalation(t, mysql.New(db))
	})
}

func testEscalation(t *testing.T, store Store) {
	f, r, meter := escalationRig(t, store)
	r.submit(t, "db1", "500")
	created := r.intent(t, "act_db1").CreatedAt
	f.now = f.now.Add(9 * time.Minute)
	r.sweep(t)
	if got := r.events("approval.escalated"); len(got) != 0 {
		t.Fatalf("too early: %+v", got)
	}
	version := r.intent(t, "act_db1").Version
	f.now = f.now.Add(2 * time.Minute)
	// The process dies after the commit: the next one must not remind again.
	r.store.hook = func(method string, n int, committed bool) error {
		if method == "EscalateWaiting" && n == 2 && committed {
			return errors.New("killed")
		}
		return nil
	}
	for range 3 {
		r.sweep(t)
	}
	r.store.hook = nil
	it := r.intent(t, "act_db1")
	if it.EscalatedAt == nil || it.Version != version || it.State != staging.PendingApproval {
		t.Fatalf("after the reminder: %+v", it)
	}
	msgs, channels := r.channelOutbox(t)
	if !slices.Equal(channels, []string{"managers", "ops-room"}) {
		t.Fatalf("channels = %v", channels)
	}
	for _, m := range msgs {
		if m.WaitingSince == nil || !m.WaitingSince.Equal(created) || m.ExpiresAt == nil || !m.ExpiresAt.Equal(it.ExpiresAt) || !slices.Equal(m.ApprovalRoutes, []string{"ops", "risk"}) {
			t.Errorf("message = %+v", m)
		}
	}
	history := 0
	for _, e := range r.history(t, "act_db1") {
		if e == "approval.escalated" {
			history++
		}
	}
	if history != 1 {
		t.Errorf("%d events", history)
	}

	// An action that somebody has decided is left alone.
	r.submit(t, "db2", "500")
	for _, route := range []string{"ops", "risk"} {
		if err := r.approve(t, "act_db2", route, "bob"); err != nil {
			t.Fatal(err)
		}
	}
	f.now = f.now.Add(11 * time.Minute)
	r.sweep(t)
	if r.intent(t, "act_db2").EscalatedAt != nil {
		t.Error("an approved action was escalated")
	}
	if meter.seen["submitted run_change approve"] != 2 || meter.seen["reviewed run_change approved"] != 2 {
		t.Errorf("counted: %v", meter.seen)
	}
}

// A recheck that asks again starts a round of its own: it is reminded of once more, after the
// full time, and the message says since when this one waits.
func TestTheNextRoundIsEscalatedAgain(t *testing.T) {
	f, r, _ := escalationRig(t, nil)
	risky := false
	reg := r.reg()
	r.svc.tools.remove("run_change")
	if err := r.svc.RegisterBundle(*reg.bundle, factFunc(func(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
		snap, err := rigFacts(func() bool { return risky })(ctx, q)
		snap.ObservedAt = f.now
		return snap, err
	}), reg.Executor, nil); err != nil {
		t.Fatal(err)
	}
	r.submit(t, "db1", "500")
	f.now = f.now.Add(11 * time.Minute)
	r.sweep(t)
	if _, channels := r.channelOutbox(t); len(channels) != 2 {
		t.Fatalf("the first round: %v", channels)
	}
	for _, route := range []string{"ops", "risk"} {
		if err := r.approve(t, "act_db1", route, "bob"); err != nil {
			t.Fatal(err)
		}
	}
	risky = true
	r.work(t)
	it := r.intent(t, "act_db1")
	if it.State != staging.PendingApproval || it.ApprovalRound != 2 || it.EscalatedAt != nil || it.RoundStartedAt == nil || !it.RoundStartedAt.After(it.CreatedAt) {
		t.Fatalf("the second round: %+v", it)
	}
	f.now = f.now.Add(9 * time.Minute)
	r.sweep(t)
	if n := len(r.events("approval.escalated")); n != 1 {
		t.Errorf("%d reminders before the second round has waited", n)
	}
	f.now = f.now.Add(2 * time.Minute)
	r.sweep(t)
	r.sweep(t)
	events := r.events("approval.escalated")
	if len(events) != 2 || fmt.Sprint(events[1].Details["round"]) != "2" || events[1].Details["waiting_since"] != it.RoundStartedAt.UTC().Format(time.RFC3339) {
		t.Fatalf("events = %+v", events)
	}
	msgs, _ := r.channelOutbox(t)
	reminders := 0
	for _, m := range msgs {
		// The question of the second round, and the first reminders, which nobody has delivered.
		if m.WaitingSince == nil || m.WaitingSince.Equal(it.CreatedAt) {
			continue
		}
		reminders++
		if !m.WaitingSince.Equal(*it.RoundStartedAt) || !slices.Contains(m.ApprovalRoutes, "security") {
			t.Errorf("message = %+v", m)
		}
	}
	if reminders != 2 {
		t.Errorf("%d reminders in the second round, want one for each channel", reminders)
	}
}

// The store takes no such grant, but the requester may have become a part of one that is there:
// the recheck counts it only if neither of its people is the requester.
func TestLentGrantsOfTheRequesterDoNotStand(t *testing.T) {
	it := staging.Intent{ActorID: "alice", SubjectID: "customer_7"}
	grants := []staging.ApprovalGrant{{RouteID: "a", ApprovedBy: "carol", OnBehalfOf: "Alice "}, {RouteID: "b", ApprovedBy: "alice", OnBehalfOf: "bob"},
		{RouteID: "c", ApprovedBy: "carol", OnBehalfOf: "customer_7"}, {RouteID: "d", ApprovedBy: "carol", OnBehalfOf: "bob"}, {RouteID: "e", ApprovedBy: "alice"}}
	var routes []string
	for _, g := range (ActionRegistration{}).standing(it, grants) {
		routes = append(routes, g.RouteID)
	}
	if !slices.Equal(routes, []string{"d", "e"}) {
		t.Errorf("%v count", routes)
	}
}

func TestEscalationSettingsAreChecked(t *testing.T) {
	_, r, _ := escalationRig(t, nil)
	reg := r.reg()
	for name, e := range map[string]bundle.Escalation{
		"unknown channel":   {After: time.Minute, Notify: []string{"nowhere"}},
		"after the default": {After: 24 * time.Hour, Notify: []string{"managers"}},
	} {
		b := *reg.bundle
		b.Escalation = e
		r.svc.tools.remove("run_change")
		if err := r.svc.RegisterBundle(b, reg.Facts, reg.Executor, nil); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestMeterFollowsAnAction(t *testing.T) {
	_, r, meter := escalationRig(t, nil)
	r.submit(t, "db1", "5")
	r.submit(t, "db1", "5")
	r.work(t)
	r.submit(t, "db2", "500")
	if _, err := r.svc.Reject(t.Context(), "acme", "act_db2", "bob", "no"); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]int{"submitted run_change allow": 1, "submitted run_change replayed": 1, "submitted run_change approve": 1,
		"executed run_change SUCCEEDED": 1, "reviewed run_change rejected": 1} {
		if meter.seen[key] != want {
			t.Errorf("%s = %d, want %d of %v", key, meter.seen[key], want, meter.seen)
		}
	}
}

func (r *rig) approveFor(t *testing.T, actionID, route, who string, d staging.Delegation) error {
	t.Helper()
	token, err := r.svc.IssueApprovalToken(t.Context(), "acme", actionID, route)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.svc.Approve(t.Context(), ApprovalCallback{TenantID: "acme", ActionID: actionID, ApprovedBy: who, Token: token,
		For: ports.ActingFor{DelegationID: d.ID, Person: d.Delegator}})
	return err
}

func (r *rig) lend(t *testing.T, route, from, to string, d time.Duration) staging.Delegation {
	t.Helper()
	got, err := r.svc.CreateDelegation(t.Context(), NewDelegation{TenantID: "acme", RouteID: route, Delegator: from, Delegate: to, EndsAt: r.svc.clock().Add(d), Reason: "holiday"})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestReassignedRoutes(t *testing.T) {
	r := newQueuedRig(t, &countingExec{}, nil)
	r.usePolicy(t, twoRoutePolicy, &countingExec{}, func(reg *ActionRegistration) { reg.DistinctApprovers = true })
	r.submit(t, "db1", "500")
	give := func(route, to, by string, admin bool) error {
		_, _, err := r.svc.Reassign(t.Context(), Reassignment{TenantID: "acme", ActionID: "act_db1", RouteID: route, To: to, By: by, ByAdmin: admin, Reason: "password=hunter2"})
		return err
	}
	old, _ := r.svc.IssueApprovalToken(t.Context(), "acme", "act_db1", "ops")
	if err := give("ops", "carol", "bob", false); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		got  error
		want error
	}{
		"to the requester":        {give("risk", "alice", "bob", false), ports.ErrSelfApproval},
		"by the requester":        {give("risk", "carol", "alice", true), ports.ErrSelfApproval},
		"a second time":           {give("ops", "dave", "bob", false), ports.ErrReassigned},
		"approval by another one": {r.approve(t, "act_db1", "ops", "bob"), ports.ErrReassigned},
	} {
		if !errors.Is(tc.got, tc.want) {
			t.Errorf("%s: %v", name, tc.got)
		}
	}
	// A token that was issued before is no way around it.
	if _, err := r.svc.Approve(t.Context(), ApprovalCallback{TenantID: "acme", ActionID: "act_db1", ApprovedBy: "bob", Token: old}); !errors.Is(err, ports.ErrReassigned) {
		t.Errorf("old token: %v", err)
	}
	if err := give("ops", "dave", "ann", true); err != nil {
		t.Fatal(err)
	}
	if ev := r.events("approval.reassigned"); len(ev) != 2 || ev[1].Details["replaces"] != "carol" || ev[1].Details["assigned_to"] != "dave" || ev[0].Details["reason"] == "password=hunter2" {
		t.Errorf("events = %+v", ev)
	}
	if err := r.approve(t, "act_db1", "ops", "dave"); err != nil {
		t.Error(err)
	}
	// dave has approved one route, and approvers have to be distinct.
	if err := give("risk", "dave", "ann", true); !errors.Is(err, ports.ErrSameApprover) {
		t.Errorf("err = %v", err)
	}
}

func TestDelegatedApprovals(t *testing.T) {
	r := newQueuedRig(t, &countingExec{}, nil)
	r.usePolicy(t, openRoutePolicy, &countingExec{}, func(reg *ActionRegistration) { reg.DistinctApprovers = true })
	now := time.Now()
	r.svc.now = func() time.Time { return now }
	r.submit(t, "db1", "500")
	toAlice, fromAlice := r.lend(t, "ops", "bob", "alice", time.Hour), r.lend(t, "ops", "alice", "carol", time.Hour)
	good, short := r.lend(t, "ops", "bob", "carol", time.Hour), r.lend(t, "ops", "bob", "carol", time.Minute)
	stopped := r.lend(t, "ops", "bob", "carol", time.Hour)
	if _, err := r.svc.EndDelegation(t.Context(), "acme", stopped.ID, "bob", false); err != nil {
		t.Fatal(err)
	}
	if d, err := r.svc.EndDelegation(t.Context(), "acme", stopped.ID, "bob", false); !errors.Is(err, ports.ErrDelegationEnded) || d.ID != stopped.ID {
		t.Errorf("ended twice: %+v %v", d, err)
	}
	if _, err := r.svc.EndDelegation(t.Context(), "acme", good.ID, "mallory", false); !errors.Is(err, ports.ErrDelegationInvalid) {
		t.Errorf("ended by a stranger: %v", err)
	}
	now = now.Add(2 * time.Minute)
	// The policy allows own approvals here. With the right of somebody else they stay forbidden.
	for name, tc := range map[string]struct {
		who, route string
		d          staging.Delegation
		want       error
	}{
		"the requester as delegate":  {"alice", "ops", toAlice, ErrSelfApprovalForbidden},
		"the requester as delegator": {"carol", "ops", fromAlice, ErrSelfApprovalForbidden},
		"over":                       {"carol", "ops", short, ports.ErrDelegationEnded},
		"ended early":                {"carol", "ops", stopped, ports.ErrDelegationEnded},
		"another person":             {"dave", "ops", good, ports.ErrDelegationInvalid},
		"another route":              {"carol", "risk", good, ports.ErrDelegationInvalid},
	} {
		if err := r.approveFor(t, "act_db1", tc.route, tc.who, tc.d); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := r.approveFor(t, "act_db1", "ops", "carol", good); err != nil {
		t.Fatal(err)
	}
	if ev := r.events("approval.granted"); len(ev) != 1 || ev[0].ActorID != "carol" || ev[0].Details["on_behalf_of"] != "bob" || ev[0].Details["delegation_id"] != good.ID {
		t.Errorf("events = %+v", ev)
	}
	// Both have taken part, so neither can give the second approval.
	for _, who := range []string{"bob", "carol"} {
		if err := r.approve(t, "act_db1", "risk", who); !errors.Is(err, ports.ErrSameApprover) {
			t.Errorf("%s: %v", who, err)
		}
	}
	if err := r.approve(t, "act_db1", "risk", "dave"); err != nil {
		t.Fatal(err)
	}
	r.work(t)
	r.wantState(t, "act_db1", staging.Succeeded, "")
}

func TestRouteReviewsMatchTheEngine(t *testing.T) {
	r := newQueuedRig(t, &countingExec{}, nil)
	r.usePolicy(t, twoRoutePolicy, &countingExec{}, nil)
	r.submit(t, "db1", "500")
	d := r.lend(t, "ops", "bob", "carol", time.Hour)
	if _, _, err := r.svc.Reassign(t.Context(), Reassignment{TenantID: "acme", ActionID: "act_db1", RouteID: "ops", To: "bob", By: "dave"}); err != nil {
		t.Fatal(err)
	}
	assigned, _ := r.store.ListReassignments(t.Context(), "acme", "act_db1")
	of := func(route string, who Reviewer) RouteReview {
		all := r.svc.RouteReviews(r.intent(t, "act_db1"), nil, assigned, who)
		return all[slices.IndexFunc(all, func(v RouteReview) bool { return v.RouteID == route })]
	}
	holds := func(string) bool { return true }
	none := func(string) bool { return false }
	if v := of("ops", Reviewer{ID: "dave", Holds: holds}); v.Own || v.Reassign || v.AssignedTo != "bob" {
		t.Errorf("another holder: %+v", v)
	}
	if v := of("ops", Reviewer{ID: "ann", Holds: none, Admin: true}); v.Own || !v.Reassign {
		t.Errorf("an admin: %+v", v)
	}
	if v := of("ops", Reviewer{ID: "carol", Holds: none, Lent: []staging.Delegation{d}}); v.Own || len(v.Lent) != 1 || v.Reassign {
		t.Errorf("the delegate of the assignee: %+v", v)
	}
	if v := of("ops", Reviewer{ID: "bob", Holds: holds}); !v.Own {
		t.Errorf("the assignee: %+v", v)
	}
	if v := of("risk", Reviewer{ID: "dave", Holds: holds}); !v.Own || !v.Reassign {
		t.Errorf("a free route: %+v", v)
	}
	if v := of("ops", Reviewer{ID: "alice", Holds: holds, Admin: true}); v.Own || v.Reassign {
		t.Errorf("the requester: %+v", v)
	}
}
