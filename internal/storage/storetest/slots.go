package storetest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// The tests in this file are part of RunGovernance. They cover the slots of two
// idempotency secrets, and everything that happens at the same time.

// secrets are those of one process: the current one and perhaps the previous one.
type secrets struct{ current, previous string }

var (
	onlyOld = secrets{current: "old"}
	both    = secrets{current: "new", previous: "old"}
	onlyNew = secrets{current: "new"}
)

func slotKey(secret, business string) ports.SlotKey {
	sum := sha256.Sum256([]byte(secret + "/" + business))
	return ports.SlotKey{Key: hex.EncodeToString(sum[:]), KeyID: "id_" + secret}
}

// submits makes the input that of a process for one business action.
func (s secrets) submits(business string) func(*ports.StageInput) {
	return func(in *ports.StageInput) {
		k := slotKey(s.current, business)
		in.Intent.IdempotencyKey, in.KeyID = k.Key, k.KeyID
		if s.previous != "" {
			in.Previous = slotKey(s.previous, business)
		}
	}
}

func (s secrets) slots(business string) []ports.SlotKey {
	if s.previous == "" {
		return nil
	}
	return []ports.SlotKey{slotKey(s.current, business), slotKey(s.previous, business)}
}

// allSlots returns every slot that has a holder.
func (f governed) allSlots() map[string]ports.Slot {
	f.Helper()
	out := map[string]ports.Slot{}
	for _, id := range append(must(f.g.SlotKeyIDs(f.ctx))(f.T), "") {
		for _, s := range must(f.g.ListSlots(f.ctx, ports.SlotFilter{KeyID: id, Limit: ports.MaxBatch}))(f.T) {
			if s.KeyID != id {
				f.Errorf("slot of %q is listed for %q", s.KeyID, id)
			}
			out[s.Key] = s
		}
	}
	return out
}

func (f governed) wantSlot(name string, key ports.SlotKey, actionID, keyID string) {
	f.Helper()
	if s := f.allSlots()[key.Key]; s.ActionID != actionID || s.KeyID != keyID {
		f.Errorf("%s: slot of the %s secret has %q and id %q, want %q and %q", name, key.KeyID, s.ActionID, s.KeyID, actionID, keyID)
	}
}

func testTwoSlots(f governed) {
	// Both slots, marked with the current secret.
	it := f.stage(ask("ops"), both.submits("a"))
	if it.IdempotencyKey != slotKey("new", "a").Key {
		f.Errorf("the action has the key %s", it.IdempotencyKey)
	}
	f.wantSlot("both", slotKey("new", "a"), it.ActionID, "id_new")
	f.wantSlot("both", slotKey("old", "a"), it.ActionID, "id_new")

	// One secret takes one slot, with its id.
	first := f.stage(ask("ops"), onlyOld.submits("b"))
	f.wantSlot("one secret", slotKey("old", "b"), first.ActionID, "id_old")
	unnamed := f.stage(ask("ops"), onlyOld.submits("c"), func(in *ports.StageInput) { in.KeyID = "" })
	f.wantSlot("no id", slotKey("old", "c"), unnamed.ActionID, "")
	if len(f.allSlots()) != 4 {
		f.Errorf("%d slots", len(f.allSlots()))
	}

	// Whoever shares a secret with the holder finds it.
	for _, tc := range []struct {
		business string
		process  secrets
		holder   staging.Intent
	}{{"a", onlyOld, it}, {"a", onlyNew, it}, {"a", both, it}, {"b", onlyOld, first}, {"b", both, first}, {"c", both, unnamed}} {
		called := false
		in := f.input(ask("ops"), tc.process.submits(tc.business), func(in *ports.StageInput) {
			in.Decide = func(staging.DecisionContext) (staging.InitialDecision, error) { called = true; return refuse(), nil }
		})
		res := must(f.s.StageIntent(f.ctx, in))(f.T)
		if !res.Replayed || called || show(res.Intent) != show(tc.holder) || !res.Context.KeySeen {
			f.Errorf("%s from %+v: replayed %v, %s", tc.business, tc.process, res.Replayed, res.Intent.ActionID)
		}
		q := ports.ReplayQuery{TenantID: "tenant_a", IdempotencyKey: in.Intent.IdempotencyKey, PreviousKey: in.Previous.Key, ActionHash: actionHash, ActorID: "alice", Now: f.now}
		if got, found, err := f.s.FindReplay(f.ctx, q); err != nil || !found || show(got) != show(tc.holder) {
			f.Errorf("%s from %+v: FindReplay found %v, %v", tc.business, tc.process, found, err)
		}
	}
	f.wantSlot("a replay takes nothing", slotKey("new", "b"), "", "")

	// Somebody else is refused.
	other := f.input(refuse(), both.submits("b"), func(in *ports.StageInput) {
		in.Intent.ActorID = "mallory"
		in.Decide = func(dc staging.DecisionContext) (staging.InitialDecision, error) {
			if !dc.KeySeen || dc.Holder == nil || dc.Holder.ActionID != first.ActionID {
				f.Errorf("Decide was told %v, %+v", dc.KeySeen, dc.Holder)
			}
			return refuse(), nil
		}
	})
	if res := must(f.s.StageIntent(f.ctx, other))(f.T); res.Replayed || res.Intent.State != staging.Rejected {
		f.Errorf("another requester: %+v", res.Intent)
	}
	other.Decide = func(staging.DecisionContext) (staging.InitialDecision, error) { return ask("ops"), nil }
	other.Intent.ActionID, other.Intent.NonceHash = "act_other", randomHex(f.T, 32)
	if _, err := f.s.StageIntent(f.ctx, other); !errors.Is(err, ports.ErrInvalidDecision) {
		f.Errorf("a claim of a slot that the previous key holds: %v", err)
	}
	f.wantSlot("a refused claim", slotKey("new", "b"), "", "")

	// A rejected action takes neither.
	f.stage(refuse(), both.submits("d"))
	f.wantSlot("rejected", slotKey("new", "d"), "", "")
	f.wantSlot("rejected", slotKey("old", "d"), "", "")
}

func testTwoSlotsAreReleasedTogether(f governed) {
	first := f.stage(ask("ops"), both.submits("a"))
	must(f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(first), Now: f.now, Effects: note}))(f.T)
	for _, p := range []secrets{onlyOld, onlyNew} {
		key := slotKey(p.current, "a")
		if _, held, err := f.s.SlotHolder(f.ctx, "tenant_a", key.Key, ""); held || err != nil {
			f.Errorf("the slot of %+v is held after the release: %v", p, err)
		}
	}
	// An old process takes one of them, and the holders differ.
	second := f.stage(ask("ops"), onlyOld.submits("a"))
	f.wantSlot("taken again", slotKey("old", "a"), second.ActionID, "id_old")
	f.wantSlot("taken again", slotKey("new", "a"), first.ActionID, "id_new")
	if res := must(f.s.StageIntent(f.ctx, f.input(ask("ops"), both.submits("a"))))(f.T); !res.Replayed || res.Intent.ActionID != second.ActionID {
		f.Errorf("the holder of the previous key is not the holder: %+v", res)
	}
	// Once it expires with its slot, both go to the next one.
	late := f.at(30 * time.Minute)
	res := must(f.s.StageIntent(f.ctx, late.input(ask("ops"), both.submits("a"))))(f.T)
	if res.Replayed || res.Context.KeySeen || len(res.Expired) != 1 || res.Expired[0].ActionID != second.ActionID || f.reload(second).State != staging.Expired {
		f.Errorf("after the deadline: %+v", res)
	}
	if res.Context.Holder == nil || res.Context.Holder.ActionID != first.ActionID {
		f.Errorf("neither blocks, but Decide got %+v, want the holder of the current key", res.Context.Holder)
	}
	f.wantSlot("both again", slotKey("old", "a"), res.Intent.ActionID, "id_new")
	f.wantSlot("both again", slotKey("new", "a"), res.Intent.ActionID, "id_new")

	// A slot of the previous key alone is what Decide gets to see.
	gone := f.stage(ask("ops"), onlyOld.submits("b"))
	must(f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(gone), Now: f.now, Effects: note}))(f.T)
	if res := must(f.s.StageIntent(f.ctx, f.input(ask("ops"), both.submits("b"))))(f.T); res.Context.Holder == nil || res.Context.Holder.ActionID != gone.ActionID {
		f.Errorf("Decide got %+v", res.Context.Holder)
	}
}

// Two holders that both block exist only if a rotation went wrong.
func testTwoOverdueHolders(f governed) {
	day := f.limit("day", "user/alice", 5)
	twins := func(business string) (current, previous staging.Intent) {
		return f.stage(ask("ops"), onlyNew.submits(business), limits(day)), f.stage(ask("ops"), onlyOld.submits(business), limits(day))
	}
	current, previous := twins("a")
	if res := must(f.s.StageIntent(f.ctx, f.input(ask("ops"), both.submits("a"), limits(day))))(f.T); !res.Replayed || res.Intent.ActionID != current.ActionID {
		f.Errorf("both block: %+v, want the holder of the current key", res.Intent)
	}
	// The one that makes it a replay goes first.
	theirs := f.stage(ask("ops"), onlyNew.submits("b"), func(in *ports.StageInput) { in.Intent.ActorID = "bob" })
	mine := f.stage(ask("ops"), onlyOld.submits("b"))
	if res := must(f.s.StageIntent(f.ctx, f.input(ask("ops"), both.submits("b"))))(f.T); !res.Replayed || res.Intent.ActionID != mine.ActionID {
		f.Errorf("replay of %s, want %s and not %s", res.Intent.ActionID, mine.ActionID, theirs.ActionID)
	}

	late := f.at(30 * time.Minute)
	res := must(f.s.StageIntent(f.ctx, late.input(ask("ops"), both.submits("a"), limits(day))))(f.T)
	expired := ids(res.Expired)
	want := []string{current.ActionID, previous.ActionID}
	slices.Sort(expired)
	slices.Sort(want)
	if res.Replayed || !slices.Equal(expired, want) || f.reload(current).State != staging.Expired || f.reload(previous).State != staging.Expired {
		f.Errorf("expired %v, want %v", expired, want)
	}
	f.wantSums("after both expired", res.Intent, day, 5, 0)
}

func testBeginExecutionChecksBothSlots(f governed) {
	begin := func(it staging.Intent, p secrets, business string) (staging.Intent, error) {
		in := f.beginInput(ports.RefOf(it), note)
		in.Slots = p.slots(business)
		return f.s.BeginExecution(f.ctx, in)
	}
	// An action of an old process takes the slot that it does not have yet.
	it := f.claimed(onlyOld.submits("a"))
	if got, err := begin(it, both, "a"); err != nil || got.State != staging.Executing {
		f.Fatalf("a free second slot: %s, %v", got.State, err)
	}
	f.wantSlot("own", slotKey("old", "a"), it.ActionID, "id_new")
	f.wantSlot("taken", slotKey("new", "a"), it.ActionID, "id_new")

	// One that has both keeps them.
	it = f.claimed(both.submits("b"))
	if got, err := begin(it, both, "b"); err != nil || got.State != staging.Executing {
		f.Errorf("both slots are held: %s, %v", got.State, err)
	}

	// The second slot has a holder that does not block.
	gone := f.stage(ask("ops"), onlyNew.submits("c"))
	must(f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(gone), Now: f.now, Effects: note}))(f.T)
	it = f.claimed(onlyOld.submits("c"))
	if got, err := begin(it, both, "c"); err != nil || got.State != staging.Executing {
		f.Errorf("a released second slot: %s, %v", got.State, err)
	}
	f.wantSlot("taken over", slotKey("new", "c"), it.ActionID, "id_new")

	// Another action blocks it, whichever key is the stored one.
	blocker := f.stage(ask("ops"), onlyNew.submits("d"))
	it = f.claimed(onlyOld.submits("d"))
	if _, err := begin(it, both, "d"); !errors.Is(err, ports.ErrSlotLost) {
		f.Errorf("a blocked second slot: %v", err)
	}
	f.wantUnchanged("a blocked second slot", it)
	f.wantSlot("blocked", slotKey("new", "d"), blocker.ActionID, "id_new")
	f.wantSlot("blocked", slotKey("old", "d"), it.ActionID, "id_old")
	f.stage(ask("ops"), onlyOld.submits("e"))
	it = f.claimed(onlyNew.submits("e"))
	if _, err := begin(it, both, "e"); !errors.Is(err, ports.ErrSlotLost) {
		f.Errorf("a blocked previous slot: %v", err)
	}

	// The keys belong to another action.
	it = f.claimed(both.submits("f"))
	if _, err := begin(it, both, "g"); !errors.Is(err, ports.ErrInvalidInput) {
		f.Errorf("slots without the stored key: %v", err)
	}
	f.wantUnchanged("slots without the stored key", it)
}

// A slot whose holder was deleted stays closed, for the second key as well.
func testSlotsRemainWithoutTheirAction(f governed) {
	lost := f.stage(ask("ops"), onlyOld.submits("a"))
	it := f.claimed(onlyNew.submits("a"))
	f.dropIntent(f.T, lost)
	in := f.input(ask("ops"), both.submits("a"))
	if res, err := f.s.StageIntent(f.ctx, in); err == nil {
		f.Errorf("a submission next to a lost holder: %+v", res)
	}
	starting := f.beginInput(ports.RefOf(it), note)
	starting.Slots = both.slots("a")
	if _, err := f.s.BeginExecution(f.ctx, starting); err == nil {
		f.Error("an execution next to a lost holder")
	}
	f.wantUnchanged("a lost holder", it)

	slots := must(f.g.ListSlots(f.ctx, ports.SlotFilter{KeyID: "id_old", Limit: 10}))(f.T)
	if len(slots) != 1 || slots[0].Holder != nil || slots[0].ActionID != lost.ActionID {
		f.Fatalf("the slot of a lost holder: %+v", slots)
	}
	rekey := func(to string) ports.RekeyOutcome {
		f.Helper()
		return must(f.g.RekeySlots(f.ctx, ports.RekeyInput{KeyID: "id_new", Now: f.now, Slots: []ports.Rekey{{TenantID: "tenant_a", From: slots[0].Key, ActionID: lost.ActionID, To: to}}}))(f.T)[0]
	}
	if got := rekey(""); got != ports.RekeyNoKey {
		f.Errorf("rekeying a slot without an action: %s", got)
	}
}

func testListSlots(f governed) {
	if got := must(f.g.SlotKeyIDs(f.ctx))(f.T); len(got) != 0 {
		f.Errorf("ids of an empty store: %v", got)
	}
	var want []string
	for i := range 7 {
		later := f.at(time.Duration(i/3) * time.Minute)
		it := later.stage(ask("ops"), onlyOld.submits(fmt.Sprint(i)), func(in *ports.StageInput) {
			in.Intent.TenantID = fmt.Sprint("tenant_", i%2)
			in.Intent.IdempotencyKey = fmt.Sprintf("%064d", 9-i)
		})
		want = append(want, fmt.Sprintf("%d %s %s", i/3, it.TenantID, it.IdempotencyKey))
	}
	slices.Sort(want)
	f.stage(ask("ops"), onlyNew.submits("x"))
	unnamed := f.stage(ask("ops"), func(in *ports.StageInput) { in.Now = f.now.Add(-time.Hour) })
	f.stage(ask("ops"))
	f.stage(refuse()) // its slot has no holder

	filter := ports.SlotFilter{KeyID: "id_old", Limit: 3}
	var got []string
	for len(got) <= len(want) {
		page := must(f.g.ListSlots(f.ctx, filter))(f.T)
		if len(page) == 0 {
			break
		}
		for _, s := range page {
			got = append(got, fmt.Sprintf("%d %s %s", int(s.UpdatedAt.Sub(f.now)/time.Minute), s.TenantID, s.Key))
			if s.Holder == nil || s.Holder.ActionID != s.ActionID || show(*s.Holder) != show(f.reload(*s.Holder)) {
				f.Errorf("slot %+v has the wrong holder", s)
			}
		}
		filter.After = &page[len(page)-1]
	}
	if !slices.Equal(got, want) {
		f.Errorf("pages\n%v, want\n%v", got, want)
	}
	newest := must(f.g.ListSlots(f.ctx, ports.SlotFilter{KeyID: "id_old", Newest: true, Limit: 1}))(f.T)
	if len(newest) != 1 || !newest[0].UpdatedAt.Equal(f.now.Add(2*time.Minute)) {
		f.Errorf("newest slot %+v", newest)
	}
	if list := must(f.g.ListSlots(f.ctx, ports.SlotFilter{Limit: 10}))(f.T); len(list) != 2 || list[0].Key != unnamed.IdempotencyKey {
		f.Errorf("slots without an id: %+v", list)
	}
	if got := must(f.g.SlotKeyIDs(f.ctx))(f.T); !slices.Equal(got, []string{"id_new", "id_old"}) {
		f.Errorf("ids %v", got)
	}
}

func (f governed) rekeyInput(list ...ports.Rekey) ports.RekeyInput {
	return ports.RekeyInput{Slots: list, KeyID: "id_new", Now: f.now.Add(time.Hour)}
}

func rekeyOf(business string, it staging.Intent) ports.Rekey {
	return ports.Rekey{TenantID: it.TenantID, From: slotKey("old", business).Key, ActionID: it.ActionID, To: slotKey("new", business).Key}
}

func testRekeySlots(f governed) {
	live := f.stage(ask("ops"), onlyOld.submits("live"))
	unnamed := f.stage(ask("ops"), onlyOld.submits("unnamed"), func(in *ports.StageInput) { in.KeyID = "" })
	unreadable := f.stage(ask("ops"), onlyOld.submits("unreadable"))
	released, finished := f.stage(ask("ops"), onlyOld.submits("released")), f.stage(ask("ops"), onlyOld.submits("finished"))
	for _, it := range []staging.Intent{released, finished} {
		must(f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(it), Now: f.now, Effects: note}))(f.T)
	}
	twin := f.stage(ask("ops"), onlyOld.submits("twin"))
	other := f.stage(ask("ops"), onlyNew.submits("twin"))
	replaced := f.stage(ask("ops"), onlyNew.submits("replaced"))
	must(f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(replaced), Now: f.now, Effects: note}))(f.T)
	successor := f.stage(ask("ops"), onlyOld.submits("replaced"))
	rows := map[string]string{}
	for _, it := range []staging.Intent{live, unnamed, unreadable, released, finished, twin, other, successor} {
		rows[it.ActionID] = show(f.reload(it))
	}

	noKey, noKeyNeeded, moved := rekeyOf("unreadable", unreadable), rekeyOf("finished", finished), rekeyOf("live", unnamed)
	noKey.To, noKeyNeeded.To = "", ""
	in := f.rekeyInput(rekeyOf("live", live), moved, rekeyOf("unnamed", unnamed), noKey, rekeyOf("released", released), noKeyNeeded,
		rekeyOf("twin", twin), rekeyOf("replaced", successor))
	want := []ports.RekeyOutcome{ports.RekeyDone, ports.RekeyMoved, ports.RekeyDone, ports.RekeyNoKey, ports.RekeyDone, ports.RekeyDone,
		ports.RekeyConflict, ports.RekeyDone}
	for range 2 { // nothing changes the second time
		if got := must(f.g.RekeySlots(f.ctx, in))(f.T); !slices.Equal(got, want) {
			f.Fatalf("outcomes %v, want %v", got, want)
		}
		for _, tc := range []struct{ business, oldHolder, oldID, newHolder string }{
			{"live", live.ActionID, "id_new", live.ActionID},
			{"unnamed", unnamed.ActionID, "id_new", unnamed.ActionID},
			{"unreadable", unreadable.ActionID, "id_old", ""},
			{"released", released.ActionID, "id_new", ""},
			{"finished", finished.ActionID, "id_new", ""},
			{"twin", twin.ActionID, "id_old", other.ActionID},
			{"replaced", successor.ActionID, "id_new", successor.ActionID},
		} {
			f.wantSlot(tc.business, slotKey("old", tc.business), tc.oldHolder, tc.oldID)
			id := "id_new"
			if tc.newHolder == "" {
				id = ""
			}
			f.wantSlot(tc.business, slotKey("new", tc.business), tc.newHolder, id)
		}
		all := f.allSlots()
		if s := all[slotKey("old", "live").Key]; !s.UpdatedAt.Equal(f.now) {
			f.Errorf("rekeying moved the slot to %s", s.UpdatedAt)
		}
		if s := all[slotKey("new", "live").Key]; !s.UpdatedAt.Equal(in.Now) {
			f.Errorf("the new slot is of %s", s.UpdatedAt)
		}
	}
	for id, before := range rows {
		if after := must(f.s.GetIntent(f.ctx, "tenant_a", id))(f.T); show(after) != before {
			f.Errorf("rekeying changed the action %s", id)
		}
	}
	// The point of it all.
	if res := must(f.s.StageIntent(f.ctx, f.input(ask("ops"), onlyNew.submits("live"))))(f.T); !res.Replayed || res.Intent.ActionID != live.ActionID {
		f.Errorf("the new secret alone does not find the action: %+v", res.Intent)
	}
	// An old process that goes on makes its slot an old one again.
	must(f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(live), Now: f.now, Effects: note}))(f.T)
	late := f.stage(ask("ops"), onlyOld.submits("live"))
	f.wantSlot("a late old process", slotKey("old", "live"), late.ActionID, "id_old")
	if got := must(f.g.RekeySlots(f.ctx, f.rekeyInput(rekeyOf("live", late))))(f.T); got[0] != ports.RekeyDone {
		f.Errorf("rekeying it again: %v", got)
	}
	f.wantSlot("rekeyed again", slotKey("new", "live"), late.ActionID, "id_new")
}

// The slot "a" of the first secret has the id of the second one, because that finds the
// same action through the slot "b". Nobody has the first secret any more.
func testRekeyAfterAnEarlierRotation(f governed) {
	keep := func(business string, d staging.InitialDecision) staging.Intent {
		it := f.stage(d, secrets{current: "a"}.submits(business))
		in := ports.RekeyInput{KeyID: "id_b", Now: f.now, Slots: []ports.Rekey{{TenantID: "tenant_a", From: slotKey("a", business).Key, ActionID: it.ActionID, To: slotKey("b", business).Key}}}
		if got := must(f.g.RekeySlots(f.ctx, in))(f.T); got[0] != ports.RekeyDone {
			f.Fatalf("the first rotation: %v", got)
		}
		return it
	}
	rekey := func(business, actionID string) ports.RekeyOutcome {
		in := ports.RekeyInput{KeyID: "id_c", Now: f.now.Add(time.Hour), Slots: []ports.Rekey{{TenantID: "tenant_a", From: slotKey("a", business).Key, ActionID: actionID,
			Via: slotKey("b", business).Key, To: slotKey("c", business).Key}}}
		return must(f.g.RekeySlots(f.ctx, in))(f.T)[0]
	}
	slots := func(name, business, a, idA, b, idB, c, idC string) {
		f.Helper()
		f.wantSlot(name, slotKey("a", business), a, idA)
		f.wantSlot(name, slotKey("b", business), b, idB)
		f.wantSlot(name, slotKey("c", business), c, idC)
	}

	known := keep("known", ask("ops"))
	for range 2 {
		if got := rekey("known", known.ActionID); got != ports.RekeyDone {
			f.Errorf("a holder that the previous secret finds: %s", got)
		}
		slots("known", "known", known.ActionID, "id_c", known.ActionID, "id_c", known.ActionID, "id_c")
	}
	if res := must(f.s.StageIntent(f.ctx, f.input(ask("ops"), secrets{current: "c"}.submits("known"))))(f.T); !res.Replayed || res.Intent.ActionID != known.ActionID {
		f.Errorf("the third secret alone does not find the action: %+v", res.Intent)
	}

	// The slot of the current secret is as good a proof as that of the previous one.
	twice := f.stage(ask("ops"), secrets{current: "a"}.submits("current"))
	must(f.g.RekeySlots(f.ctx, ports.RekeyInput{KeyID: "id_c", Now: f.now, Slots: []ports.Rekey{{TenantID: "tenant_a", From: slotKey("a", "current").Key, ActionID: twice.ActionID, To: slotKey("c", "current").Key}}}))(f.T)
	if got := rekey("current", twice.ActionID); got != ports.RekeyDone {
		f.Errorf("a holder that the current secret finds: %s", got)
	}
	slots("current", "current", twice.ActionID, "id_c", "", "", twice.ActionID, "id_c")

	// Without a second slot, or with one of somebody else, To may be anything.
	alone := f.stage(ask("ops"), secrets{current: "a"}.submits("alone"))
	if got := rekey("alone", alone.ActionID); got != ports.RekeyNoKey {
		f.Errorf("a holder that nothing finds: %s", got)
	}
	slots("alone", "alone", alone.ActionID, "id_a", "", "", "", "")
	first, second := f.stage(ask("ops"), secrets{current: "a"}.submits("other")), f.stage(ask("ops"), secrets{current: "b"}.submits("other"))
	if got := rekey("other", first.ActionID); got != ports.RekeyNoKey {
		f.Errorf("the previous secret finds another action: %s", got)
	}
	slots("other", "other", first.ActionID, "id_a", second.ActionID, "id_b", "", "")

	// The rules of every rekeying hold here, too.
	taken := keep("taken", ask("ops"))
	thief := f.stage(ask("ops"), secrets{current: "c"}.submits("taken"))
	if got := rekey("taken", taken.ActionID); got != ports.RekeyConflict {
		f.Errorf("the current secret finds another action: %s", got)
	}
	slots("taken", "taken", taken.ActionID, "id_b", taken.ActionID, "id_b", thief.ActionID, "id_c")
	if got := rekey("taken", thief.ActionID); got != ports.RekeyMoved {
		f.Errorf("another holder: %s", got)
	}
	over := keep("over", ask("ops"))
	must(f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(over), Now: f.now, Effects: note}))(f.T)
	if got := rekey("over", over.ActionID); got != ports.RekeyDone {
		f.Errorf("a released action: %s", got)
	}
	slots("over", "over", over.ActionID, "id_c", over.ActionID, "id_b", "", "")
}

// ---------------------------------------------------------------------------
// At the same time

func testConcurrentActivationsHaveOneWinner(f governed) {
	const n = 6
	for i := range n - 1 {
		f.approved(fmt.Sprint("rel_", i))
	}
	for round := range 3 {
		seq := f.head("refund").Seq
		if seq != uint64(round) {
			f.Fatalf("round %d starts at %d", round, seq)
		}
		var won atomic.Int32
		winners := make([]string, n)
		parallel(n, func(i int) {
			id := fmt.Sprint("rel_", i)
			if i == n-1 {
				id = "" // the files, which are in use in the first round
			}
			got, err := f.g.ActivateRelease(f.ctx, f.activateInput(id, seq))
			switch {
			case err == nil:
				won.Add(1)
				winners[i] = "won:" + got.Head.ReleaseID
			case errors.Is(err, release.ErrTransition): // active or in use already
			default:
				var moved *ports.PolicyMovedError
				if !errors.As(err, &moved) || moved.Seq != seq+1 {
					f.Errorf("round %d: %v", round, err)
				}
			}
		})
		head := f.head("refund")
		if won.Load() != 1 || head.Seq != seq+1 || !slices.Contains(winners, "won:"+head.ReleaseID) {
			f.Fatalf("round %d: %d winners %v, head %+v", round, won.Load(), winners, head)
		}
		active, _, err := f.g.ListReleases(f.ctx, ports.ReleaseFilter{ToolName: "refund", State: release.Active})
		if err != nil || len(active) > 1 || (len(active) == 1) != (head.ReleaseID != "") || len(active) == 1 && active[0].ID != head.ReleaseID {
			f.Errorf("round %d: active %+v, head %+v, %v", round, active, head, err)
		}
	}
	if list := must(f.g.ListActivations(f.ctx, "refund", 10))(f.T); len(list) != 3 {
		f.Errorf("%d activations", len(list))
	}
	f.policyChain() // verifies it
}

// Submissions and executions go on while a policy is replaced. Whatever was decided
// under the old one has to be committed by the time the activation returns.
func testConcurrentActivationAndTraffic(f governed) {
	f.approved("rel_1")
	const executions, submitters, warmUp = 24, 6, 12
	for range executions {
		f.stage(f.allow())
	}
	claimed := must(f.s.ClaimNext(f.ctx, f.claimInput(executions)))(f.T)

	// The seq of a decision is stored with the action.
	decided := func(seq uint64) json.RawMessage { return json.RawMessage(fmt.Sprintf(`{"seq":%d}`, seq)) }
	underOld := func() []string {
		var out []string
		var all []ports.IntentID
		for _, d := range must(f.g.RecentDecisions(f.ctx, ports.RecentFilter{ToolName: "refund", Limit: ports.MaxBatch}))(f.T) {
			all = append(all, d.IntentID)
		}
		for _, it := range must(f.g.GetIntents(f.ctx, all))(f.T) {
			var seen struct{ Seq *uint64 }
			if json.Unmarshal(it.ResultPayload, &seen) == nil && seen.Seq != nil && *seen.Seq == 0 {
				out = append(out, it.ActionID)
			}
		}
		slices.Sort(out)
		return out
	}
	stage := func(seq uint64) error {
		d := f.allow()
		d.ResultPayload = decided(seq)
		_, err := f.s.StageIntent(f.ctx, f.input(d, withSeq(seq)))
		return err
	}
	begin := func(it staging.Intent, seq uint64) error {
		in := f.beginInput(ports.RefOf(it), note)
		in.PolicySeq, in.Evaluation = seq, decided(seq)
		_, err := f.s.BeginExecution(f.ctx, in)
		return err
	}
	// afterMove repeats a decision that came too late.
	afterMove := func(name string, err error, again func(uint64) error) (moved bool) {
		if err == nil {
			return false
		}
		f.wantMoved(name, err, 1)
		if err := again(1); err != nil {
			f.Errorf("%s with the new policy: %v", name, err)
		}
		return true
	}

	ready := make(chan struct{})
	var warm atomic.Int32
	var begun atomic.Int32
	var snapshot []string
	var wg sync.WaitGroup
	for range submitters {
		wg.Go(func() {
			for range maxPolls {
				err := stage(0)
				if afterMove("submission", err, stage) {
					return
				}
				if warm.Add(1) == warmUp {
					close(ready)
				}
			}
			f.Error("the activation never came")
		})
	}
	work := make(chan staging.Intent, executions)
	for _, it := range claimed {
		work <- it
	}
	close(work)
	for range 4 {
		wg.Go(func() {
			for it := range work {
				if !afterMove("execution", begin(it, 0), func(seq uint64) error { return begin(it, seq) }) {
					begun.Add(1)
				}
			}
		})
	}
	wg.Go(func() {
		<-ready
		if _, err := f.g.ActivateRelease(f.ctx, f.activateInput("rel_1", 0)); err != nil {
			f.Errorf("activation: %v", err)
			return
		}
		snapshot = underOld()
	})
	wg.Wait()
	if after := underOld(); !slices.Equal(after, snapshot) || len(after) < warmUp {
		f.Errorf("%d decisions of the old policy when the activation returned, %d in the end", len(snapshot), len(after))
	}
	if n := must(f.s.CountByState(f.ctx, "tenant_a"))(f.T)[staging.Executing]; n != executions {
		f.Errorf("%d of %d actions are executing, %d of them were begun under the old policy", n, executions, begun.Load())
	}
}

func testConcurrentCurrentVersions(f governed) {
	const n = 8
	heads := make([]release.Head, n)
	parallel(n, func(i int) {
		var err error
		in := ports.CurrentVersionInput{ToolName: "refund", Version: fmt.Sprint("v", i), Now: f.now}
		if heads[i], _, err = f.g.SetCurrentVersion(f.ctx, in); err != nil {
			f.Error(err)
		}
	})
	seen := map[time.Time]string{}
	latest := heads[0]
	for i, h := range heads {
		if seen[h.CurrentSince.UTC()] != "" || h.Current != fmt.Sprint("v", i) {
			f.Errorf("two versions since %s", h.CurrentSince)
		}
		seen[h.CurrentSince.UTC()] = h.Current
		if h.CurrentSince.After(latest.CurrentSince) {
			latest = h
		}
	}
	if got := f.head("refund"); got.Current != latest.Current || !got.CurrentSince.Equal(latest.CurrentSince) {
		f.Errorf("current %+v, want %+v", got, latest)
	}
}

// Processes with the old, the new and both secrets submit the same action.
//
// Two processes protect each other if they have a secret in common. One with the old
// and one with the new secret have none, which is why a rotation goes through a phase
// in which all have both. If they meet nevertheless, at most two actions wait, and no
// process that has both secrets executes either of them.
func testConcurrentSecretsClaimOnce(f governed) {
	round := 0
	submit := func(processes ...secrets) (business string, holders []staging.Intent) {
		f.Helper()
		round++
		business = fmt.Sprint("round_", round)
		var mu sync.Mutex
		found := map[string]staging.Intent{}
		parallel(3*len(processes), func(i int) {
			res, err := f.s.StageIntent(f.ctx, f.input(f.allow(), processes[i%len(processes)].submits(business)))
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				f.Error(err)
				return
			}
			found[res.Intent.ActionID] = res.Intent
		})
		for _, it := range found {
			holders = append(holders, it)
		}
		return business, holders
	}
	for range 10 {
		for name, processes := range map[string][]secrets{"old and both": {onlyOld, both}, "both and new": {both, onlyNew}, "both": {both}, "old": {onlyOld}} {
			if _, holders := submit(processes...); len(holders) != 1 {
				f.Errorf("%s: %d actions", name, len(holders))
			}
		}
		business, holders := submit(onlyOld, both, onlyNew)
		if len(holders) == 0 || len(holders) > 2 {
			f.Fatalf("all three: %d actions", len(holders))
		}
		for _, it := range holders {
			claimed := must(f.s.ClaimIntent(f.ctx, ports.ClaimIntentInput{Ref: ports.RefOf(it), WorkerID: "worker_1", Lease: time.Minute, Now: f.now, Effects: note}))(f.T)
			in := f.beginInput(ports.RefOf(claimed), note)
			in.Slots = both.slots(business)
			if _, err := f.s.BeginExecution(f.ctx, in); len(holders) == 1 && err != nil || len(holders) == 2 && !errors.Is(err, ports.ErrSlotLost) {
				f.Errorf("execution of one of %d actions: %v", len(holders), err)
			}
		}
	}
}

func testConcurrentRekeying(f governed) {
	const n = 12
	list := make([]ports.Rekey, n)
	actions := make([]staging.Intent, n)
	for i := range n {
		business := fmt.Sprint(i)
		actions[i] = f.stage(ask("ops"), onlyOld.submits(business))
		list[i] = rekeyOf(business, actions[i])
	}
	parallel(6, func(i int) {
		if i < 2 { // two operators
			mine := slices.Clone(list)
			if i == 1 {
				slices.Reverse(mine)
			}
			got, err := f.g.RekeySlots(f.ctx, f.rekeyInput(mine...))
			if err != nil || slices.ContainsFunc(got, func(o ports.RekeyOutcome) bool { return o != ports.RekeyDone }) {
				f.Errorf("rekeying: %v, %v", got, err)
			}
			return
		}
		p := []secrets{onlyOld, both}[i%2]
		for j := range n {
			if res, err := f.s.StageIntent(f.ctx, f.input(ask("ops"), p.submits(fmt.Sprint(j)))); err != nil || !res.Replayed || res.Intent.ActionID != actions[j].ActionID {
				f.Errorf("a repeated submission during the change: %+v, %v", res.Intent, err)
			}
		}
	})
	if got := must(f.g.SlotKeyIDs(f.ctx))(f.T); !slices.Equal(got, []string{"id_new"}) {
		f.Errorf("ids after the change: %v", got)
	}
	for j := range n {
		if res := must(f.s.StageIntent(f.ctx, f.input(ask("ops"), onlyNew.submits(fmt.Sprint(j)))))(f.T); !res.Replayed || res.Intent.ActionID != actions[j].ActionID {
			f.Errorf("the new secret alone misses action %d", j)
		}
	}
}

func testConcurrentReevaluations(f governed) {
	f.becomeCurrent(newVersion)
	day := f.limit("day", "user/alice", 5)
	it := f.stage(ask("ops"), limits(day))
	var won atomic.Int32
	parallel(6, func(i int) {
		to := []staging.State{staging.PendingApproval, staging.Rejected, staging.Approved}[i%3]
		got, err := f.g.ReevaluateIntent(f.ctx, f.reevaluateInput(it, to))
		if err == nil {
			won.Add(1)
		} else if !errors.Is(err, ports.ErrConflict) || got.Version != 1 {
			f.Errorf("a loser: %+v, %v", got, err)
		}
	})
	got := f.reload(it)
	if won.Load() != 1 || got.Version != 1 || got.PolicyVersion != newVersion || len(f.chain(it.TenantID, it.ActionID)) != 2 {
		f.Errorf("%d winners, %s", won.Load(), show(got))
	}
	status := staging.ReservationHeld
	if got.State == staging.Rejected {
		status = staging.ReservationReleased
	}
	f.wantStatus("after all", it, day, 0, status)
}

// An approval that is being stored and a new evaluation: one of them has to notice.
func testConcurrentReevaluationAndApproval(f governed) {
	f.becomeCurrent(newVersion)
	for i := range 10 {
		it := f.stage(ask("ops"))
		var granted, evaluated error
		parallel(2, func(who int) {
			if who == i%2 {
				_, granted = f.s.GrantApproval(f.ctx, f.grantInput(ports.RefOf(it), "ops", "bob", note))
				return
			}
			_, evaluated = f.g.ReevaluateIntent(f.ctx, f.reevaluateInput(it, staging.PendingApproval))
		})
		got := f.reload(it)
		switch {
		case granted == nil && errors.Is(evaluated, ports.ErrConflict):
			if got.State != staging.Approved || got.PolicyVersion != policyVersion {
				f.Errorf("approved: %s", show(got))
			}
		case evaluated == nil && errors.Is(granted, ports.ErrGrantMismatch):
			if got.State != staging.PendingApproval || got.PolicyVersion != newVersion || got.ApprovalRound != 2 {
				f.Errorf("evaluated again: %s", show(got))
			}
		default:
			f.Errorf("grant %v, evaluation %v", granted, evaluated)
		}
	}
}
