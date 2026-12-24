package storetest

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// The tests in this file are part of Run. They cover the usage ledger (ADR 0001
// section 10).

func runUsage(t *testing.T, open func(*testing.T) Harness) {
	for _, tc := range []struct {
		name string
		run  func(fixture)
	}{
		{"UsageIsToldAndReserved", testUsageIsToldAndReserved},
		{"UsageFollowsTheState", testUsageFollowsTheState},
		{"UsageOfEveryOutcome", testUsageOfEveryOutcome},
		{"UsageOfFailedChanges", testUsageOfFailedChanges},
		{"UsageOfOverdueActions", testUsageOfOverdueActions},
		{"UsageOfAnOverdueHolder", testUsageOfAnOverdueHolder},
		{"UsageOfDuplicates", testUsageOfDuplicates},
		{"UsageOfSweeps", testUsageOfSweeps},
		{"UsageKeysAreSeparate", testUsageKeysAreSeparate},
		{"UsageRowsMayBeMissing", testUsageRowsMayBeMissing},
		{"UsageOverflow", testUsageOverflow},
		{"UsageRefusesMalformedLimits", testUsageRefusesMalformedLimits},
		{"UsageWindowsFollowTheZone", testUsageWindowsFollowTheZone},
		{"ListUsage", testListUsage},
		{"ConcurrentSubmissionsKeepTheLimit", testConcurrentSubmissionsKeepTheLimit},
		{"ConcurrentSubmissionsAreAllCounted", testConcurrentSubmissionsAreAllCounted},
		{"ConcurrentChangesKeepTheSums", testConcurrentChangesKeepTheSums},
		{"ConcurrentReleasesCountOnce", testConcurrentReleasesCountOnce},
		{"ConcurrentSweepsShareTheWork", testConcurrentSweepsShareTheWork},
		{"ConcurrentLivesKeepTheLimit", testConcurrentLivesKeepTheLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := open(t)
			tc.run(fixture{T: t, s: h.Store, putV03: h.PutV03, dropUsage: h.DropUsage, ctx: t.Context(), now: baseTime})
		})
	}
}

// limit is a reservation in the window of the fixture's day.
func (f fixture) limit(name, principal string, amount int64) staging.LimitReservation {
	return staging.LimitReservation{Name: name, Spec: "spec1", Principal: principal, WindowStart: f.now.Truncate(24 * time.Hour), Amount: amount}
}

func limits(list ...staging.LimitReservation) func(*ports.StageInput) {
	return func(in *ports.StageInput) { in.Limits = list }
}

func (f fixture) ledger(filter ports.UsageFilter) []ports.Usage {
	f.Helper()
	if filter.Limit == 0 {
		filter.Limit = ports.MaxBatch
	}
	return must(f.s.ListUsage(f.ctx, filter))(f.T)
}

// row returns the ledger row of a reservation of it.
func (f fixture) row(it staging.Intent, r staging.LimitReservation) (row ports.Usage, found bool) {
	f.Helper()
	key := ports.UsageKeyOf(it, r)
	for _, u := range f.ledger(ports.UsageFilter{TenantID: key.TenantID, ToolName: key.ToolName, LimitName: key.LimitName, Principal: key.Principal}) {
		if u.UsageKey.Compare(key) == 0 {
			return u, true
		}
	}
	return ports.Usage{}, false
}

func (f fixture) wantSums(name string, it staging.Intent, r staging.LimitReservation, reserved, settled int64) {
	f.Helper()
	if row, found := f.row(it, r); !found || row.Reserved != reserved || row.Settled != settled {
		f.Errorf("%s: %d reserved and %d settled (row: %v), want %d and %d", name, row.Reserved, row.Settled, found, reserved, settled)
	}
}

// wantStatus expects that it was alone with other in the row of r.
func (f fixture) wantStatus(name string, it staging.Intent, r staging.LimitReservation, other int64, want staging.ReservationStatus) {
	f.Helper()
	reserved, settled := other, int64(0)
	switch want {
	case staging.ReservationHeld:
		reserved += r.Amount
	case staging.ReservationSettled:
		settled = r.Amount
	}
	f.wantSums(name+" ("+string(want)+")", it, r, reserved, settled)
}

func (f fixture) stored(it staging.Intent) staging.Reservations {
	f.Helper()
	return must(staging.ParseReservations(f.reload(it).Reservations))(f.T)
}

func testUsageIsToldAndReserved(f fixture) {
	day, count := f.limit("day_amount", "user/alice", 5), f.limit("day_count", "tenant/tenant_a", 1)
	specs := []staging.CounterSpec{{Name: "recent", Dimension: staging.DimensionActor, Window: time.Hour}}
	for i, step := range []struct {
		d      staging.InitialDecision
		amount int64
		told   [2]int64
	}{
		{f.allow(), 5, [2]int64{0, 0}},
		{ask("ops"), 7, [2]int64{5, 1}},
		{quarantine(), 0, [2]int64{12, 2}},
		{refuse(), 100, [2]int64{12, 3}},
		{f.allow(), 1, [2]int64{12, 3}},
	} {
		day.Amount, day.Before = step.amount, 99 // which a store has to ignore
		var told map[string]int64
		later := f.at(time.Duration(i) * time.Second)
		res := must(later.s.StageIntent(later.ctx, later.input(step.d, limits(day, count), func(in *ports.StageInput) {
			in.Counters = specs
			in.Decide = func(dc staging.DecisionContext) (staging.InitialDecision, error) {
				told = dc.Usage
				return step.d, nil
			}
		})))(f.T)
		want := map[string]int64{"day_amount": step.told[0], "day_count": step.told[1]}
		if asJSON(told) != asJSON(want) || asJSON(res.Context.Usage) != asJSON(want) {
			f.Errorf("step %d: Decide was told %v and the caller %v, want %v", i, told, res.Context.Usage, want)
		}
		seen := f.stored(res.Intent)
		if seen.Counters["recent"] != int64(i) {
			f.Errorf("step %d: stored counters %v", i, seen.Counters)
		}
		reserved := step.told
		if step.d.ClaimSlot {
			day.Before, count.Before = step.told[0], step.told[1]
			if asJSON(seen.Limits) != asJSON([]staging.LimitReservation{day, count}) {
				f.Errorf("step %d: stored limits %s", i, asJSON(seen.Limits))
			}
			reserved[0] += step.amount
			reserved[1]++
			if row, _ := f.row(res.Intent, day); !row.UpdatedAt.Equal(later.now) {
				f.Errorf("step %d: updated_at = %s, want %s", i, row.UpdatedAt, later.now)
			}
		} else if len(seen.Limits) != 0 {
			f.Errorf("step %d: an action without a slot has stored %s", i, asJSON(seen.Limits))
		}
		f.wantSums(fmt.Sprintf("step %d, day_amount", i), res.Intent, day, reserved[0], 0)
		f.wantSums(fmt.Sprintf("step %d, day_count", i), res.Intent, count, reserved[1], 0)
	}
	if res := must(f.s.StageIntent(f.ctx, f.input(refuse())))(f.T); len(res.Context.Usage) != 0 {
		f.Errorf("without limits Decide is told %v", res.Context.Usage)
	}
}

// shared returns a fixture whose actions reserve 7 in a row of their own, in which
// another action holds 100.
func (f fixture) shared(principal string) (fixture, staging.LimitReservation) {
	f.Helper()
	r := f.limit("day_amount", principal, 100)
	far := f.now.Add(1000 * time.Hour)
	f.stage(ask("ops"), limits(r), func(in *ports.StageInput) { in.Intent.ExpiresAt = far })
	r.Amount = 7
	f.limits = []staging.LimitReservation{r}
	return f, r
}

func testUsageFollowsTheState(f fixture) {
	for i, m := range mutations() {
		g, r := f.shared(fmt.Sprintf("user/%d", i))
		before := m.from(g)
		f.wantStatus(m.name+" has not happened yet", before, r, 100, staging.ReservationHeld)
		later := g.at(5 * time.Second)
		after, err := m.run(later, ports.RefOf(before), before.ExecutionAttemptID, note)
		if err != nil {
			f.Errorf("%s: %v", m.name, err)
			continue
		}
		status := staging.ReservationOf(after.State, after.FailureClass)
		f.wantStatus(m.name, after, r, 100, status)
		if asJSON(f.stored(after)) != asJSON(f.stored(before)) {
			f.Errorf("%s changed the reservations to %s", m.name, after.Reservations)
		}
		want := later.now
		if status == staging.ReservationHeld {
			want = f.now
		}
		if row, _ := f.row(after, r); !row.UpdatedAt.Equal(want) {
			f.Errorf("%s: updated_at = %s, want %s", m.name, row.UpdatedAt, want)
		}
		f.drain()
	}
}

// The outcomes that mutations does not have.
func testUsageOfEveryOutcome(f fixture) {
	settle := func(to staging.State, class string) func(fixture) (staging.Intent, error) {
		return func(g fixture) (staging.Intent, error) {
			it := g.executing()
			return g.s.SettleExecution(g.ctx, g.settleInput(ports.RefOf(it), it.ExecutionAttemptID, to, class, note))
		}
	}
	reconcile := func(to staging.State, class string) func(fixture) (staging.Intent, error) {
		return func(g fixture) (staging.Intent, error) {
			it := g.unknown()
			g = g.at(time.Hour)
			return g.s.SettleReconciliation(g.ctx, g.reconcileInput(ports.RefOf(it), to, class, note))
		}
	}
	resolve := func(outcome ports.Resolution) func(fixture) (staging.Intent, error) {
		return func(g fixture) (staging.Intent, error) {
			it := g.unknown()
			g = g.at(time.Hour)
			return g.s.ResolveManually(g.ctx, g.resolveInput(ports.RefOf(it), outcome, note))
		}
	}
	late := func(to staging.State, class string) func(fixture) (staging.Intent, error) {
		return func(g fixture) (staging.Intent, error) {
			it := g.executing()
			g = g.at(time.Hour)
			if swept, err := g.s.ReleaseExpiredLeases(g.ctx, g.leaseInput()); err != nil || len(swept) != 1 {
				g.Fatalf("sweep = %v, %v", ids(swept), err)
			}
			return g.s.RecordLateResult(g.ctx, g.settleInput(ports.RefOf(it), it.ExecutionAttemptID, to, class, note))
		}
	}
	for i, tc := range []struct {
		name string
		run  func(fixture) (staging.Intent, error)
		want staging.ReservationStatus
	}{
		{"executed", settle(staging.Succeeded, ""), staging.ReservationSettled},
		{"refused", settle(staging.Failed, staging.FailureDownstreamRejected), staging.ReservationReleased},
		{"not sent", settle(staging.Failed, staging.FailurePreExecution), staging.ReservationReleased},
		{"no answer", settle(staging.Unknown, staging.FailureDownstreamTimeout), staging.ReservationHeld},
		{"found applied", reconcile(staging.Succeeded, ""), staging.ReservationSettled},
		{"found refused", reconcile(staging.Failed, staging.FailureDownstreamRejected), staging.ReservationReleased},
		{"found not applied", reconcile(staging.Failed, staging.FailureNotApplied), staging.ReservationReleased},
		{"resolved as succeeded", resolve(ports.ResolvedSucceeded), staging.ReservationSettled},
		{"resolved as failed", resolve(ports.ResolvedFailed), staging.ReservationHeld},
		{"resolved as not applied", resolve(ports.ResolvedNotApplied), staging.ReservationReleased},
		{"late success", late(staging.Succeeded, ""), staging.ReservationSettled},
		{"late refusal", late(staging.Failed, staging.FailureDownstreamRejected), staging.ReservationReleased},
		{"late, not sent", late(staging.Failed, staging.FailurePreExecution), staging.ReservationHeld},
	} {
		g, r := f.shared(fmt.Sprintf("user/%d", i))
		it, err := tc.run(g)
		if err != nil {
			f.Errorf("%s: %v", tc.name, err)
			continue
		}
		f.wantStatus(tc.name, it, r, 100, tc.want)
		if held := f.slotHeld(it); held != (tc.want != staging.ReservationReleased) {
			f.Errorf("%s: slot held = %v next to a reservation that is %s", tc.name, held, tc.want)
		}
	}
}

func testUsageOfFailedChanges(f fixture) {
	boom := errors.New("boom")
	failing := func(staging.Intent) (ports.Effects, error) { return ports.Effects{}, boom }
	for i, m := range mutations() {
		g, r := f.shared(fmt.Sprintf("user/%d", i))
		before := m.from(g)
		stale := ports.RefOf(before)
		stale.Version += 7
		if _, err := m.run(g, ports.RefOf(before), before.ExecutionAttemptID, failing); !errors.Is(err, boom) {
			f.Errorf("%s: %v, want %v", m.name, err, boom)
		}
		if _, err := m.run(g, stale, before.ExecutionAttemptID, note); !errors.Is(err, ports.ErrConflict) {
			f.Errorf("%s with an old version: %v", m.name, err)
		}
		f.wantStatus(m.name+" failed", before, r, 100, staging.ReservationHeld)
		f.drain()
	}
	g, r := f.shared("user/new")
	in := g.input(g.allow(), func(in *ports.StageInput) { in.Effects = failing })
	if _, err := f.s.StageIntent(f.ctx, in); !errors.Is(err, boom) {
		f.Errorf("a failed submission: %v", err)
	}
	f.wantSums("a failed submission", in.Intent, r, 100, 0)
}

func testUsageOfOverdueActions(f fixture) {
	for i, m := range mutations() {
		if !m.expires {
			continue
		}
		g, r := f.shared(fmt.Sprintf("user/%d", i))
		before := m.from(g)
		it, err := m.run(g.at(before.ExpiresAt.Sub(g.now)), ports.RefOf(before), before.ExecutionAttemptID, note)
		if !errors.Is(err, ports.ErrExpired) {
			f.Errorf("%s after the deadline: %v", m.name, err)
		}
		f.wantStatus(m.name+" after the deadline", it, r, 100, staging.ReservationReleased)
	}
}

// The amount of the holder is free before the new action is judged, or somebody who
// repeats an expired action would be refused because of it.
func testUsageOfAnOverdueHolder(f fixture) {
	g, old := f.shared("user/alice")
	for name, fresh := range map[string]staging.LimitReservation{
		"the same row":   f.limit("day_amount", "user/alice", 9),
		"another row":    f.limit("day_amount", "user/zoe", 9),
		"an earlier one": f.limit("a_limit", "user/alice", 9),
	} {
		holder := g.stage(ask("ops"))
		late := f.at(holder.ExpiresAt.Sub(f.now))
		boom := errors.New("boom")
		failing := late.input(late.allow(), again(holder), limits(fresh), func(in *ports.StageInput) {
			in.Effects = func(after staging.Intent) (ports.Effects, error) {
				if after.State == staging.Expired {
					return note(after)
				}
				return ports.Effects{}, boom
			}
		})
		if _, err := f.s.StageIntent(f.ctx, failing); !errors.Is(err, boom) {
			f.Errorf("%s: %v, want %v", name, err, boom)
		}
		f.wantSums(name+", failed", holder, old, 107, 0)

		res := must(f.s.StageIntent(f.ctx, late.input(late.allow(), again(holder), limits(fresh))))(f.T)
		var told int64
		if fresh.Principal == old.Principal && fresh.Name == old.Name {
			told = 100
			f.wantSums(name, holder, old, 109, 0)
		} else {
			f.wantSums(name+", old", holder, old, 100, 0)
			f.wantSums(name+", new", res.Intent, fresh, 9, 0)
		}
		if len(res.Expired) != 1 || res.Context.Usage[fresh.Name] != told {
			f.Errorf("%s: expired %v, told %v, want %d", name, len(res.Expired), res.Context.Usage, told)
		}
		must(f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(res.Intent), Now: late.now, Effects: note}))(f.T)
	}
	f.wantSums("in the end", staging.Intent{TenantID: "tenant_a", ToolName: "refund"}, old, 100, 0)
}

func testUsageOfDuplicates(f fixture) {
	g, r := f.shared("user/alice")
	holder := g.stage(ask("ops"))
	if res := must(f.s.StageIntent(f.ctx, g.input(g.allow(), again(holder))))(f.T); !res.Replayed {
		f.Fatalf("%+v is no replay", res)
	}
	f.wantSums("a replay", holder, r, 107, 0)
	other := g.input(refuse(), again(holder), func(in *ports.StageInput) { in.Intent.ActionHash = strings.Repeat("c", 64) })
	if res := must(f.s.StageIntent(f.ctx, other))(f.T); res.Context.Usage[r.Name] != 107 {
		f.Errorf("a duplicate is told %v", res.Context.Usage)
	}
	f.wantSums("a duplicate", holder, r, 107, 0)
}

func testUsageOfSweeps(f fixture) {
	g, r := f.shared("user/alice")
	running, claimed := g.executing(), g.claimed()
	leases := f.at(2 * time.Minute)
	if got := must(f.s.ReleaseExpiredLeases(f.ctx, leases.leaseInput()))(f.T); len(got) != 2 {
		f.Errorf("%d leases ended, want 2", len(got))
	}
	f.wantSums("ended leases", running, r, 114, 0)

	apart := f.limit("day_amount", "user/zoe", 7)
	bad := g.stage(ask("ops"), func(in *ports.StageInput) { in.Intent.ExpiresAt = f.now.Add(time.Minute) })
	due := []staging.Intent{claimed, g.stage(ask("ops")), g.stage(g.allow()), f.stage(ask("ops"), limits(apart)), f.stage(ask("ops"))}
	f.wantSums("before the sweep", bad, r, 135, 0)
	boom := errors.New("boom")
	late := f.at(time.Hour)
	in := late.sweepInput()
	in.Limit = 3
	in.Effects = func(after staging.Intent) (ports.Effects, error) {
		if after.ActionID == bad.ActionID {
			return ports.Effects{}, boom
		}
		return note(after)
	}
	expired := map[string]bool{}
	for range len(due) + 2 {
		got, err := f.s.ExpireOverdue(f.ctx, in)
		if err != nil && !errors.Is(err, boom) {
			f.Fatal(err)
		}
		if len(got) > in.Limit {
			f.Errorf("%d rows with the limit %d", len(got), in.Limit)
		}
		for _, it := range got {
			if it.State != staging.Expired || expired[it.ActionID] || show(it) != show(f.reload(it)) {
				f.Errorf("the sweep returned %s", show(it))
			}
			expired[it.ActionID] = true
		}
	}
	for _, it := range due {
		if !expired[it.ActionID] {
			f.Errorf("%s did not expire: %s", it.ActionID, show(f.reload(it)))
		}
	}
	f.wantUnchanged("a failed row", bad)
	f.wantSums("the failed row and the running action keep their amounts", bad, r, 114, 0)
	f.wantSums("the other principal", bad, apart, 0, 0)
	must(f.s.ExpireOverdue(f.ctx, late.sweepInput()))(f.T)
	f.wantSums("the second sweep", bad, r, 107, 0)
}

func testUsageKeysAreSeparate(f fixture) {
	base := f.limit("day_amount", "user/alice", 5)
	f.stage(f.allow(), limits(base))
	yesterday, spec, name, kind, padded := base, base, base, base, base
	yesterday.WindowStart = base.WindowStart.Add(-24 * time.Hour)
	spec.Spec, name.Name, kind.Principal, padded.Principal = "spec2", "hour_amount", "service/alice", "user/Alice"
	for what, in := range map[string]ports.StageInput{
		"tenant": f.input(f.allow(), limits(base), func(in *ports.StageInput) { in.Intent.TenantID = "tenant_b" }),
		"tool":   f.input(f.allow(), limits(base), func(in *ports.StageInput) { in.Intent.ToolName = "payout" }),
		"window": f.input(f.allow(), limits(yesterday)), "definition": f.input(f.allow(), limits(spec)), "name": f.input(f.allow(), limits(name)),
		"type": f.input(f.allow(), limits(kind)), "case": f.input(f.allow(), limits(padded)),
	} {
		res := must(f.s.StageIntent(f.ctx, in))(f.T)
		if told := res.Context.Usage[in.Limits[0].Name]; told != 0 {
			f.Errorf("another %s is told %d", what, told)
		}
		f.wantSums("another "+what, res.Intent, in.Limits[0], 5, 0)
	}
}

// A cleanup may delete the row of an action that is still open.
func testUsageRowsMayBeMissing(f fixture) {
	r := f.limit("day_amount", "user/alice", 10)
	running := f.executing(limits(r))
	old, done, late := f.stage(f.allow(), limits(r)), f.stage(ask("ops"), limits(r)), f.stage(ask("ops"), limits(r))
	f.dropUsage(f.T)
	if got, err := f.s.SettleExecution(f.ctx, f.settleInput(ports.RefOf(running), running.ExecutionAttemptID, staging.Succeeded, "", note)); err != nil || got.State != staging.Succeeded {
		f.Fatalf("without a ledger row: %s, %v", got.State, err)
	}
	cancel := func(it staging.Intent) {
		f.Helper()
		if got, err := f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(it), Now: f.now, Effects: note}); err != nil || got.State != staging.Rejected {
			f.Fatalf("without a ledger row: %s, %v", got.State, err)
		}
	}
	cancel(old)
	if rows := f.ledger(ports.UsageFilter{TenantID: "tenant_a"}); len(rows) != 0 {
		f.Errorf("a change has created %+v", rows)
	}
	small := r
	small.Amount = 3
	fresh := f.stage(ask("ops"), limits(small))
	cancel(done)
	f.wantSums("less than was reserved", fresh, r, 0, 0) // never negative
	cancel(fresh)
	f.wantSums("the new action", fresh, r, 0, 0)
	f.dropUsage(f.T)
	if got, err := f.s.ExpireOverdue(f.ctx, f.at(time.Hour).sweepInput()); err != nil || len(got) != 1 || got[0].ActionID != late.ActionID {
		f.Errorf("a sweep without the ledger row: %v, %v", ids(got), err)
	}
}

func testUsageOverflow(f fixture) {
	r := f.limit("day_amount", "user/alice", math.MaxInt64-1)
	first := f.stage(f.allow(), limits(r))
	r.Amount = 2
	in := f.input(f.allow(), limits(r))
	if _, err := f.s.StageIntent(f.ctx, in); !errors.Is(err, ports.ErrInvalidDecision) {
		f.Errorf("a permitted overflow = %v, want ErrInvalidDecision", err)
	}
	if _, err := f.s.GetIntent(f.ctx, in.Intent.TenantID, in.Intent.ActionID); !errors.Is(err, ports.ErrNotFound) || f.slotHeld(in.Intent) {
		f.Errorf("the overflow left an action or a slot behind (%v)", err)
	}
	if res := must(f.s.StageIntent(f.ctx, f.input(refuse(), limits(r))))(f.T); res.Context.Usage[r.Name] != math.MaxInt64-1 {
		f.Errorf("a refused overflow is told %v", res.Context.Usage)
	}
	r.Amount = 1
	f.stage(f.allow(), limits(r))
	f.wantSums("the largest sum", first, r, math.MaxInt64, 0)
}

func testUsageRefusesMalformedLimits(f fixture) {
	for name, edit := range map[string]func(*staging.LimitReservation){
		"negative amount": func(r *staging.LimitReservation) { r.Amount = -1 },
		"long principal":  func(r *staging.LimitReservation) { r.Principal = strings.Repeat("角", staging.MaxPrincipalLength+1) },
		"internal name":   func(r *staging.LimitReservation) { r.Name = ports.SubmissionsLimit },
	} {
		r := f.limit("day_amount", "user/alice", 5)
		edit(&r)
		if err := f.stageError(limits(r)); !errors.Is(err, ports.ErrInvalidInput) {
			f.Errorf("%s: %v, want ErrInvalidInput", name, err)
		}
	}
	longest := f.limit("day_amount", strings.Repeat("角", staging.MaxPrincipalLength), 5)
	f.wantSums("the longest principal", f.stage(f.allow(), limits(longest)), longest, 5, 0)
}

// The window is that of the submission: what happens to an action the next day
// changes the sums of the day before.
func testUsageWindowsFollowTheZone(f fixture) {
	limit := staging.Limit{Name: "day_amount", Dimension: staging.DimensionActor, Window: staging.WindowDay, Sum: "arguments.amount", Timezone: "Asia/Shanghai"}
	var env envelope.ActionEnvelope
	env.TrustedContext.Actor.Type, env.TrustedContext.Actor.ID = "user", "alice"
	midnight := time.Date(2026, 1, 2, 16, 0, 0, 0, time.UTC)
	stage := func(at time.Time, amount, told int64) (staging.Intent, staging.LimitReservation) {
		f.Helper()
		f.now = at
		r := must(limit.Reservation(env, map[string]any{"amount": amount}, at))(f.T)
		res := must(f.s.StageIntent(f.ctx, f.input(ask("ops"), limits(r))))(f.T)
		if got := res.Context.Usage[limit.Name]; got != told {
			f.Errorf("at %s the policy is told %d, want %d", at, got, told)
		}
		return res.Intent, r
	}
	first, yesterday := stage(midnight.Add(-24*time.Hour), 1, 0)
	last, _ := stage(midnight.Add(-time.Microsecond), 2, 1)
	next, today := stage(midnight, 4, 0)
	stage(midnight.Add(24*time.Hour-time.Microsecond), 8, 4)
	stage(midnight.Add(24*time.Hour), 16, 0)
	f.now = midnight.Add(time.Minute)
	must(f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(last), Now: f.now, Effects: note}))(f.T)
	f.wantSums("the day before", first, yesterday, 1, 0)
	f.wantSums("the day", next, today, 12, 0)
	CheckLedger(f.T, f.s, "tenant_a")
}

func testListUsage(f fixture) {
	today, zoe, count := f.limit("day_amount", "user/alice", 5), f.limit("day_amount", "user/zoe", 6), f.limit("day_count", "user/alice", 1)
	yesterday := today
	yesterday.WindowStart = today.WindowStart.Add(-24 * time.Hour)
	counted := func(in *ports.StageInput) {
		in.Counters = []staging.CounterSpec{{Name: "c", Dimension: staging.DimensionActor, Window: time.Hour}}
	}
	f.stage(f.allow(), limits(yesterday), counted)
	f.stage(f.allow(), limits(zoe, count))
	f.stage(f.allow(), limits(today), func(in *ports.StageInput) { in.Intent.ToolName = "payout" })
	f.stage(f.allow(), limits(today), func(in *ports.StageInput) { in.Intent.TenantID = "tenant_b" })
	for name, tc := range map[string]struct {
		filter ports.UsageFilter
		want   string
	}{
		"tenant": {ports.UsageFilter{TenantID: "tenant_a"}, "payout day_amount user/alice 5; refund day_amount user/zoe 6; refund day_count user/alice 1; refund day_amount user/alice 5"},
		"tool":   {ports.UsageFilter{TenantID: "tenant_a", ToolName: "payout"}, "payout day_amount user/alice 5"},
		"limit":  {ports.UsageFilter{TenantID: "tenant_a", LimitName: "day_count"}, "refund day_count user/alice 1"},
		"principal and page": {ports.UsageFilter{TenantID: "tenant_a", Principal: "user/alice", Limit: 2},
			"payout day_amount user/alice 5; refund day_count user/alice 1"},
		"submissions":     {ports.UsageFilter{TenantID: "tenant_a", LimitName: ports.SubmissionsLimit}, "refund #submissions actor/alice 0"},
		"nobody":          {ports.UsageFilter{TenantID: "tenant_c"}, ""},
		"malformed tool":  {ports.UsageFilter{TenantID: "tenant_a", ToolName: "审批人"}, ""},
		"malformed limit": {ports.UsageFilter{TenantID: "tenant_a", LimitName: "审批人"}, ""},
	} {
		var got []string
		for _, u := range f.ledger(tc.filter) {
			if u.TenantID != tc.filter.TenantID || u.WindowStart.Location() != time.UTC || u.Settled != 0 {
				f.Errorf("%s: row %+v", name, u)
			}
			got = append(got, fmt.Sprintf("%s %s %s %d", u.ToolName, u.LimitName, u.Principal, u.Reserved))
		}
		if strings.Join(got, "; ") != tc.want {
			f.Errorf("%s: %q, want %q", name, strings.Join(got, "; "), tc.want)
		}
	}
	for _, bad := range []ports.UsageFilter{{Limit: 10}, {TenantID: "tenant_a"}, {TenantID: "tenant_a", Limit: ports.MaxBatch + 1}} {
		if _, err := f.s.ListUsage(f.ctx, bad); !errors.Is(err, ports.ErrInvalidInput) {
			f.Errorf("%+v: %v, want ErrInvalidInput", bad, err)
		}
	}
}

// ---------------------------------------------------------------------------
// Races

const (
	submitters = 40
	crowd      = 100
)

// permitWhile allows an action as long as the condition holds.
func (f fixture) permitWhile(ok func(staging.DecisionContext) bool) func(staging.DecisionContext) (staging.InitialDecision, error) {
	allow := f.allow()
	return func(dc staging.DecisionContext) (staging.InitialDecision, error) {
		if ok(dc) {
			return allow, nil
		}
		return refuse(), nil
	}
}

func testConcurrentSubmissionsKeepTheLimit(f fixture) {
	r := f.limit("day_amount", "user/alice", 3)
	inputs := make([]ports.StageInput, crowd)
	for i := range inputs {
		inputs[i] = f.input(refuse(), limits(r), func(in *ports.StageInput) { in.Intent.ActionHash = fmt.Sprintf("%064x", i) })
		inputs[i].Decide = f.permitWhile(func(dc staging.DecisionContext) bool { return dc.Usage[r.Name]+r.Amount <= 30 })
	}
	var mu sync.Mutex
	var before []int64
	parallel(crowd, func(i int) {
		res, err := f.s.StageIntent(f.ctx, inputs[i])
		if err != nil {
			f.Error(err)
			return
		}
		if res.Intent.State == staging.Approved {
			mu.Lock()
			defer mu.Unlock()
			before = append(before, res.Context.Usage[r.Name])
		}
	})
	slices.Sort(before)
	if fmt.Sprint(before) != "[0 3 6 9 12 15 18 21 24 27]" {
		f.Errorf("actions were permitted after %v", before)
	}
	f.wantSums("in the end", inputs[0].Intent, r, 30, 0)
}

// Two submissions at the same time used to miss each other.
func testConcurrentSubmissionsAreAllCounted(f fixture) {
	specs := []staging.CounterSpec{{Name: "actor", Dimension: staging.DimensionActor, Window: time.Hour}, {Name: "subject", Dimension: staging.DimensionSubject, Window: time.Hour}}
	for _, counted := range []string{"actor", "subject"} {
		inputs := make([]ports.StageInput, submitters)
		for i := range inputs {
			inputs[i] = f.input(refuse())
			it := &inputs[i].Intent
			it.ToolName = "by_" + counted
			if counted == "actor" { // the other principal is somebody else each time
				it.SubjectID = fmt.Sprintf("subject_%d", i)
			} else {
				it.ActorID = fmt.Sprintf("actor_%d", i)
			}
			inputs[i].Counters = specs
			inputs[i].Decide = f.permitWhile(func(dc staging.DecisionContext) bool { return dc.Counters[counted] < 5 })
		}
		seen := make([]int64, submitters)
		var permitted sync.Map
		parallel(submitters, func(i int) {
			res, err := f.s.StageIntent(f.ctx, inputs[i])
			if err != nil {
				f.Error(err)
				return
			}
			seen[i] = res.Context.Counters[counted]
			if res.Intent.State == staging.Approved {
				permitted.Store(i, true)
			}
		})
		n := 0
		permitted.Range(func(any, any) bool { n++; return true })
		slices.Sort(seen)
		for i, got := range seen {
			if got != int64(i) {
				f.Fatalf("%s: the submissions have seen %v", counted, seen)
			}
		}
		if n != 5 {
			f.Errorf("%s: %d actions were permitted, want 5", counted, n)
		}
	}
}

// Submissions that name their limits in any order, and every kind of ending, at the
// same time.
func testConcurrentChangesKeepTheSums(f fixture) {
	a, b, c := f.limit("a_amount", "user/alice", 2), f.limit("b_amount", "tenant/tenant_a", 3), f.limit("c_amount", "user/alice", 5)
	orders := [][]staging.LimitReservation{{a, b, c}, {c, b, a}, {b, a}, {c, a}}
	inputs := make([]ports.StageInput, submitters)
	for i := range inputs {
		inputs[i] = f.input(f.allow(), limits(orders[i%len(orders)]...))
	}
	claimed := make([]ports.ClaimIntentInput, submitters)
	begun := make([]ports.BeginInput, submitters)
	settled := make([]ports.SettleInput, submitters)
	for i := range inputs {
		claimed[i] = ports.ClaimIntentInput{WorkerID: "worker_1", Lease: time.Minute, Now: f.now, Effects: note}
		begun[i] = f.beginInput(ports.Ref{}, note)
		settled[i] = f.settleInput(ports.Ref{}, begun[i].AttemptID, staging.Succeeded, "", note)
	}
	parallel(submitters, func(i int) {
		res, err := f.s.StageIntent(f.ctx, inputs[i])
		it := res.Intent
		if err == nil && i%3 == 1 {
			_, err = f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(it), Now: f.now, Effects: note})
		}
		if err == nil && i%3 == 2 {
			claimed[i].Ref = ports.RefOf(it)
			if it, err = f.s.ClaimIntent(f.ctx, claimed[i]); err == nil {
				begun[i].Ref = ports.RefOf(it)
				if it, err = f.s.BeginExecution(f.ctx, begun[i]); err == nil {
					settled[i].Ref = ports.RefOf(it)
					_, err = f.s.SettleExecution(f.ctx, settled[i])
				}
			}
		}
		if err != nil {
			f.Errorf("action %d: %v", i, err)
		}
	})
	want := map[string]*[2]int64{"a_amount": {}, "b_amount": {}, "c_amount": {}}
	for i := range inputs {
		for _, r := range inputs[i].Limits {
			if i%3 != 1 {
				want[r.Name][i%3/2] += r.Amount
			}
		}
	}
	for _, r := range []staging.LimitReservation{a, b, c} {
		f.wantSums(r.Name, inputs[0].Intent, r, want[r.Name][0], want[r.Name][1])
	}
}

// Sweepers, callers and new submissions find the same overdue actions.
func testConcurrentReleasesCountOnce(f fixture) {
	g, r := f.shared("user/alice")
	late := g.at(time.Hour)
	holders := make([]staging.Intent, submitters)
	fresh := make([]ports.StageInput, submitters)
	for i := range holders {
		holders[i] = g.stage(ask("ops"))
		fresh[i] = late.input(late.allow(), again(holders[i]))
	}
	if row, _ := f.row(holders[0], r); row.Reserved != 100+7*submitters {
		f.Fatalf("%d are reserved", row.Reserved)
	}
	parallel(3*submitters, func(i int) {
		var err error
		switch holder := holders[i/3]; i % 3 {
		case 0:
			_, err = f.s.ExpireOverdue(f.ctx, late.sweepInput())
		case 1:
			_, err = f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(holder), Now: late.now, Effects: note})
		case 2:
			_, err = f.s.StageIntent(f.ctx, fresh[i/3])
		}
		if err != nil && !errors.Is(err, ports.ErrExpired) && !errors.Is(err, ports.ErrConflict) {
			f.Error(err)
		}
	})
	for _, holder := range holders {
		if it := f.reload(holder); it.State != staging.Expired || len(f.chain(it.TenantID, it.ActionID)) != 2 {
			f.Errorf("holder = %s", show(it))
		}
	}
	// Every holder has released 7 and every new action has reserved 7.
	f.wantSums("in the end", holders[0], r, 100+7*submitters, 0)
	for _, in := range fresh {
		var seen staging.Reservations
		if it := f.reload(in.Intent); json.Unmarshal(it.Reservations, &seen) != nil || len(seen.Limits) != 1 || seen.Limits[0].Before < 100 {
			f.Errorf("reservations = %s", it.Reservations)
		}
	}
}

// Sweepers find the same actions, some of which cannot be changed.
func testConcurrentSweepsShareTheWork(f fixture) {
	r := f.limit("day_amount", "user/alice", 7)
	bad := map[string]bool{}
	for i := range submitters {
		it := f.stage(ask("ops"), limits(r), func(in *ports.StageInput) {
			if i%10 == 0 { // the first ones to be found
				in.Intent.ExpiresAt = f.now.Add(time.Minute)
			}
		})
		if i%10 == 0 {
			bad[it.ActionID] = true
		}
	}
	in := f.at(time.Hour).sweepInput()
	boom := errors.New("boom")
	in.Effects = func(after staging.Intent) (ports.Effects, error) {
		if bad[after.ActionID] {
			return ports.Effects{}, boom
		}
		return note(after)
	}
	var mu sync.Mutex
	swept := map[string]int{}
	parallel(3, func(int) {
		got, err := f.s.ExpireOverdue(f.ctx, in)
		if err != nil && (!errors.Is(err, boom) || errors.Is(err, ports.ErrConflict)) {
			f.Error(err)
		}
		mu.Lock()
		defer mu.Unlock()
		for _, it := range got {
			swept[it.ActionID]++
		}
	})
	// A sweeper leaves out what another one is looking at.
	got, _ := f.s.ExpireOverdue(f.ctx, in)
	for _, it := range got {
		swept[it.ActionID]++
	}
	for id, n := range swept {
		if n != 1 || bad[id] {
			f.Errorf("%s expired %d times (bad: %v)", id, n, bad[id])
		}
	}
	if len(swept) != submitters-len(bad) {
		f.Errorf("%d actions expired, want %d", len(swept), submitters-len(bad))
	}
	f.wantSums("in the end", staging.Intent{TenantID: "tenant_a", ToolName: "refund"}, r, int64(7*len(bad)), 0)
	CheckLedger(f.T, f.s, "tenant_a")
}

// Every kind of ending at the same time, each of which may make room for others.
func testConcurrentLivesKeepTheLimit(f fixture) {
	const most = 30
	r := f.limit("day_amount", "user/alice", 3)
	specs := []staging.CounterSpec{{Name: "recent", Dimension: staging.DimensionActor, Window: time.Hour}}
	late := f.at(time.Hour)
	inputs := make([]ports.StageInput, crowd)
	claims := make([]ports.ClaimIntentInput, crowd)
	begins := make([]ports.BeginInput, crowd)
	for i := range inputs {
		decision := f.allow()
		if i%7 < 2 {
			decision = ask("ops")
		}
		inputs[i] = f.input(refuse(), limits(r), func(in *ports.StageInput) { in.Counters = specs })
		inputs[i].Decide = func(dc staging.DecisionContext) (staging.InitialDecision, error) {
			if dc.Usage[r.Name]+r.Amount > most {
				return refuse(), nil
			}
			return decision, nil
		}
		claims[i] = ports.ClaimIntentInput{WorkerID: "worker_1", Lease: time.Minute, Now: f.now, Effects: note}
		begins[i] = f.beginInput(ports.Ref{}, note)
	}
	execute := func(i int, it staging.Intent, to staging.State, class string) error {
		claims[i].Ref = ports.RefOf(it)
		it, err := f.s.ClaimIntent(f.ctx, claims[i])
		if err != nil {
			return err
		}
		begins[i].Ref = ports.RefOf(it)
		if it, err = f.s.BeginExecution(f.ctx, begins[i]); err != nil {
			return err
		}
		in := f.settleInput(ports.RefOf(it), it.ExecutionAttemptID, to, class, note)
		if _, err = f.s.SettleExecution(f.ctx, in); err != nil {
			return err
		}
		// The caller has not heard the answer.
		if _, err = f.s.SettleExecution(f.ctx, in); !errors.Is(err, ports.ErrConflict) {
			return fmt.Errorf("a repeated answer: %w", err)
		}
		if _, err = f.s.RecordLateResult(f.ctx, in); !errors.Is(err, ports.ErrConflict) {
			return fmt.Errorf("the same answer again: %w", err)
		}
		return nil
	}
	parallel(crowd, func(i int) {
		res, err := f.s.StageIntent(f.ctx, inputs[i])
		if err != nil {
			f.Error(err)
			return
		}
		it := res.Intent
		if it.State == staging.Rejected {
			return
		}
		if seen := f.stored(it); seen.Limits[0].Before+r.Amount > most {
			f.Errorf("permitted after %d", seen.Limits[0].Before)
		}
		switch i % 7 {
		case 0:
			_, err = f.s.DenyApproval(f.ctx, ports.DenyInput{Ref: ports.RefOf(it), DeniedBy: "bob", Now: f.now, Effects: note})
		case 1: // expires
			_, err = f.s.ExpireOverdue(f.ctx, late.sweepInput())
		case 2:
			_, err = f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(it), Now: f.now, Effects: note})
		case 3:
			err = execute(i, it, staging.Failed, staging.FailureDownstreamRejected)
		case 4:
			err = execute(i, it, staging.Unknown, staging.FailureDownstreamTimeout)
		default:
			err = execute(i, it, staging.Succeeded, "")
		}
		// The sweeps of others expire whatever is waiting.
		if err != nil && !errors.Is(err, ports.ErrConflict) {
			f.Errorf("action %d: %v", i, err)
		}
		if again, err := f.s.StageIntent(f.ctx, inputs[i]); err == nil && !again.Replayed {
			f.Errorf("action %d was stored twice", i)
		}
	})
	CheckLedger(f.T, f.s, "tenant_a")
}

// CheckLedger compares the usage ledger with the sums over all actions.
func CheckLedger(t *testing.T, s ports.Store, tenants ...string) {
	t.Helper()
	type sums struct{ Reserved, Settled int64 }
	for _, tenant := range tenants {
		want := map[string]sums{}
		for offset := 0; ; offset += 200 {
			page, _, err := s.ListIntents(t.Context(), ports.ListIntentsFilter{TenantID: tenant, Limit: 200, Offset: offset})
			if err != nil {
				t.Fatal(err)
			}
			for _, it := range page {
				seen, err := staging.ParseReservations(it.Reservations)
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range seen.Limits {
					key := asJSON(ports.UsageKeyOf(it, r))
					n := want[key]
					switch staging.ReservationOf(it.State, it.FailureClass) {
					case staging.ReservationHeld:
						n.Reserved += r.Amount
					case staging.ReservationSettled:
						n.Settled += r.Amount
					}
					want[key] = n
				}
			}
			if len(page) < 200 {
				break
			}
		}
		rows, err := s.ListUsage(t.Context(), ports.UsageFilter{TenantID: tenant, Limit: ports.MaxBatch})
		if err != nil || len(rows) == ports.MaxBatch {
			t.Fatalf("%d usage rows, %v", len(rows), err)
		}
		for _, u := range rows {
			key := asJSON(u.UsageKey)
			if got := (sums{u.Reserved, u.Settled}); got != want[key] {
				t.Errorf("the ledger says %+v for %s, the actions say %+v", got, key, want[key])
			}
			delete(want, key)
		}
		for key, n := range want {
			t.Errorf("no ledger row for %s, the actions say %+v", key, n)
		}
	}
}
