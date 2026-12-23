package storetest

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// The tests in this file are part of RunGovernance. They take a store through a whole
// change of policy or secret while others work with it.

// All of them want the same waiting action. Whoever is bound to its version has one
// winner; only the sweep of overdue actions may act on what the winner left.
func testConcurrentReevaluationHasOneWinner(f governed) {
	f.becomeCurrent(newVersion)
	day := f.limit("day", "user/alice", 5)
	late := f.at(30 * time.Minute)
	won := map[string]int{}
	lost := errors.New("too late")
	for round := range 24 {
		it := f.stage(ask("ops"), limits(day))
		ref := ports.RefOf(it)
		evaluate := func(to staging.State) func() error {
			in := f.reevaluateInput(it, to)
			return func() error { return second(f.g.ReevaluateIntent(f.ctx, in)) }
		}
		contenders := []struct {
			name string
			call func() error
		}{
			{"reevaluate", evaluate([]staging.State{staging.Approved, staging.PendingApproval, staging.Rejected, staging.Quarantined}[round%4])},
			{"sweep", func() error { // the second sweeper claims for itself
				claimed, err := f.g.ClaimOutdated(f.ctx, f.outdatedInput(10))
				if err != nil || len(claimed) == 0 {
					return errors.Join(err, lost)
				}
				return second(f.g.ReevaluateIntent(f.ctx, f.reevaluateInput(claimed[0], staging.Rejected)))
			}},
			{"approve", func() error { return second(f.s.GrantApproval(f.ctx, f.grantInput(ref, "ops", "bob", note))) }},
			{"cancel", func() error {
				return second(f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ref, Now: f.now, Effects: note}))
			}},
			{"expire", func() error {
				expired, err := f.s.ExpireOverdue(f.ctx, late.sweepInput())
				if err != nil || len(expired) == 0 {
					return errors.Join(err, lost)
				}
				return nil
			}},
		}
		// The approval needs the fewest statements and would win nearly every round.
		if round%8 >= 4 {
			contenders = slices.Delete(contenders, 2, 3)
			if round%8 >= 6 {
				contenders = slices.Delete(contenders, 2, 3) // the same for the cancellation
			}
		}
		answers := make([]error, len(contenders))
		parallel(len(contenders), func(i int) { answers[(i+round)%len(contenders)] = contenders[(i+round)%len(contenders)].call() })

		bound, expired := 0, 0
		for i, err := range answers {
			switch {
			case err == nil && contenders[i].name == "expire":
				expired++
			case err == nil:
				bound++
				won[contenders[i].name]++
			case !errors.Is(err, ports.ErrConflict) && !errors.Is(err, ports.ErrGrantMismatch) && err != lost && !errors.Is(err, lost):
				f.Errorf("round %d: %s: %v", round, contenders[i].name, err)
			}
		}
		got := f.reload(it)
		if bound > 1 || bound+expired == 0 || got.Version != uint64(bound+expired) || len(f.chain(it.TenantID, it.ActionID)) != 1+bound+expired {
			f.Errorf("round %d: %d winners and %d expiries, but %s", round, bound, expired, show(got))
		}
		CheckLedger(f.T, f.s, "tenant_a")
		// Nobody else may find the action in the next round.
		must(f.s.ExpireOverdue(f.ctx, late.sweepInput()))(f.T)
	}
	f.Log("won:", won)
}

// rekeyAll does what "secrets rekey-slots" does. The business action is in SubjectID.
func (f governed) rekeyAll(ctx context.Context) error {
	filter := ports.SlotFilter{KeyID: "id_old", Limit: 3}
	for {
		page, err := f.g.ListSlots(ctx, filter)
		if err != nil || len(page) == 0 {
			return err
		}
		in := ports.RekeyInput{KeyID: "id_new", Now: f.now}
		for _, s := range page {
			business := s.Holder.SubjectID
			if s.Key != slotKey("old", business).Key {
				f.Errorf("the slot %s points at an action of %s", s.Key, business)
				continue
			}
			in.Slots = append(in.Slots, ports.Rekey{TenantID: s.TenantID, From: s.Key, ActionID: s.ActionID, To: slotKey("new", business).Key})
		}
		outcomes, err := f.g.RekeySlots(ctx, in)
		if err != nil {
			if len(outcomes) >= len(in.Slots) {
				f.Errorf("%d outcomes of %d slots next to %v", len(outcomes), len(in.Slots), err)
			}
			return err
		}
		if slices.Contains(outcomes, ports.RekeyConflict) || slices.Contains(outcomes, ports.RekeyNoKey) {
			f.Errorf("outcomes %v", outcomes)
		}
		filter.After = &page[len(page)-1]
	}
}

func (s secrets) submitsFor(business string) func(*ports.StageInput) {
	return func(in *ports.StageInput) {
		s.submits(business)(in)
		in.Intent.SubjectID = business
	}
}

// A rotation from the first to the last step. Processes submit, claim and execute the
// same actions in any order and die after any step.
func testRotationExecutesOnce(f governed) {
	const businesses, workers = 10, 4
	var mu sync.Mutex
	begun := map[string]int{}
	// live takes a business action as far as the process gets.
	live := func(f governed, p secrets, business string, dies bool) {
		crash := func() bool { return dies && rand.IntN(3) == 0 }
		res, err := f.s.StageIntent(f.ctx, f.input(f.allow(), p.submitsFor(business)))
		if err != nil {
			f.Errorf("submission: %v", err)
			return
		}
		if crash() || res.Intent.State != staging.Approved {
			return
		}
		claimed, err := f.s.ClaimIntent(f.ctx, ports.ClaimIntentInput{Ref: ports.RefOf(res.Intent), WorkerID: "worker_1", Lease: 30 * time.Second, Now: f.now, Effects: note})
		if errors.Is(err, ports.ErrConflict) || err == nil && crash() {
			return
		}
		if err != nil {
			f.Errorf("claim: %v", err)
			return
		}
		in := f.beginInput(ports.RefOf(claimed), note)
		in.Slots = p.slots(business)
		running, err := f.s.BeginExecution(f.ctx, in)
		if err != nil {
			f.Errorf("%+v cannot execute %s: %v", p, business, err)
			return
		}
		mu.Lock()
		begun[business]++
		mu.Unlock()
		if !crash() {
			must(f.s.SettleExecution(f.ctx, f.settleInput(ports.RefOf(running), running.ExecutionAttemptID, staging.Succeeded, "", note)))(f.T)
		}
	}
	for step, phase := range []struct {
		processes []secrets
		rekeys    bool
	}{{[]secrets{onlyOld}, false}, {[]secrets{onlyOld, both}, false}, {[]secrets{both}, true}, {[]secrets{both, onlyNew}, false}, {[]secrets{onlyNew}, false}} {
		f := f.at(time.Duration(step) * time.Minute) // later than every lease
		must(f.s.ReleaseExpiredLeases(f.ctx, f.leaseInput()))(f.T)
		var wg sync.WaitGroup
		for w := range workers {
			wg.Go(func() {
				// Most actions have to wait for a later phase.
				for _, b := range rand.Perm(businesses)[:3] {
					live(f, phase.processes[w%len(phase.processes)], fmt.Sprint("b", b), true)
				}
			})
		}
		if phase.rekeys {
			wg.Go(func() {
				if err := f.rekeyAll(f.ctx); err != nil {
					f.Error(err)
				}
			})
		}
		wg.Wait()
		if phase.rekeys {
			if err := f.rekeyAll(f.ctx); err != nil {
				f.Fatal(err)
			}
			if left := must(f.g.SlotKeyIDs(f.ctx))(f.T); slices.Contains(left, "id_old") {
				f.Fatalf("ids after rekeying: %v", left)
			}
		}
	}
	f = f.at(5 * time.Minute)
	must(f.s.ReleaseExpiredLeases(f.ctx, f.leaseInput()))(f.T)
	for b := range businesses {
		business := fmt.Sprint("b", b)
		live(f, onlyNew, business, false)
		live(f, onlyNew, business, false)
		if begun[business] != 1 {
			f.Errorf("%s was executed %d times", business, begun[business])
		}
	}
}

// Slots are taken, released and taken again while an operator is interrupted and
// starts over.
func testInterruptedRekeying(f governed) {
	const businesses, workers, turns = 6, 4, 12
	var mu sync.Mutex
	claimed, released := map[string][]string{}, map[string]bool{}
	// holding returns the actions of a business that nobody has begun to cancel.
	holding := func(business string) (out []string) {
		for _, id := range claimed[business] {
			if !released[id] {
				out = append(out, id)
			}
		}
		return out
	}
	for b := range businesses {
		business := fmt.Sprint("b", b)
		claimed[business] = []string{f.stage(ask("ops"), onlyOld.submitsFor(business)).ActionID}
	}
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for range turns {
				p, business := []secrets{onlyOld, both}[w%2], fmt.Sprint("b", rand.IntN(businesses))
				res, err := f.s.StageIntent(f.ctx, f.input(ask("ops"), p.submitsFor(business)))
				if err != nil {
					f.Error(err)
					return
				}
				mu.Lock()
				if !res.Replayed {
					claimed[business] = append(claimed[business], res.Intent.ActionID)
				}
				if list := holding(business); len(list) > 1 {
					f.Errorf("%s has the actions %v at the same time", business, list)
				}
				cancel := rand.IntN(3) == 0
				if cancel {
					released[res.Intent.ActionID] = true
				}
				mu.Unlock()
				if cancel {
					_, err := f.s.CancelIntent(f.ctx, ports.CancelInput{Ref: ports.RefOf(res.Intent), Now: f.now, Effects: note})
					if err != nil && !errors.Is(err, ports.ErrConflict) {
						f.Error(err)
					}
				}
			}
		})
	}
	wg.Go(func() {
		for range turns {
			ctx, cancel := context.WithCancel(f.ctx)
			go cancel()
			if err := f.rekeyAll(ctx); err != nil && ctx.Err() == nil {
				f.Errorf("an interrupted rekeying: %v", err)
			}
			cancel()
		}
	})
	wg.Wait()
	if err := f.rekeyAll(f.ctx); err != nil {
		f.Fatal(err)
	}
	if left := must(f.g.SlotKeyIDs(f.ctx))(f.T); slices.Contains(left, "id_old") {
		f.Errorf("ids after rekeying: %v", left)
	}
	for _, s := range f.allSlots() {
		if b := s.Holder.SubjectID; s.Key != slotKey("old", b).Key && s.Key != slotKey("new", b).Key {
			f.Errorf("the slot %s points at an action of %s", s.Key, b)
		}
	}
	// The new secret alone finds what is held, and nothing else.
	for b := range businesses {
		business := fmt.Sprint("b", b)
		res := must(f.s.StageIntent(f.ctx, f.input(ask("ops"), onlyNew.submitsFor(business))))(f.T)
		if list := holding(business); len(list) == 1 != res.Replayed || res.Replayed && res.Intent.ActionID != list[0] {
			f.Errorf("%s is held by %v, the new secret finds %s (replayed: %v)", business, list, res.Intent.ActionID, res.Replayed)
		}
	}
}
