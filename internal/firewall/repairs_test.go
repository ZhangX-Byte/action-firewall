package firewall

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
)

// docs/operations/rotate-secrets.md, Going back: the old secret becomes the new one. When
// rekey-slots says that nothing is left, serve must start without the other secret.
func TestGoingBackToTheEarlierSecret(t *testing.T) {
	for name, open := range map[string]func(*testing.T) Store{
		"memory": func(*testing.T) Store { return memory.New() },
		"mysql":  privateMySQL,
	} {
		t.Run(name, func(t *testing.T) {
			exec := &countingExec{}
			old := newQueuedRig(t, exec, nil)
			old.store.Store = open(t)
			old.submit(t, "before", "5")
			old.work(t)
			both := old.withSecrets(t, secondSecret, firstSecret, exec)
			both.submit(t, "during", "5")
			both.work(t)
			both.submit(t, "rejected", "500") // marks both slots, and gives them back
			if _, err := both.svc.Reject(t.Context(), "acme", "act_rejected", "bob", "no"); err != nil {
				t.Fatal(err)
			}
			back := old.withSecrets(t, firstSecret, secondSecret, exec)
			report, err := back.svc.RekeySlots(t.Context(), nil)
			if err != nil || !report.Complete() {
				t.Fatalf("%+v, %v", report, err)
			}
			if err := old.svc.CheckSlots(t.Context()); err != nil {
				t.Errorf("rekey-slots counted %+v and was complete, but: %v", report, err)
			}
			for _, target := range []string{"before", "during"} {
				if sub := old.again(t, target, "5", "act_again_"+target); !sub.Replayed || sub.ActionID != "act_"+target {
					t.Errorf("%s was submitted twice", target)
				}
			}
			if again, err := back.svc.RekeySlots(t.Context(), nil); err != nil || again.Converted != 0 {
				t.Errorf("a second run converts again: %+v, %v", again, err)
			}
		})
	}
}

// Refusals that no rule has made are skipped by a replay. They must not take the places of
// those that a rule has made: any caller can produce them by repeating a business action.
func TestDuplicatesTakeNoPlacesOfRefusals(t *testing.T) {
	r := newQueuedRig(t, &countingExec{}, nil)
	r.usePolicy(t, rigPolicy+"  - {id: huge, condition: 'action.arguments[\"amount\"] > 100000', decision: deny, reason_code: HUGE}\n", &countingExec{}, nil)
	for i := range 5 {
		r.submit(t, fmt.Sprint("refused", i), "200000")
	}
	for i := range release.MaxReplayed {
		r.submit(t, fmt.Sprint("ok", i), "5")
	}
	for i := range release.SampledEach {
		req := rigRequest("ok1", "5")
		req.ActionID = fmt.Sprint("act_dup", i)
		req.Binding.Actor.ID = "mallory"
		if _, err := r.svc.Submit(t.Context(), req); err != nil {
			t.Fatal(err)
		}
	}
	rel, err := r.svc.ValidateRelease(t.Context(), r.drafted(t, rigPolicy))
	if err != nil {
		t.Fatal(err)
	}
	if rep := reportOf(t, rel); rep.Loosened.Total != 5 {
		t.Errorf("loosened %d; former %+v, replayed %d, skipped %v, findings %v", rep.Loosened.Total, rep.Former, rep.Replayed, rep.Skipped, rep.Findings())
	}
}

// As long as the very first announcement of a tool has to wait, it is repeated every 30s and
// not with every poll: each try keeps decisions waiting for up to ports.PolicyLockWait.
func TestTheFirstAnnouncementIsNotRepeatedAllTheTime(t *testing.T) {
	f := newFleet(t)
	r := f.add(newQueuedRig(t, &countingExec{}, nil))
	busy := true
	r.store.hook = func(method string, _ int, committed bool) error {
		if busy && !committed && method == "SetCurrentVersion" {
			return ports.ErrPolicyBusy
		}
		return nil
	}
	r.load(t)
	f.run(time.Minute, r)
	if n := r.store.count("SetCurrentVersion"); n < 2 || n > 4 {
		t.Errorf("%d tries in a minute", n)
	}
	busy = false
	f.run(renewAfter+PolicyPoll, r)
	f.want("announced later", r)
}

// A takeover that loses against an activation is no error: the next poll loads the release.
func TestATakeoverThatLosesAgainstAnActivation(t *testing.T) {
	f := newFleet(t)
	admin := f.add(newQueuedRig(t, &countingExec{}, nil))
	gone := f.add(admin.another(t, allAllowed, &countingExec{}))
	b := f.add(admin.another(t, largeAsksRisk, &countingExec{}))
	for _, r := range []*rig{admin, b, gone} {
		r.load(t)
	}
	lost := 0
	admin.store.hook = func(method string, _ int, committed bool) error {
		if method == "SetCurrentVersion" && !committed && lost == 0 {
			lost++
			admin.activate(t, smallDenied)
		}
		return nil
	}
	f.run(3*time.Minute, b) // fails if a poll returns an error
	if lost != 1 {
		t.Fatal("nobody tried to take over")
	}
	f.want("the release", b)
	if sub := b.submit(t, "db1", "5"); sub.Intent.FailureReason != "FROZEN" {
		t.Errorf("the release is not in use: %s %s", sub.Intent.State, sub.Intent.FailureReason)
	}
}

// Nothing new begins after the budget of a round, also within one tool.
func TestTheBudgetOfARoundCountsWithinATool(t *testing.T) {
	f, asked, slow := newFleet(t), 0, false
	r := f.add(newQueuedRig(t, &countingExec{}, factFunc(func(_ context.Context, q facts.Query) (facts.Snapshot, error) {
		if asked++; slow {
			f.now = f.now.Add(reevaluateBudget / 2)
		}
		return facts.Snapshot{TenantID: q.TenantID, Target: q.Target, Facts: map[string]any{"risky": false}, SourceVersion: "v1", ObservedAt: f.now}, nil
	})))
	r.svc.reevaluators = 1
	for i := range 6 {
		r.submit(t, fmt.Sprint("db", i), "500")
	}
	r.usePolicy(t, largeAsksRisk, &countingExec{}, nil)
	r.load(t)
	asked, slow = 0, true
	r.svc.Reevaluate(t.Context())
	if asked != 2 {
		t.Errorf("%d actions in a round of %s, each of which takes half of that", asked, reevaluateBudget)
	}
}

// Two of four tools hang. The next round goes on after the last one that had its turn.
func TestTheNextRoundGoesOnWhereTheLastEnded(t *testing.T) {
	f, order := newFleet(t), []string(nil)
	provider := func(name string) facts.Provider {
		return factFunc(func(_ context.Context, q facts.Query) (facts.Snapshot, error) {
			if order = append(order, name); name == "third" {
				f.now = f.now.Add(reevaluateBudget)
			}
			return facts.Snapshot{}, errors.New("timeout")
		})
	}
	names := []string{"run_change", "second", "third", "fourth"}
	good := rigFacts(func() bool { return false })
	r := f.add(newQueuedRig(t, &countingExec{}, good))
	for _, name := range names[1:] {
		r.tool(t, name, rigPolicy, good)
	}
	for _, name := range names {
		for i := range 3 {
			req := rigRequest(fmt.Sprint(name, i), "500")
			req.Action.Tool.Name = name
			if _, err := r.svc.Submit(t.Context(), req); err != nil {
				t.Fatal(err)
			}
		}
	}
	r.usePolicy(t, largeAsksRisk, &countingExec{}, func(reg *ActionRegistration) { reg.Facts = provider("run_change") })
	for _, name := range names[1:] {
		r.tool(t, name, largeAsksRisk, provider(name))
	}
	r.load(t)
	r.svc.reevaluators = 1
	r.svc.Reevaluate(t.Context())
	if last := order[len(order)-1]; last != "third" {
		t.Fatal(order)
	}
	order = nil
	r.svc.Reevaluate(t.Context())
	if len(order) == 0 || order[0] != "fourth" {
		t.Errorf("the second round begins with %v", order)
	}
}

// Rotations in a random order, also back, with crashes, repeated runs and live traffic.
// No business action is ever executed twice, and a process with the last secret alone
// finds every holder.
func TestRotationsInARandomOrder(t *testing.T) {
	logBuffer(t)
	secrets := []string{firstSecret, secondSecret, thirdSecret, "22222222222222223333333333333333"}
	orphans, runs, killed := 0, 0, 0
	for seed := range uint64(150) {
		rnd := rand.New(rand.NewPCG(seed, 1))
		exec := &countingExec{}
		r := newQueuedRig(t, exec, nil)
		current, n := r, 0
		cur := firstSecret
		done := map[string]string{} // target -> action that holds it
		submit := func(p *rig) {
			for range rnd.IntN(4) {
				n++
				target := fmt.Sprint("db", rnd.IntN(12))
				amount := "5"
				if rnd.IntN(3) == 0 {
					target, amount = "big"+target, "500"
				}
				req := rigRequest(target, amount)
				req.ActionID = fmt.Sprintf("act_%d", n)
				sub, err := p.svc.Submit(t.Context(), req)
				if err != nil {
					t.Fatal(err)
				}
				if holder := done[target]; holder != "" && (!sub.Replayed || sub.ActionID != holder) {
					t.Fatalf("seed %d: %s is held by %s, but %s was accepted", seed, target, holder, sub.ActionID)
				}
				done[target] = sub.ActionID
				if amount == "500" && rnd.IntN(3) == 0 && !sub.Replayed {
					if _, err := p.svc.Reject(t.Context(), "acme", sub.ActionID, "bob", "no"); err != nil {
						t.Fatal(err)
					}
					done[target] = "" // released
				}
			}
			p.work(t)
		}
		submit(current)
		for range 4 {
			next := secrets[rnd.IntN(len(secrets))]
			if next == cur {
				continue
			}
			both := r.withSecrets(t, next, cur, exec)
			submit(both)
			submit(current) // a process that has only the old one is still there
			submit(both)
			if rnd.IntN(2) == 0 { // killed on the way
				store, left := both.svc.store, rnd.IntN(12)
				both.svc.store = cutRekey{store, &left}
				if _, err := both.svc.RekeySlots(t.Context(), nil); err != nil {
					killed++
				}
				both.svc.store = store
				submit(both)
			}
			rep, err := both.svc.RekeySlots(t.Context(), nil)
			if err != nil || rep.NoKey+rep.Conflicts > 0 {
				t.Fatalf("seed %d: %+v, %v", seed, rep, err)
			}
			if !rep.Complete() { // left by the rotation before
				break
			}
			runs++
			current, cur = r.withSecrets(t, next, "", exec), next
			if err := current.svc.CheckSlots(t.Context()); err != nil {
				orphans++
				if !errors.Is(err, ErrOrphanedSlots) {
					t.Fatal(err)
				}
			}
			for target, holder := range done {
				if holder == "" {
					continue
				}
				amount := "5"
				if strings.HasPrefix(target, "big") {
					amount = "500"
				}
				if sub := current.again(t, target, amount, "act_other"); !sub.Replayed || sub.ActionID != holder {
					t.Fatalf("seed %d: the last secret does not find %s, the holder of %s, but %s", seed, holder, target, sub.ActionID)
				}
			}
		}
	}
	if t.Logf("%d rotations, rekey-slots was killed %d times", runs, killed); orphans > 0 || killed == 0 {
		t.Errorf("after %d of %d rotations serve would refuse to start although rekey-slots was complete", orphans, runs)
	}
}

type stuckRenewal struct {
	Store
	tool string
}

func (s stuckRenewal) RenewCurrentVersion(ctx context.Context, tool string, seen ports.SignOfLife) (bool, error) {
	if tool == s.tool {
		<-ctx.Done() // somebody keeps the row locked
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return s.Store.RenewCurrentVersion(ctx, tool, seen)
}

// A row of one tool that somebody keeps locked must not cost the others their sign of life.
func TestALockedVersionConcernsOneTool(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logBuffer(t)
		a := newQueuedRig(t, &countingExec{}, nil)
		a.tool(t, "another", rigPolicy, nil)
		b := a.another(t, largeAsksRisk, &countingExec{})
		b.tool(t, "another", largeAsksRisk, nil)
		b.load(t)
		a.load(t)
		store := a.store
		a.svc.store = stuckRenewal{store, "run_change"}
		ctx, stop := context.WithCancel(t.Context())
		var all sync.WaitGroup
		for _, r := range []*rig{a, b} {
			all.Go(func() { r.svc.RunPolicies(ctx) })
		}
		reg, _ := a.svc.tools.get("another")
		for minute := range 10 {
			time.Sleep(time.Minute)
			heads, err := store.PolicyHeads(t.Context(), []string{"another"})
			if err != nil {
				t.Fatal(err)
			}
			if heads[0].Current != reg.Engine.Version() {
				t.Errorf("after %d minutes another process has taken over, although this one is alive", minute+1)
				break
			}
		}
		stop()
		all.Wait()
	})
}

// cutRekey dies after n slots, in the middle of a page.
type cutRekey struct {
	Store
	left *int
}

func (s cutRekey) RekeySlots(ctx context.Context, in ports.RekeyInput) ([]ports.RekeyOutcome, error) {
	if *s.left < len(in.Slots) {
		in.Slots = in.Slots[:*s.left]
		*s.left = 0
		if len(in.Slots) > 0 {
			_, _ = s.Store.RekeySlots(ctx, in)
		}
		return nil, errors.New("killed")
	}
	*s.left -= len(in.Slots)
	return s.Store.RekeySlots(ctx, in)
}

// rekey-slots killed anywhere, also between two pages and within one, and started again
// with live traffic in between, converts every slot and loses no holder.
func TestRekeySlotsSurvivesACrashOnAnyPage(t *testing.T) {
	logBuffer(t)
	exec := &countingExec{}
	r := newQueuedRig(t, exec, nil)
	const actions = 2*rekeyPage + 50
	for i := range actions {
		r.submit(t, fmt.Sprint("db", i), "500")
		if i%5 == 0 {
			if _, err := r.svc.Reject(t.Context(), "acme", fmt.Sprint("act_db", i), "bob", "no"); err != nil {
				t.Fatal(err)
			}
		}
	}
	both := r.withSecrets(t, secondSecret, firstSecret, exec)
	whole := both.svc.store
	taken := map[string]bool{}
	for n, cut := range []int{0, 7, rekeyPage, rekeyPage + 3, 30} {
		left := cut
		both.svc.store = cutRekey{whole, &left}
		if _, err := both.svc.RekeySlots(t.Context(), nil); err == nil {
			t.Fatalf("run %d was not cut", n)
		}
		both.svc.store = whole
		target := fmt.Sprint("db", 5*n) // free again: another action takes it meanwhile
		if sub := both.again(t, target, "500", "act_new_"+target); sub.Replayed {
			t.Fatalf("%s is still held", target)
		}
		taken[target] = true
	}
	report, err := both.svc.RekeySlots(t.Context(), nil)
	if err != nil || !report.Complete() {
		t.Fatalf("%+v, %v", report, err)
	}
	last := r.withSecrets(t, secondSecret, "", exec)
	if err := last.svc.CheckSlots(t.Context()); err != nil {
		t.Error(err)
	}
	for i := range actions {
		target := fmt.Sprint("db", i)
		want := "act_" + target
		if taken[target] {
			want = "act_new_" + target
		} else if i%5 == 0 {
			continue // free
		}
		if sub := last.again(t, target, "500", "act_other_"+target); !sub.Replayed || sub.ActionID != want {
			t.Fatalf("%s is held by %s, but the last secret finds %s", target, want, sub.ActionID)
		}
	}
}

// ADR 0001 section 11: a tool with limits, of which every refused action is skipped, never
// passes silently. Neither may a decision of which nothing at all was replayed.
func TestAReportSaysThatNoRefusalWasReplayed(t *testing.T) {
	r := newLimitedRig(t, &countingExec{})
	submit := func(id, amount string) {
		req := rigRequest(id, amount)
		req.Binding.Actor.ID = "user_" + id
		if _, err := r.svc.Submit(t.Context(), req); err != nil {
			t.Fatal(err)
		}
	}
	for i := range release.SampledEach {
		submit(fmt.Sprint("refused", i), "200")
	}
	for i := range release.MaxReplayed {
		submit(fmt.Sprint("ok", i), "5")
	}
	rel, err := r.svc.ValidateRelease(t.Context(), r.drafted(t, strings.Replace(limitedPolicy, "reason_code: SMALL", "reason_code: OK", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if rep := reportOf(t, rel); !slices.Contains(rep.Findings(), release.FoundPartial) {
		t.Errorf("former %+v, replayed %d, skipped %v, but findings are %v", rep.Former, rep.Replayed, rep.Skipped, rep.Findings())
	}
}

// CheckSlots can only warn about slots from before v0.6. It must do so if the key that the
// secret gives belongs to another action: then the same action was accepted twice.
func TestAnOldSlotWhoseKeyBelongsToAnotherAction(t *testing.T) {
	log := logBuffer(t)
	exec := &countingExec{}
	old := newQueuedRig(t, exec, nil)
	old.svc.store = v05Store{old.store}
	old.submit(t, "db1", "5")
	r := old.withSecrets(t, secondSecret, "", exec)
	r.svc.store = old.store
	if sub := r.again(t, "db1", "5", "act_twice"); sub.Replayed {
		t.Fatal("the secret of the slot is known")
	}
	if err := r.svc.CheckSlots(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "cannot derive the keys") {
		t.Errorf("no warning, log: %s", log)
	}
}

// A chat channel does not know the secret of the webhooks. Its key id would mislead.
func TestADeadChannelMessageNamesNoKey(t *testing.T) {
	log := logBuffer(t)
	secret, err := keys.NewRing([]byte(secondSecret), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(t, execFunc(succeed), nil, func(c *Config) { queuedMode(c); c.ResultWebhook, c.WebhookKeys = &fakeSender{}, secret })
	r.submit(t, "db1", "10")
	r.work(t)
	due, err := r.svc.ClaimMessages(t.Context(), MessageResult, 1)
	if err != nil || len(due) != 1 {
		t.Fatal(len(due), err)
	}
	due[0].Kind, due[0].Payload = MessageChannel, []byte(`[`) // never readable
	if err := r.svc.Deliver(t.Context(), due[0]); err != nil {
		t.Fatal(err)
	}
	if text := log.String(); !strings.Contains(text, "gives up a message") || strings.Contains(text, "key_id") {
		t.Errorf("log: %s", text)
	}
}
