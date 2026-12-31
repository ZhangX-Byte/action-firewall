package faulttest

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	mathrand "math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func newSecret() string { return rand.Text() + rand.Text() }

// ringOf is what the receiver of a signature has. previous may be empty.
func ringOf(t *testing.T, current, previous string) *keys.Ring {
	t.Helper()
	ring, err := keys.NewRing([]byte(current), []byte(previous))
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

// setting is for the processes that are started from now on.
func (in *install) setting(name, value string) {
	in.env = append(in.env[:len(in.env):len(in.env)], name+"="+value)
}

// rekey starts secrets rekey-slots, through a proxy if there is one.
func (in *install) rekey(through *proxy) *process {
	in.t.Helper()
	dsn := in.dsn
	if through != nil {
		dsn = through.dsn(in.t, dsn)
	}
	return launch(in.t, "rekey-slots", append(in.env[:len(in.env):len(in.env)], "ACTION_FIREWALL_MYSQL_DSN="+dsn),
		append([]string{"secrets", "rekey-slots"}, in.config...)...)
}

// ends waits for the end of a command and returns what it has said.
func (p *process) ends(t *testing.T, code int) string {
	t.Helper()
	happens(t, "the end of a command", p.exited)
	out := p.logs.String()
	if got := p.cmd.ProcessState.ExitCode(); got != code {
		t.Fatalf("exit code %d, want %d:\n%s", got, code, out)
	}
	return out
}

// refuses starts serve with the present settings, which must not work.
func (in *install) refuses(because ...string) *process {
	in.t.Helper()
	p := launch(in.t, "api", append(in.env[:len(in.env):len(in.env)], "ACTION_FIREWALL_MYSQL_DSN="+in.dsn),
		append([]string{"serve", "-role", "api", "-addr", "127.0.0.1:0", "-audit", "off"}, in.config...)...)
	happens(in.t, "the end of a process that must not start", p.exited)
	logs := p.logs.String()
	for _, text := range because {
		if p.cmd.ProcessState.ExitCode() == 0 || !strings.Contains(logs, text) {
			in.t.Errorf("exit code %d without %q:\n%s", p.cmd.ProcessState.ExitCode(), text, logs)
		}
	}
	return p
}

// ---------------------------------------------------------------------------
// Processes that are replaced while clients use them

type fleet struct {
	in *install
	// approve decides on the finance route. The default is the console.
	approve func(ctx context.Context, api *process, id string) (answer, error)

	mu            sync.Mutex
	apis, workers []*process
	all           []*process // ever
}

func (in *install) fleet(apis, workers int) *fleet {
	in.t.Helper()
	f := &fleet{in: in}
	f.approve = func(ctx context.Context, api *process, id string) (answer, error) {
		return approve(ctx, api, id, "fin_1", "finance")
	}
	for range apis {
		f.apis = append(f.apis, in.serve("api", nil))
	}
	for range workers {
		f.workers = append(f.workers, in.serve("worker", nil))
	}
	f.all = slices.Concat(f.apis, f.workers)
	return f
}

func (f *fleet) live() []*process {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.apis)
}

func (f *fleet) any() *process {
	apis := f.live()
	return apis[mathrand.IntN(len(apis))]
}

// restart gives all processes the present settings, one after the other. The new one
// works before the old one is asked to stop, or killed.
func (f *fleet) restart(kill bool) {
	t := f.in.t
	t.Helper()
	replace := func(role string, group *[]*process, i int) {
		if i >= len(*group) {
			return
		}
		next := f.in.serve(role, nil)
		f.mu.Lock()
		old := (*group)[i]
		*group, f.all = append(slices.Clone(*group), next), append(f.all, next)
		f.mu.Unlock()
		time.Sleep(200 * time.Millisecond) // both have something to do
		f.mu.Lock()
		*group = slices.DeleteFunc(slices.Clone(*group), func(p *process) bool { return p == old || p == next })
		*group = slices.Insert(*group, i, next)
		f.mu.Unlock()
		if kill {
			old.kill()
			return
		}
		if err := terminate(old.cmd.Process.Pid); err != nil {
			t.Fatalf("cannot ask the process to stop: %v", err)
		}
		happens(t, "the stop of an old process", old.exited)
	}
	for i := range max(len(f.apis), len(f.workers)) {
		replace("api", &f.apis, i)
		replace("worker", &f.workers, i)
	}
}

// ask repeats a request until a process answers. Only a process that is being replaced
// may fail to. again says whether an earlier try may have reached one.
func (f *fleet) ask(api *process, call func(context.Context, *process) (answer, error)) (a answer, again bool) {
	for try := range 100 {
		a, err := call(f.in.t.Context(), api)
		if err == nil {
			return a, try > 0
		}
		if slices.Contains(f.live(), api) && !api.dead() {
			f.in.t.Errorf("no answer: %v", err)
			return answer{}, true
		}
		time.Sleep(20 * time.Millisecond)
		api = f.any()
	}
	f.in.t.Error("nobody answers")
	return answer{}, true
}

func (p *process) dead() bool {
	select {
	case <-p.exited:
		return true
	default:
		return false
	}
}

// quiet: nothing of the kind was said by any process, and no secret at all.
func (f *fleet) quiet(texts ...string) {
	f.in.t.Helper()
	for _, p := range f.all {
		for _, text := range texts {
			if strings.Contains(p.logs.String(), text) {
				f.in.t.Errorf("%q is in the log of the process %d", text, p.cmd.Process.Pid)
			}
		}
	}
}

// deal is one business action that must have its effect once.
type deal struct {
	refund
	id    string // the action that every repetition has to find
	waits bool   // for an approval, until finish
}

type clients struct {
	f    *fleet
	halt context.CancelFunc
	busy sync.WaitGroup
	mu   sync.Mutex
	done []*deal
}

// trade starts clients that submit every action through all API processes at once, repeat
// old ones, approve and cancel. leave lets some of them wait for finish.
func (f *fleet) trade(n int, leave bool) *clients {
	ctx, halt := context.WithCancel(f.in.t.Context())
	f.in.t.Cleanup(halt)
	c := &clients{f: f, halt: halt}
	for who := range n {
		c.busy.Go(func() {
			var own []*deal
			for i := 0; ctx.Err() == nil; i++ {
				d := c.deal(fmt.Sprintf("order_%d_%d", who, i), i, leave)
				own = append(own, d)
				for range 2 {
					c.repeat(own[mathrand.IntN(len(own))])
				}
				time.Sleep(50 * time.Millisecond)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			c.done = append(c.done, own...)
		})
	}
	return c
}

func (c *clients) deal(order string, i int, leave bool) *deal {
	in := c.f.in
	amount := 100
	switch i % 10 {
	case 0:
		in.backend.SetFault(order, demobackend.Fault{DropResponse: true})
	case 1, 2, 3, 4:
		amount = 600
	}
	d := &deal{refund: in.order(order, amount, i%callerCount)}
	d.id = c.everywhere(d.refund)
	switch i % 10 {
	case 1:
		if d.waits = leave; leave {
			break
		}
		fallthrough
	case 2:
		c.approve(d)
	case 3, 4: // The slots of a cancelled action are free, both of them.
		c.f.ask(c.f.any(), func(ctx context.Context, api *process) (answer, error) { return in.cancel(ctx, api, d.refund, d.id) })
		was := d.id
		if d.id = c.everywhere(d.refund); d.id == was {
			in.t.Errorf("%s was cancelled, but still blocks", was)
		}
		c.approve(d)
	}
	return d
}

// everywhere submits an action through every API process at once. All of them have to
// tell of the same one.
func (c *clients) everywhere(r refund) string {
	apis := c.f.live()
	answers := make([]answer, len(apis))
	together(len(apis), func(i int) {
		answers[i], _ = c.f.ask(apis[i], func(ctx context.Context, api *process) (answer, error) { return r.submit(ctx, api, 0) })
	})
	for _, a := range answers {
		if a.status/100 != 2 || a.id() != answers[0].id() {
			c.f.in.t.Errorf("%s was submitted through %d processes: %+v", r.order, len(apis), answers)
			break
		}
	}
	return answers[0].id()
}

func (c *clients) approve(d *deal) {
	a, again := c.f.ask(c.f.any(), func(ctx context.Context, api *process) (answer, error) { return c.f.approve(ctx, api, d.id) })
	if a.status != http.StatusOK && !(again && a.status == http.StatusConflict) {
		c.f.in.t.Errorf("approve %s = %+v", d.order, a)
	}
}

// repeat submits an action again. It must find the first one, unless that has let go: the
// kill of a worker can end an action before it was sent.
func (c *clients) repeat(d *deal) {
	in := c.f.in
	a, _ := c.f.ask(c.f.any(), func(ctx context.Context, api *process) (answer, error) { return d.submit(ctx, api, 0) })
	if a.id() == d.id && a.body["replayed"] == true {
		return
	}
	if was := in.intent(d.id); a.status != http.StatusAccepted || was.State != staging.Failed || was.FailureClass != staging.FailureNotApplied {
		in.t.Errorf("%s is %s, but was accepted again: %+v", d.order, was.State, a)
	}
	d.id = a.id()
	if a.state() == string(staging.PendingApproval) && !d.waits {
		c.approve(d) // the approval was one of the action that is over
	}
}

// stop ends the traffic and says how much there was.
func (c *clients) stop() {
	c.halt()
	c.busy.Wait()
	c.f.in.t.Logf("%d orders, %d actions", len(c.done), c.f.in.number(`SELECT COUNT(*) FROM action_intents`))
}

// finish takes every action to its end with the present processes and checks that each
// order was refunded exactly once: nothing was sent twice, and nothing blocks for ever.
func (c *clients) finish() {
	in := c.f.in
	in.t.Helper()
	for i, d := range c.done {
		c.repeat(d)
		if !d.waits {
			continue
		}
		if i%2 == 0 {
			in.decided("reject", http.StatusOK)(review(in.t.Context(), c.f.any(), d.id, "reject"))
			was := d.id
			if d.id = c.everywhere(d.refund); d.id == was {
				in.t.Errorf("%s was rejected, but still blocks", was)
			}
		}
		c.approve(d)
	}
	in.settle(recoveryTime)
	for _, d := range c.done {
		if in.repeatable(d.id) {
			c.repeat(d)
		}
	}
	in.settle(recoveryTime)
	for _, d := range c.done {
		c.repeat(d)
		if it := in.intent(d.id); it.State != staging.Succeeded {
			in.t.Errorf("%s ended as %s %s %s", d.order, it.State, it.FailureClass, it.FailureReason)
		}
	}
	in.verifyOnce()
}

func (in *install) repeatable(id string) bool {
	it := in.intent(id)
	return staging.ReleasesIdempotencySlot(it.State, it.FailureClass)
}

// verifyOnce: whatever was submitted twice was recognized by its slot. The downstream and
// the rules would stop a second refund too, but not one that is different every time.
func (in *install) verifyOnce() {
	in.t.Helper()
	sent := map[string]int{}
	for _, e := range in.backend.Journal().Received {
		if sent[e.TargetID]++; sent[e.TargetID] == 2 {
			in.t.Errorf("%s was sent twice", e.TargetID)
		}
	}
	for _, it := range in.allIntents() {
		if it.State == staging.Rejected && it.Version == 0 {
			in.t.Errorf("the rules had to refuse %s: %s", it.ActionID, it.FailureReason)
		}
	}
}

// ---------------------------------------------------------------------------
// The idempotency secret

// Three rotations in a row, each as two rolling restarts. In the second one everybody dies.
func TestRotationsUnderLoad(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0")
	last := newSecret()
	in.useSecrets(last, "")
	f := in.fleet(2, 2)
	c := f.trade(4, true)
	time.Sleep(time.Second)
	for i, kill := range []bool{false, true, false} {
		next := newSecret()
		in.useSecrets(next, last)
		f.restart(kill)
		out := in.rekey(nil).ends(t, 0)
		if t.Logf("rotation %d: %s", i+1, out); strings.HasPrefix(out, "0 slots") {
			t.Error("nothing had to be converted")
		}
		in.useSecrets(next, "")
		f.restart(kill)
		in.useSecrets(last, "") // too late to go back
		in.refuses(keys.ID([]byte(next)), "rekey-slots")
		in.useSecrets(next, "")
		last = next
	}
	c.stop()
	c.finish()
	f.quiet(in.secrets...)
	in.verify()
}

// The conversion dies at every step, somewhere in the middle, while the processes with
// both secrets work. Then two of them run at once.
func TestRekeyingIsInterrupted(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0")
	before, after := newSecret(), newSecret()
	in.useSecrets(before, "")
	f := in.fleet(2, 1)
	c := f.trade(6, true)
	left := func() int {
		return in.number(`SELECT COUNT(*) FROM idempotency_slots WHERE current_action_id IS NOT NULL AND key_id = ?`, keys.ID([]byte(before)))
	}
	eventually(t, time.Minute, "there is more than one page of slots", func() error {
		if n := left(); n < 260 {
			return fmt.Errorf("%d slots", n)
		}
		return nil
	})
	in.useSecrets(after, before)
	f.restart(false)

	link := newProxy(t, in.dsn)
	for _, p := range []fault{
		{at: "INSERT INTO idempotency_slots", skip: 5}, {at: "SET current_action_id", skip: 5}, {at: "SET key_id", skip: 5},
		{at: "COMMIT", skip: 5}, {at: "COMMIT", skip: 5, after: true},
		{at: "FORCE INDEX (ix_slots_key)", skip: 1}, // of the second page
	} {
		what, had := fmt.Sprintf("%+v", p), left()
		p.freeze = true
		hit := link.add(p)
		died := in.rekey(link)
		happens(t, what, hit.hit)
		died.kill()
		if n := left(); n == 0 || n >= had {
			t.Errorf("%s: %d slots are left of %d", what, n, had)
		}
		in.useSecrets(after, "")
		in.refuses(keys.ID([]byte(before)), "rekey-slots")
		in.useSecrets(after, before)
	}

	// The first one holds the locks of a slot that the second one wants as well.
	had, release := left(), make(chan struct{})
	hit := link.add(fault{at: "COMMIT", skip: 5, wait: release})
	first := in.rekey(link)
	happens(t, "the pause of the first one", hit.hit)
	second := in.rekey(nil)
	in.waitsForLock(1)
	if first.dead() || second.dead() {
		t.Error("they do not overlap")
	}
	close(release)
	for _, p := range []*process{first, second} {
		if out := p.ends(t, 0); strings.HasPrefix(out, "0 slots") {
			t.Errorf("nothing was left of %d: %s", had, out)
		}
	}
	if out := in.rekey(nil).ends(t, 0); !strings.HasPrefix(out, "0 slots converted, 0 needed nothing, 0 taken") {
		t.Errorf("converted again: %s", out)
	}
	in.useSecrets(after, "")
	f.restart(false)
	c.stop()
	c.finish()
	in.verify()
}

// Between the moment in which the conversion reads a slot and the one in which it locks
// it, the action ends and another one takes the slot, or nobody does.
func TestRekeyingComesTooLate(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0")
	before, after := newSecret(), newSecret()
	in.useSecrets(before, "")
	api := in.serve("api", nil)
	taken, free := in.order("order_taken", 600, 0), in.order("order_free", 600, 1)
	first := map[string]string{}
	for _, r := range []refund{taken, free} {
		first[r.order] = r.mustSubmit(t, api, 0, 202).id()
	}
	api.kill()
	in.useSecrets(after, before)
	api = in.serve("api", nil)

	link := newProxy(t, in.dsn)
	pause := func(r refund) (f *fault, goOn chan struct{}) {
		goOn = make(chan struct{})
		// The first statement of the transaction reads the action, the second one locks.
		return link.add(fault{sent: []string{first[r.order]}, nth: 2, wait: goOn}), goOn
	}
	atTaken, goOn := pause(taken)
	atFree, goOnAgain := pause(free)
	command := in.rekey(link)
	happens(t, "the pause", atTaken.hit)
	in.decided("cancel", http.StatusOK)(in.cancel(t.Context(), api, taken, first[taken.order]))
	next := taken.mustSubmit(t, api, 0, 202).id()
	close(goOn)
	happens(t, "the second pause", atFree.hit)
	in.decided("cancel", http.StatusOK)(in.cancel(t.Context(), api, free, first[free.order]))
	close(goOnAgain)
	if out := command.ends(t, 0); !strings.Contains(out, "1 slots converted, 0 needed nothing, 1 taken by another action meanwhile") {
		t.Errorf("rekey-slots: %s", out)
	}
	api.kill()

	in.useSecrets(after, "")
	api = in.serve("api", nil)
	in.serve("worker", nil)
	if a := taken.mustSubmit(t, api, 0, 202); a.id() != next || a.body["replayed"] != true {
		t.Errorf("the new holder %s was lost: %+v", next, a)
	}
	last := free.mustSubmit(t, api, 0, 202)
	if last.id() == first[free.order] {
		t.Errorf("a cancelled action blocks: %+v", last)
	}
	for _, id := range []string{next, last.id()} {
		in.decided("approve", http.StatusOK)(approve(t.Context(), api, id, "fin_1", "finance"))
		in.reaches(id, 20*time.Second, staging.Succeeded)
	}
	in.settle(recoveryTime)
	in.verifyOnce()
	in.verify()
}

// The one thing that must not be done: a process with only the old and one with only the
// new secret side by side. Both accept the same action, but as soon as a process has both
// secrets it does not execute what the other has done, and the conversion says so.
func TestTheOldAndTheNewSecretSideBySide(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0")
	before, after := newSecret(), newSecret()
	in.useSecrets(before, "")
	apiOld := in.serve("api", nil)
	r, goOn := in.order("order_twice", 100, 0), make(chan struct{})
	first := r.mustSubmit(t, apiOld, 0, 202).id()

	// It is about to be executed: its facts and rules were checked already. The claim is the
	// only other transaction about it, and that does not begin with its id.
	in.useSecrets(after, before)
	link := newProxy(t, in.dsn)
	begins := link.add(fault{sent: []string{first}, nth: 1, wait: goOn})
	// The paused execution must occupy this worker's only slot. Otherwise
	// a second slot can claim the next request, see both keys and correctly
	// reject it before the new-key-only process gets to exercise the conflict.
	in.serve("worker", link, "ACTION_FIREWALL_WORKER_CONCURRENCY=1")
	happens(t, "the start of the execution", begins.hit)

	in.useSecrets(after, "")
	in.refuses(keys.ID([]byte(before)))
	in.setting("ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS", "true")
	only := in.serve("all", nil)
	if logs := only.logs.String(); !strings.Contains(logs, "WARN") || !strings.Contains(logs, keys.ID([]byte(before))) {
		t.Errorf("no warning:\n%s", logs)
	}
	second := r.mustSubmit(t, only, 0, 202).id()
	if second == first {
		t.Fatal("the new secret finds the slot of the old one")
	}
	in.reaches(second, 20*time.Second, staging.Succeeded)

	in.useSecrets(after, before)
	if out := in.rekey(nil).ends(t, 1); !strings.Contains(out, "CONFLICT: tenant "+tenant+", action "+first) || !strings.Contains(out, "1 conflicts") {
		t.Errorf("rekey-slots: %s", out)
	}
	close(goOn)
	in.reaches(first, 20*time.Second, staging.Rejected)
	if it := in.intent(first); it.FailureReason != "IDEMPOTENCY_SLOT_LOST" {
		t.Errorf("it ended because of %s", it.FailureReason)
	}
	in.rekey(nil).ends(t, 0)
	in.settle(recoveryTime)
	in.verifyOnce()
	in.verify()
}

// A complete rotation of the idempotency secret with traffic, and what happens if a step
// is left out.
func TestRotationOfTheIdempotencySecret(t *testing.T) {
	t.Parallel()
	oldSecret, newSecret := strings.Repeat("old0", 10), strings.Repeat("new1", 10)
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=20s")
	in.useSecrets(oldSecret, "")
	apiOld, worker := in.serve("api", nil), in.serve("worker", nil)
	orders := map[string]refund{}
	add := func(api *process, name string, amount, wait, status int) string {
		r := in.order("order_"+name, amount, len(orders)%callerCount)
		id := r.mustSubmit(t, api, wait, status).id()
		orders[id] = r
		return id
	}
	add(apiOld, "done", 100, 20, 200)
	pending := add(apiOld, "pending", 600, 0, 202)
	worker.kill()
	permitted := add(apiOld, "permitted", 100, 0, 202)

	// Too early.
	in.useSecrets(newSecret, "")
	refused := in.refuses(keys.ID([]byte(oldSecret)), "rekey-slots")

	// Both, first in one process. It and the old one protect each other.
	in.useSecrets(newSecret, oldSecret)
	both := in.serve("api", nil)
	worker = in.serve("worker", nil)
	in.reaches(permitted, 20*time.Second, staging.Succeeded)
	for i := range 10 {
		r := in.order(fmt.Sprintf("order_race%d", i), 100, i)
		var got [2]answer
		var at sync.WaitGroup
		for side, api := range []*process{apiOld, both} {
			at.Go(func() {
				var err error
				if got[side], err = r.submit(t.Context(), api, 20); err != nil {
					t.Error(err)
				}
			})
		}
		at.Wait()
		if got[0].id() == "" || got[0].id() != got[1].id() {
			t.Errorf("%s was accepted twice: %+v %+v", r.order, got[0], got[1])
		}
		orders[got[0].id()] = r
	}
	repeat := func(api *process) {
		t.Helper()
		for id, r := range orders {
			if a, err := r.submit(t.Context(), api, 0); err != nil || a.id() != id || a.body["replayed"] != true {
				t.Errorf("%s was accepted again: %+v, %v", r.order, a, err)
			}
		}
	}
	repeat(both)
	apiOld.kill()

	if out, code := in.command(append([]string{"secrets", "rekey-slots"}, in.config...)...); code != 0 || !strings.Contains(out, " 0 conflicts") || strings.HasPrefix(out, "0 slots") {
		t.Fatalf("rekey-slots = %d %s", code, out)
	}
	add(both, "between", 100, 20, 200)
	both.kill()
	worker.kill()

	// Only the new one.
	in.useSecrets(newSecret, "")
	after := in.serve("api", nil)
	in.serve("worker", nil)
	repeat(after)
	in.decided("approve", http.StatusOK)(approve(t.Context(), after, pending, "fin_1", "finance"))
	in.reaches(pending, 20*time.Second, staging.Succeeded)
	repeat(after)
	if out, code := in.command(append([]string{"secrets", "rekey-slots"}, in.config...)...); code != 2 || !strings.Contains(out, "are required") {
		t.Errorf("rekey-slots without a rotation = %d %s", code, out)
	}
	in.settle(recoveryTime)
	in.verify()

	// A secret that is lost.
	in.useSecrets(strings.Repeat("lost", 10), "")
	lost := in.serve("api", nil, "ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS=true")
	if logs := lost.logs.String(); !strings.Contains(logs, "WARN") || !strings.Contains(logs, keys.ID([]byte(newSecret))) {
		t.Errorf("no warning:\n%s", logs)
	}
	for _, p := range []*process{refused, both, after, lost} {
		if logs := p.logs.String(); strings.Contains(logs, oldSecret) || strings.Contains(logs, newSecret) {
			t.Error("a secret is in the log")
		}
	}
}

// ---------------------------------------------------------------------------
// The secrets that sign

// ownSecret gives the bundle a credential secret of its own.
func (in *install) ownSecret(variable string) {
	in.t.Helper()
	file := filepath.Join(in.config[1], "refund", "bundle.yaml")
	text := in.read(file)
	changed := strings.Replace(text, "verifies_credential: true}", "verifies_credential: true, secret_env: "+variable+"}", 1)
	if changed == text {
		in.t.Fatal("no executor in the bundle")
	}
	if err := os.WriteFile(file, []byte(changed), 0o600); err != nil {
		in.t.Fatal(err)
	}
}

// links are the approval tokens that people have got, by action.
type links struct {
	mu     sync.Mutex
	tokens map[string]string
}

func (in *install) links() *links {
	l := &links{tokens: map[string]string{}}
	in.inbox.mu.Lock()
	defer in.inbox.mu.Unlock()
	in.inbox.sees = func(body []byte) {
		var asked struct {
			ID     string `json:"action_id"`
			Routes []struct {
				Token string
			}
		}
		if json.Unmarshal(body, &asked) == nil && len(asked.Routes) > 0 {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.tokens[asked.ID] = asked.Routes[0].Token
		}
	}
	return l
}

func (l *links) of(t *testing.T, id string) (token string) {
	t.Helper()
	// If the worker that had the message was killed, the next one gets it after a minute.
	eventually(t, recoveryTime, "the approval request for "+id+" arrives", func() error {
		l.mu.Lock()
		defer l.mu.Unlock()
		if token = l.tokens[id]; token == "" {
			return errors.New("it did not")
		}
		return nil
	})
	return token
}

func approveWith(ctx context.Context, api *process, id, token string) (answer, error) {
	return request(ctx, "POST", api.base+"/api/v1/intents/"+id+"/approve", approverToken("fin_1"), "", toJSON(map[string]string{"route_id": "finance", "token": token}))
}

func (in *install) receivers(credentials, webhooks *keys.Ring) {
	in.backend.SetCredentialKeys(credentials)
	in.inbox.mu.Lock()
	defer in.inbox.mu.Unlock()
	in.inbox.keys = webhooks
}

const (
	approvalSecret   = "ACTION_FIREWALL_APPROVAL_SECRET"
	credentialSecret = "ACTION_FIREWALL_CREDENTIAL_SECRET"
	webhookSecret    = "ACTION_FIREWALL_WEBHOOK_SECRET"
	bundleSecret     = "REFUND_CREDENTIAL_SECRET"
)

// The approval, the credential (or that of the bundle) and the webhook secret are replaced
// together in the documented order, with traffic that needs all of them. Nobody notices.
func TestRotationOfTheSigningSecrets(t *testing.T) {
	t.Parallel()
	for _, credential := range []string{credentialSecret, bundleSecret} {
		t.Run(credential, func(t *testing.T) {
			t.Parallel()
			// Without a directory for its anchors a worker warns, and no warning may appear here.
			in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0", "ACTION_FIREWALL_ANCHOR_DIR="+t.TempDir())
			before, after := map[string]string{}, map[string]string{}
			names := []string{approvalSecret, credential, webhookSecret}
			for _, name := range names {
				before[name], after[name] = newSecret(), newSecret()
				in.setting(name, before[name])
			}
			if credential == bundleSecret {
				in.ownSecret(credential)
			}
			in.receivers(ringOf(t, before[credential], ""), ringOf(t, before[webhookSecret], ""))
			people := in.links()
			f := in.fleet(2, 2)
			f.approve = func(ctx context.Context, api *process, id string) (answer, error) {
				return approveWith(ctx, api, id, people.of(t, id))
			}
			// Their links are used after the secret has changed.
			var waiting []string
			wait := func(n int) {
				for i := range n {
					id := in.order(fmt.Sprintf("order_wait_%d", len(waiting)), 600, i).mustSubmit(t, f.any(), 0, 202).id()
					people.of(t, id)
					waiting = append(waiting, id)
				}
			}
			wait(4)
			c := f.trade(3, false)
			time.Sleep(time.Second)

			// The receivers learn first, and so do those who check approval tokens.
			in.receivers(ringOf(t, before[credential], after[credential]), ringOf(t, before[webhookSecret], after[webhookSecret]))
			in.setting(approvalSecret+"_PREVIOUS", after[approvalSecret])
			f.restart(false)
			wait(4)

			for _, name := range names {
				in.setting(name, after[name])
				in.setting(name+"_PREVIOUS", before[name])
			}
			f.restart(true)
			for i, id := range waiting {
				in.decided("an old link", http.StatusOK)(approveWith(t.Context(), f.live()[i%2], id, people.of(t, id)))
			}

			// The last credential with the old secret has expired, and so has every old link.
			time.Sleep(credentialTTL)
			in.receivers(ringOf(t, after[credential], ""), ringOf(t, after[webhookSecret], ""))
			for _, name := range names {
				in.setting(name+"_PREVIOUS", "")
			}
			f.restart(false)
			time.Sleep(time.Second)
			c.stop()
			c.finish()
			for _, id := range waiting {
				in.reaches(id, 20*time.Second, staging.Succeeded)
			}
			if n := in.number(`SELECT COUNT(*) FROM audit_events WHERE event_type IN ('approval.invalid_token', 'notification.failed')`); n > 0 {
				t.Errorf("%d tokens or messages were refused", n)
			}
			f.quiet(append(slices.Concat(slices.Collect(maps.Values(before)), slices.Collect(maps.Values(after))), "HTTP 401", "WARN")...)
			in.settle(recoveryTime)
			in.verify()
		})
	}
}

// noticed: an event about the action, and a line in the log of the process that names the
// key, so that somebody finds out before the callers do.
func (in *install) noticed(p *process, id, event, keyID string) {
	in.t.Helper()
	eventually(in.t, 5*time.Second, "an event", func() error { // the claim of a query is stored before its answer
		if n := in.number(`SELECT COUNT(*) FROM audit_events WHERE action_id = ? AND event_type = ?`, id, event); n == 0 {
			return fmt.Errorf("the audit log of %s has no %s", id, event)
		}
		return nil
	})
	eventually(in.t, 5*time.Second, "a warning", func() error {
		for line := range strings.Lines(p.logs.String()) {
			if strings.Contains(line, "WARN") && strings.Contains(line, id) && strings.Contains(line, keyID) {
				return nil
			}
		}
		return fmt.Errorf("no warning about %s and the key %s:\n%s", id, keyID, p.logs)
	})
}

// The gateway signs with the new secret before the downstream knows it. Nothing happens
// there, everybody can see why, and everything can be done again once it knows it.
func TestCredentialSecretInTheWrongOrder(t *testing.T) {
	t.Parallel()
	for _, credential := range []string{credentialSecret, bundleSecret} {
		t.Run(credential, func(t *testing.T) {
			t.Parallel()
			in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0")
			before, after := newSecret(), newSecret()
			in.setting(credential, before)
			if credential == bundleSecret {
				in.ownSecret(credential)
			}
			in.backend.SetCredentialKeys(ringOf(t, before, ""))
			api, worker := in.serve("api", nil), in.serve("worker", nil)
			in.backend.SetFault("order_unknown", demobackend.Fault{DropResponse: true})
			done, lost := in.order("order_unknown", 100, 0), in.order("order_lost", 100, 1)
			unknown := done.mustSubmit(t, api, 0, 202).id()
			in.reaches(unknown, 10*time.Second, staging.Unknown)
			waits := in.order("order_waits", 600, 2).mustSubmit(t, api, 0, 202).id()
			worker.kill()

			in.setting(credential, after)
			in.setting(credential+"_PREVIOUS", before) // has no effect in the gateway
			worker = in.serve("worker", nil)
			refused := lost.mustSubmit(t, api, 0, 202).id()
			in.reaches(refused, 20*time.Second, staging.Failed)
			if it := in.intent(refused); it.FailureClass != staging.FailureDownstreamRejected {
				t.Errorf("it failed because of %s %s", it.FailureClass, it.FailureReason)
			}
			in.noticed(worker, refused, "action.executed", keys.ID([]byte(after)))
			// What was done already must not look as if it was not.
			in.credentialExpires(unknown)
			in.queryIsDue(unknown)
			eventually(t, 20*time.Second, "a query is refused", func() error {
				if in.intent(unknown).ReconcileCount == 0 {
					return errors.New("nobody has asked")
				}
				return nil
			})
			in.noticed(worker, unknown, "action.reconcile_deferred", keys.ID([]byte(after)))
			if it := in.intent(unknown); it.State != staging.Unknown {
				t.Errorf("after a refused query it is %s %s", it.State, it.FailureClass)
			}
			if a := done.mustSubmit(t, api, 0, 202); a.id() != unknown || a.body["replayed"] != true {
				t.Errorf("accepted again: %+v", a)
			}
			if n := len(in.backend.Journal().Received); n != 1 {
				t.Errorf("the downstream has accepted %d requests", n)
			}

			in.backend.SetCredentialKeys(ringOf(t, after, before))
			again := lost.mustSubmit(t, api, 0, 202)
			if again.id() == refused {
				t.Errorf("a refused action blocks: %+v", again)
			}
			in.decided("approve", http.StatusOK)(approve(t.Context(), api, waits, "fin_1", "finance"))
			in.queryIsDue(unknown)
			for _, id := range []string{again.id(), waits, unknown} {
				in.reaches(id, 20*time.Second, staging.Succeeded)
			}
			in.settle(recoveryTime)
			in.verifyOnce()
			in.verify()
		})
	}
}

// The workers sign links with a new approval secret that the API does not know.
func TestApprovalSecretInTheWrongOrder(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0")
	before, after := newSecret(), newSecret()
	in.setting(approvalSecret, before)
	people := in.links()
	apiOld := in.serve("api", nil)
	in.setting(approvalSecret, after)
	in.serve("worker", nil)
	var ids []string
	for i := range 2 {
		ids = append(ids, in.order(fmt.Sprintf("order_%d", i), 600, i).mustSubmit(t, apiOld, 0, 202).id())
	}
	link := people.of(t, ids[0])
	if a, err := approveWith(t.Context(), apiOld, ids[0], link); err != nil || a.status != http.StatusBadRequest || a.body["error"] != "invalid_approval_token" {
		t.Errorf("an unknown key = %+v (%v)", a, err)
	}
	// No key is tried for an id that is unknown, or that is another one than was signed.
	for _, id := range []string{keys.ID([]byte(before)), "0123456789abcdef", ""} {
		payload, signature, _ := strings.Cut(link, ".")
		claims, err := base64.RawURLEncoding.DecodeString(payload)
		if err != nil {
			t.Fatal(err)
		}
		changed := strings.Replace(string(claims), keys.ID([]byte(after)), id, 1)
		if changed == string(claims) {
			t.Fatalf("no key id in %s", claims)
		}
		in.decided("a changed key id", http.StatusBadRequest)(approveWith(t.Context(), apiOld, ids[0], base64.RawURLEncoding.EncodeToString([]byte(changed))+"."+signature))
	}
	in.noticed(apiOld, ids[0], "approval.invalid_token", keys.ID([]byte(after)))
	if it := in.intent(ids[0]); it.State != staging.PendingApproval {
		t.Errorf("it is %s", it.State)
	}
	if n := in.number(`SELECT COUNT(*) FROM approval_grants`); n != 0 {
		t.Errorf("%d grants", n)
	}

	// The console does not need the link, and the link works where the secret is known.
	in.decided("the console", http.StatusOK)(approve(t.Context(), apiOld, ids[1], "fin_1", "finance"))
	in.reaches(ids[1], 20*time.Second, staging.Succeeded)
	in.setting(approvalSecret+"_PREVIOUS", before)
	in.decided("the link", http.StatusOK)(approveWith(t.Context(), in.serve("api", nil), ids[0], link))
	in.reaches(ids[0], 20*time.Second, staging.Succeeded)
	in.settle(recoveryTime)
	in.verifyOnce()
	in.verify()
}

// The gateway signs messages with a secret that their receiver does not know. They are
// lost, but the actions are not.
func TestWebhookSecretInTheWrongOrder(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0")
	before, after := newSecret(), newSecret()
	in.inbox.keys = ringOf(t, before, "")
	in.setting(webhookSecret, after)
	api, worker := in.serve("api", nil), in.serve("worker", nil)
	id := in.order("order_lost", 600, 0).mustSubmit(t, api, 0, 202).id()
	dies := func(n int) {
		t.Helper()
		eventually(t, 20*time.Second, "a message dies", func() error {
			if got := in.number(`SELECT COUNT(*) FROM outbox_events WHERE dead_at IS NOT NULL AND last_error = 'http_status_401'`); got != n {
				return fmt.Errorf("%d have", got)
			}
			return nil
		})
	}
	dies(1)
	in.noticed(worker, id, "notification.failed", keys.ID([]byte(after)))
	if it := in.intent(id); it.State != staging.PendingApproval {
		t.Errorf("without an answer it is %s", it.State)
	}
	in.decided("the console", http.StatusOK)(approve(t.Context(), api, id, "fin_1", "finance"))
	in.reaches(id, 20*time.Second, staging.Succeeded)
	dies(2)

	in.inbox.mu.Lock()
	in.inbox.keys, in.inbox.bad = ringOf(t, after, before), nil
	in.inbox.mu.Unlock()
	next := in.order("order_next", 600, 1).mustSubmit(t, api, 0, 202).id()
	eventually(t, 20*time.Second, "messages arrive again", func() error {
		if n := in.number(`SELECT COUNT(*) FROM outbox_events WHERE action_id = ? AND delivered_at IS NOT NULL`, next); n != 1 {
			return fmt.Errorf("%d did", n)
		}
		return nil
	})
	in.decided("approve", http.StatusOK)(approve(t.Context(), api, next, "fin_1", "finance"))
	in.settle(recoveryTime)
	in.verifyOnce()
	// Nobody sends the dead ones again. Here they are revived, only so that verify can
	// check everything else.
	if _, err := in.db.Exec(`UPDATE outbox_events SET dead_at = NULL, attempts = 0, next_at = UTC_TIMESTAMP(6) WHERE dead_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	in.settle(recoveryTime)
	in.verify()
}
