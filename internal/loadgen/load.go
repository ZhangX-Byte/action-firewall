package loadgen

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Load says what the clients do. Every client waits for the end of an action before it
// starts the next one, so more clients mean more pressure.
type Load struct {
	Gateways []string
	Clients  int
	Actions  int
	// Shares of the actions, 0 to 1.
	Approvals float64 // need an approval; one of ten of them is rejected
	Repeats   float64 // are submitted three times: twice at once and once at the end
	Losses    float64 // are applied, but the answer is lost, so they are UNKNOWN for 30s
	Hot       float64 // belong to the same caller and compete for one row of the ledger

	Delay  time.Duration // of the downstream
	Settle time.Duration // how long to wait for the last results
	Seed   uint64
}

func (l Load) check() error {
	for _, share := range []float64{l.Approvals, l.Repeats, l.Losses, l.Hot} {
		if !(share >= 0 && share <= 1) {
			return errors.New("a share has to be from 0 to 1")
		}
	}
	if len(l.Gateways) == 0 || l.Clients < 1 || l.Actions < 1 || l.Settle <= 0 {
		return errors.New("a load needs a gateway, clients, actions and time to settle")
	}
	return nil
}

// order is what the generator knows about one refund.
type order struct {
	refund
	approval, repeat, loss, reject bool
	approved                       bool // an approval was sent, whatever the answer was

	states map[string]staging.State // by action id
}

// Report is the result of a load. Limited counts the submissions that the daily limit
// refused, Failed the actions that the gateway permitted and then could not send in time.
type Report struct {
	Actions, Succeeded, Limited, Rejected, Failed, Undecided int
	Replays, Retries                                         int
	Duration                                                 time.Duration
	PerSecond                                                float64 // finished actions
	Submit, Approve, Execute                                 Latency
	Database                                                 *DatabaseReport `json:",omitempty"`
	Errors                                                   map[string]int  `json:",omitempty"` // that a client saw and tried again
	Problems                                                 []string        // broken promises; empty is good
}

type run struct {
	Load
	client  *client
	backend *demobackend.Backend
	prefix  string

	mu                       sync.Mutex
	submit, approve, execute []time.Duration
	errors                   map[string]int
	replays, retries         int
	limited                  int
	problems                 []string
}

// Run puts the load on the gateways and checks what became of it. An error means that
// this could not be done; broken promises are in Report.Problems.
func Run(ctx context.Context, s Setup, l Load, backend *demobackend.Backend) (Report, error) {
	if err := l.check(); err != nil {
		return Report{}, err
	}
	r := &run{Load: l, client: newClient(s, l.Clients), backend: backend, prefix: fmt.Sprintf("load_%x_", time.Now().UnixNano()), errors: map[string]int{}}
	defer r.client.http.CloseIdleConnections()
	orders := r.plan(s.Callers)
	start := time.Now()
	next := make(chan *order)
	var clients sync.WaitGroup
	for range l.Clients {
		clients.Go(func() {
			for o := range next {
				r.live(ctx, o)
			}
		})
	}
	for _, o := range orders {
		select {
		case next <- o:
		case <-ctx.Done():
		}
	}
	close(next)
	clients.Wait()
	took := time.Since(start)
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	r.settle(ctx, orders)

	journal := backend.Journal()
	rep := Report{Actions: len(orders), Limited: r.limited, Replays: r.replays, Retries: r.retries, Duration: took,
		Submit: latencyOf(r.submit), Approve: latencyOf(r.approve), Execute: latencyOf(r.execute), Errors: r.errors}
	for _, o := range orders {
		switch {
		case o.has(staging.Succeeded):
			rep.Succeeded++
		case o.undecided():
			rep.Undecided++
		case o.has(staging.Failed), o.has(staging.Expired):
			rep.Failed++
		default:
			rep.Rejected++
		}
	}
	rep.PerSecond = float64(rep.Actions-rep.Undecided) / took.Seconds()
	windows := int64(day(time.Now())-day(start)) + 1
	rep.Problems = append(r.problems, check(orders, journal, s.ActorLimit*windows)...)
	return rep, nil
}

func day(t time.Time) int { return int(t.Unix() / (24 * 60 * 60)) }

// plan is the same for the same seed, except for the names.
func (r *run) plan(callers int) []*order {
	rnd := rand.New(rand.NewPCG(r.Seed, 1))
	orders := make([]*order, r.Actions)
	for i := range orders {
		o := &order{states: map[string]staging.State{}}
		o.order, o.caller, o.amount = fmt.Sprintf("%s%d", r.prefix, i), rnd.IntN(callers), 100
		o.approval, o.repeat, o.loss = rnd.Float64() < r.Approvals, rnd.Float64() < r.Repeats, rnd.Float64() < r.Losses
		if rnd.Float64() < r.Hot {
			o.caller = 0
		}
		if o.approval {
			o.amount, o.reject = approveAbove+100, rnd.IntN(10) == 0
		}
		r.backend.AddOrder(o.order, callerID(o.caller), 10_000)
		if o.loss || r.Delay > 0 {
			r.backend.SetFault(o.order, demobackend.Fault{Delay: r.Delay, DropResponse: o.loss})
		}
		orders[i] = o
	}
	return orders
}

func (r *run) gateway() string { return r.Gateways[rand.IntN(len(r.Gateways))] }

func (r *run) note(into *[]time.Duration, start time.Time) {
	d := time.Since(start)
	r.mu.Lock()
	defer r.mu.Unlock()
	*into = append(*into, d)
}

func (r *run) problem(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.problems = append(r.problems, fmt.Sprintf(format, args...))
}

// submitted sends the same request until it gets an answer, as a good client does.
func (r *run) submitted(ctx context.Context, o *order) (answer, bool) {
	for try := range 6 {
		start := time.Now()
		a, err := r.client.submit(ctx, r.gateway(), o.refund)
		if err == nil {
			r.note(&r.submit, start)
			r.mu.Lock()
			o.states[a.ActionID] = a.State
			if a.Replayed {
				r.replays++
			}
			if a.Reason == "DAILY_AMOUNT_EXCEEDED" && !a.Replayed {
				r.limited++
			}
			r.mu.Unlock()
			return a, true
		}
		r.failed(ctx, err, try)
	}
	return answer{}, false
}

func (r *run) failed(ctx context.Context, err error, try int) {
	r.mu.Lock()
	r.errors[kind(err)]++
	r.retries++
	r.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-time.After(100 * time.Millisecond << try):
	}
}

// kind keeps the addresses and ports of a network error out of the report, or every one
// would be another kind.
func kind(err error) string {
	var timeout interface{ Timeout() bool }
	switch {
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &timeout):
		return "connection"
	}
	return err.Error()
}

// live takes one order through its life.
func (r *run) live(ctx context.Context, o *order) {
	var first, twin answer
	var ok, twinOK bool
	if o.repeat {
		var both sync.WaitGroup
		both.Go(func() { twin, twinOK = r.submitted(ctx, o) })
		first, ok = r.submitted(ctx, o)
		both.Wait()
		if ok && twinOK && first.ActionID != twin.ActionID && !r.freed(ctx, o, first) && !r.freed(ctx, o, twin) {
			r.problem("%s was accepted as two actions, %s and %s", o.order, first.ActionID, twin.ActionID)
		}
		if ok && twinOK && first.State == staging.Rejected {
			first = twin // the other one may have fitted into the limit
		}
	} else {
		first, ok = r.submitted(ctx, o)
	}
	if !ok {
		return // settle asks once more
	}
	r.finish(ctx, o, first)
	if o.repeat {
		again, ok := r.submitted(ctx, o)
		if !ok || again.Replayed {
			return
		}
		if !r.freed(ctx, o, first) {
			r.problem("%s was accepted again as %s", o.order, again.ActionID)
		}
		r.finish(ctx, o, again)
	}
}

// freed says whether the action has ended without an effect. Then it may be submitted
// again: it was refused or rejected, or the gateway was too late to send it.
func (r *run) freed(ctx context.Context, o *order, a answer) bool {
	if a.State == staging.Rejected {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, r.Settle)
	defer cancel()
	now, err := r.client.follow(ctx, r.gateway(), o.caller, a.ActionID, settled)
	return err == nil && final(now.State) && now.State != staging.Succeeded
}

// finish decides about the action if that is needed and waits until it was executed.
func (r *run) finish(ctx context.Context, o *order, a answer) {
	start := time.Now()
	if a.State == staging.PendingApproval && o.reject {
		if _, err := r.client.reject(ctx, r.gateway(), a.ActionID); err != nil {
			r.failed(ctx, err, 0)
		}
	} else if a.State == staging.PendingApproval {
		o.approved = true
		for try := range 6 {
			sent := time.Now()
			_, err := r.client.approve(ctx, r.gateway(), a.ActionID)
			if err == nil {
				r.note(&r.approve, sent)
				break
			}
			r.failed(ctx, err, try)
			// The answer may be all that was lost.
			if now, err := r.client.status(ctx, r.gateway(), o.caller, a.ActionID); err == nil && now.State != staging.PendingApproval {
				break
			}
		}
	}
	waiting, cancel := context.WithTimeout(ctx, r.Settle)
	defer cancel()
	last, err := r.client.follow(waiting, r.gateway(), o.caller, a.ActionID, settled)
	if err != nil {
		return // the check at the end finds it undecided
	}
	r.mu.Lock()
	o.states[a.ActionID] = last.State
	r.mu.Unlock()
	if last.State == staging.Succeeded {
		r.note(&r.execute, start)
	}
}

// settle waits for the actions that a query or a slow worker still has to finish.
func (r *run) settle(ctx context.Context, orders []*order) {
	ctx, cancel := context.WithTimeout(ctx, r.Settle)
	defer cancel()
	next := make(chan *order)
	var all sync.WaitGroup
	for range r.Clients {
		all.Go(func() {
			for o := range next {
				if len(o.states) == 0 { // no submission was ever answered
					r.submitted(ctx, o)
				}
				for id, state := range o.states {
					if final(state) {
						continue
					}
					if a, err := r.client.follow(ctx, r.gateway(), o.caller, id, final); err == nil || a.State != "" {
						o.states[id] = a.State
					}
				}
			}
		})
	}
	for _, o := range orders {
		if len(o.states) == 0 || o.undecided() {
			next <- o
		}
	}
	close(next)
	all.Wait()
}

func final(st staging.State) bool {
	switch st {
	case staging.Succeeded, staging.Failed, staging.Rejected, staging.Expired:
		return true
	}
	return false
}

func (o *order) has(want staging.State) bool {
	for _, st := range o.states {
		if st == want {
			return true
		}
	}
	return false
}

func (o *order) undecided() bool {
	for _, st := range o.states {
		if !final(st) {
			return true
		}
	}
	return len(o.states) == 0
}
