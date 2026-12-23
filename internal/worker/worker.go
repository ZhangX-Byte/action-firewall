// Package worker drives a firewall.Service in queued mode: it executes permitted
// actions, asks about unknown results, delivers messages and recovers what a
// crash left behind. Any number of workers can share one store, because every
// claim is a lease and every result a compare-and-swap. ADR 0001 sections 3, 4
// and 8 are its contract.
package worker

import (
	"context"
	"errors"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"action-firewall/internal/firewall"
	"action-firewall/internal/ports"
	"action-firewall/internal/redact"
	"action-firewall/internal/staging"
)

const (
	defaultConcurrency   = 8
	defaultPoll          = time.Second
	defaultSweepInterval = 15 * time.Second

	reconcileConcurrency = 2
	reconcilePoll        = 5 * time.Second // the first query is due after 30s
	deliverConcurrency   = 4

	// claimTimeout is well below every lease that a claim starts.
	claimTimeout   = 10 * time.Second
	maxClaimPauses = 5 // doublings of Poll after failed claims
)

// Engine is the part of *firewall.Service that a worker drives.
type Engine interface {
	Claim(ctx context.Context, limit int) ([]staging.Intent, error)
	Process(context.Context, staging.Intent) (firewall.Submission, error)
	ClaimReconciliations(ctx context.Context, limit int) ([]ports.Reconciliation, error)
	Reconcile(context.Context, ports.Reconciliation) error
	ClaimMessages(ctx context.Context, limit int) ([]ports.OutboxEvent, error)
	Deliver(context.Context, ports.OutboxEvent) error
	Sweep(context.Context)
	Due() (actions, messages <-chan struct{})
}

type Config struct {
	Engine Engine
	// Concurrency is how many actions are processed at the same time. Default 8.
	Concurrency int
	// Poll is how often the store is asked for work of other processes. Work of this
	// process starts at once. Default 1s.
	Poll time.Duration
	// SweepInterval is how often passed deadlines are looked for. Default 15s.
	SweepInterval time.Duration
}

type Worker struct{ cfg Config }

func New(cfg Config) (*Worker, error) {
	if cfg.Engine == nil {
		return nil, errors.New("worker needs an engine")
	}
	if cfg.Concurrency < 0 || cfg.Concurrency > ports.MaxBatch || cfg.Poll < 0 || cfg.SweepInterval < 0 {
		return nil, errors.New("worker settings must not be negative or excessive")
	}
	if cfg.Concurrency == 0 {
		cfg.Concurrency = defaultConcurrency
	}
	if cfg.Poll == 0 {
		cfg.Poll = defaultPoll
	}
	if cfg.SweepInterval == 0 {
		cfg.SweepInterval = defaultSweepInterval
	}
	return &Worker{cfg}, nil
}

// Run works until ctx ends. Then it claims nothing more, finishes what it has
// claimed and returns.
func (w *Worker) Run(ctx context.Context) {
	e := w.cfg.Engine
	actions, messages := e.Due()
	var all sync.WaitGroup
	defer all.Wait()
	all.Go(func() { w.sweep(ctx) })
	all.Go(func() {
		pool[staging.Intent]{
			name: "execution", size: w.cfg.Concurrency, poll: w.cfg.Poll, wake: actions, claim: e.Claim,
			work: func(ctx context.Context, it staging.Intent) error {
				_, err := e.Process(ctx, it)
				if errors.Is(err, firewall.ErrRecheckFailed) {
					return nil // the action is stored as QUARANTINED
				}
				return err
			},
		}.run(ctx)
	})
	all.Go(func() {
		pool[ports.Reconciliation]{
			name: "reconciliation", size: reconcileConcurrency, poll: max(w.cfg.Poll, reconcilePoll), claim: e.ClaimReconciliations, work: e.Reconcile,
		}.run(ctx)
	})
	all.Go(func() {
		pool[ports.OutboxEvent]{
			name: "delivery", size: deliverConcurrency, poll: w.cfg.Poll, wake: messages, claim: e.ClaimMessages, work: e.Deliver,
		}.run(ctx)
	})
}

func (w *Worker) sweep(ctx context.Context) {
	ticker := time.NewTicker(w.cfg.SweepInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		w.cfg.Engine.Sweep(ctx)
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

// pool works on claimed items, at most size at a time.
type pool[T any] struct {
	name  string
	size  int
	poll  time.Duration
	wake  <-chan struct{}
	claim func(ctx context.Context, limit int) ([]T, error)
	work  func(context.Context, T) error
}

func (p pool[T]) run(ctx context.Context) {
	free := make(chan struct{}, p.size)
	for range p.size {
		free <- struct{}{}
	}
	var working sync.WaitGroup
	defer working.Wait()
	for failures := 0; ; {
		// Leases run from the claim, so never claim more than can start now.
		select {
		case <-ctx.Done():
			return
		case <-free:
		}
		if ctx.Err() != nil {
			return
		}
		limit := 1
		for more := true; more && limit < p.size; {
			select {
			case <-free:
				limit++
			default:
				more = false
			}
		}
		items, err := p.tryClaim(ctx, limit)
		for range limit - len(items) {
			free <- struct{}{}
		}
		for _, item := range items {
			working.Go(func() {
				defer func() { free <- struct{}{} }()
				p.do(ctx, item)
			})
		}

		pause, wake := p.poll, p.wake
		switch {
		case err != nil:
			slog.Error("action-firewall worker could not claim work", "pool", p.name, "error", redact.Text(err.Error()))
			pause <<= min(failures, maxClaimPauses)
			failures++
			wake = nil // a signal does not repair the store
		case len(items) == limit:
			failures = 0
			continue // there may be more
		default:
			failures = 0
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
		case <-wake:
		case <-timer.C:
		}
		timer.Stop()
	}
}

// tryClaim does not stop with ctx: an interrupted claim may have been committed
// and would then sit out its lease.
func (p pool[T]) tryClaim(ctx context.Context, limit int) (items []T, err error) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("action-firewall worker panicked", "pool", p.name, "panic", r, "stack", string(debug.Stack()))
			items, err = nil, errors.New("claim panicked")
		}
	}()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), claimTimeout)
	defer cancel()
	return p.claim(ctx, limit)
}

// do works on one item. Whatever goes wrong, its lease brings it back.
func (p pool[T]) do(ctx context.Context, item T) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("action-firewall worker panicked", "pool", p.name, "panic", r, "stack", string(debug.Stack()))
		}
	}()
	if err := p.work(context.WithoutCancel(ctx), item); err != nil {
		slog.Error("action-firewall worker step failed", "pool", p.name, "error", redact.Text(err.Error()))
	}
}
