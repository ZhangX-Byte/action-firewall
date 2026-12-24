package firewall

import (
	"cmp"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

const (
	defaultSyncWait = 30 * time.Second
	// Workers in other processes cannot tell that they are done, so a waiting call
	// asks the store: each time after half of what it has waited so far, within these
	// bounds. It holds no connection in between.
	firstLook   = 250 * time.Millisecond
	longestLook = 2 * time.Second
)

// waiters connects calls that wait with the worker that finishes their action.
type waiters struct {
	mu  sync.Mutex
	all map[string][]*waiter
}

type waiter struct {
	of   *waiters
	key  string
	done chan finished
}

type finished struct {
	sub Submission
	err error
}

// waitFor has to be called before the action is permitted, else a fast worker
// finishes unheard. The caller must close the waiter.
func (s *Service) waitFor(tenantID, actionID string) *waiter {
	w := &waiter{of: &s.waiters, key: rowKey(staging.Intent{TenantID: tenantID, ActionID: actionID}), done: make(chan finished, 1)}
	w.of.mu.Lock()
	defer w.of.mu.Unlock()
	if w.of.all == nil {
		w.of.all = map[string][]*waiter{}
	}
	w.of.all[w.key] = append(w.of.all[w.key], w)
	return w
}

func (w *waiter) close() {
	w.of.mu.Lock()
	defer w.of.mu.Unlock()
	kept := w.of.all[w.key][:0:0]
	for _, other := range w.of.all[w.key] {
		if other != w {
			kept = append(kept, other)
		}
	}
	if len(kept) == 0 {
		delete(w.of.all, w.key)
	} else {
		w.of.all[w.key] = kept
	}
}

func (ws *waiters) publish(it staging.Intent, sub Submission, err error) {
	if sub.ActionID == "" || sub.Running() || err != nil && !errors.Is(err, ErrRecheckFailed) {
		return // a panic, or not finished: the waiters look at the store
	}
	ws.mu.Lock()
	defer ws.mu.Unlock()
	for _, w := range ws.all[rowKey(it)] {
		select {
		case w.done <- finished{sub, err}:
		default:
		}
	}
}

// await waits until a worker has processed the permitted action, the time is up
// or the caller leaves. It never stops the worker. The error is ErrRecheckFailed
// or nil.
func (s *Service) await(ctx context.Context, w *waiter, sub Submission, wait time.Duration) (Submission, error) {
	if wait <= 0 {
		return sub, nil
	}
	began := time.Now()
	timeout, poll := time.NewTimer(wait), time.NewTimer(firstLook)
	defer timeout.Stop()
	defer poll.Stop()
	for {
		select {
		case f := <-w.done:
			return f.sub, f.err
		case <-poll.C:
		case <-timeout.C:
			return s.look(ctx, sub)
		case <-ctx.Done():
			return sub, nil
		}
		if now, err := s.look(ctx, sub); !now.Running() {
			return now, err
		}
		poll.Reset(min(max(time.Since(began)/2, firstLook), longestLook))
	}
}

// look returns the stored state of an action, or sub if the store cannot tell.
func (s *Service) look(ctx context.Context, sub Submission) (Submission, error) {
	it, err := s.store.GetIntent(ctx, sub.Intent.TenantID, sub.ActionID)
	if err != nil {
		return sub, nil
	}
	if it.State == staging.Quarantined && it.FailureClass == staging.FailurePreExecution {
		return s.stored(it), ErrRecheckFailed
	}
	return s.stored(it), nil
}

// finish brings the action that this call has just permitted to its end, or
// waits for a worker to do so.
func (s *Service) finish(ctx context.Context, w *waiter, sub Submission, wait time.Duration) (Submission, error) {
	var done Submission
	var err error
	if s.queued {
		sub.Message = messageRunning
		done, err = s.await(ctx, w, sub, wait)
	} else {
		done, err = s.processNow(ctx, sub.Intent)
	}
	if done.Evaluation.Decision == "" {
		done.Evaluation = sub.Evaluation
	}
	done.AuditError = cmp.Or(sub.AuditError, done.AuditError)
	done.ShadowMode = s.shadowMode
	return done, err
}
