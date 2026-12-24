package firewall

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
)

// detached returns a context that outlives the caller, with its own deadline if
// timeout is not zero. A caller that disconnects only stops waiting; it never
// stops committed work.
func detached(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx = context.WithoutCancel(ctx)
	if timeout == 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

// ExecutionBudget is the longest time an execution may take from the downstream
// call until its result is stored. Servers size their timeouts from it, so all tools
// have to be registered before.
func (s *Service) ExecutionBudget() time.Duration { return s.longestTimeout() + writeBackTimeout }

// ProcessingBudget is the longest time from the claim of an action until its result
// is stored. A worker that has to stop may need all of it.
func (s *Service) ProcessingBudget() time.Duration { return recheckTimeout + s.ExecutionBudget() }

// CheckTiming refuses settings that contradict ADR 0001 section 3. pickup is the
// longest time a worker takes to notice an action or a lost lease.
func CheckTiming(executionTimeout, credentialTTL, executionWindow, pickup time.Duration) error {
	if least := executionTimeout + maxStartDelay; credentialTTL < least {
		return fmt.Errorf("a credential lifetime of %s is too short: with an execution timeout of %s a running request needs at least %s",
			credentialTTL, executionTimeout, least)
	}
	if least := ports.DefaultRecheckLease + pickup; executionWindow < least {
		return fmt.Errorf("an execution window of %s is too short: an action whose worker died can be claimed again only after %s", executionWindow, least)
	}
	return nil
}

// Drain waits until no submission, approval, review or worker step is running.
// The HTTP server cannot do this alone: an MCP request ends when its client
// leaves, while the execution it started goes on.
func (s *Service) Drain(ctx context.Context) error { return s.running.wait(ctx) }

type inflight struct {
	mu   sync.Mutex
	n    int
	idle chan struct{} // set while somebody waits, closed when n reaches zero
}

func (f *inflight) begin() (end func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.n--
		if f.n == 0 && f.idle != nil {
			close(f.idle)
			f.idle = nil
		}
	}
}

func (f *inflight) wait(ctx context.Context) error {
	f.mu.Lock()
	if f.n == 0 {
		f.mu.Unlock()
		return nil
	}
	if f.idle == nil {
		f.idle = make(chan struct{})
	}
	idle := f.idle
	f.mu.Unlock()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
