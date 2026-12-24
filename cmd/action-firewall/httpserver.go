package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/worker"
)

const (
	// preparationTime covers what a request does before its execution starts,
	// above all reading facts.
	preparationTime = 50 * time.Second
	// shutdownMargin does the same for requests that are open at shutdown.
	shutdownMargin = 10 * time.Second
	// notifyCloseTimeout is for the notifications that are already under way.
	notifyCloseTimeout = 5 * time.Second
	// policiesCloseTimeout is for the last statistics of releases in shadow.
	policiesCloseTimeout = 5 * time.Second
)

// newHTTPServer applies the limits every public listener needs. budget is the
// longest time one execution may take.
func newHTTPServer(h http.Handler, budget time.Duration) *http.Server {
	return &http.Server{
		Handler:           keepStreamsOpen(h),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      budget + preparationTime,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
}

// keepStreamsOpen lifts the write deadline for MCP, whose responses may be
// streams without a useful upper bound.
func keepStreamsOpen(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		}
		next.ServeHTTP(w, r)
	})
}

// startWorker runs a worker until stop is called. stop returns when the worker
// has finished what it had claimed, or with an error when its ctx ends.
func startWorker(w *worker.Worker) (stop func(context.Context) error) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx)
	}()
	return func(limit context.Context) error {
		cancel()
		select {
		case <-done:
			return nil
		case <-limit.Done():
			return limit.Err()
		}
	}
}

// inBackground runs a job until stop is called, which waits for its end.
func inBackground(job func(context.Context)) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		job(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
}

// shutdown stops accepting requests, then waits for executions that no longer
// have a client. Open requests may still wait for the worker, so it goes on until
// they are answered. But it has to stop claiming early enough to finish what it
// has claimed; stopWorker is nil if there is none.
func shutdown(srv *http.Server, svc *firewall.Service, stopWorker func(context.Context) error, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if stopWorker == nil {
		stopWorker = func(context.Context) error { return nil }
	}
	answering, cancelAnswering := context.WithTimeout(ctx, shutdownMargin)
	defer cancelAnswering()
	httpErr := srv.Shutdown(answering)
	workerErr := stopWorker(ctx)
	if httpErr != nil {
		httpErr = srv.Shutdown(ctx)
	}
	return errors.Join(httpErr, workerErr, svc.Drain(ctx))
}

// waitBudget is the longest time a request may wait for a worker, which may run
// in another process.
func waitBudget(svc *firewall.Service, times timing) time.Duration {
	return max(svc.ExecutionBudget(), times.SyncWait)
}

// shutdownTimeout lets a worker finish what it has just claimed.
func shutdownTimeout(svc *firewall.Service, times timing) time.Duration {
	return max(svc.ProcessingBudget(), times.SyncWait) + shutdownMargin
}

// stopGrace is how long a supervisor has to wait before it kills the process.
func stopGrace(svc *firewall.Service, times timing) time.Duration {
	return shutdownTimeout(svc, times) + policiesCloseTimeout + notifyCloseTimeout
}
