package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"action-firewall/internal/firewall"
)

const (
	defaultSweepInterval = 15 * time.Second
	// preparationTime covers what a request does before its execution starts,
	// above all reading facts.
	preparationTime = 50 * time.Second
	// shutdownMargin does the same for requests that are open at shutdown.
	shutdownMargin = 10 * time.Second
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

// shutdown stops accepting requests, then waits for executions that no longer
// have a client.
func shutdown(srv *http.Server, svc *firewall.Service, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return errors.Join(srv.Shutdown(ctx), svc.Drain(ctx))
}

func sweepInterval() (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv("ACTION_FIREWALL_SWEEP_INTERVAL"))
	if raw == "" {
		return defaultSweepInterval, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("ACTION_FIREWALL_SWEEP_INTERVAL must be a positive duration such as 15s, got %q", raw)
	}
	return d, nil
}
