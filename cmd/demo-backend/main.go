// Command demo-backend runs an isolated, in-memory downstream business service
// for local and Docker Compose demonstrations of Action Firewall.
// It delegates all HTTP handling to the shared internal/demobackend package.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
)

func main() {
	addr := envOr("DEMO_BACKEND_ADDR", ":8090")
	factToken := strings.TrimSpace(os.Getenv("DEMO_FACT_TOKEN"))
	credSecret := []byte(os.Getenv("ACTION_FIREWALL_CREDENTIAL_SECRET"))
	if len(factToken) < 16 {
		slog.Error("DEMO_FACT_TOKEN must be configured with at least 16 characters")
		os.Exit(1)
	}
	if len(credSecret) < 32 {
		slog.Error("ACTION_FIREWALL_CREDENTIAL_SECRET must be configured with at least 32 bytes")
		os.Exit(1)
	}

	// The same settings as the gateway: during a rotation both secrets are accepted.
	ring, err := keys.NewRing(credSecret, []byte(os.Getenv("ACTION_FIREWALL_CREDENTIAL_SECRET_PREVIOUS")))
	if err != nil {
		slog.Error("ACTION_FIREWALL_CREDENTIAL_SECRET_PREVIOUS cannot be used", "error", err)
		os.Exit(1)
	}

	backend := demobackend.NewWithRounds(factToken, credSecret)
	backend.SetCredentialKeys(ring)
	srv := &http.Server{
		Addr:              addr,
		Handler:           backend.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		slog.Info("demo-backend listening", "addr", addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("demo-backend failed", "error", err)
			os.Exit(1)
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}
