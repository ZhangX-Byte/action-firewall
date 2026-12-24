// Command voucher-service is a complete service behind Action Firewall: it sends vouchers
// to customers. It answers what the rules need to know, applies a permitted voucher exactly
// once and can say later what became of it. README.md says how to run it.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/ZhangX-Byte/action-firewall/sdk"
)

// store is what the service needs from its database, besides the memory of executions.
type store interface {
	sdk.Ledger
	// customer returns a version that changes with the customer, and sdk.ErrNotFound for
	// one that does not exist.
	customer(ctx context.Context, tenant, id string) (customer, error)
	// send stores the voucher and the end of the execution in one transaction.
	send(ctx context.Context, e sdk.Execution, amount int, reason string) (result map[string]any, err error)
}

type customer struct {
	version  string
	active   bool
	problems []string
}

func main() {
	if err := run(); err != nil {
		slog.Error("voucher-service stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var s store = newMemoryStore()
	if dsn := os.Getenv("VOUCHER_DSN"); dsn != "" {
		db, err := openMySQL(ctx, dsn)
		if err != nil {
			return err
		}
		defer db.db.Close()
		s = db
	} else {
		slog.Warn("VOUCHER_DSN is not set: everything is forgotten when the service stops, so this is only for trying it")
	}
	keys, err := sdk.NewKeys(os.Getenv("VOUCHER_CREDENTIAL_SECRET"), os.Getenv("VOUCHER_CREDENTIAL_SECRET_PREVIOUS"))
	if err != nil {
		return fmt.Errorf("VOUCHER_CREDENTIAL_SECRET: %w", err)
	}
	handler, err := newHandler(s, keys, os.Getenv("VOUCHER_FACT_TOKEN"))
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: cmp.Or(os.Getenv("VOUCHER_ADDR"), "127.0.0.1:9100"), Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		// Executions that have begun are finished: they last as long as a credential at most.
		end, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_ = srv.Shutdown(end)
	}()
	slog.Info("voucher-service listens", "address", srv.Addr, "key_ids", keys.IDs())
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func newHandler(s store, keys *sdk.Keys, factToken string) (http.Handler, error) {
	facts, err := sdk.FactProvider{Token: factToken, Lookup: func(ctx context.Context, q sdk.FactsRequest) (sdk.Facts, error) {
		var arguments struct {
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(q.Arguments, &arguments); err != nil {
			return sdk.Facts{}, err
		}
		c, err := s.customer(ctx, q.TenantID, q.Target.ID)
		if err != nil {
			return sdk.Facts{}, err
		}
		return sdk.Facts{Version: c.version, Values: map[string]any{
			"customer_active":  c.active,
			"reason_confirmed": slices.Contains(c.problems, arguments.Reason),
		}}, nil
	}}.Handler()
	if err != nil {
		return nil, fmt.Errorf("VOUCHER_FACT_TOKEN: %w", err)
	}
	execute, query, err := sdk.Executor{Keys: keys, Ledger: s, Execute: func(ctx context.Context, e sdk.Execution) (any, error) {
		var arguments struct {
			Amount int    `json:"amount"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(e.Arguments, &arguments); err != nil || arguments.Amount <= 0 || e.Tool.Name != "send_voucher" {
			return nil, sdk.Refuse("not a voucher")
		}
		return s.send(ctx, e, arguments.Amount, arguments.Reason)
	}}.Handlers()
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/facts", facts)
	mux.Handle("/execute", execute)
	mux.Handle("/query", query)
	return mux, nil
}
