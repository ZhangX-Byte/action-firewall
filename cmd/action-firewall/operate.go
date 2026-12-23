package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"action-firewall/internal/audit"
	"action-firewall/internal/ports"
	"action-firewall/internal/storage/mysql"
)

func openDatabase(ctx context.Context) (*sql.DB, error) {
	dsn := os.Getenv("ACTION_FIREWALL_MYSQL_DSN")
	if dsn == "" {
		return nil, errors.New("ACTION_FIREWALL_MYSQL_DSN is required")
	}
	return mysql.Open(ctx, dsn)
}

func runMigrate(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("migrate", flag.ContinueOnError)
	dir := flags.String("migrations", envOr("ACTION_FIREWALL_MIGRATIONS_DIR", "migrations"), "SQL migrations directory")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("migrate takes no arguments")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	db, err := openDatabase(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	applied, err := mysql.AutoMigrate(ctx, db, *dir)
	if err != nil {
		return err
	}
	for _, m := range applied {
		fmt.Fprintln(out, "applied", m.Name)
	}
	fmt.Fprintf(out, "schema is up to date, %d new migrations\n", len(applied))
	return nil
}

// Exit codes of audit verify.
const (
	exitBrokenChain = 1
	exitUnverified  = 2
)

func runAudit(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "verify" {
		return errors.New("usage: action-firewall audit verify [-tenant ID [-action ID]]")
	}
	flags := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	tenant := flags.String("tenant", "", "verify only this tenant")
	action := flags.String("action", "", "verify only this action of the tenant")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return &exitError{exitUnverified, err}
	}
	if flags.NArg() != 0 || *action != "" && *tenant == "" {
		return &exitError{exitUnverified, errors.New("audit verify takes no arguments, and -action needs -tenant")}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	db, err := openDatabase(ctx)
	if err != nil {
		return &exitError{exitUnverified, err}
	}
	defer db.Close()
	return verifyAudit(ctx, mysql.New(db), *tenant, *action, out)
}

// verifyAudit reads every chain it is asked about, also after a break: an
// investigation needs to know all of them.
func verifyAudit(ctx context.Context, log ports.AuditLog, tenant, action string, out io.Writer) error {
	chains, events, broken := 0, uint64(0), 0
	verify := func(head audit.ChainHead) error {
		end, err := verifyChain(ctx, log, head.TenantID, head.ActionID)
		if err != nil && !errors.Is(err, audit.ErrBrokenChain) {
			return err
		}
		if err == nil && end.Seq < head.Seq {
			err = fmt.Errorf("%w: %s/%s has %d of %d events", audit.ErrBrokenChain, head.TenantID, head.ActionID, end.Seq, head.Seq)
		}
		if err != nil {
			broken++
			fmt.Fprintln(out, err)
		}
		if end.Seq > 0 || err != nil {
			chains++
		}
		events += end.Seq
		return nil
	}

	var err error
	if action != "" {
		err = verify(audit.ChainHead{TenantID: tenant, ActionID: action})
	} else {
		err = eachChain(ctx, log, tenant, verify)
	}
	if err != nil {
		return &exitError{exitUnverified, fmt.Errorf("audit verify stopped after %d chains, %d of them broken: %w", chains, broken, err)}
	}
	fmt.Fprintf(out, "%d chains with %d events verified, %d broken\n", chains, events, broken)
	switch {
	case broken > 0:
		return &exitError{exitBrokenChain, fmt.Errorf("%d audit chains are broken", broken)}
	case chains == 0 && tenant != "":
		return &exitError{exitUnverified, errors.New("nothing was verified: there are no events of this tenant or action")}
	}
	return nil
}

// eachChain visits the chains of one tenant, or of all if it is empty.
func eachChain(ctx context.Context, log ports.AuditLog, tenant string, visit func(audit.ChainHead) error) error {
	after := audit.ChainHead{TenantID: tenant}
	for {
		heads, err := log.AuditHeads(ctx, after, ports.MaxBatch)
		if err != nil {
			return err
		}
		for _, head := range heads {
			if tenant != "" && head.TenantID != tenant {
				return nil
			}
			if err := visit(head); err != nil {
				return err
			}
		}
		if len(heads) < ports.MaxBatch {
			return nil
		}
		after = heads[len(heads)-1]
	}
}

// verifyChain returns the last good head.
func verifyChain(ctx context.Context, log ports.AuditLog, tenant, action string) (audit.ChainHead, error) {
	var head audit.ChainHead
	for {
		records, err := log.AuditChain(ctx, tenant, action, head.Seq, ports.MaxBatch)
		if err != nil {
			return head, err
		}
		if head, err = audit.VerifyChain(head, records); err != nil || len(records) < ports.MaxBatch {
			return head, err
		}
	}
}
