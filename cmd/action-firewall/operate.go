package main

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/ZhangX-Byte/action-firewall/internal/anchor"
	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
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
	if err := mysql.New(db).Ready(ctx); err != nil {
		return fmt.Errorf("schema is not ready; use the migrations directory shipped with this binary (-migrations): %w", err)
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
		return errors.New("usage: action-firewall audit verify [-anchors DIR | -tenant ID [-action ID]]")
	}
	flags := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	tenant := flags.String("tenant", "", "verify only this tenant")
	action := flags.String("action", "", "verify only this action of the tenant")
	copies := flags.String("anchors", "", "also compare the audit anchors with their copy in this directory")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return &exitError{exitUnverified, err}
	}
	if *copies != "" && *tenant != "" {
		return &exitError{exitUnverified, errors.New("-anchors cannot be used with -tenant: an anchor covers all tenants")}
	}
	var dir *anchor.Dir
	if *copies != "" {
		var err error
		if dir, err = anchor.OpenDir(*copies); err != nil {
			return &exitError{exitUnverified, fmt.Errorf("-anchors: %w", err)}
		}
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
	store := mysql.New(db)
	err = verifyAudit(ctx, store, *tenant, *action, out)
	var known *exitError
	if *tenant != "" || err != nil && (!errors.As(err, &known) || known.code != exitBrokenChain) {
		return err
	}
	return cmp.Or(err, verifyAnchors(ctx, store, dir, out))
}

// verifyAnchors finds what a chain cannot show itself: that its end or all of it is gone,
// or that it was written anew. dir may be nil.
func verifyAnchors(ctx context.Context, store anchor.Store, dir *anchor.Dir, out io.Writer) error {
	c := &anchor.Checker{Store: store, Found: func(detail string) { fmt.Fprintln(out, detail) }}
	err := c.All(ctx)
	var compared uint64
	missing := ""
	if err == nil && dir != nil {
		compared, missing, err = c.Compare(ctx, dir)
	}
	if err != nil {
		return &exitError{exitUnverified, fmt.Errorf("audit verify stopped after %d anchors with %d breaks: %w", c.Anchors, c.Breaks, err)}
	}
	fmt.Fprintf(out, "%d anchors verified, %d breaks\n", c.Anchors, c.Breaks)
	if dir != nil {
		fmt.Fprintf(out, "%d anchors are the same in the copy\n", compared)
	}
	switch {
	case c.Breaks > 0:
		return &exitError{exitBrokenChain, fmt.Errorf("the audit anchors show %d breaks", c.Breaks)}
	case missing != "":
		return &exitError{exitUnverified, errors.New(missing + ", so these were not compared")}
	case dir != nil && compared == 0:
		return &exitError{exitUnverified, errors.New("nothing was compared: there are no anchors in the copy")}
	}
	return nil
}

// verifyAudit reads every chain it is asked about, also after a break: an
// investigation needs to know all of them.
func verifyAudit(ctx context.Context, log ports.AuditLog, tenant, action string, out io.Writer) error {
	chains, events, broken := 0, uint64(0), 0
	verify := func(head audit.ChainHead) error {
		end, err := anchor.VerifyChain(ctx, log, audit.ChainHead{TenantID: head.TenantID, ActionID: head.ActionID}, 0)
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
