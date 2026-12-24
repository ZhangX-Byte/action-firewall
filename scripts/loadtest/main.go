// Command loadtest puts load on a gateway and checks that every action was executed at
// most once and that the limits held. See docs/operations/capacity.md.
//
//	loadtest -start bin/action-firewall -dsn "$DSN" -clients 32 -actions 5000
//	loadtest -write-setup DIR -backend-url http://127.0.0.1:8090
//	loadtest -setup DIR -gateway http://127.0.0.1:8080 -clients 32 -actions 5000
//
// Exit code 1 means that a promise was broken, 2 that the test could not be done.
package main

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/loadgen"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"

	driver "github.com/go-sql-driver/mysql"
)

var errBroken = errors.New("the gateway broke a promise")

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	err := run(ctx, os.Args[1:], os.Stdout)
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return
	}
	fmt.Fprintln(os.Stderr, "loadtest:", err)
	if errors.Is(err, errBroken) {
		os.Exit(1)
	}
	os.Exit(2)
}

type options struct {
	load                                loadgen.Load
	program, migrations, dir, write     string
	gateways, backendAddr, backendURL   string
	dsn                                 string
	apis, workers, concurrency, callers int
	limit                               int64
	poll                                time.Duration
	remote, asJSON                      bool
}

func run(ctx context.Context, args []string, out io.Writer) error {
	var o options
	f := flag.NewFlagSet("loadtest", flag.ContinueOnError)
	f.StringVar(&o.program, "start", "", "start this action-firewall binary for the test; needs -dsn")
	f.StringVar(&o.write, "write-setup", "", "only write the bundle and the settings for a gateway into this new directory")
	f.StringVar(&o.dir, "setup", "", "directory of -write-setup, for a gateway that runs with gateway.env")
	f.StringVar(&o.gateways, "gateway", "http://127.0.0.1:8080", "addresses of the gateway, separated by commas")
	f.StringVar(&o.backendAddr, "backend-addr", "127.0.0.1:8090", "where the downstream listens, which is part of this program")
	f.StringVar(&o.backendURL, "backend-url", "http://127.0.0.1:8090", "with -write-setup: how the gateway reaches the downstream")
	f.StringVar(&o.dsn, "dsn", "", "database of the gateway, for its counters; with -start an empty one named af_load_... (default ACTION_FIREWALL_MYSQL_DSN)")
	f.StringVar(&o.migrations, "migrations", "migrations", "SQL migrations, for -start")
	f.IntVar(&o.apis, "apis", 2, "API processes, for -start")
	f.IntVar(&o.workers, "workers", 2, "worker processes, for -start")
	f.IntVar(&o.concurrency, "worker-concurrency", 8, "ACTION_FIREWALL_WORKER_CONCURRENCY, for -start")
	f.DurationVar(&o.poll, "worker-poll", time.Second, "ACTION_FIREWALL_WORKER_POLL, for -start")
	f.IntVar(&o.callers, "callers", 50, "different callers, with their own limits")
	f.Int64Var(&o.limit, "limit", 0, "what a caller may refund in a day; 0 is so little that some actions are refused")
	f.IntVar(&o.load.Clients, "clients", 16, "clients that work at the same time")
	f.IntVar(&o.load.Actions, "actions", 2000, "different actions")
	f.Float64Var(&o.load.Approvals, "approvals", 0.2, "share of the actions that need an approval")
	f.Float64Var(&o.load.Repeats, "repeats", 0.2, "share of the actions that are submitted three times")
	f.Float64Var(&o.load.Losses, "losses", 0.01, "share of the actions whose answer is lost")
	f.Float64Var(&o.load.Hot, "hot", 0.1, "share of the actions that belong to one caller")
	f.DurationVar(&o.load.Delay, "delay", 20*time.Millisecond, "how long the downstream takes")
	f.DurationVar(&o.load.Settle, "settle", 3*time.Minute, "how long to wait for the last results")
	f.Uint64Var(&o.load.Seed, "seed", 1, "of the random choices")
	f.BoolVar(&o.remote, "allow-remote", false, "accept a gateway, database or listener that is not on this machine; never one of production")
	f.BoolVar(&o.asJSON, "json", false, "print the report as JSON")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() > 0 {
		return errors.New("there are only flags")
	}
	// Not the default of the flag: the usage would print the password.
	o.dsn = cmp.Or(o.dsn, os.Getenv("ACTION_FIREWALL_MYSQL_DSN"))
	modes := 0
	for _, mode := range []string{o.program, o.write, o.dir} {
		if mode != "" {
			modes++
		}
	}
	if modes != 1 {
		return errors.New("exactly one of -start, -write-setup and -setup is needed")
	}
	if o.limit == 0 {
		// About what an average caller asks for, so that some ask for too much.
		average := 100 + int64(500*o.load.Approvals)
		o.limit = max(1000, average*int64(o.load.Actions)/int64(max(o.callers, 1)))
	}
	if o.write != "" {
		s, err := loadgen.NewSetup(o.backendURL, o.callers, o.limit)
		if err != nil {
			return err
		}
		if err := s.Write(o.write); err != nil {
			return err
		}
		fmt.Fprintf(out, "start the gateway with the settings in %s/gateway.env and with ACTION_FIREWALL_MYSQL_DSN\n", o.write)
		return nil
	}
	return o.test(ctx, out)
}

func (o *options) check() error {
	if o.remote {
		return nil
	}
	addresses := []string{o.backendAddr}
	if o.program == "" {
		addresses = append(addresses, strings.Split(o.gateways, ",")...)
	}
	if o.dsn != "" {
		cfg, err := driver.ParseDSN(o.dsn)
		if err != nil {
			return errors.New("the DSN cannot be read")
		}
		if cfg.Net == "tcp" {
			addresses = append(addresses, cfg.Addr)
		}
	}
	for _, address := range addresses {
		if err := loadgen.CheckLoopback(address); err != nil {
			return fmt.Errorf("%w; -allow-remote accepts it", err)
		}
	}
	return nil
}

func (o *options) test(ctx context.Context, out io.Writer) (err error) {
	if err := o.check(); err != nil {
		return err
	}
	var setup loadgen.Setup
	var installation *loadgen.Installation
	if o.program == "" {
		if setup, err = loadgen.ReadSetup(o.dir); err != nil {
			return err
		}
		for _, g := range strings.Split(o.gateways, ",") {
			if u, err := url.Parse(strings.TrimSpace(g)); err != nil || u.Host == "" {
				return fmt.Errorf("%q is not the address of a gateway", g)
			}
			o.load.Gateways = append(o.load.Gateways, strings.TrimRight(strings.TrimSpace(g), "/"))
		}
	} else {
		if o.dsn == "" || o.apis < 1 || o.workers < 1 {
			return errors.New("-start needs -dsn, an API and a worker")
		}
		// err has to be that of the function: the deferred call below looks at it.
		var port, dir string
		if _, port, err = net.SplitHostPort(o.backendAddr); err != nil {
			return err
		}
		if setup, err = loadgen.NewSetup("http://127.0.0.1:"+port, o.callers, o.limit); err != nil {
			return err
		}
		setup.Settings = map[string]string{"ACTION_FIREWALL_WORKER_CONCURRENCY": strconv.Itoa(o.concurrency), "ACTION_FIREWALL_WORKER_POLL": o.poll.String()}
		if dir, err = os.MkdirTemp("", "af-load-"); err != nil {
			return err
		}
		if err := setup.Write(dir); err != nil {
			return err
		}
		installation = &loadgen.Installation{Program: o.program, Migrations: o.migrations, Dir: dir, Setup: setup, DSN: o.dsn}
		defer func() {
			err = errors.Join(err, installation.StopAll())
			if err == nil {
				err = os.RemoveAll(dir)
			} else {
				fmt.Fprintln(out, "the logs of the gateway are in", dir)
			}
		}()
	}
	backend, err := setup.Listen(o.backendAddr)
	if err != nil {
		return err
	}
	defer backend.Close()
	if installation != nil {
		if err := loadgen.OwnDatabase(ctx, o.dsn); err != nil {
			return err
		}
		if err := installation.Migrate(); err != nil {
			return err
		}
		for i := range o.apis + o.workers {
			role := "api"
			if i >= o.apis {
				role = "worker"
			}
			p, err := installation.Start(ctx, role)
			if err != nil {
				return err
			}
			if role == "api" {
				o.load.Gateways = append(o.load.Gateways, p.URL)
			}
		}
	}

	var db *sql.DB
	var before loadgen.DatabaseReport
	if o.dsn != "" {
		if db, err = mysql.Open(ctx, o.dsn); err != nil {
			return err
		}
		defer db.Close()
		if before, err = loadgen.Counters(ctx, db); err != nil {
			return err
		}
	}
	report, err := loadgen.Run(ctx, setup, o.load, backend.Backend)
	if err != nil {
		return err
	}
	if db != nil {
		after, err := loadgen.Counters(ctx, db)
		if err != nil {
			return err
		}
		stats := after.Since(before, report.Actions)
		if stats.TopUsage, err = loadgen.CheckLedger(ctx, db, setup.ActorLimit); err != nil {
			report.Problems = append(report.Problems, err.Error())
		}
		report.Database = &stats
	}
	if installation != nil {
		if _, err := installation.Do("audit", "verify"); err != nil {
			report.Problems = append(report.Problems, err.Error())
		}
	}
	if o.asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		o.print(out, report)
	}
	if len(report.Problems) > 0 {
		return fmt.Errorf("%w: %d problems", errBroken, len(report.Problems))
	}
	return nil
}

func (o *options) print(out io.Writer, r loadgen.Report) {
	fmt.Fprintf(out, "%d clients, %d actions in %s: %.1f actions/s\n", o.load.Clients, r.Actions, r.Duration.Round(time.Millisecond), r.PerSecond)
	fmt.Fprintf(out, "succeeded %d, refused or rejected %d (submissions over the limit: %d), failed or expired %d, undecided %d\n", r.Succeeded, r.Rejected, r.Limited, r.Failed, r.Undecided)
	fmt.Fprintf(out, "submit           %s\napprove          %s\npermit to result %s\n", r.Submit, r.Approve, r.Execute)
	fmt.Fprintf(out, "replays %d, calls tried again %d\n", r.Replays, r.Retries)
	for _, kind := range slices.Sorted(maps.Keys(r.Errors)) {
		fmt.Fprintf(out, "  %5d x %s\n", r.Errors[kind], kind)
	}
	if d := r.Database; d != nil {
		deadlocks := "unknown"
		if d.Deadlocks != nil {
			deadlocks = strconv.FormatInt(*d.Deadlocks, 10)
		}
		fmt.Fprintf(out, "database: %d lock waits (%dms together), deadlocks %s, %d commits, %.0f statements per action, highest sum of a limit %d\n",
			d.LockWaits, d.LockWaitMS, deadlocks, d.Commits, d.PerAction, d.TopUsage)
	}
	if len(r.Problems) == 0 {
		fmt.Fprintln(out, "ok: every action was executed at most once, and the limits held")
	}
	for _, problem := range r.Problems {
		fmt.Fprintln(out, "PROBLEM:", problem)
	}
}
