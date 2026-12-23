// Command rehearse-restore goes through a backup, further work, the loss of the database,
// a restore and the start afterwards, and checks that nothing is executed twice. See
// docs/operations/backup-restore.md. It needs mysqldump and mysql, with -point-in-time
// also mysqlbinlog, and it DROPS the database of the DSN, which has to be empty and named
// af_rehearse_...
//
//	rehearse-restore -program bin/action-firewall -dsn "$DSN"
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/ZhangX-Byte/action-firewall/internal/loadgen"

	driver "github.com/go-sql-driver/mysql"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "rehearse-restore:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) (err error) {
	f := flag.NewFlagSet("rehearse-restore", flag.ContinueOnError)
	program := f.String("program", "bin/action-firewall", "the action-firewall binary")
	dsn := f.String("dsn", "", "an empty database named af_rehearse_...; it is dropped (default ACTION_FIREWALL_MYSQL_DSN)")
	migrations := f.String("migrations", "migrations", "SQL migrations")
	point := f.Bool("point-in-time", false, "return to a moment after the backup, with the binary log")
	unguarded := f.Bool("unguarded", false, "skip the protection after the restore and expect that actions are sent twice")
	remote := f.Bool("allow-remote", false, "accept a database that is not on this machine; never one of production")
	if err := f.Parse(args); err != nil {
		return err
	}
	// Not the default of the flag: the usage would print the password.
	*dsn = cmp.Or(*dsn, os.Getenv("ACTION_FIREWALL_MYSQL_DSN"))
	cfg, err := driver.ParseDSN(*dsn)
	if *dsn == "" || err != nil {
		return errors.New("-dsn is missing or cannot be read")
	}
	if !*remote {
		if err := loadgen.CheckLoopback(cfg.Addr); err != nil {
			return fmt.Errorf("%w; -allow-remote accepts it", err)
		}
	}
	if err := loadgen.OwnDatabase(ctx, *dsn); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "af-rehearse-")
	if err != nil {
		return err
	}
	defer func() {
		if err == nil {
			err = os.RemoveAll(dir)
		} else {
			fmt.Fprintln(out, "the logs and the dump are in", dir)
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	setup, err := loadgen.NewSetup("http://"+ln.Addr().String(), 5, 1_000_000)
	if err != nil {
		return err
	}
	backend, err := setup.ServeBackend(ln)
	if err != nil {
		return err
	}
	defer backend.Close()
	if err := setup.Write(dir); err != nil {
		return err
	}
	r := loadgen.Rehearsal{
		In:      &loadgen.Installation{Program: *program, Migrations: *migrations, Dir: dir, Setup: setup, DSN: *dsn},
		Backend: backend, Database: cfg.DBName, PointInTime: *point, Unguarded: *unguarded, Log: out,
		Copier: &loadgen.MySQLTools{DSN: *dsn, Dir: dir, PointInTime: *point},
	}
	err = r.Run(ctx)
	if *unguarded {
		if !errors.Is(err, loadgen.ErrSentTwice) {
			return fmt.Errorf("without the protection something had to be sent twice, but the result is: %v", err)
		}
		fmt.Fprintln(out, "as expected without the protection:", err)
		return nil
	}
	if err == nil {
		fmt.Fprintln(out, "the restore is rehearsed")
	}
	return err
}
