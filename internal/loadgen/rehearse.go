package loadgen

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// askFirst is the setting for the time after a restore, and askingLine what serve logs
// then. A gateway that does not know the setting ignores it, which must not go unnoticed.
const (
	askFirst   = "ACTION_FIREWALL_ASK_FIRST=true"
	askingLine = "asks the downstream before every execution"
)

// Copier makes a backup of a database and brings it back.
type Copier interface {
	Backup(ctx context.Context) error
	// Point names the present as the point in time that Restore returns to. It is
	// called only if the rehearsal is about one.
	Point(ctx context.Context) error
	// Restore fills the empty database.
	Restore(ctx context.Context) error
}

// Rehearsal goes through work, a backup, more work, the loss of the database, a restore
// and the start afterwards.
type Rehearsal struct {
	In          *Installation
	Backend     *Downstream
	Copier      Copier
	Database    string // its name
	PointInTime bool
	// Unguarded starts the workers after the restore as if nothing had happened. It shows
	// what the procedure is for, and must end with actions that were sent twice.
	Unguarded bool
	Log       io.Writer
}

// ErrSentTwice is what an unguarded rehearsal ends with.
var ErrSentTwice = errors.New("actions were sent again after the restore")

func (r *Rehearsal) say(format string, args ...any) { fmt.Fprintf(r.Log, format+"\n", args...) }

func is(name string, a answer, err error, want staging.State) error {
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if a.State != want {
		return fmt.Errorf("%s is %s %s, want %s", name, a.State, a.Reason, want)
	}
	return nil
}

// Run needs an empty database. It drops and creates it.
func (r *Rehearsal) Run(ctx context.Context) (err error) {
	in := r.In
	in.Setup.Settings = map[string]string{
		"ACTION_FIREWALL_WORKER_POLL": "200ms", "ACTION_FIREWALL_SWEEP_INTERVAL": "1s",
		"ACTION_FIREWALL_EXECUTION_WINDOW": "1h", // a queued action must survive the restore
	}
	defer func() { err = errors.Join(err, in.StopAll()) }()
	c := newClient(in.Setup, 4)
	if err := in.Migrate(); err != nil {
		return err
	}
	api, err := in.Start(ctx, "api")
	if err != nil {
		return err
	}
	worker, err := in.Start(ctx, "worker")
	if err != nil {
		return err
	}

	names := []string{"before", "queued", "waiting", "untouched", "after", "fresh"}
	orders := map[string]refund{}
	for i, name := range names {
		orders[name] = refund{order: "order_" + name, caller: i % in.Setup.Callers, amount: 100}
		r.Backend.AddOrder("order_"+name, callerID(i%in.Setup.Callers), 10_000)
	}
	for _, name := range []string{"waiting", "untouched"} { // these need an approval
		o := orders[name]
		o.amount = approveAbove + 100
		orders[name] = o
	}
	ids := map[string]string{}
	// reach waits for a state and submit brings an order there.
	reach := func(url, name string, want staging.State) error {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		a, err := c.follow(ctx, url, orders[name].caller, ids[name], func(st staging.State) bool { return st == want || final(st) })
		return is(name, a, err, want)
	}
	submit := func(url, name string, want staging.State) error {
		a, err := c.submit(ctx, url, orders[name])
		if err != nil {
			return err
		}
		ids[name] = a.ActionID
		return reach(url, name, want)
	}
	approve := func(url, name string, want staging.State) error {
		if _, err := c.approve(ctx, url, ids[name]); err != nil {
			return err
		}
		return reach(url, name, want)
	}
	type step struct {
		what string
		do   func() error
	}
	steps := func(all ...step) error {
		for _, s := range all {
			if err := s.do(); err != nil {
				return fmt.Errorf("%s: %w", s.what, err)
			}
			r.say("ok: %s", s.what)
		}
		return nil
	}

	if err := steps(
		step{"an action is executed", func() error { return submit(api.URL, "before", staging.Succeeded) }},
		step{"two actions wait for an approval", func() error {
			return errors.Join(submit(api.URL, "waiting", staging.PendingApproval), submit(api.URL, "untouched", staging.PendingApproval))
		}},
		step{"one is permitted, but no worker runs", func() error {
			if err := worker.Stop(); err != nil {
				return err
			}
			return submit(api.URL, "queued", staging.Approved)
		}},
		step{"backup", func() error { return r.Copier.Backup(ctx) }},
		step{"the queued action is executed after the backup", func() error {
			if worker, err = in.Start(ctx, "worker"); err != nil {
				return err
			}
			return reach(api.URL, "queued", staging.Succeeded)
		}},
	); err != nil {
		return err
	}
	if r.PointInTime {
		if err := steps(step{"the point in time to return to", func() error { return r.Copier.Point(ctx) }}); err != nil {
			return err
		}
	}
	if err := steps(
		step{"an action is approved and executed that the backup knows as waiting", func() error { return approve(api.URL, "waiting", staging.Succeeded) }},
		step{"an action is executed that the backup does not know", func() error { return submit(api.URL, "after", staging.Succeeded) }},
		step{"the gateway and the database are lost", func() error {
			api.Kill()
			worker.Kill()
			return r.drop(ctx)
		}},
		step{"restore", func() error { return r.Copier.Restore(ctx) }},
		step{"the schema is complete", in.Migrate},
		step{"the API starts alone and knows what it should", func() error {
			if api, err = in.Start(ctx, "api"); err != nil {
				return err
			}
			queued := staging.Approved
			if r.PointInTime {
				queued = staging.Succeeded
			}
			for name, want := range map[string]staging.State{"before": staging.Succeeded, "queued": queued, "waiting": staging.PendingApproval, "untouched": staging.PendingApproval} {
				a, err := c.status(ctx, api.URL, orders[name].caller, ids[name])
				if err := is(name, a, err, want); err != nil {
					return err
				}
			}
			if a, err := c.status(ctx, api.URL, orders["after"].caller, ids["after"]); err == nil {
				return fmt.Errorf("the lost action is known as %s", a.State)
			}
			return nil
		}},
	); err != nil {
		return err
	}

	guard, lost := []string{askFirst}, staging.Unknown
	if r.Unguarded {
		// The downstream answers a repeated key with the old receipt.
		guard, lost = nil, staging.Succeeded
	}
	if err := steps(
		step{"a worker starts", func() error {
			if worker, err = in.Start(ctx, "worker", guard...); err != nil {
				return err
			}
			if !r.Unguarded && worker.logged(askingLine) == "" {
				return fmt.Errorf("this gateway does not know %s", askFirst)
			}
			return nil
		}},
		step{fmt.Sprintf("actions that were executed after the backup end in %s", lost), func() error {
			if !r.PointInTime { // otherwise it is known
				if err := reach(api.URL, "queued", lost); err != nil {
					return err
				}
			}
			return errors.Join(approve(api.URL, "waiting", lost), submit(api.URL, "after", lost))
		}},
		step{"what was not executed goes on", func() error {
			return errors.Join(approve(api.URL, "untouched", staging.Succeeded), submit(api.URL, "fresh", staging.Succeeded))
		}},
		step{"a person confirms the others", func() error {
			for _, name := range names {
				a, err := c.status(ctx, api.URL, orders[name].caller, ids[name])
				if err != nil {
					return err
				}
				if a.State != staging.Unknown {
					continue
				}
				if _, err := c.review(ctx, api.URL, ids[name], "resolve-unknown",
					`{"outcome":"SUCCEEDED","reason":"executed before the restore","evidence_ref":"journal of the demo backend"}`); err != nil {
					return err
				}
			}
			return nil
		}},
		step{"every action is known again and blocks its repetition", func() error {
			for _, name := range names {
				a, err := c.submit(ctx, api.URL, orders[name])
				if err := is(name, a, err, staging.Succeeded); err != nil {
					return err
				}
				if !a.Replayed {
					return fmt.Errorf("%s was accepted again as %s", name, a.ActionID)
				}
			}
			return nil
		}},
		step{"the audit chains are intact", func() error { _, err := in.Do("audit", "verify"); return err }},
	); err != nil {
		return err
	}
	return r.verify(names)
}

// verify looks at what the downstream has seen of each order.
func (r *Rehearsal) verify(names []string) error {
	sent, applied := map[string]int{}, map[string]int{}
	journal := r.Backend.Journal()
	for _, e := range journal.Received {
		sent[e.TargetID]++
	}
	for _, e := range journal.Applied {
		applied[e.TargetID]++
	}
	var twice []string
	for _, name := range names {
		if n := applied["order_"+name]; n != 1 {
			return fmt.Errorf("%s was applied %d times", name, n)
		}
		if sent["order_"+name] > 1 {
			twice = append(twice, name)
		}
	}
	if len(twice) > 0 {
		slices.Sort(twice)
		return fmt.Errorf("%w: %s", ErrSentTwice, strings.Join(twice, ", "))
	}
	r.say("ok: every action was sent and applied exactly once")
	return nil
}

func (r *Rehearsal) drop(ctx context.Context) error {
	db, err := server(ctx, r.In.DSN)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "DROP DATABASE `"+r.Database+"`"); err != nil {
		return err
	}
	return createDatabase(ctx, db, r.Database)
}
