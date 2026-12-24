package faulttest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
)

const anchorCommit = "INSERT INTO audit_anchors "

// past makes the installation look some hours old: one chain goes on in each of them and
// one is new, and only the first has an anchor. The others can be closed now. It returns
// the start of the first hour.
func (in *install) past(hours int) time.Time {
	in.t.Helper()
	first := time.Now().UTC().Add(-ports.AnchorDelay).Truncate(time.Hour).Add(-time.Duration(hours) * time.Hour)
	for h := range hours {
		hour := first.Add(time.Duration(h) * time.Hour)
		for _, chain := range []string{"past_long", fmt.Sprintf("past_%d", h)} {
			in.happened(in.store, chain, hour.Add(time.Minute))
		}
		if h == 0 {
			in.closes(hour)
		}
	}
	return first
}

func (in *install) happened(store *mysql.Store, chain string, at time.Time) {
	in.t.Helper()
	if err := store.AppendAudit(in.t.Context(), audit.Event{EventType: "test.past", OccurredAt: at, TenantID: tenant, ActionID: chain}); err != nil {
		in.t.Error(err)
	}
}

// closes makes the anchor of an hour as soon as a worker could have done it.
func (in *install) closes(hour time.Time) {
	in.t.Helper()
	a, closed, err := in.store.CloseAnchor(in.t.Context(), ports.CloseAnchorInput{Now: hour.Add(time.Hour + ports.AnchorDelay)})
	if err != nil || !closed || !a.Hour.Equal(hour) {
		in.t.Fatalf("the anchor of %s = %+v, %v, %v", hour, a, closed, err)
	}
}

func (in *install) anchors() []ports.Anchor {
	in.t.Helper()
	all, err := in.store.ListAnchors(in.t.Context(), time.Time{}, ports.MaxBatch)
	if err != nil {
		in.t.Fatal(err)
	}
	return all
}

func (in *install) hasAnchors(n int, limit time.Duration) {
	in.t.Helper()
	eventually(in.t, limit, fmt.Sprintf("%d hours have an anchor", n), func() error {
		if got := len(in.anchors()); got < n { // the clock may have reached the next hour
			return fmt.Errorf("%d have", got)
		}
		return nil
	})
}

// verifyAnchors: there is one for every hour, and each event before the end of the last one
// is in exactly one of them.
func (in *install) verifyAnchors() {
	in.t.Helper()
	all := in.anchors()
	for i := 1; i < len(all); i++ {
		if !all[i].Hour.Equal(all[i-1].Hour.Add(time.Hour)) {
			in.t.Errorf("after hour %s comes %s", all[i-1].Hour, all[i].Hour)
		}
	}
	if n := in.number(`SELECT COUNT(*) FROM audit_events e WHERE occurred_at < ? AND NOT EXISTS
(SELECT 1 FROM audit_anchor_chains c WHERE c.tenant_id = e.tenant_id AND c.action_id = e.action_id AND c.last_seq >= e.seq)`, all[len(all)-1].Hour.Add(time.Hour)); n > 0 {
		in.t.Errorf("%d events are in no anchor", n)
	}
	if n := in.number(`SELECT COUNT(*) FROM (SELECT 1 FROM audit_anchor_chains GROUP BY tenant_id, action_id HAVING SUM(events) <> MAX(last_seq)) t`); n > 0 {
		in.t.Errorf("the anchors of %d chains count their events wrongly", n)
	}
}

// lines returns the hours of the complete lines of the copy in the order of the files. Two
// workers that write at the same moment may both write a line, which is no break. So an hour
// that was there before does not count; audit verify looks whether both lines say the same.
func lines(t *testing.T, dir string) (hours []time.Time) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	for _, name := range files {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for line := range bytes.Lines(raw) {
			var a ports.Anchor
			if bytes.HasSuffix(line, []byte("\n")) && json.Unmarshal(line, &a) == nil && !slices.ContainsFunc(hours, a.Hour.Equal) {
				hours = append(hours, a.Hour)
			}
		}
	}
	return hours
}

// copied waits for the copy of the first n anchors and compares it with the program.
func (in *install) copied(dir string, n int, limit time.Duration) {
	in.t.Helper()
	eventually(in.t, limit, "the copy is complete", func() error {
		if got := len(lines(in.t, dir)); got < n {
			return fmt.Errorf("%d of %d anchors", got, n)
		}
		return nil
	})
	if hours := lines(in.t, dir); !slices.IsSortedFunc(hours, time.Time.Compare) {
		in.t.Errorf("the copy is not in order: %v", hours)
	}
	if out, code := in.command("audit", "verify", "-anchors", dir); code != 0 {
		in.t.Errorf("audit verify = %d %s", code, out)
	}
}

// The host of a worker disappears at the COMMIT of an anchor, which holds the lock of the
// job. Actions go on, and the others close all missed hours once MySQL gives it up.
func TestHostLostDuringAnAnchor(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	in.past(6)
	link := newProxy(t, in.dsn)
	f := link.add(fault{sent: []string{anchorCommit}, at: "COMMIT", freeze: true, vanish: true})
	lost := in.serve("worker", link)
	happens(t, "the loss", f.hit)
	lost.kill()
	since := time.Now()
	api := in.serve("api", nil)
	in.serve("worker", nil)
	in.serve("worker", nil)
	in.order("order_meanwhile", 100, 0).mustSubmit(t, api, 20, 200)
	if n := len(in.anchors()); n != 1 && time.Since(since) < 45*time.Second {
		t.Errorf("%d anchors although somebody else has the lock", n)
	}
	in.hasAnchors(6, 3*time.Minute)
	t.Logf("all hours were closed %s after the loss", time.Since(since).Round(time.Second))
	in.verifyAnchors()
	in.settle(recoveryTime)
	in.verify()
}

// A transaction is still open when the anchor of its hour is closed. Its event is in the
// next one.
func TestAnOpenTransactionIsInTheNextAnchor(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{})
	first := in.past(3)
	link := newProxy(t, in.dsn)
	db, err := mysql.Open(t.Context(), link.dsn(t, in.dsn))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	commit := make(chan struct{})
	f := link.add(fault{sent: []string{"past_late"}, at: "COMMIT", wait: commit})
	appended := make(chan struct{})
	go func() {
		defer close(appended)
		in.happened(mysql.New(db), "past_late", first.Add(time.Hour+5*time.Minute))
	}()
	happens(t, "the append", f.hit)
	in.closes(first.Add(time.Hour))
	close(commit)
	happens(t, "the end of the append", appended)
	in.closes(first.Add(2 * time.Hour))
	if n := in.number(`SELECT COUNT(*) FROM audit_anchor_chains WHERE action_id = 'past_late' AND hour = ?`, first.Add(2*time.Hour)); n != 1 {
		t.Errorf("%d lines in the next anchor", n)
	}
	in.verifyAnchors()
	if out, code := in.command("audit", "verify"); code != 0 {
		t.Errorf("audit verify = %d %s", code, out)
	}
}

// A worker dies between the COMMIT of an anchor and its line in the copy, or in the middle
// of the line. The next one completes the directory.
func TestKilledBeforeTheCopyOfAnAnchor(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_ANCHOR_DIR="+dir)
	in.past(5)
	link := newProxy(t, in.dsn)
	f := link.add(fault{sent: []string{anchorCommit}, at: "COMMIT", after: true, freeze: true})
	killed := in.serve("worker", link)
	happens(t, "an anchor", f.hit)
	killed.kill()
	if n, copies := len(in.anchors()), len(lines(t, dir)); n != 2 || copies != 0 {
		t.Fatalf("%d anchors and %d lines when it died", n, copies)
	}
	next := in.serve("worker", nil)
	in.copied(dir, 5, 30*time.Second)
	next.kill()

	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	slices.Sort(files)
	last := files[len(files)-1]
	info, err := os.Stat(last)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(last, info.Size()-20); err != nil {
		t.Fatal(err)
	}
	in.serve("worker", nil)
	in.copied(dir, 5, 150*time.Second) // whoever has not closed an anchor waits a minute
	in.verifyAnchors()
}

// The directory of the copy disappears under a running worker. The metrics tell, actions go
// on, and the copy that comes back is completed in order.
func TestTheAnchorDirectoryDisappears(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dir, away := filepath.Join(root, "anchors"), filepath.Join(root, "away")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	in := newInstall(t, rules{}, "ACTION_FIREWALL_ANCHOR_DIR="+dir, "ACTION_FIREWALL_METRICS_ADDR=127.0.0.1:0")
	in.past(4)
	worker, api := in.serve("worker", nil), in.serve("api", nil)
	in.copied(dir, 4, 30*time.Second)
	if err := os.Rename(dir, away); err != nil {
		t.Fatal(err)
	}
	const failed = `action_firewall_job_failures_total{task="anchors"}`
	before := worker.metric(t, failed)
	eventually(t, 150*time.Second, "the failure is counted", func() error {
		if worker.metric(t, failed) == before {
			return errors.New("it is not")
		}
		return nil
	})
	in.order("order_meanwhile", 100, 0).mustSubmit(t, api, 20, 200)

	// It comes back as it was after the first line, as if the others had failed.
	files, _ := filepath.Glob(filepath.Join(away, "*.jsonl"))
	slices.Sort(files)
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	head, _, _ := strings.Cut(string(raw), "\n")
	for _, name := range files {
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(files[0], []byte(head+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(away, dir); err != nil {
		t.Fatal(err)
	}
	in.copied(dir, 4, 150*time.Second)
	in.settle(recoveryTime)
	in.verify()
}

// The daily verification of a worker outlives its lease, or its worker dies. Nobody else
// starts before the lease ends, and a result that comes too late is not stored.
func TestTheVerifierLosesItsLease(t *testing.T) {
	t.Parallel()
	in := newInstall(t, rules{})
	for first, h := in.past(3), 1; h < 3; h++ {
		in.closes(first.Add(time.Duration(h) * time.Hour))
	}
	const reads = "FROM audit_anchor_chains c FORCE INDEX (uq_anchor_line)"
	leaseEnds := func() {
		if _, err := in.db.Exec(`UPDATE audit_jobs SET lease_until = UTC_TIMESTAMP(6) - INTERVAL 1 SECOND WHERE job = 'verification'`); err != nil {
			t.Fatal(err)
		}
	}
	finished := func() (v ports.Verification) {
		t.Helper()
		eventually(t, 20*time.Second, "a verification ends", func() (err error) {
			var found bool
			if v, found, err = in.store.LastVerification(t.Context()); err == nil && !found {
				err = errors.New("none has")
			}
			return err
		})
		if !v.Complete || v.Breaks != 0 {
			t.Errorf("verified: %+v", v)
		}
		return v
	}
	idle := func(why string) {
		t.Helper()
		p := in.serve("worker", nil)
		time.Sleep(3 * time.Second)
		if _, found, err := in.store.LastVerification(t.Context()); found || err != nil {
			t.Errorf("verified although %s (%v)", why, err)
		}
		p.kill()
	}

	link, wake := newProxy(t, in.dsn), make(chan struct{})
	f := link.add(fault{at: reads, wait: wake})
	slow := in.serve("worker", link)
	happens(t, "a verification", f.hit)
	idle("somebody is at it")
	leaseEnds()
	other := in.serve("worker", nil)
	v := finished()
	other.kill()
	close(wake)
	eventually(t, 20*time.Second, "the late one notices it", func() error {
		if !strings.Contains(slow.logs.String(), "does not verify any more") {
			return errors.New("it does not")
		}
		return nil
	})
	if got := finished(); got != v {
		t.Errorf("the result %+v was replaced by %+v", v, got)
	}
	slow.kill()

	if _, err := in.db.Exec(`UPDATE audit_jobs SET finished_at = NULL, result = NULL WHERE job = 'verification'`); err != nil { // a day later
		t.Fatal(err)
	}
	f = link.add(fault{at: reads, freeze: true})
	victim := in.serve("worker", link)
	happens(t, "another verification", f.hit)
	victim.kill()
	idle("the lease of a dead worker goes on")
	leaseEnds()
	in.serve("worker", nil)
	finished()
}

// An execution that nobody disturbs, while everything above happens at once.
func TestAnchorsNextToActions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	in := newInstall(t, rules{}, "ACTION_FIREWALL_ANCHOR_DIR="+dir, "ACTION_FIREWALL_SYNC_WAIT=0s")
	in.past(30)
	link := newProxy(t, in.dsn)
	api := in.serve("api", nil)
	stop := in.stream(api, "busy")
	defer stop()
	for i := range 6 {
		f := link.add(fault{sent: []string{anchorCommit}, at: "COMMIT", skip: i, after: i%2 == 0, freeze: true})
		victim := in.begin("worker", link)
		happens(t, "an anchor", f.hit)
		victim.kill()
		link.clear()
		// Whoever finds the job locked looks again after a minute, and MySQL needs a moment to
		// notice who has died.
		eventually(t, 20*time.Second, "the lock of the job ends", func() error {
			_, err := in.db.Exec(`SELECT job FROM audit_jobs FOR UPDATE NOWAIT`)
			return err
		})
	}
	in.serve("worker", nil)
	in.serve("worker", nil)
	in.copied(dir, 30, 150*time.Second)
	if most := stop(); most > 2*time.Second {
		t.Errorf("a submission took %s", most)
	}
	in.verifyAnchors()
	in.settle(recoveryTime)
	lost := 0
	for _, it := range in.allIntents() {
		switch {
		case it.State == staging.Failed && it.FailureClass == staging.FailureNotApplied:
			lost++ // the worker has died just before it sent the action
		case it.State != staging.Succeeded:
			t.Errorf("%s is %s %s %s", it.ActionID, it.State, it.FailureClass, it.FailureReason)
		}
	}
	t.Logf("%d actions were not sent before their worker died", lost)
	in.verify()
}
