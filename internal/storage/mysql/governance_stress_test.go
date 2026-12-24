package mysql

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// governance is the part of stress in which policies, their versions and the
// idempotency secret change all the time.
type governance struct {
	known     atomic.Pointer[release.Head] // what the processes believe
	activated atomic.Uint64                // the last seq whose activation has returned

	// The secret with the number secret is being replaced by the next one. A step of the
	// rotation waits for all calls of processes that it no longer allows.
	rotation  sync.RWMutex
	secret    int
	step      int // 0: some processes have both, 1: all do, 2: some have only the new one
	submitted atomic.Int64
}

func slotKeyOf(secret int, business string) ports.SlotKey {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d/%s", secret, business))
	return ports.SlotKey{Key: hex.EncodeToString(sum[:]), KeyID: fmt.Sprint("id_", secret)}
}

// keys returns those that one of the processes derives. The caller holds rotation.
func (g *governance) keys(business string) []ports.SlotKey {
	old, next := slotKeyOf(g.secret, business), slotKeyOf(g.secret+1, business)
	switch {
	case g.step == 0 && rand.IntN(2) == 0:
		return []ports.SlotKey{old}
	case g.step == 2 && rand.IntN(2) == 0:
		return []ports.SlotKey{next}
	}
	return []ports.SlotKey{next, old}
}

func (x *stress) refresh() release.Head {
	heads, err := x.s.PolicyHeads(x.Context(), []string{"refund"})
	if err != nil {
		x.Errorf("PolicyHeads: %v", err)
		return release.Head{}
	}
	x.known.Store(&heads[0])
	return heads[0]
}

// decide runs one call that depends on the policy. It must fail if a later policy was
// activated before the call.
func (x *stress) decide(call func(release.Head) error) error {
	least, head := x.activated.Load(), *x.known.Load()
	err := call(head)
	if err == nil && head.Seq < least {
		x.Errorf("a decision of policy %d was stored after the activation of %d", head.Seq, least)
	}
	if errors.Is(err, ports.ErrPolicyMoved) || errors.Is(err, ports.ErrVersionNotCurrent) {
		x.refresh()
	}
	return err
}

func policyAudit(at time.Time) ports.PolicyAuditFunc {
	return func(c ports.PolicyChange) ([]audit.Event, error) {
		return []audit.Event{{TenantID: release.AuditTenant, ActionID: release.AuditAction(c.Head.ToolName), EventType: "policy.changed", Tool: c.Head.ToolName, OccurredAt: at}}, nil
	}
}

var releaseProcess = release.Process{Base: strings.Repeat("a", 64), ActiveVersion: "p1"}

func approvedRelease(t *testing.T, s *Store, at time.Time) release.Release {
	t.Helper()
	r, err := s.CreateRelease(t.Context(), ports.CreateReleaseInput{ToolName: "refund", ReleaseID: "rel_" + randomHex(t, 8), Policy: "# p", Author: "root", Now: at, Audit: policyAudit(at)})
	for _, do := range []release.Action{release.Validate, release.Approve} {
		if err != nil {
			break
		}
		c := release.Change{Do: do, By: "boss", Reason: "checked", Process: releaseProcess}
		if do == release.Validate {
			c.Report = &release.Report{PolicyVersion: "p1", Base: releaseProcess.Base, ActiveVersion: "p1", Replayed: 1}
		}
		r, err = s.ChangeRelease(t.Context(), ports.ChangeReleaseInput{ToolName: "refund", ReleaseID: r.ID, Revision: r.Revision, Change: c, Now: at, Audit: policyAudit(at)})
	}
	if err != nil {
		t.Errorf("prepare a release: %v", err)
	}
	return r
}

func activateInput(id string, replaces uint64, at time.Time) ports.ActivateInput {
	return ports.ActivateInput{ToolName: "refund", ReleaseID: id, Replaces: replaces, By: "boss", Reason: "go", Process: releaseProcess, Now: at, Audit: policyAudit(at)}
}

func (x *stress) govern() {
	ctx, at := x.Context(), x.now()
	switch rand.IntN(6) {
	case 0:
		id := ""
		if rand.IntN(4) > 0 {
			id = approvedRelease(x.T, x.s, at).ID
		}
		err := x.decide(func(h release.Head) error {
			got, err := x.s.ActivateRelease(ctx, activateInput(id, h.Seq, at))
			if err == nil {
				for old := x.activated.Load(); old < got.Head.Seq && !x.activated.CompareAndSwap(old, got.Head.Seq); old = x.activated.Load() {
				}
			}
			return err
		})
		if id != "" || !errors.Is(err, release.ErrTransition) { // the files may be in use
			x.done("activate", staging.Intent{}, err)
		}
	case 1:
		err := x.decide(func(h release.Head) error {
			in := ports.CurrentVersionInput{ToolName: "refund", PolicySeq: h.Seq, Version: fmt.Sprint("p", rand.IntN(4)), Now: at}
			if sign := (ports.SignOfLife{Version: h.Current, Beat: h.Beat}); h.Current != "" {
				if _, err := x.s.RenewCurrentVersion(ctx, "refund", sign); err != nil {
					return err
				}
				if h.Current != in.Version && rand.IntN(2) == 0 {
					in.Stale = &sign
				}
			}
			_, _, err := x.s.SetCurrentVersion(ctx, in)
			return err
		})
		x.done("set version", staging.Intent{}, err)
	case 2:
		x.done("count", staging.Intent{}, x.s.AddShadowCounts(ctx, []ports.ShadowCount{
			{ToolName: "refund", ReleaseID: "rel_1", Hour: testTime.Truncate(time.Hour), Active: "allow", Shadow: "deny", Evaluations: 1},
			{ToolName: "refund", ReleaseID: "rel_1", Hour: testTime.Truncate(time.Hour), Active: "allow", Shadow: "allow", Evaluations: 1}}))
	default:
		x.reevaluate()
	}
}

func (x *stress) reevaluate() {
	ctx, at := x.Context(), x.now()
	if it, ok := x.pick(); ok {
		x.done("rush", staging.Intent{}, x.s.RushReevaluation(ctx, it.TenantID, it.ActionID, it.PolicyVersion, at))
	}
	head := x.refresh()
	if head.Current == "" {
		return
	}
	waiting, err := x.s.ClaimOutdated(ctx, ports.OutdatedInput{ToolName: "refund", Accepted: []string{head.Current}, RetryAt: at.Add(time.Second), Limit: 5, Now: at})
	x.done("claim outdated", staging.Intent{}, err)
	for _, it := range waiting {
		var got staging.Intent
		err := x.decide(func(h release.Head) (err error) {
			if h.Current == it.PolicyVersion { // again, after the claim
				return ports.ErrConflict
			}
			in := ports.ReevaluateInput{Ref: ports.RefOf(it), PolicySeq: h.Seq, NewVersion: h.Current, Now: x.now(), Effects: versioned(nil),
				To: []staging.State{staging.Approved, staging.PendingApproval, staging.Quarantined, staging.Rejected}[rand.IntN(4)], ApprovalRules: &staging.ApprovalRules{}}
			switch in.To {
			case staging.Approved:
				in.PermitUntil = in.Now.Add(10 * time.Second)
			case staging.PendingApproval:
				in.RequiredRoutes = []string{"ops"}
			case staging.Quarantined:
				in.FailureReason = "RISKY"
			default:
				in.FailureReason, in.ApprovalRules = "DENIED", nil
			}
			got, err = x.s.ReevaluateIntent(ctx, in)
			return err
		})
		x.done("reevaluate", got, err)
	}
}

// rotate takes the secrets one step further once enough was submitted in the last one.
func (x *stress) rotate() {
	next := x.submitted.Load() + 60
	rekeyed := x.step != 1
	for end := time.Now().Add(5 * time.Second); x.submitted.Load() < next || !rekeyed; {
		if x.Failed() || time.Now().After(end) {
			return
		}
		if x.step != 1 {
			time.Sleep(time.Millisecond)
			continue
		}
		rekeyed = x.rekey() // again and again, next to the traffic
	}
	x.rotation.Lock()
	defer x.rotation.Unlock()
	if x.step++; x.step == 3 {
		x.step, x.secret = 0, x.secret+1
		x.done("rotate", staging.Intent{}, nil)
	}
}

func (x *stress) rekey() bool {
	ctx, to := x.Context(), slotKeyOf(x.secret+1, "").KeyID
	filter := ports.SlotFilter{KeyID: slotKeyOf(x.secret, "").KeyID, Limit: 10}
	for {
		page, err := x.s.ListSlots(ctx, filter)
		if err != nil || len(page) == 0 {
			x.done("list slots", staging.Intent{}, err)
			break
		}
		in := ports.RekeyInput{KeyID: to, Now: x.now()}
		for _, slot := range page {
			in.Slots = append(in.Slots, ports.Rekey{TenantID: slot.TenantID, From: slot.Key, ActionID: slot.ActionID, To: slotKeyOf(x.secret+1, slot.Holder.SubjectID).Key})
		}
		outcomes, err := x.s.RekeySlots(ctx, in)
		if x.done("rekey", staging.Intent{}, err); slices.Contains(outcomes, ports.RekeyConflict) || slices.Contains(outcomes, ports.RekeyNoKey) {
			x.Errorf("rekeying ended with %v", outcomes)
		}
		filter.After = &page[len(page)-1]
	}
	ids, err := x.s.SlotKeyIDs(ctx)
	if err != nil || len(ids) > 1 || len(ids) == 1 && ids[0] != to {
		x.Errorf("key ids after rekeying to %s: %v, %v", to, ids, err)
	}
	return true
}

// checkGovernance runs after all calls.
func (x *stress) checkGovernance(db *sql.DB) {
	head := x.refresh()
	var activations, active int
	if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM policy_activations), (SELECT COUNT(*) FROM policy_releases WHERE state = 'ACTIVE')`).Scan(&activations, &active); err != nil {
		x.Fatal(err)
	}
	if uint64(activations) != head.Seq || x.activated.Load() != head.Seq || (active == 1) != (head.ReleaseID != "") || active > 1 {
		x.Errorf("%d activations, %d active releases, head %+v", activations, active, head)
	}
	counts, err := x.s.ShadowCounts(x.Context(), "refund", "rel_1")
	if err != nil {
		x.Fatal(err)
	}
	for _, c := range counts {
		if c.Evaluations != uint64(x.calls["count"]) {
			x.Errorf("%d evaluations were counted, %d are stored", x.calls["count"], c.Evaluations)
		}
	}
}

// ---------------------------------------------------------------------------

// loadedStore has a hundred connections, like several processes together.
func loadedStore(t *testing.T) *Store {
	db := NewMigratedDB(t)
	db.SetMaxOpenConns(100)
	db.SetMaxIdleConns(100)
	return New(db)
}

// A host disappears in the middle of a decision, and its transaction stays until MySQL
// gives the connection up. An activation must not hold everybody else up for as long.
func TestAPolicyChangeDoesNotWaitForLong(t *testing.T) {
	s := loadedStore(t)
	stageRow(t, s, true) // creates the head
	r := approvedRelease(t, s, testTime)
	lost, err := s.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lost.Rollback()
	if _, err := lost.Exec(headQuery+` FOR SHARE`, "refund"); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	changes := map[string]func() error{
		"activate": func() error {
			_, err := s.ActivateRelease(t.Context(), activateInput(r.ID, 0, testTime))
			return err
		},
		"announce": func() error {
			_, _, err := s.SetCurrentVersion(t.Context(), ports.CurrentVersionInput{ToolName: "refund", Version: "p1", Now: testTime})
			return err
		},
	}
	var wg sync.WaitGroup
	for name, change := range changes {
		wg.Go(func() {
			err := change()
			if took := time.Since(began); !errors.Is(err, ports.ErrPolicyBusy) || took < ports.PolicyLockWait-time.Second || took > 2*ports.PolicyLockWait+2*time.Second {
				t.Errorf("%s ended after %s with %v", name, took, err)
			}
		})
	}
	time.Sleep(500 * time.Millisecond) // both wait by now, and decisions queue behind them
	stageRow(t, s, true)
	if took := time.Since(began); took > 2*ports.PolicyLockWait+2*time.Second {
		t.Errorf("a submission waited for %s", took)
	}
	wg.Wait()
	if err := lost.Rollback(); err != nil {
		t.Fatal(err)
	}
	for name, change := range changes {
		if err := change(); err != nil && name == "activate" {
			t.Errorf("%s after that: %v", name, err)
		}
	}
	// The connections have gone back to the pool as they were.
	conns := make([]*sql.Conn, 8)
	for i := range conns {
		if conns[i], err = s.db.Conn(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer conns[i].Close()
		var wait, normal, idle int
		if err := conns[i].QueryRowContext(t.Context(), `SELECT @@SESSION.innodb_lock_wait_timeout, @@GLOBAL.innodb_lock_wait_timeout, @@SESSION.wait_timeout`).Scan(&wait, &normal, &idle); err != nil || wait != normal || fmt.Sprint(idle) != sessionTimeout {
			t.Errorf("connection %d waits for %d s instead of %d and may be idle for %d s, %v", i, wait, normal, idle, err)
		}
	}
}

// A hundred callers submit and execute while policies are activated. When an activation
// returns, everything that was decided under the former ones is stored.
func TestActivationEndsTheFormerPolicy(t *testing.T) {
	s := loadedStore(t)
	const callers, activations = 100, 4
	version := func(seq uint64) string { return fmt.Sprint("seq_", seq) }
	// Submissions and executions store the seq they were decided under.
	under := func(seq uint64) (n int) {
		t.Helper()
		if err := s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM action_intents WHERE policy_version = ?) + (SELECT COUNT(*) FROM action_intents WHERE JSON_VALUE(result_payload, '$.policy') = ?)`,
			version(seq), version(seq)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var stored, late atomic.Uint64
	var stop atomic.Bool
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			seq := uint64(0)
			try := func(call func() error) bool {
				for {
					err := call()
					var moved *ports.PolicyMovedError
					if errors.As(err, &moved) {
						seq = moved.Seq
						late.Add(1)
						continue
					}
					if err != nil {
						t.Error(err)
						return false
					}
					stored.Add(1)
					return true
				}
			}
			for !stop.Load() {
				var it staging.Intent
				if !try(func() error {
					in := stageInput(t, testTime, true)
					in.PolicySeq, in.Intent.PolicyVersion, in.Intent.ActorID = seq, version(seq), fmt.Sprint("actor_", i%10)
					res, err := s.StageIntent(t.Context(), in)
					it = res.Intent
					return err
				}) {
					return
				}
				if i%2 == 0 {
					continue
				}
				claimed, err := s.ClaimIntent(t.Context(), ports.ClaimIntentInput{Ref: ports.RefOf(it), WorkerID: "w1", Lease: time.Minute, Now: testTime, Effects: note})
				if err != nil {
					t.Error(err)
					return
				}
				if !try(func() error {
					in := beginInput(t, claimed, testTime)
					in.PolicySeq, in.Evaluation = seq, fmt.Appendf(nil, `{"policy":"%s"}`, version(seq))
					_, err := s.BeginExecution(t.Context(), in)
					return err
				}) {
					return
				}
			}
		})
	}
	var frozen []int
	for seq := range uint64(activations) {
		r := approvedRelease(t, s, testTime)
		for goal := stored.Load() + callers; stored.Load() < goal && !t.Failed(); {
			time.Sleep(time.Millisecond)
		}
		if _, err := s.ActivateRelease(t.Context(), activateInput(r.ID, seq, testTime)); err != nil {
			t.Errorf("activation %d: %v", seq+1, err)
			break
		}
		frozen = append(frozen, under(seq))
	}
	stop.Store(true)
	wg.Wait()
	for seq, n := range frozen {
		if got := under(uint64(seq)); got != n || n == 0 {
			t.Errorf("policy %d had %d decisions when it was replaced and %d in the end", seq, n, got)
		}
	}
	if late.Load() == 0 {
		t.Error("no decision came too late")
	}
	t.Logf("decisions per policy %v, %d came too late, repeated transactions: %d", frozen, late.Load(), s.repeats.Load())
}

// The head is always locked by somebody in shared mode. An activation has to wait for
// the transactions that run, not for a gap.
func TestActivationIsNotStarved(t *testing.T) {
	s := loadedStore(t)
	const callers, activations = 48, 30
	head := atomic.Uint64{}
	var stop atomic.Bool
	var submitted atomic.Int64
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			for !stop.Load() && !t.Failed() {
				in := stageInput(t, testTime, true)
				in.PolicySeq, in.Intent.ActorID = head.Load(), fmt.Sprint("actor_", i)
				if _, err := s.StageIntent(t.Context(), in); err != nil && !errors.Is(err, ports.ErrPolicyMoved) {
					t.Error(err)
				}
				submitted.Add(1)
			}
		})
	}
	var ready []release.Release
	for range activations {
		ready = append(ready, approvedRelease(t, s, testTime))
	}
	began := time.Now()
	before := submitted.Load()
	var waits []time.Duration
	for i, r := range ready {
		for goal := submitted.Load() + callers; submitted.Load() < goal && !t.Failed(); {
			time.Sleep(time.Millisecond)
		}
		at := time.Now()
		if _, err := s.ActivateRelease(t.Context(), activateInput(r.ID, uint64(i), testTime)); err != nil {
			t.Fatal(err)
		}
		waits = append(waits, time.Since(at))
		head.Store(uint64(i) + 1)
	}
	rate := float64(submitted.Load()-before) / time.Since(began).Seconds()
	stop.Store(true)
	wg.Wait()
	slices.Sort(waits)
	t.Logf("%d activations next to %.0f submissions/s took p50 %s, max %s", len(waits), rate, waits[len(waits)/2], waits[len(waits)-1])
	if waits[len(waits)-1] > 10*time.Second { // a lock wait times out after 50
		t.Error("activations wait too long")
	}
}
