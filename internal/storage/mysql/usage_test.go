package mysql

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/storetest"
	driver "github.com/go-sql-driver/mysql"
)

func limited(t *testing.T, amount int64) ports.StageInput {
	in := stageInput(t, testTime, true)
	in.Limits = []staging.LimitReservation{{Name: "day_amount", Spec: "s1", Principal: "user/alice", WindowStart: testTime.Truncate(24 * time.Hour), Amount: amount}}
	return in
}

// brokenDB runs every transaction twice, as after a deadlock, and loses the answer
// to the COMMIT if lost is set.
type brokenDB struct {
	lifecycle.DB
	lost *bool
}

var errLost = errors.New("connection lost")

func (b brokenDB) InTx(ctx context.Context, fn func(lifecycle.Tx) error) error {
	runs := 0
	err := b.DB.InTx(ctx, func(tx lifecycle.Tx) error {
		err := fn(tx)
		if runs++; runs == 1 && err == nil {
			return &driver.MySQLError{Number: 1213}
		}
		return err
	})
	if err == nil && *b.lost {
		return errLost
	}
	return err
}

// Whoever does not know what became of a call repeats it.
func TestUsageCountsOnceAfterDeadlocksAndLostCommits(t *testing.T) {
	store := New(NewMigratedDB(t))
	lost := false
	store.Actions.DB = brokenDB{store.Actions.DB, &lost}
	sums := func(name string, reserved, settled int64) {
		t.Helper()
		rows, err := store.ListUsage(t.Context(), ports.UsageFilter{TenantID: "tenant_a", Limit: 10})
		if err != nil || len(rows) != 1 || rows[0].Reserved != reserved || rows[0].Settled != settled {
			t.Errorf("%s: %+v, %v, want %d and %d", name, rows, err, reserved, settled)
		}
		storetest.CheckLedger(t, store, "tenant_a")
	}

	in := limited(t, 7)
	lost = true
	if _, err := store.StageIntent(t.Context(), in); !errors.Is(err, errLost) {
		t.Fatal(err)
	}
	lost = false
	in.Intent.ActionID = "act_" + randomHex(t, 8)
	if res, err := store.StageIntent(t.Context(), in); err != nil || !res.Replayed {
		t.Fatalf("the repeated submission = %+v, %v, want a replay", res, err)
	}
	sums("submitted twice", 7, 0)

	it := execute(t, store)
	settle := ports.SettleInput{Ref: ports.RefOf(it), AttemptID: it.ExecutionAttemptID, To: staging.Succeeded, Now: testTime,
		Effects: with(ports.AttemptChange{Finish: &ports.AttemptFinish{SentAt: testTime}})}
	lost = true
	if _, err := store.SettleExecution(t.Context(), settle); !errors.Is(err, errLost) {
		t.Fatal(err)
	}
	lost = false
	if _, err := store.SettleExecution(t.Context(), settle); !errors.Is(err, ports.ErrConflict) {
		t.Errorf("the repeated answer = %v, want a conflict", err)
	}
	if _, err := store.RecordLateResult(t.Context(), settle); !errors.Is(err, ports.ErrConflict) {
		t.Errorf("the answer as a late one = %v, want a conflict", err)
	}
	sums("settled three times", 0, 7)

	if _, err := store.StageIntent(t.Context(), limited(t, 5)); err != nil {
		t.Fatal(err)
	}
	sweep := ports.SweepInput{Limit: 10, Now: testTime.Add(time.Hour), Effects: note}
	lost = true
	if got, err := store.ExpireOverdue(t.Context(), sweep); err == nil || len(got) != 0 {
		t.Errorf("a sweep without an answer = %v, %v", got, err)
	}
	lost = false
	if got, err := store.ExpireOverdue(t.Context(), sweep); err != nil || len(got) != 0 && got[0].Version != 1 {
		t.Errorf("the next sweep = %v, %v", got, err)
	}
	sums("expired once", 0, 7)
}

// A submission holds the usage row and waits for the overdue holder of its slot,
// while a sweep wants both. In the wrong order that is a deadlock each time.
func TestSweepsAndSubmissionsTakeTurns(t *testing.T) {
	db := NewMigratedDB(t)
	store := New(db)
	const holders, sweepers = 20, 3
	late := testTime.Add(time.Hour)
	again := make([]ports.StageInput, holders)
	for i := range again {
		again[i] = limited(t, 1)
		if _, err := store.StageIntent(t.Context(), again[i]); err != nil {
			t.Fatal(err)
		}
		again[i].Intent.ActionID = "act_" + randomHex(t, 8)
		again[i].Now = late
		again[i].Decide = stageInput(t, late, true).Decide
	}
	errs := make(chan error)
	for i := range holders + sweepers {
		go func() {
			if i >= holders {
				_, err := store.ExpireOverdue(t.Context(), ports.SweepInput{Limit: 100, Now: late, Effects: note})
				errs <- err
				return
			}
			res, err := store.StageIntent(t.Context(), again[i])
			if err == nil && res.Replayed {
				err = fmt.Errorf("%s is still held", again[i].Intent.IdempotencyKey)
			}
			errs <- err
		}()
	}
	for range holders + sweepers {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	storetest.CheckLedger(t, store, "tenant_a")
	t.Log("repeated transactions:", store.repeats.Load())
}

// TestUsageUnderLoad lets actions of few principals begin and end in every way next
// to three sweepers, for one second or for ACTION_FIREWALL_STRESS. In the end the
// ledger has to agree with the actions.
func TestUsageUnderLoad(t *testing.T) {
	db := NewMigratedDB(t)
	store := New(db)
	duration := time.Second
	if v := os.Getenv("ACTION_FIREWALL_STRESS"); v != "" {
		var err error
		if duration, err = time.ParseDuration(v); err != nil {
			t.Fatal(err)
		}
	}
	const actors = 3
	var submitted atomic.Int64
	var mu sync.Mutex
	ended := map[string]int{}
	live := func() (string, error) {
		permitted := rand.IntN(2) == 0
		in := stageInput(t, testTime, permitted)
		in.Intent.ActorID = fmt.Sprintf("actor_%d", rand.IntN(actors))
		in.Counters = []staging.CounterSpec{{Name: "recent", Dimension: staging.DimensionActor, Window: time.Minute}}
		for _, r := range rand.Perm(3) {
			principal := []string{"tenant/tenant_a", "user/" + in.Intent.ActorID, "order/" + fmt.Sprint(rand.IntN(5))}[r]
			in.Limits = append(in.Limits, staging.LimitReservation{Name: fmt.Sprintf("limit_%d", r), Spec: "s1", Principal: principal,
				WindowStart: testTime.Truncate(time.Hour), Amount: rand.Int64N(100)})
		}
		submitted.Add(1)
		res, err := store.StageIntent(t.Context(), in)
		it := res.Intent
		if err != nil || rand.IntN(5) == 0 {
			return "left to the sweepers", err
		}
		if !permitted {
			if rand.IntN(4) == 0 {
				_, err = store.DenyApproval(t.Context(), ports.DenyInput{Ref: ports.RefOf(it), DeniedBy: "bob", Now: testTime, Effects: note})
				return "denied", err
			}
			granted, err := store.GrantApproval(t.Context(), ports.GrantInput{Ref: ports.RefOf(it), RouteID: "ops", Round: 1, ApprovedBy: "bob", TokenID: "apr_" + randomHex(t, 16),
				TokenExpires: testTime.Add(time.Minute), PermitUntil: testTime.Add(time.Minute), Now: testTime, Effects: note})
			if it = granted.Intent; err != nil {
				return "approved", err
			}
		}
		if rand.IntN(4) == 0 {
			_, err = store.CancelIntent(t.Context(), ports.CancelInput{Ref: ports.RefOf(it), Now: testTime, Effects: note})
			return "cancelled", err
		}
		if it, err = store.ClaimIntent(t.Context(), ports.ClaimIntentInput{Ref: ports.RefOf(it), WorkerID: "w1", Lease: time.Minute, Now: testTime, Effects: note}); err != nil {
			return "claimed", err
		}
		if it, err = store.BeginExecution(t.Context(), beginInput(t, it, testTime)); err != nil {
			return "begun", err
		}
		settle := ports.SettleInput{Ref: ports.RefOf(it), AttemptID: it.ExecutionAttemptID, To: staging.Succeeded, Now: testTime,
			Effects: with(ports.AttemptChange{Finish: &ports.AttemptFinish{SentAt: testTime}})}
		switch rand.IntN(4) {
		case 0:
			settle.To, settle.FailureClass, settle.FailureReason = staging.Failed, staging.FailureDownstreamRejected, "NO"
		case 1:
			settle.To, settle.FailureClass, settle.FailureReason = staging.Unknown, staging.FailureDownstreamTimeout, "TIMEOUT"
		}
		_, err = store.SettleExecution(t.Context(), settle)
		return "settled as " + string(settle.To), err
	}
	sweep := func() (string, error) {
		// What is waiting is overdue for a sweeper, though not for its owner.
		got, err := store.ExpireOverdue(t.Context(), ports.SweepInput{Limit: 100, Now: testTime.Add(time.Hour), Effects: note})
		mu.Lock()
		defer mu.Unlock()
		ended["expired"] += len(got)
		return "swept", err
	}
	var wg sync.WaitGroup
	end := time.Now().Add(duration)
	for i := range 15 {
		wg.Go(func() {
			for time.Now().Before(end) && !t.Failed() {
				step := live
				if i < 3 {
					step = sweep
				}
				what, err := step()
				if err != nil && !errors.Is(err, ports.ErrConflict) {
					t.Errorf("%s: %v", what, err)
				}
				mu.Lock()
				if err != nil {
					what += ", too late"
				}
				ended[what]++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	storetest.CheckLedger(t, store, "tenant_a")
	t.Log(submitted.Load(), "submissions", ended, "repeated transactions:", store.repeats.Load())
}
