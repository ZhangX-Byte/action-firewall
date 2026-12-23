package firewall

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"action-firewall/internal/audit"
	"action-firewall/internal/facts"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
)

type fakeSweepStore struct {
	*strictStore
	expire func(ctx context.Context, ts time.Time, limit int) (int64, error)
	mark   func(ctx context.Context, staleBefore, ts time.Time, limit int) ([]staging.Intent, error)
}

func (f *fakeSweepStore) ExpireDueAll(ctx context.Context, ts time.Time, limit int) (int64, error) {
	if f.expire == nil {
		return 0, nil
	}
	return f.expire(ctx, ts, limit)
}

func (f *fakeSweepStore) MarkStaleExecutionsUnknown(ctx context.Context, staleBefore, ts time.Time, limit int) ([]staging.Intent, error) {
	if f.mark == nil {
		return nil, nil
	}
	return f.mark(ctx, staleBefore, ts, limit)
}

func interrupted(actionID string) staging.Intent {
	return staging.Intent{
		TenantID: "acme", ActionID: actionID, ActorID: "alice", ToolName: "run_change", State: staging.Unknown,
		FailureClass: staging.FailureDownstreamTimeout, FailureReason: "EXECUTION_INTERRUPTED",
		ExecutorID: "replica_1", ExecutionAttemptID: "att_1", ActionHash: "hash", PolicyVersion: "v1",
		ActionPayload: []byte(`{"trusted_context":{"trace_id":"trc_1","agent":{"type":"agent","id":"bot"}}}`),
	}
}

// startSweeper runs the sweeper until the returned stop function is called;
// stop returns only after the loop has ended.
func startSweeper(svc *Service, interval time.Duration) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.RunSweeper(ctx, interval)
	}()
	return func() { cancel(); <-done }
}

func logBuffer(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

func TestSweeperAuditsEveryInterruptedExecution(t *testing.T) {
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, &countingExec{}, nil, func(c *Config) { c.ExecutionTimeout = 45 * time.Second })
		var marks, expires []time.Time
		var staleAge time.Duration
		store := &fakeSweepStore{strictStore: r.store}
		store.expire = func(_ context.Context, ts time.Time, _ int) (int64, error) {
			expires = append(expires, ts)
			return 0, nil
		}
		store.mark = func(_ context.Context, staleBefore, ts time.Time, _ int) ([]staging.Intent, error) {
			marks = append(marks, ts)
			staleAge = ts.Sub(staleBefore)
			if len(marks) == 1 {
				return []staging.Intent{interrupted("act_1"), interrupted("act_2")}, nil
			}
			return nil, nil
		}
		r.svc.store = store
		stop := startSweeper(r.svc, 15*time.Second)
		time.Sleep(31 * time.Second)
		stop()

		if len(marks) != 3 || len(expires) != 3 || marks[2].Sub(marks[0]) != 30*time.Second {
			t.Fatalf("sweeps at %v / %v, want one at once and then every 15s", marks, expires)
		}
		if want := 45*time.Second + writeBackTimeout + 30*time.Second; staleAge != want {
			t.Fatalf("stale threshold = %s, want %s", staleAge, want)
		}
		events := r.events("action.execution_interrupted")
		if len(events) != 2 {
			t.Fatalf("got %d events, want 2", len(events))
		}
		ev := events[0]
		if ev.ActionID != "act_1" || ev.State != "UNKNOWN" || ev.Reason != "EXECUTION_INTERRUPTED" || ev.TraceID != "trc_1" ||
			ev.AgentID != "bot" || ev.Details["attempt_id"] != "att_1" || ev.Details["executor_id"] != "replica_1" {
			t.Fatalf("event = %+v", ev)
		}
	})
}

func TestSweeperSurvivesErrorsAndPanics(t *testing.T) {
	logs := logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, &countingExec{}, nil, nil)
		marks := 0
		store := &fakeSweepStore{strictStore: r.store}
		store.expire = func(context.Context, time.Time, int) (int64, error) { panic("driver bug") }
		store.mark = func(context.Context, time.Time, time.Time, int) ([]staging.Intent, error) {
			if marks++; marks == 1 {
				// Partly done: what is returned did change and needs its event.
				return []staging.Intent{interrupted("act_1")}, errors.New("lock wait timeout")
			}
			return []staging.Intent{interrupted("act_2")}, nil
		}
		r.svc.store = store
		stop := startSweeper(r.svc, 15*time.Second)
		time.Sleep(16 * time.Second)
		stop()
		if marks != 2 || len(r.events("action.execution_interrupted")) != 2 {
			t.Fatalf("marks=%d events=%d, want 2 and 2", marks, len(r.events("action.execution_interrupted")))
		}
	})
	if !strings.Contains(logs.String(), "driver bug") || !strings.Contains(logs.String(), "lock wait timeout") {
		t.Fatalf("failures are not logged:\n%s", logs)
	}
}

func TestSweeperWorksThroughBacklogButNotForever(t *testing.T) {
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, &countingExec{}, nil, nil)
		backlog, expires, endless := int64(250), 0, 0
		store := &fakeSweepStore{strictStore: r.store}
		store.expire = func(_ context.Context, _ time.Time, limit int) (int64, error) {
			expires++
			n := min(backlog, int64(limit))
			backlog -= n
			return n, nil
		}
		store.mark = func(_ context.Context, _, _ time.Time, limit int) ([]staging.Intent, error) {
			endless++
			return make([]staging.Intent, limit), nil
		}
		r.svc.store = store
		stop := startSweeper(r.svc, time.Minute)
		time.Sleep(time.Second)
		stop()
		if backlog != 0 || expires != 3 || endless != maxSweepBatches {
			t.Fatalf("backlog=%d expires=%d endless=%d", backlog, expires, endless)
		}
	})
}

// Shutdown must not drop the event of a change that is already committed.
func TestSweeperFinishesTheRunningPassOnShutdown(t *testing.T) {
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, &countingExec{}, nil, nil)
		store := &fakeSweepStore{strictStore: r.store}
		store.mark = func(ctx context.Context, _, _ time.Time, _ int) ([]staging.Intent, error) {
			time.Sleep(3 * time.Second)
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return []staging.Intent{interrupted("act_1")}, nil
		}
		r.svc.store = store
		stop := startSweeper(r.svc, time.Minute)
		time.Sleep(time.Second)
		stop()
		if len(r.events("action.execution_interrupted")) != 1 {
			t.Fatal("the pass was cut off before it was audited")
		}
	})
}

// Reviewers often release a quarantine after its approval window has passed. The
// sweeper must not expire the action while the recheck they started is running.
func TestSweeperLeavesARunningRecheckAlone(t *testing.T) {
	if mysql.RecheckGrace <= recheckTimeout+writeBackTimeout {
		t.Fatalf("a recheck may take longer than the grace of %s", mysql.RecheckGrace)
	}
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		base := rigFacts(func() bool { return calls == 1 })
		slow := factFunc(func(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
			if calls++; calls == 2 {
				time.Sleep(20 * time.Second)
			}
			snap, err := base(ctx, q)
			snap.ObservedAt = snap.ObservedAt.Add(-20 * time.Second)
			return snap, err
		})
		exec := &countingExec{}
		r := newRig(t, exec, slow, nil)
		r.svc.store = &memorySweepStore{strictStore: r.store}
		stop := startSweeper(r.svc, time.Second)
		defer stop()
		if sub, err := r.svc.Submit(context.Background(), rigRequest("db1", "10")); err != nil || sub.Intent.State != staging.Quarantined {
			t.Fatalf("state=%s err=%v", sub.Intent.State, err)
		}
		time.Sleep(24 * time.Hour)
		sub, err := r.svc.ReleaseQuarantine(context.Background(), "acme", "act_db1", "recheck", "sec_1", "verified")
		if err != nil || sub.Intent.State != staging.Succeeded || exec.calls != 1 {
			t.Fatalf("state=%s calls=%d err=%v", sub.Intent.State, exec.calls, err)
		}
	})
}

// memorySweepStore sweeps the memory store behind a strictStore.
type memorySweepStore struct{ *strictStore }

func (s *memorySweepStore) ExpireDueAll(ctx context.Context, ts time.Time, limit int) (int64, error) {
	return s.Store.(sweepStore).ExpireDueAll(ctx, ts, limit)
}

func (s *memorySweepStore) MarkStaleExecutionsUnknown(ctx context.Context, staleBefore, ts time.Time, limit int) ([]staging.Intent, error) {
	return s.Store.(sweepStore).MarkStaleExecutionsUnknown(ctx, staleBefore, ts, limit)
}

func TestSweeperToleratesBadSetup(t *testing.T) {
	logs := logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, &countingExec{}, nil, func(c *Config) { c.Audit = &audit.Memory{Fail: errors.New("disk full")} })
		r.svc.RunSweeper(context.Background(), time.Second) // returns: no sweep support
		if !strings.Contains(logs.String(), "sweeper disabled") {
			t.Fatalf("missing support is not reported:\n%s", logs)
		}

		marks := 0
		store := &fakeSweepStore{strictStore: r.store}
		store.mark = func(context.Context, time.Time, time.Time, int) ([]staging.Intent, error) {
			marks++
			return []staging.Intent{interrupted("act_1")}, nil
		}
		r.svc.store = store
		stop := startSweeper(r.svc, 0) // falls back to the default interval
		time.Sleep(16 * time.Second)
		stop()
		if marks != 2 {
			t.Fatalf("marks = %d, want 2", marks)
		}
	})
	if !strings.Contains(logs.String(), "disk full") {
		t.Fatalf("lost audit event is not logged:\n%s", logs)
	}
}
