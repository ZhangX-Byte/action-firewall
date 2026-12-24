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

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func logBuffer(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

// crash makes every later call of the method fail, as if the process had died
// right before it.
func (r *rig) crash(methods ...string) {
	r.store.hook = func(method string, _ int, committed bool) error {
		for _, m := range methods {
			if m == method && !committed {
				return ports.ErrNotFound // not worth a retry
			}
		}
		return nil
	}
}

func TestSweepClosesAnInterruptedExecution(t *testing.T) {
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		exec := &countingExec{}
		r := newRig(t, exec, nil, func(c *Config) { c.ExecutionTimeout = 45 * time.Second; c.ExecutorID = "replica_1" })
		r.crash("SettleExecution")
		req := rigRequest("db1", "10")
		req.Binding.TraceID = "trc_1"
		if _, err := r.svc.Submit(t.Context(), req); err == nil {
			t.Fatal("the crash is not noticed")
		}
		r.svc.Sweep(t.Context())
		time.Sleep(45*time.Second + ports.ExecutionLeaseMargin - time.Second)
		r.svc.Sweep(t.Context())
		if got := r.intent(t, "act_db1").State; got != staging.Executing {
			t.Fatalf("state = %s before the lease ended", got)
		}
		time.Sleep(time.Second)
		r.svc.Sweep(t.Context())
		r.svc.Sweep(t.Context())
		got := r.intent(t, "act_db1")
		events := r.events("action.execution_interrupted")
		if got.State != staging.Unknown || len(events) != 1 || exec.calls != 1 {
			t.Fatalf("state=%s events=%d calls=%d", got.State, len(events), exec.calls)
		}
		if ev := events[0]; ev.State != "UNKNOWN" || ev.Reason != "EXECUTION_LEASE_EXPIRED" || ev.TraceID != "trc_1" ||
			ev.Details["attempt_id"] != got.ExecutionAttemptID || ev.Details["executor_id"] != "replica_1" {
			t.Fatalf("event = %+v", ev)
		}
	})
}

// A recheck sends nothing, so its action is permitted again. After five attempts
// a person has to look at it.
func TestAbandonedRechecksAreRepeatedThenQuarantined(t *testing.T) {
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		exec := &countingExec{}
		r := newRig(t, exec, nil, func(c *Config) { c.Queued, c.SyncWait = true, -1 })
		for _, target := range []string{"db1", "db2"} {
			if _, err := r.svc.Submit(t.Context(), rigRequest(target, "10")); err != nil {
				t.Fatal(err)
			}
		}
		for i := range ports.MaxClaims {
			claimed, err := r.svc.Claim(t.Context(), 10)
			if err != nil || len(claimed) == 0 {
				t.Fatalf("claim %d: %v %v", i+1, claimed, err)
			}
			if i == 1 {
				for _, it := range claimed {
					if it.ActionID == "act_db1" {
						if sub, err := r.svc.Process(t.Context(), it); err != nil || sub.Intent.State != staging.Succeeded {
							t.Fatalf("second worker: %s %v", sub.Intent.State, err)
						}
					}
				}
			}
			time.Sleep(ports.DefaultRecheckLease)
			r.svc.Sweep(t.Context())
		}
		got := r.intent(t, "act_db2")
		if got.State != staging.Quarantined || got.FailureReason != ports.ReasonRecheckAttemptsExhausted || exec.calls != 1 {
			t.Fatalf("state=%s reason=%s calls=%d", got.State, got.FailureReason, exec.calls)
		}
		if n := len(r.events("action.lease_released")); n != ports.MaxClaims {
			t.Fatalf("%d leases released", n)
		}
		if len(r.events("recheck.attempts_exhausted")) != 1 {
			t.Fatal("giving up is not audited")
		}
	})
}

// The first worker is slower than its lease. The second one takes over, and only
// one of them may execute.
func TestSlowWorkerLosesItsClaim(t *testing.T) {
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		exec := &countingExec{}
		r := newRig(t, exec, nil, func(c *Config) { c.Queued, c.SyncWait = true, -1 })
		if _, err := r.svc.Submit(t.Context(), rigRequest("db1", "10")); err != nil {
			t.Fatal(err)
		}
		first, _ := r.svc.Claim(t.Context(), 1)
		time.Sleep(ports.DefaultRecheckLease)
		r.svc.Sweep(t.Context())
		second, _ := r.svc.Claim(t.Context(), 1)
		if len(first) != 1 || len(second) != 1 {
			t.Fatalf("claims: %d, %d", len(first), len(second))
		}
		for _, it := range []staging.Intent{first[0], second[0], first[0]} {
			if _, err := r.svc.Process(t.Context(), it); err != nil {
				t.Fatal(err)
			}
		}
		if got := r.intent(t, "act_db1").State; got != staging.Succeeded || exec.calls != 1 {
			t.Fatalf("state=%s calls=%d", got, exec.calls)
		}
	})
}

type fakeSweepStore struct {
	*strictStore
	expire, release func(ctx context.Context, in ports.SweepInput) ([]staging.Intent, error)
}

func (f *fakeSweepStore) ExpireOverdue(ctx context.Context, in ports.SweepInput) ([]staging.Intent, error) {
	if f.expire == nil {
		return nil, nil
	}
	return f.expire(ctx, in)
}

func (f *fakeSweepStore) ReleaseExpiredLeases(ctx context.Context, in ports.LeaseSweepInput) ([]staging.Intent, error) {
	if f.release == nil {
		return nil, nil
	}
	return f.release(ctx, in.SweepInput)
}

func interrupted(t *testing.T, in ports.SweepInput, actionID string) staging.Intent {
	t.Helper()
	it := staging.Intent{TenantID: "acme", ActionID: actionID, State: staging.Unknown, FailureClass: staging.FailureDownstreamTimeout,
		FailureReason: ports.ReasonExecutionLeaseExpired}
	if _, err := in.Effects(it); err != nil {
		t.Error(err)
	}
	return it
}

func TestSweepSurvivesErrorsAndPanics(t *testing.T) {
	logs := logBuffer(t)
	r := newRig(t, &countingExec{}, nil, nil)
	r.svc.store = &fakeSweepStore{
		strictStore: r.store,
		expire:      func(context.Context, ports.SweepInput) ([]staging.Intent, error) { panic("driver bug") },
		release: func(_ context.Context, in ports.SweepInput) ([]staging.Intent, error) {
			interrupted(t, in, "act_2") // rolled back: it is not returned
			// Partly done: what is returned did change and needs its copy.
			return []staging.Intent{interrupted(t, in, "act_1")}, errors.New("lock wait timeout")
		},
	}
	r.svc.Sweep(t.Context())
	if events := r.events("action.execution_interrupted"); len(events) != 1 || events[0].ActionID != "act_1" {
		t.Fatalf("events = %+v", events)
	}
	if !strings.Contains(logs.String(), "driver bug") || !strings.Contains(logs.String(), "lock wait timeout") {
		t.Fatalf("failures are not logged:\n%s", logs)
	}
}

func TestSweepWorksThroughBacklogButNotForever(t *testing.T) {
	logBuffer(t)
	r := newRig(t, &countingExec{}, nil, nil)
	backlog, expires, endless := 250, 0, 0
	r.svc.store = &fakeSweepStore{
		strictStore: r.store,
		expire: func(_ context.Context, in ports.SweepInput) ([]staging.Intent, error) {
			expires++
			n := min(backlog, in.Limit)
			backlog -= n
			return make([]staging.Intent, n), nil
		},
		release: func(_ context.Context, in ports.SweepInput) ([]staging.Intent, error) {
			endless++
			return make([]staging.Intent, in.Limit), nil
		},
	}
	r.svc.Sweep(t.Context())
	if backlog != 0 || expires != 3 || endless != maxSweepBatches {
		t.Fatalf("backlog=%d expires=%d endless=%d", backlog, expires, endless)
	}
}

// Shutdown must not interrupt a batch: it may be half committed.
func TestSweepFinishesTheRunningBatchOnShutdown(t *testing.T) {
	logBuffer(t)
	r := newRig(t, &countingExec{}, nil, nil)
	ctx, shutdown := context.WithCancel(context.Background())
	batches := 0
	r.svc.store = &fakeSweepStore{
		strictStore: r.store,
		release: func(ctx context.Context, in ports.SweepInput) ([]staging.Intent, error) {
			batches++
			shutdown()
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			rows := make([]staging.Intent, in.Limit)
			rows[0] = interrupted(t, in, "act_1")
			return rows, nil
		},
	}
	r.svc.Sweep(ctx)
	if len(r.events("action.execution_interrupted")) != 1 || batches != 1 {
		t.Fatalf("the batch was cut off, or another one followed: %d batches", batches)
	}
}

// Reviewers often release a quarantine after its approval window has passed. The
// sweeper must not expire the action while the recheck they started is running.
func TestSweepLeavesARunningRecheckAlone(t *testing.T) {
	if ports.DefaultRecheckLease < recheckTimeout {
		t.Fatalf("a recheck may take longer than its lease of %s", ports.DefaultRecheckLease)
	}
	logBuffer(t)
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		var r *rig
		base := rigFacts(func() bool { return calls == 1 })
		slow := factFunc(func(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
			if calls++; calls == 2 {
				time.Sleep(20 * time.Second)
				r.svc.Sweep(context.Background())
			}
			return base(ctx, q)
		})
		exec := &countingExec{}
		r = newRig(t, exec, slow, nil)
		if sub, err := r.svc.Submit(t.Context(), rigRequest("db1", "10")); err != nil || sub.Intent.State != staging.Quarantined {
			t.Fatalf("state=%s err=%v", sub.Intent.State, err)
		}
		time.Sleep(24 * time.Hour)
		r.svc.Sweep(t.Context())
		sub, err := r.svc.ReleaseQuarantine(t.Context(), QuarantineReview{TenantID: "acme", ActionID: "act_db1", Mode: "recheck", ReviewedBy: "sec_1", Reason: "verified"})
		if err != nil || sub.Intent.State != staging.Succeeded || exec.calls != 1 {
			t.Fatalf("state=%s calls=%d err=%v", sub.Intent.State, exec.calls, err)
		}
	})
}

// The copy of the audit log is optional: losing it is logged and blocks nothing.
func TestLostCopyOfTheAuditLogIsLogged(t *testing.T) {
	logs := logBuffer(t)
	r := newRig(t, &countingExec{}, nil, func(c *Config) { c.Audit = &audit.Memory{Fail: errors.New("disk full")} })
	sub, err := r.svc.Submit(t.Context(), rigRequest("db1", "10"))
	if err != nil || sub.Intent.State != staging.Succeeded || sub.AuditError != "audit_append_failed" {
		t.Fatalf("state=%s audit=%q err=%v", sub.Intent.State, sub.AuditError, err)
	}
	if !strings.Contains(logs.String(), "disk full") {
		t.Fatalf("the lost copy is not logged:\n%s", logs)
	}
	r = newRig(t, &countingExec{}, nil, func(c *Config) { c.Audit = nil })
	if sub, err := r.svc.Submit(t.Context(), rigRequest("db1", "10")); err != nil || sub.Intent.State != staging.Succeeded || sub.AuditError != "" {
		t.Fatalf("without a copy: state=%s audit=%q err=%v", sub.Intent.State, sub.AuditError, err)
	}
}
