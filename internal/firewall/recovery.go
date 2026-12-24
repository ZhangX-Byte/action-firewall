package firewall

import (
	"context"
	"log/slog"
	"runtime/debug"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

const (
	sweepTimeout    = 15 * time.Second
	sweepBatch      = 100
	maxSweepBatches = 20
)

// Sweep acts on every action whose deadline has passed (ADR 0001 section 3):
// waiting ones expire, abandoned rechecks are permitted again, and executions
// that nobody finished become UNKNOWN. It also reminds of actions that have waited for
// approval too long (section 11). Replicas may sweep at the same time. A
// restart is what leaves such actions behind, so sweep once at the start.
func (s *Service) Sweep(ctx context.Context) {
	s.sweep(ctx, "expire_overdue", func(ctx context.Context, now time.Time, j *journal) ([]staging.Intent, error) {
		return s.store.ExpireOverdue(ctx, ports.SweepInput{Limit: sweepBatch, Now: now, Effects: j.effects(func(after staging.Intent) effect {
			return s.expired(after, now)
		})})
	})
	s.sweep(ctx, "release_leases", func(ctx context.Context, now time.Time, j *journal) ([]staging.Intent, error) {
		return s.store.ReleaseExpiredLeases(ctx, ports.LeaseSweepInput{
			SweepInput: ports.SweepInput{Limit: sweepBatch, Now: now, Effects: j.effects(func(after staging.Intent) effect {
				return s.abandoned(after, now)
			})},
			LegacyExecutionLease: s.longestTimeout() + ports.ExecutionLeaseMargin,
		})
	})
	s.escalate(ctx)
}

// abandoned is the effect of an ended lease.
func (s *Service) abandoned(after staging.Intent, now time.Time) effect {
	details := map[string]any{"detected_by": s.workerID}
	eventType := "action.lease_released"
	switch after.State {
	case staging.Approved:
		details["claims"] = after.ClaimCount
		return effect{events: []audit.Event{s.event(after, eventType, now, details)}}
	case staging.Quarantined:
		eventType, details["claims"] = "recheck.attempts_exhausted", after.ClaimCount
	case staging.Unknown:
		eventType = "action.execution_interrupted"
		details["executor_id"], details["attempt_id"] = after.ExecutorID, after.ExecutionAttemptID
	}
	details["failure_class"] = after.FailureClass
	fx := effect{events: []audit.Event{s.event(after, eventType, now, details)}, messages: s.resultMessage(after, now, nil, nil)}
	if eval, ok := storedEvaluation(after); ok {
		messages, events := s.channelMessages(after, eval, now)
		fx.messages, fx.events = append(fx.messages, messages...), append(fx.events, events...)
	}
	return fx
}

// sweep repeats one step while it returns full batches. A batch that started is
// allowed to finish during shutdown.
func (s *Service) sweep(ctx context.Context, step string, run func(context.Context, time.Time, *journal) ([]staging.Intent, error)) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("action-firewall sweep panicked", "step", step, "panic", p, "stack", string(debug.Stack()))
		}
	}()
	total := 0
	defer func() {
		if total > 0 {
			slog.Info("action-firewall sweep changed intents", "step", step, "count", total)
		}
	}()
	for range maxSweepBatches {
		if ctx.Err() != nil {
			return
		}
		passCtx, cancel := detached(ctx, sweepTimeout)
		now := s.clock()
		j := s.journal(now)
		changed, err := run(passCtx, now, j)
		cancel()
		// Rows returned next to an error were still changed.
		s.committedRows(ctx, j, changed)
		total += len(changed)
		if err != nil {
			slog.Error("action-firewall sweep failed", "step", step, "error", err)
			return
		}
		if len(changed) < sweepBatch {
			return
		}
	}
}
