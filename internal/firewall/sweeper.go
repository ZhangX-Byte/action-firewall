package firewall

import (
	"context"
	"encoding/json"
	"log/slog"
	"runtime/debug"
	"time"

	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/staging"
)

const (
	defaultSweepInterval = 15 * time.Second
	sweepTimeout         = 15 * time.Second
	sweepBatch           = 100
	maxSweepBatches      = 20
)

// sweepStore is implemented by stores that can close overdue intents of every
// tenant.
type sweepStore interface {
	ExpireDueAll(ctx context.Context, ts time.Time, limit int) (int64, error)
	MarkStaleExecutionsUnknown(ctx context.Context, staleBefore, ts time.Time, limit int) ([]staging.Intent, error)
}

// staleAfter is how old an EXECUTING intent must be before its executor is
// considered dead. A live execution starts within maxStartDelay and ends within
// ExecutionBudget, which is always sooner.
func (s *Service) staleAfter() time.Duration { return s.ExecutionBudget() + staleGrace }

// RunSweeper closes overdue intents until ctx is done: approvals past their
// deadline become EXPIRED, executions nobody finished become UNKNOWN. It sweeps
// once at the start, because a restart is what leaves such intents behind.
func (s *Service) RunSweeper(ctx context.Context, interval time.Duration) {
	store, ok := s.store.(sweepStore)
	if !ok {
		slog.Warn("action-firewall sweeper disabled: the store cannot expire overdue intents")
		return
	}
	ticker := time.NewTicker(positiveOr(interval, defaultSweepInterval))
	defer ticker.Stop()
	for ctx.Err() == nil {
		s.sweep(ctx, "expire_approvals", func(ctx context.Context) (int, error) {
			n, err := store.ExpireDueAll(ctx, s.now().UTC(), sweepBatch)
			return int(n), err
		})
		s.sweep(ctx, "interrupt_executions", func(ctx context.Context) (int, error) {
			ts := s.now().UTC()
			interrupted, err := store.MarkStaleExecutionsUnknown(ctx, ts.Add(-s.staleAfter()), ts, sweepBatch)
			// Rows returned next to an error were still changed.
			for _, it := range interrupted {
				s.auditInterrupted(it, ts)
			}
			return len(interrupted), err
		})
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

// sweep repeats one step while it returns full batches. A pass that started is
// allowed to finish during shutdown, so no change is left without its event.
func (s *Service) sweep(ctx context.Context, step string, run func(context.Context) (int, error)) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("action-firewall sweep panicked", "step", step, "panic", p, "stack", string(debug.Stack()))
		}
	}()
	total := 0
	defer func() {
		if total > 0 {
			slog.Info("action-firewall sweep closed overdue intents", "step", step, "count", total)
		}
	}()
	for range maxSweepBatches {
		if ctx.Err() != nil {
			return
		}
		passCtx, cancel := detached(ctx, sweepTimeout)
		n, err := run(passCtx)
		cancel()
		total += n
		if err != nil {
			slog.Error("action-firewall sweep failed", "step", step, "error", err)
			return
		}
		if n < sweepBatch {
			return
		}
	}
}

func (s *Service) auditInterrupted(it staging.Intent, ts time.Time) {
	var env envelope.ActionEnvelope
	_ = json.Unmarshal(it.ActionPayload, &env) // only adds the agent and trace ids
	s.appendNonBlockingAudit(audit.Event{
		OccurredAt:    ts,
		EventType:     "action.execution_interrupted",
		TenantID:      it.TenantID,
		ActionID:      it.ActionID,
		ActorID:       it.ActorID,
		SubjectID:     it.SubjectID,
		AgentID:       principalID(env.TrustedContext.Agent),
		TraceID:       env.TrustedContext.TraceID,
		Tool:          it.ToolName,
		State:         string(it.State),
		Reason:        it.FailureReason,
		PolicyVersion: it.PolicyVersion,
		ActionHash:    it.ActionHash,
		FactHash:      it.FactSnapshotHash,
		Details: map[string]any{
			"failure_class": it.FailureClass,
			"executor_id":   it.ExecutorID,
			"attempt_id":    it.ExecutionAttemptID,
			"detected_by":   s.executorID,
		},
	})
}
