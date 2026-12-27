package firewall

import (
	"context"
	"errors"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

const (
	// reevaluateBatch bounds the actions of a tool in one round, reevaluateWorkers how
	// many of them ask for facts at the same time.
	reevaluateBatch   = 100
	reevaluateWorkers = 8
	// reevaluateBudget is when a round takes no more actions, of whatever tool. A
	// provider that hangs costs the other tools one round.
	reevaluateBudget = 10 * time.Second
)

// Reevaluate is one round over all tools. It evaluates PENDING_APPROVAL actions again
// whose policy version is outdated (ADR 0001 section 11). Only a process with the current
// version does this. It asks others for facts, so it must not hold up a Sweep. The next
// round begins with the tool after the last one of this round.
func (s *Service) Reevaluate(ctx context.Context) {
	names, began := s.tools.names(), s.now()
	first := int(s.turn.Load())
	for i := range names {
		if ctx.Err() != nil || i > 0 && s.now().Sub(began) >= reevaluateBudget {
			return
		}
		at := (first + i) % len(names)
		s.turn.Store(int64(at + 1))
		if err := s.reevaluateTool(ctx, names[at], began); err != nil {
			slog.Error("action-firewall could not evaluate waiting actions again", "tool", names[at], "error", redact.Text(err.Error()))
		}
	}
}

func (s *Service) reevaluateTool(ctx context.Context, name string, began time.Time) error {
	callCtx, cancel := detached(ctx, sweepTimeout)
	defer cancel()
	reg, _, err := s.usable(callCtx, name)
	if errors.Is(err, ErrPolicyUnavailable) {
		return nil // readyz and the log say so
	}
	if err != nil {
		return err
	}
	heads, err := s.store.PolicyHeads(callCtx, []string{name})
	if err != nil {
		return err
	}
	if !reg.follows(heads[0]) || heads[0].Current != reg.Engine.Version() {
		return nil // the next poll or another process
	}
	for taken := 0; taken < reevaluateBatch && ctx.Err() == nil && s.now().Sub(began) < reevaluateBudget; {
		now := s.clock()
		claimCtx, cancel := detached(ctx, sweepTimeout)
		page, err := s.store.ClaimOutdated(claimCtx, ports.OutdatedInput{ToolName: name, Accepted: reg.Engine.AcceptedVersions(),
			RetryAt: now.Add(ports.ReevaluationDelay(now.Sub(heads[0].CurrentSince))), Limit: min(s.reevaluators, reevaluateBatch-taken), Now: now})
		cancel()
		if err != nil {
			return err
		}
		var all sync.WaitGroup
		for _, it := range page {
			all.Go(func() { s.reevaluate(ctx, reg, it) })
		}
		all.Wait()
		taken += len(page)
		if len(page) < s.reevaluators {
			break
		}
	}
	return nil
}

// reevaluate stores a new decision on one action. Whatever fails, the action is due
// again later and stays as it is until then.
func (s *Service) reevaluate(ctx context.Context, reg ActionRegistration, it staging.Intent) {
	defer s.running.begin()()
	ctx, cancel := detached(ctx, recheckTimeout)
	defer cancel()
	log := slog.With("tenant_id", it.TenantID, "action_id", it.ActionID)
	defer func() {
		if p := recover(); p != nil {
			log.Error("action-firewall panicked while it evaluated a waiting action again", "panic", p, "stack", string(debug.Stack()))
		}
	}()
	r, failure := s.recheck(ctx, it, reg, true, true, new(factSheet))
	if failure != nil {
		log.Warn("action-firewall could not evaluate a waiting action again", "reason", failure.reason, "error", redact.Text(failure.err.Error()))
		return
	}
	now := s.clock()
	decided, err := s.initialDecision(reg, r.eval, now)
	if err != nil {
		log.Error("action-firewall could not store a new evaluation", "error", redact.Text(err.Error()))
		return
	}
	j := s.journal(now)
	after, err := s.store.ReevaluateIntent(ctx, ports.ReevaluateInput{
		Ref: ports.RefOf(it), PolicySeq: reg.seq, NewVersion: reg.Engine.Version(), To: decided.State, FailureReason: decided.FailureReason,
		Evaluation: decided.ResultPayload, RequiredRoutes: decided.RequiredRoutes, ApprovalRules: decided.ApprovalRules,
		PermitUntil: decided.PermitUntil, Facts: r.facts, Now: now,
		Effects: j.effects(func(after staging.Intent) effect {
			fx := effect{recheck: &r, events: s.reevaluated(it, after, r, now)}
			switch after.State {
			case staging.Approved:
				return fx
			case staging.PendingApproval:
				fx.messages = s.approvalMessage(after)
			default:
				fx.messages = s.resultMessage(after, now, nil, nil)
			}
			messages, events := s.channelMessages(after, r.eval, now)
			fx.messages, fx.events = append(fx.messages, messages...), append(fx.events, events...)
			return fx
		}),
	})
	s.committed(ctx, j, err)
	switch {
	case err == nil:
		s.offer(reg, r.asked)
		if !s.queued && after.State == staging.Approved {
			if _, err := s.processNow(ctx, after); err != nil && !errors.Is(err, ErrRecheckFailed) {
				log.Error("action-firewall could not process an action", "error", redact.Text(err.Error()))
			}
		}
	case errors.Is(err, ports.ErrPolicyMoved), errors.Is(err, ports.ErrVersionNotCurrent), errors.Is(err, ports.ErrConflict), errors.Is(err, ports.ErrExpired):
		// Somebody was faster.
	default:
		log.Error("action-firewall could not store a new evaluation", "error", redact.Text(err.Error()))
	}
}

// reevaluated is the event of a decision that replaces one of another policy version.
func (s *Service) reevaluated(before, after staging.Intent, r recheck, now time.Time) []audit.Event {
	if !r.outdated {
		return nil
	}
	details := map[string]any{"from_version": before.PolicyVersion, "to_version": r.reg.Engine.Version(), "from_state": string(before.State),
		"policy_seq": r.reg.seq, "release_id": r.reg.releaseID}
	for k, v := range r.explain(after) {
		details[k] = v
	}
	return []audit.Event{withEvaluation(s.event(after, "policy.reevaluated", now, details), r.eval)}
}
