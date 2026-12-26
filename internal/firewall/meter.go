package firewall

import (
	"context"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Meter counts what this process does. It is told only about changes that are committed,
// and has to be fast: requests wait for it. Everything but tool is from a closed set.
// Embed NopMeter to stay compatible.
type Meter interface {
	// Submitted counts submissions. decision is allow, approve, quarantine or deny, or
	// "replayed" for one that was submitted before.
	Submitted(tool, decision string)
	// Reviewed counts what people did: approved, rejected, reassigned, quarantine_reviewed
	// or unknown_resolved.
	Reviewed(tool, what string)
	// Reevaluated counts waiting actions that got a decision under a new policy version.
	Reevaluated(tool, decision string)
	// Executed is about one request to the downstream. If sent is false nothing left the
	// process, and took means little.
	Executed(tool string, outcome staging.State, sent bool, took time.Duration)
	// Reconciled counts the steps after an unknown result: resolved, deferred, or
	// exhausted, after which a person has to look.
	Reconciled(tool, result string)
	// LeaseExpired counts leases that a worker did not finish in time. to is the new state
	// of the action.
	LeaseExpired(tool string, to staging.State)
	// Expired counts actions that nobody approved or executed in time.
	Expired(tool string)
	// Escalated counts reminders about waiting actions.
	Escalated(tool string)
	// Delivered counts tries to deliver a message. result is sent, dropped (nothing was
	// left to say), retry or dead.
	Delivered(kind, result string)
	// WatchEvalError counts Watch evaluation errors on committed initial submissions
	// using a closed reason enum (evaluation_error, rule_cost_exceeded,
	// total_cost_exceeded, timeout, panic, invalid_arguments).
	WatchEvalError(tool, reason string)
}

// NopMeter counts nothing.
type NopMeter struct{}

func (NopMeter) Submitted(string, string)                            {}
func (NopMeter) Reviewed(string, string)                             {}
func (NopMeter) Reevaluated(string, string)                          {}
func (NopMeter) Executed(string, staging.State, bool, time.Duration) {}
func (NopMeter) Reconciled(string, string)                           {}
func (NopMeter) LeaseExpired(string, staging.State)                  {}
func (NopMeter) Expired(string)                                      {}
func (NopMeter) Escalated(string)                                    {}
func (NopMeter) Delivered(string, string)                            {}
func (NopMeter) WatchEvalError(string, string)                       {}

func watchErrorMetricReason(code string) string {
	switch code {
	case "WATCH_RULE_COST_EXCEEDED":
		return "rule_cost_exceeded"
	case "WATCH_COST_LIMIT_EXCEEDED":
		return "total_cost_exceeded"
	case "WATCH_TIMEOUT":
		return "timeout"
	case "WATCH_PANIC", "WATCH_RULE_PANIC":
		return "panic"
	case "INVALID_ARGUMENTS":
		return "invalid_arguments"
	default:
		return "evaluation_error"
	}
}

// measure counts a committed change by its events.
func (s *Service) measure(fx effect) {
	tool := fx.after.ToolName
	for _, ev := range fx.events {
		switch ev.EventType {
		case "action.evaluated":
			s.meter.Submitted(tool, ev.Decision)
			for _, we := range fx.watchErrors {
				s.meter.WatchEvalError(tool, watchErrorMetricReason(we.Reason))
			}
		case "approval.granted":
			s.meter.Reviewed(tool, "approved")
		case "approval.denied":
			s.meter.Reviewed(tool, "rejected")
		case "approval.reassigned":
			s.meter.Reviewed(tool, "reassigned")
		case "quarantine.reviewed":
			s.meter.Reviewed(tool, "quarantine_reviewed")
		case "unknown.resolved":
			s.meter.Reviewed(tool, "unknown_resolved")
		case "policy.reevaluated":
			s.meter.Reevaluated(tool, ev.Decision)
		case "action.reconciled":
			s.meter.Reconciled(tool, "resolved")
		case "action.reconcile_deferred":
			s.meter.Reconciled(tool, "deferred")
		case "action.reconcile_exhausted":
			s.meter.Reconciled(tool, "exhausted")
		case "action.lease_released", "recheck.attempts_exhausted", "action.execution_interrupted":
			s.meter.LeaseExpired(tool, fx.after.State)
		case "action.expired":
			s.meter.Expired(tool)
		case "approval.escalated":
			s.meter.Escalated(tool)
		}
	}
}

// FilesApart has every tool of this process. true means that it has no worker and has had
// another policy version than the workers for a minute: what it decides is evaluated again
// by them, and it can approve little. Different files are the usual reason.
func (s *Service) FilesApart() map[string]bool {
	out := map[string]bool{}
	for _, name := range s.tools.names() {
		if t, _, _, _ := s.tools.view(name); t != nil {
			t.watch.mu.Lock()
			out[name] = t.watch.told
			t.watch.mu.Unlock()
		}
	}
	return out
}

// escalate reminds of actions whose round has waited for approval too long. The setting is
// that of now, also for rounds that began under another one.
func (s *Service) escalate(ctx context.Context) {
	for _, reg := range s.tools.all() {
		if reg.bundle == nil || reg.bundle.Escalation.After <= 0 {
			continue
		}
		s.sweep(ctx, "escalate_waiting", func(ctx context.Context, now time.Time, j *journal) ([]staging.Intent, error) {
			return s.escalateTool(ctx, reg, now, j)
		})
	}
}
