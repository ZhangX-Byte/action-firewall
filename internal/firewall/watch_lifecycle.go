package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	watchpkg "github.com/ZhangX-Byte/action-firewall/internal/watch"
)

// Ignore worker bookkeeping, notification events and the initial evaluation,
// which has its own inputs before any redaction.
func watchStage(kind string) watchpkg.Stage {
	switch kind {
	case "approval.granted", "approval.denied", "approval.reassigned", "approval.escalated", "quarantine.reviewed":
		return "review"
	case "action.executed", "action.not_sent", "action.execution_interrupted", "action.late_result":
		return "execution"
	case "unknown.resolved", "action.reconcile_exhausted", "action.reconcile_deferred", "action.reconciled", "action.expired", "action.cancelled":
		return "resolution"
	case "policy.reevaluated":
		return "recheck"
	}
	if strings.HasPrefix(kind, "recheck.") {
		return "recheck"
	}
	return ""
}

// followWatches runs entirely inside the locked change. Only new matches for
// this request get an audit record and a durable dispatch. It never chooses
// the business state, reads another connection, or exports a review comment.
func (j *journal) followWatches(fx effect) func(map[string]bool) (effect, bool) {
	var stage watchpkg.Stage
	for i := len(fx.events) - 1; i >= 0 && stage == ""; i-- {
		stage = watchStage(fx.events[i].EventType)
	}
	if stage == "" {
		return nil
	}
	it := fx.after
	reg, ok := j.s.tools.get(it.ToolName)
	if !ok {
		return nil
	}
	eng, online := j.s.activeWatchFor(it.TenantID, reg)
	if eng == nil {
		return nil
	}
	in := watchpkg.EvaluationInput{Stage: stage, State: string(it.State)}
	eval := policy.Result{Decision: policy.Decision(it.PolicyDecision())}
	if r := fx.recheck; r != nil {
		p := r.asked.in
		in.Envelope = r.env
		in.Facts, in.Counters, in.Usage, in.Inspection = p.Facts, p.Counters, p.Usage, r.eval.Inspection
		in.IdempotencyKeySeen = p.IdempotencyKeySeen != nil && *p.IdempotencyKeySeen
		eval = r.eval
	} else {
		if json.Unmarshal(it.ActionPayload, &in.Envelope) != nil {
			return nil
		}
		p := reconstructWatchSample(reg.Engine, it).Policy
		in.Facts, in.Counters, in.Usage = p.Facts, p.Counters, p.Usage
		in.IdempotencyKeySeen = p.IdempotencyKeySeen != nil && *p.IdempotencyKeySeen
	}
	if in.Envelope.ActionID != it.ActionID {
		return nil
	}
	res := j.s.evaluateWatches(context.Background(), eng, in)
	if len(res.Hits) == 0 {
		return nil
	}
	return func(seen map[string]bool) (effect, bool) {
		res.Hits = slices.DeleteFunc(res.Hits, func(h watchpkg.Hit) bool { return seen[h.WatchID] })
		if len(res.Hits) == 0 {
			return fx, false
		}
		occurrence := fmt.Sprintf("%s-%d", stage, it.Version)
		msg, _ := j.s.watchMaterializeMessage(it, in.Envelope, eval, res, online, j.now)
		msg.id = watchMaterializeEventID(it.TenantID, it.ActionID+"/"+occurrence)
		msg.watchMat.Stage = string(stage)
		msg.watchMat.Occurrence = occurrence
		details := map[string]any{"watch_dispatch": msg.watchMat.Dispatch, "watch_occurrence": occurrence, "shadow_mode": j.s.shadowMode}
		addWatchAuditDetails(details, res, online)
		ev := j.s.event(it, "watch.matched", j.now, details)
		ev.Decision = string(eval.Decision)
		ev.Reason = eval.Reason
		fx.events = append(fx.events, ev)
		fx.messages = append(fx.messages, msg)
		return fx, true
	}
}
