package policy

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Evaluate evaluates every rule (no first-match short circuit) and returns
// the strictest decision. Any error, timeout or missing input yields deny.
func (e *Engine) Evaluate(ctx context.Context, in EvaluationInput) Result {
	return e.evaluate(ctx, in, nil, nil)
}

// Recheck re-evaluates after approval. Grants must be bound to the current
// action hash and policy version; approval only satisfies the approve rules
// for granted routes, so new deny, quarantine or approval routes still block.
func (e *Engine) Recheck(ctx context.Context, in EvaluationInput, grants []ApprovalGrant) Result {
	invalid := Result{Decision: Deny, PolicyVersion: e.version, Reason: "APPROVAL_INVALIDATED", Matched: []string{}}
	if len(grants) == 0 {
		return invalid
	}
	actionHash, err := in.Envelope.ActionHash()
	if err != nil {
		return invalid
	}
	for _, g := range grants {
		if g.ActionHash != actionHash || !e.Accepts(g.PolicyVersion) || g.RouteID == "" {
			return invalid
		}
	}
	return e.evaluate(ctx, in, grants, nil)
}

// RecheckAfterQuarantineRelease re-evaluates all rules after a human operator
// releases a QUARANTINED intent. Only the specific quarantine rule IDs in
// waivedRuleIDs are waived for this action_hash + policy_version; any deny rule
// (or any newly triggered quarantine rule not in waivedRuleIDs) still blocks.
func (e *Engine) RecheckAfterQuarantineRelease(ctx context.Context, in EvaluationInput, actionHash, policyVersion string,
	grants []ApprovalGrant, waivedRuleIDs []string) Result {
	invalid := Result{Decision: Deny, PolicyVersion: e.version, Reason: "QUARANTINE_RELEASE_INVALIDATED", Matched: []string{}}
	currentHash, err := in.Envelope.ActionHash()
	if err != nil || actionHash == "" || currentHash != actionHash || !e.Accepts(policyVersion) {
		return invalid
	}
	for _, g := range grants {
		if g.ActionHash != currentHash || !e.Accepts(g.PolicyVersion) || g.RouteID == "" {
			return invalid
		}
	}
	return e.evaluate(ctx, in, grants, waivedRuleIDs)
}

func (e *Engine) evaluate(parent context.Context, in EvaluationInput, grants []ApprovalGrant, waivedQuarantineIDs []string) Result {
	res := Result{PolicyVersion: e.version, Matched: []string{}}
	deny := func(reason string) Result {
		res.Decision, res.Reason, res.ApprovalRoutes, res.SelfApprovalDisallowed, res.NotifyChannels = Deny, reason, nil, nil, nil
		return res
	}
	if err := in.Envelope.ValidateStructure(e.definition); err != nil {
		return deny("INVALID_ACTION")
	}
	if in.Facts == nil || in.Counters == nil || in.IdempotencyKeySeen == nil {
		return deny("MISSING_OR_INVALID_FACTS")
	}
	args, err := e.definition.Arguments.Normalize(in.Envelope.Action.Arguments)
	if err != nil {
		return deny("INVALID_ACTION_ARGUMENTS")
	}
	tc := in.Envelope.TrustedContext
	vars := map[string]any{
		"context.tenant_id":    tc.TenantID,
		"context.actor.id":     tc.Actor.ID,
		"context.subject.id":   principalID(tc.Subject),
		"context.agent.id":     principalID(tc.Agent),
		"action.tool.name":     in.Envelope.Action.Tool.Name,
		"action.tool.version":  in.Envelope.Action.Tool.Version,
		"action.target.type":   in.Envelope.Action.Target.Type,
		"action.target.id":     in.Envelope.Action.Target.ID,
		"action.arguments":     args,
		"facts":                in.Facts,
		"counters":             in.Counters,
		"idempotency_key_seen": *in.IdempotencyKeySeen,
	}
	// Before the time limit starts: a parser cannot be interrupted.
	if e.inspector != nil {
		report, refusal := e.inspect(args)
		if refusal != "" {
			return deny(string(refusal))
		}
		res.Inspection = &report
		for _, v := range inspectVariables {
			vars[v.name] = v.value(report)
		}
	}
	if len(e.limits) > 0 {
		for _, l := range e.limits {
			before, told := in.Usage[l.Name]
			amount, err := l.Amount(args)
			if !told || before < 0 || err != nil {
				return deny("MISSING_OR_INVALID_USAGE")
			}
			if _, ok := staging.AddUsage(before, amount); !ok {
				return deny("LIMIT_OVERFLOW")
			}
		}
		vars[usageVariable] = in.Usage
	}
	notifyByDecision := map[Decision][]string{}
	ctx, cancel := context.WithTimeout(parent, maxDuration)
	defer cancel()
	for _, r := range e.rules {
		if ctx.Err() != nil {
			return deny(ReasonTimeout)
		}
		value, details, evalErr := r.program.ContextEval(ctx, vars)
		if evalErr != nil || details == nil || details.ActualCost() == nil {
			return deny("EVALUATION_ERROR")
		}
		res.Cost += *details.ActualCost()
		if res.Cost > TotalCostLimit {
			return deny("COST_LIMIT_EXCEEDED")
		}
		if value.Value() != true {
			continue
		}
		res.Matched = append(res.Matched, r.ID)
		res.Hits = append(res.Hits, Hit{RuleID: r.ID, Decision: r.Decision, Reason: r.Reason})
		decision, reason := r.Decision, r.Reason
		if r.Decision == Quarantine && slices.Contains(waivedQuarantineIDs, r.ID) {
			// Manual quarantine release lifts only the specific quarantine rule
			// IDs that were reviewed under the bound action_hash + policy_version.
			// New quarantine rules and all deny rules still block.
			decision, reason = Allow, "QUARANTINE_WAIVED"
		}
		if r.Decision == Approve {
			decision, reason = Allow, "APPROVAL_SATISFIED"
			for _, route := range r.routes {
				if grantContains(grants, route) {
					continue
				}
				decision, reason = Approve, r.Reason
				if !slices.Contains(res.ApprovalRoutes, route) {
					res.ApprovalRoutes = append(res.ApprovalRoutes, route)
				}
				if r.disallowSelfApproval {
					if res.SelfApprovalDisallowed == nil {
						res.SelfApprovalDisallowed = make(map[string]bool)
					}
					res.SelfApprovalDisallowed[route] = true
				}
			}
		}
		for _, ch := range r.notify {
			if !slices.Contains(notifyByDecision[decision], ch) {
				notifyByDecision[decision] = append(notifyByDecision[decision], ch)
			}
		}
		if priority[decision] > priority[res.Decision] {
			res.Decision, res.Reason = decision, reason
		}
	}
	if ctx.Err() != nil {
		return deny(ReasonTimeout)
	}
	if res.Decision == "" {
		return deny("NO_MATCHING_RULE")
	}
	if res.Decision != Approve {
		res.ApprovalRoutes = nil
		res.SelfApprovalDisallowed = nil
	}
	if chs := notifyByDecision[res.Decision]; len(chs) > 0 {
		res.NotifyChannels = chs
	}
	return res
}

// RefusesArguments tells in advance that the inspector will deny these arguments, so that
// nobody else has to see them. Everything else is left to the evaluation.
func (e *Engine) RefusesArguments(raw json.RawMessage) bool {
	if e.inspector == nil {
		return false
	}
	args, err := e.definition.Arguments.Normalize(raw)
	if err != nil {
		return true
	}
	_, refusal := e.inspect(args)
	return refusal != ""
}

// inspect asks the inspector and trusts it as little as possible: whatever is not
// a clear yes is a refusal.
func (e *Engine) inspect(args map[string]any) (report inspect.Report, refusal inspect.Refusal) {
	defer func() {
		if recover() != nil {
			refusal = inspect.Unparseable
		}
	}()
	text, _ := args[e.inspected.Argument].(string)
	report, err := e.inspector.Inspect(text)
	switch {
	case err != nil:
		if !errors.As(err, &refusal) || refusal == "" {
			refusal = inspect.Unparseable
		}
	case !slices.Contains(e.inspected.AllowStatements, report.Statement):
		refusal = inspect.StatementNotAllowed
	}
	for _, list := range []*[]string{&report.Tables, &report.Functions, &report.BoundColumns} {
		if *list == nil {
			*list = []string{} // not null in JSON
		}
	}
	return report, refusal
}

func grantContains(grants []ApprovalGrant, route string) bool {
	for _, g := range grants {
		if g.RouteID == route {
			return true
		}
	}
	return false
}

func principalID(p *envelope.Principal) string {
	if p == nil {
		return ""
	}
	return p.ID
}
