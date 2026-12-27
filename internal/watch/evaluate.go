package watch

import (
	"context"
	"math"
	"slices"
	"strings"

	celcost "cel.dev/cel-go/common/cost"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

// Evaluate inspects in against every Watch rule in e under an independent CPU,
// memory and time budget. It never panics and never mutates in; any single-rule
// runtime failure is isolated into Result.Errors while remaining rules still run.
func (e *Engine) Evaluate(parent context.Context, in EvaluationInput) (out Result) {
	if e == nil {
		return Result{}
	}
	out.WatchVersion = e.version
	if len(e.rules) == 0 {
		return out
	}
	defer func() {
		if r := recover(); r != nil {
			out.Errors = append(out.Errors, EvalError{WatchID: "_engine", Reason: "WATCH_PANIC"})
		}
	}()

	rawArgs := in.Arguments
	if rawArgs == nil && len(in.Envelope.Action.Arguments) > 0 {
		decoded, err := e.definition.Arguments.Normalize(in.Envelope.Action.Arguments)
		if err != nil {
			out.Errors = append(out.Errors, EvalError{WatchID: "_arguments", Reason: "INVALID_ARGUMENTS"})
			return out
		}
		rawArgs = decoded
	}

	safeArgs := scrubSensitiveMap(rawArgs)
	factsAvailable := in.FactsAvailable || in.Facts != nil
	safeFacts := scrubSensitiveMap(in.Facts)

	safeCounters := make(map[string]int64, len(in.Counters))
	for k, v := range in.Counters {
		safeCounters[k] = v
	}

	summary := redact.Text(in.Envelope.Action.IntentSummary)
	tc := in.Envelope.TrustedContext
	if in.Stage == "" {
		in.Stage = StageSubmitted
	}
	vars := map[string]any{
		"event.stage": string(in.Stage), "event.state": in.State,
		"context.tenant_id":    tc.TenantID,
		"context.actor.id":     tc.Actor.ID,
		"context.subject.id":   principalID(tc.Subject),
		"context.agent.id":     principalID(tc.Agent),
		"action.tool.name":     in.Envelope.Action.Tool.Name,
		"action.tool.version":  in.Envelope.Action.Tool.Version,
		"action.target.type":   in.Envelope.Action.Target.Type,
		"action.target.id":     in.Envelope.Action.Target.ID,
		FieldSummary:           summary,
		"action.arguments":     safeArgs,
		"facts":                safeFacts,
		"counters":             safeCounters,
		"idempotency_key_seen": in.IdempotencyKeySeen,
	}
	if len(e.limits) > 0 {
		safeUsage := make(map[string]int64, len(in.Usage))
		for k, v := range in.Usage {
			safeUsage[k] = v
		}
		vars[usageVariable] = safeUsage
	}
	if e.hasInspector && in.Inspection != nil {
		for _, v := range watchInspectVariables {
			vars[v.name] = v.value(*in.Inspection)
		}
	}

	optionalArgs := map[string]bool{}
	for name := range e.definition.Arguments.Properties {
		if !slices.Contains(e.definition.Arguments.Required, name) {
			optionalArgs[name] = true
		}
	}

	// Single-pass per-field normalization & Aho-Corasick scan cache.
	scannedFields := map[string]*fieldMatches{}
	resolveField := func(field string) (*fieldMatches, bool) {
		if cached, ok := scannedFields[field]; ok {
			return cached, cached != nil
		}
		raw, present := extractFieldString(field, summary, in.Envelope.Action.Target.ID, safeArgs)
		if !present {
			scannedFields[field] = nil
			return nil, false
		}
		norm := NormalizeText(raw, MaxScannedFieldBytes)
		m := e.automaton.scanField(norm)
		scannedFields[field] = &m
		return &m, true
	}

	globalCtx, globalCancel := context.WithTimeout(parent, maxDuration)
	defer globalCancel()

	// Phase 1: Platform mandatory rules ALWAYS run first under their own reserved
	// cost pool so tenant rules can never starve mandatory security monitoring.
	// Phase 2a: Bounded tenant rules (keyword-only or static estMax <= RuleCostLimit)
	// run next under the remaining global budget so unbounded dynamic rules cannot
	// starve normal bounded rules.
	// Phase 2b: Dynamic tenant rules (estMax > RuleCostLimit) run last with exact
	// per-rule input-size pre-checking and truthful unclipped actual-cost billing.
	mandatoryLimit := e.mandatoryBudget
	if mandatoryLimit > TotalCostLimit {
		mandatoryLimit = TotalCostLimit
	}

	evalRules := func(indices []int, poolLimit uint64) {
		var poolUsed uint64
		poolExhausted := false
		for _, idx := range indices {
			r := e.rules[idx]
			var matchedFields []string
			if len(r.patternIndices) > 0 {
				kwMatched := false
				kwMatched, matchedFields = matchRuleKeywords(r, e.automaton, resolveField)
				if !kwMatched {
					continue
				}
			}

			if r.program != nil {
				if r.usesFacts && !factsAvailable {
					continue
				}
				if r.usesInspect && (!e.hasInspector || in.Inspection == nil) {
					continue
				}
				if globalCtx.Err() != nil {
					out.Errors = append(out.Errors, EvalError{WatchID: r.ID, Reason: "WATCH_TIMEOUT"})
					continue
				}
				if poolExhausted || poolUsed >= poolLimit {
					poolExhausted = true
					out.Errors = append(out.Errors, EvalError{WatchID: r.ID, Reason: "WATCH_COST_LIMIT_EXCEEDED"})
					continue
				}
				remaining := poolLimit - poolUsed
				if r.minCost > remaining {
					out.Errors = append(out.Errors, EvalError{WatchID: r.ID, Reason: "WATCH_COST_LIMIT_EXCEEDED"})
					continue
				}
				// Conservative pre-execution guard for dynamic rules whose compile-time
				// worst-case exceeded RuleCostLimit: evaluate actualEst.Max against this
				// request's exact input sizes BEFORE executing cel-go so neither single-rule
				// RuleCostLimit nor global TotalCostLimit can ever be overshot by a post-call
				// cel-go operation, and over-limit rules are isolated without starving later rules.
				if r.ast != nil && e.env != nil {
					rtEst := newRuntimeCostEstimator(r, safeArgs, safeFacts, summary, in.Envelope.Action.Target.ID, in.Inspection)
					actualEst, err := e.env.EstimateCost(r.ast, rtEst)
					if err != nil {
						out.Errors = append(out.Errors, EvalError{WatchID: r.ID, Reason: "WATCH_EVALUATION_ERROR"})
						continue
					}
					if actualEst.Max > RuleCostLimit {
						out.Errors = append(out.Errors, EvalError{WatchID: r.ID, Reason: "WATCH_RULE_COST_EXCEEDED"})
						continue
					}
					if actualEst.Max > remaining {
						out.Errors = append(out.Errors, EvalError{WatchID: r.ID, Reason: "WATCH_COST_LIMIT_EXCEEDED"})
						continue
					}
				}
				ruleCtx, ruleCancel := context.WithTimeout(globalCtx, perRuleMaxDuration)
				condMatched, cost, errReason := evalRuleProgram(ruleCtx, r, vars, optionalArgs)
				ruleCancel()
				// Always record the truthful, unclipped CEL actual cost reported by cel-go.
				out.Cost = safeAddSat(out.Cost, cost)
				poolUsed = safeAddSat(poolUsed, cost)
				if errReason != "" {
					out.Errors = append(out.Errors, EvalError{WatchID: r.ID, Reason: errReason})
					if poolUsed >= poolLimit {
						poolExhausted = true
					}
					continue
				}
				if poolUsed > poolLimit {
					poolExhausted = true
					out.Errors = append(out.Errors, EvalError{WatchID: r.ID, Reason: "WATCH_COST_LIMIT_EXCEEDED"})
					continue
				}
				if poolUsed == poolLimit {
					poolExhausted = true
				}
				if !condMatched {
					continue
				}
				if len(matchedFields) == 0 {
					matchedFields = []string{"condition"}
				}
			}

			out.Hits = append(out.Hits, Hit{
				WatchID:       r.ID,
				WatchName:     r.Name,
				WatchVersion:  e.version,
				Severity:      r.Severity,
				Stage:         in.Stage,
				Mandatory:     r.Mandatory,
				MatchedFields: matchedFields,
				Notify:        slices.Clone(r.Notify),
			})
		}
	}

	var mandBoundedIdx, mandDynamicIdx, tenantBoundedIdx, tenantDynamicIdx []int
	for i, r := range e.rules {
		switch {
		case r.Mandatory && (r.program == nil || r.estMax <= RuleCostLimit):
			mandBoundedIdx = append(mandBoundedIdx, i)
		case r.Mandatory:
			mandDynamicIdx = append(mandDynamicIdx, i)
		case r.program == nil || r.estMax <= RuleCostLimit:
			tenantBoundedIdx = append(tenantBoundedIdx, i)
		default:
			tenantDynamicIdx = append(tenantDynamicIdx, i)
		}
	}

	evalRules(append(mandBoundedIdx, mandDynamicIdx...), mandatoryLimit)
	var tenantLimit uint64
	if TotalCostLimit > out.Cost {
		tenantLimit = TotalCostLimit - out.Cost
	}
	evalRules(append(tenantBoundedIdx, tenantDynamicIdx...), tenantLimit)
	return out
}

func safeAddSat(a, b uint64) uint64 {
	if b > math.MaxUint64-a {
		return math.MaxUint64
	}
	return a + b
}

type runtimeCostEstimator struct {
	argMin, argMax   uint64
	factMin, factMax uint64
	argCount         uint64
	factCount        uint64
	summaryLen       uint64
	targetLen        uint64
	tableCount       uint64
	tableElemMax     uint64
	funcCount        uint64
	funcElemMax      uint64
	boundCount       uint64
	boundElemMax     uint64
}

func mapValueSizeRange(m map[string]any, keys []string, dynamic bool) (uint64, uint64) {
	if len(m) == 0 {
		return 0, 0
	}
	var minSz, maxSz uint64
	first := true
	inspectVal := func(v any) {
		sz := runtimeValSize(v)
		if first {
			minSz, maxSz = sz, sz
			first = false
			return
		}
		if sz < minSz {
			minSz = sz
		}
		if sz > maxSz {
			maxSz = sz
		}
	}
	if !dynamic && len(keys) > 0 {
		for _, k := range keys {
			if v, ok := m[k]; ok {
				inspectVal(v)
			} else {
				inspectVal("")
			}
		}
		if !first {
			return minSz, maxSz
		}
	}
	for _, v := range m {
		inspectVal(v)
	}
	if first {
		return 0, 0
	}
	return minSz, maxSz
}

func runtimeValSize(v any) uint64 {
	return runtimeValSizeDepth(v, 0)
}

func runtimeValSizeDepth(v any, depth int) uint64 {
	if depth > 8 {
		return MaxScannedFieldBytes
	}
	switch x := v.(type) {
	case string:
		return uint64(len(x))
	case []byte:
		return uint64(len(x))
	case []any:
		m := uint64(len(x))
		for _, elem := range x {
			if sz := runtimeValSizeDepth(elem, depth+1); sz > m {
				m = sz
			}
		}
		return m
	case []string:
		m := uint64(len(x))
		for _, s := range x {
			if uint64(len(s)) > m {
				m = uint64(len(s))
			}
		}
		return m
	case map[string]any:
		m := uint64(len(x))
		for k, val := range x {
			if uint64(len(k)) > m {
				m = uint64(len(k))
			}
			if sz := runtimeValSizeDepth(val, depth+1); sz > m {
				m = sz
			}
		}
		return m
	default:
		return 1
	}
}

func maxStringSliceLen(ss []string) uint64 {
	var m uint64
	for _, s := range ss {
		if uint64(len(s)) > m {
			m = uint64(len(s))
		}
	}
	return m
}

func newRuntimeCostEstimator(r compiledRule, args, facts map[string]any, summary, targetID string, insp *inspect.Report) runtimeCostEstimator {
	argMin, argMax := mapValueSizeRange(args, r.argKeys, r.dynamicArgKey)
	factMin, factMax := mapValueSizeRange(facts, r.factKeys, r.dynamicFactKey)
	var tables, tableMax, funcs, funcMax, bounds, boundMax uint64
	if insp != nil {
		tables, tableMax = uint64(len(insp.Tables)), maxStringSliceLen(insp.Tables)
		funcs, funcMax = uint64(len(insp.Functions)), maxStringSliceLen(insp.Functions)
		bounds, boundMax = uint64(len(insp.BoundColumns)), maxStringSliceLen(insp.BoundColumns)
	}
	return runtimeCostEstimator{
		argMin:       argMin,
		argMax:       argMax,
		factMin:      factMin,
		factMax:      factMax,
		argCount:     uint64(len(args)),
		factCount:    uint64(len(facts)),
		summaryLen:   uint64(len(summary)),
		targetLen:    uint64(len(targetID)),
		tableCount:   tables,
		tableElemMax: tableMax,
		funcCount:    funcs,
		funcElemMax:  funcMax,
		boundCount:   bounds,
		boundElemMax: boundMax,
	}
}

func (r runtimeCostEstimator) EstimateSize(element celcost.AstNode) *celcost.SizeEstimate {
	path := element.Path()
	if len(path) == 0 {
		return &celcost.SizeEstimate{Min: 0, Max: 128}
	}
	root := path[0]
	switch {
	case root == "action.arguments":
		if len(path) == 1 {
			return &celcost.SizeEstimate{Min: r.argCount, Max: r.argCount}
		}
		return &celcost.SizeEstimate{Min: r.argMin, Max: r.argMax}
	case root == FieldSummary:
		return &celcost.SizeEstimate{Min: r.summaryLen, Max: r.summaryLen}
	case root == FieldTargetID:
		return &celcost.SizeEstimate{Min: r.targetLen, Max: r.targetLen}
	case root == "facts":
		if len(path) == 1 {
			return &celcost.SizeEstimate{Min: r.factCount, Max: r.factCount}
		}
		return &celcost.SizeEstimate{Min: r.factMin, Max: r.factMax}
	case root == "counters" || root == usageVariable:
		if len(path) == 1 {
			return &celcost.SizeEstimate{Min: 0, Max: 64}
		}
		return &celcost.SizeEstimate{Min: 1, Max: 1}
	case root == "inspect.tables":
		if len(path) == 1 {
			return &celcost.SizeEstimate{Min: r.tableCount, Max: r.tableCount}
		}
		return &celcost.SizeEstimate{Min: 0, Max: r.tableElemMax}
	case root == "inspect.functions":
		if len(path) == 1 {
			return &celcost.SizeEstimate{Min: r.funcCount, Max: r.funcCount}
		}
		return &celcost.SizeEstimate{Min: 0, Max: r.funcElemMax}
	case root == "inspect.bound_columns":
		if len(path) == 1 {
			return &celcost.SizeEstimate{Min: r.boundCount, Max: r.boundCount}
		}
		return &celcost.SizeEstimate{Min: 0, Max: r.boundElemMax}
	default:
		return &celcost.SizeEstimate{Min: 0, Max: 128}
	}
}

func (runtimeCostEstimator) EstimateCallCost(function, _ string, _ *celcost.AstNode, _ []celcost.AstNode) *celcost.CallEstimate {
	switch function {
	case "sql_op":
		return &celcost.CallEstimate{
			CostEstimate: celcost.FixedCostEstimate(1),
			ResultSize:   &celcost.SizeEstimate{Min: 1, Max: 16},
		}
	case "sql_has_where", "sql_multi_stmt":
		return &celcost.CallEstimate{
			CostEstimate: celcost.FixedCostEstimate(1),
		}
	default:
		return nil
	}
}

func matchRuleKeywords(r compiledRule, a *ahoAutomaton, resolve func(string) (*fieldMatches, bool)) (bool, []string) {
	var matchedFields []string
	if r.KeywordOperator == KeywordAll {
		satisfied := make([]bool, len(r.patternIndices))
		for _, field := range r.Fields {
			fm, ok := resolve(field)
			if !ok {
				continue
			}
			fieldContributed := false
			for k, patIdx := range r.patternIndices {
				if fm.matchesPattern(a, patIdx, r.MatchMode) {
					satisfied[k] = true
					fieldContributed = true
				}
			}
			if fieldContributed {
				matchedFields = append(matchedFields, field)
			}
		}
		for _, ok := range satisfied {
			if !ok {
				return false, nil
			}
		}
		return len(r.patternIndices) > 0, matchedFields
	}

	// Default KeywordAny: matches if any configured field matches any configured keyword.
	for _, field := range r.Fields {
		fm, ok := resolve(field)
		if !ok {
			continue
		}
		for _, patIdx := range r.patternIndices {
			if fm.matchesPattern(a, patIdx, r.MatchMode) {
				matchedFields = append(matchedFields, field)
				break
			}
		}
	}
	return len(matchedFields) > 0, matchedFields
}

func evalRuleProgram(ctx context.Context, r compiledRule, vars map[string]any, optionalArgs map[string]bool) (matched bool, cost uint64, errReason string) {
	defer func() {
		if rec := recover(); rec != nil {
			matched, errReason = false, "WATCH_RULE_PANIC"
		}
	}()
	val, details, evalErr := r.program.ContextEval(ctx, vars)
	if details != nil && details.ActualCost() != nil {
		cost = *details.ActualCost()
	}
	if evalErr != nil {
		msg := evalErr.Error()
		if key, ok := strings.CutPrefix(msg, "no such key: "); ok {
			key = strings.TrimSpace(key)
			if optionalArgs[key] {
				// Missing optional argument evaluates cleanly to non-match.
				return false, cost, ""
			}
		}
		if strings.Contains(msg, "cost limit exceeded") {
			return false, cost, "WATCH_RULE_COST_EXCEEDED"
		}
		if ctx.Err() != nil || strings.Contains(msg, "operation interrupted") {
			return false, cost, "WATCH_TIMEOUT"
		}
		return false, cost, "WATCH_EVALUATION_ERROR"
	}
	if details == nil || details.ActualCost() == nil {
		return false, cost, "WATCH_EVALUATION_ERROR"
	}
	b, ok := val.Value().(bool)
	return ok && b, cost, ""
}

func extractFieldString(field, summary, targetID string, args map[string]any) (string, bool) {
	switch {
	case field == FieldSummary:
		return summary, summary != ""
	case field == FieldTargetID:
		return targetID, targetID != ""
	case strings.HasPrefix(field, FieldArgPrefix):
		name := strings.TrimPrefix(field, FieldArgPrefix)
		if redact.IsSensitiveKey(name) {
			return "", false
		}
		v, ok := args[name]
		if !ok {
			return "", false
		}
		s, ok := v.(string)
		return s, ok && s != ""
	default:
		return "", false
	}
}

// scrubSensitiveMap masks values whose keys denote secrets (e.g. password, token, secret)
// without running multi-pass free-text regexes over 32 KiB argument payloads. Watch rules
// never export argument values or matched substrings.
func scrubSensitiveMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if redact.IsSensitiveKey(k) {
			out[k] = redact.Marker
			continue
		}
		if cur, ok := v.(map[string]any); ok {
			out[k] = scrubSensitiveMap(cur)
			continue
		}
		out[k] = v
	}
	return out
}

func principalID(p *envelope.Principal) string {
	if p == nil {
		return ""
	}
	return p.ID
}
