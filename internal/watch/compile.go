package watch

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"cel.dev/cel-go/cel"
	celast "cel.dev/cel-go/common/ast"
	celcost "cel.dev/cel-go/common/cost"
	celenv "cel.dev/cel-go/common/env"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"go.yaml.in/yaml/v3"
)

const usageVariable = "usage"

type compiledRule struct {
	Rule
	patternIndices []int
	usesFacts      bool
	usesInspect    bool
	argKeys        []string
	dynamicArgKey  bool
	factKeys       []string
	dynamicFactKey bool
	minCost        uint64
	estMax         uint64
	costCap        uint64
	ast            *cel.Ast // retained only when estMax > RuleCostLimit for runtime input-size guard
	program        cel.Program
}

// Engine is an immutable compiled WatchSet for one ActionDefinition.
// Its version (w1-<sha256>) is completely independent of policy.Engine.Version().
type Engine struct {
	version         string
	definition      envelope.ActionDefinition
	limits          []staging.Limit
	inspector       inspect.Inspector
	hasInspector    bool
	env             *cel.Env // retained only when at least one rule has estMax > RuleCostLimit
	mandatoryRules  []Rule
	mandatoryBudget uint64
	tenantBudget    uint64
	rules           []compiledRule
	automaton       *ahoAutomaton
	notifyChannels  []string
}

// Options configure compile-time validation for a WatchSet.
type Options struct {
	Limits    []staging.Limit
	Inspector inspect.Inspector
	// AllowMandatory permits `mandatory: true` rules (true for operator disk files,
	// false for tenant-published online Watch releases).
	AllowMandatory bool
	// BaseMandatory are the platform-level mandatory rules from disk that are
	// unconditionally prepended to any tenant-published Watch release.
	BaseMandatory []Rule
	// CheckChannel validates channel existence, tenant authorization and allow_summary ceiling.
	CheckChannel func(channel string, includeSummary bool, mandatory bool) error
}

// EmptyEngine returns an immutable zero-rule Watch Engine (preserving BaseMandatory if any).
func EmptyEngine(def envelope.ActionDefinition, opts Options) (*Engine, error) {
	doc := Document{
		APIVersion: APIVersion,
		Kind:       Kind,
		Tool:       def.Tool,
		Watches:    []Rule{},
	}
	raw, err := yaml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return CompileWith(raw, def, opts)
}

func (e *Engine) UsesEvents() bool {
	for _, rule := range e.rules {
		if strings.Contains(rule.Condition, "event.") {
			return true
		}
	}
	return false
}
func (e *Engine) Version() string                       { return e.version }
func (e *Engine) Count() int                            { return len(e.rules) }
func (e *Engine) HasInspector() bool                    { return e != nil && e.hasInspector }
func (e *Engine) Definition() envelope.ActionDefinition { return e.definition }

// EstimatedBudget returns the compile-time reserved CEL budgets for mandatory,
// tenant, and combined rules.
func (e *Engine) EstimatedBudget() (mandatory, tenant, combined uint64) {
	if e == nil {
		return 0, 0, 0
	}
	return e.mandatoryBudget, e.tenantBudget, e.mandatoryBudget + e.tenantBudget
}

// MandatoryRules returns a copy of the platform-mandatory rules compiled into this engine.
func (e *Engine) MandatoryRules() []Rule {
	if e == nil {
		return nil
	}
	out := make([]Rule, len(e.mandatoryRules))
	for i, r := range e.mandatoryRules {
		out[i] = cloneRule(r)
	}
	return out
}

// NotifyChannels returns sorted, deduplicated logical channel IDs referenced by any rule.
func (e *Engine) NotifyChannels() []string {
	if e == nil {
		return nil
	}
	return slices.Clone(e.notifyChannels)
}

// NotifyTargets returns every distinct (channel, maxIncludeSummary, mandatory) binding.
func (e *Engine) NotifyTargets() []NotifyTarget {
	if e == nil {
		return nil
	}
	byChannel := map[string]bool{}
	for _, r := range e.rules {
		for _, t := range r.Notify {
			byChannel[t.Channel] = byChannel[t.Channel] || t.IncludeSummary
		}
	}
	channels := make([]string, 0, len(byChannel))
	for ch := range byChannel {
		channels = append(channels, ch)
	}
	slices.Sort(channels)
	out := make([]NotifyTarget, 0, len(channels))
	for _, ch := range channels {
		out = append(out, NotifyTarget{Channel: ch, IncludeSummary: byChannel[ch]})
	}
	return out
}

// RuleSummaries returns full rule details for authorized watch_admin callers.
func (e *Engine) RuleSummaries() []RuleSummary {
	if e == nil {
		return nil
	}
	out := make([]RuleSummary, 0, len(e.rules))
	for _, r := range e.rules {
		out = append(out, RuleSummary{
			ID:              r.ID,
			Name:            r.Name,
			Severity:        r.Severity,
			Mandatory:       r.Mandatory,
			Fields:          slices.Clone(r.Fields),
			MatchMode:       r.MatchMode,
			KeywordOperator: r.KeywordOperator,
			Keywords:        slices.Clone(r.Keywords),
			Condition:       r.Condition,
			Notify:          slices.Clone(r.Notify),
		})
	}
	return out
}

// PublicSummaries returns non-sensitive summaries safe for regular approvers.
func (e *Engine) PublicSummaries() []PublicRuleSummary {
	if e == nil {
		return nil
	}
	out := make([]PublicRuleSummary, 0, len(e.rules))
	for _, r := range e.rules {
		out = append(out, PublicRuleSummary{
			ID:           r.ID,
			Name:         r.Name,
			Severity:     r.Severity,
			Mandatory:    r.Mandatory,
			HasKeywords:  len(r.Keywords) > 0,
			HasCondition: r.Condition != "",
			HasNotify:    len(r.Notify) > 0,
		})
	}
	return out
}

// AllowedFields returns the ordered list of string fields a Watch rule on def may monitor.
// Arguments whose names denote secrets (redact.IsSensitiveKey) or non-string types are excluded.
func AllowedFields(def envelope.ActionDefinition) []FieldSpec {
	out := []FieldSpec{
		{Path: FieldSummary, Kind: "summary", Description: "Untrusted action intent summary"},
		{Path: FieldTargetID, Kind: "target", Description: "Target resource identifier (" + def.TargetType + ")"},
	}
	var argNames []string
	for name, prop := range def.Arguments.Properties {
		if prop.Type == "string" && !redact.IsSensitiveKey(name) {
			argNames = append(argNames, name)
		}
	}
	slices.Sort(argNames)
	for _, name := range argNames {
		out = append(out, FieldSpec{
			Path:        FieldArgPrefix + name,
			Kind:        "argument",
			Description: "String argument " + name,
		})
	}
	return out
}

// Compile compiles a standalone watches.yaml without limits or SQL inspection.
func Compile(data []byte, def envelope.ActionDefinition) (*Engine, error) {
	return CompileWith(data, def, Options{AllowMandatory: true})
}

// CompileWith strictly decodes and compiles watches.yaml under bounded budgets.
func CompileWith(data []byte, def envelope.ActionDefinition, opts Options) (*Engine, error) {
	if len(data) == 0 || len(data) > MaxWatchBytes {
		return nil, fmt.Errorf("watches YAML size must be between 1 and %d bytes", MaxWatchBytes)
	}
	if def.Tool.Name == "" || def.Tool.Version == "" {
		return nil, errors.New("action definition is incomplete")
	}

	var root yaml.Node
	nodeDec := yaml.NewDecoder(bytes.NewReader(data))
	if err := nodeDec.Decode(&root); err != nil {
		return nil, fmt.Errorf("watches YAML: %w", err)
	}
	if nodeDec.Decode(new(yaml.Node)) != io.EOF {
		return nil, errors.New("watches YAML must be a single YAML document")
	}
	if err := rejectNullScalars(&root, ""); err != nil {
		return nil, fmt.Errorf("watches YAML: %w", err)
	}

	var doc Document
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("watches YAML: %w", err)
	}
	if doc.APIVersion != "" && doc.APIVersion != APIVersion {
		return nil, fmt.Errorf("apiVersion must be %s, not %q", APIVersion, doc.APIVersion)
	}
	if doc.Kind != "" && doc.Kind != Kind {
		return nil, fmt.Errorf("kind must be %s, not %q", Kind, doc.Kind)
	}
	if doc.Tool != def.Tool {
		return nil, fmt.Errorf("watches tool %s@%s does not match definition %s@%s",
			doc.Tool.Name, doc.Tool.Version, def.Tool.Name, def.Tool.Version)
	}
	if doc.Watches == nil {
		return nil, errors.New("watches key is required (use watches: [] for an empty set)")
	}
	for _, r := range doc.Watches {
		if r.Mandatory && !opts.AllowMandatory {
			return nil, fmt.Errorf("watch %q: mandatory rules can only be defined in platform bundle files", r.ID)
		}
	}

	allInput := make([]Rule, 0, len(opts.BaseMandatory)+len(doc.Watches))
	for _, m := range opts.BaseMandatory {
		cp := cloneRule(m)
		cp.Mandatory = true
		allInput = append(allInput, cp)
	}
	allInput = append(allInput, doc.Watches...)
	if len(allInput) > MaxRules {
		return nil, fmt.Errorf("at most %d combined watch rules are allowed (got %d)", MaxRules, len(allInput))
	}

	allowedFields := map[string]bool{}
	for _, f := range AllowedFields(def) {
		allowedFields[f.Path] = true
	}

	env, err := newWatchEnv(opts)
	if err != nil {
		return nil, err
	}

	seenIDs := map[string]bool{}
	patternIndex := map[string]int{}
	var patterns []string
	totalKeywords := 0
	var mandatoryCostBudget, tenantCostBudget uint64
	var mandatoryOverflow, tenantOverflow bool
	hasDynamicCostRule := false
	defaultMaxArgLen := maxMonitorableArgBytes(def)
	factMapMax := uint64(len(def.Facts.Requested))
	if factMapMax == 0 {
		factMapMax = 1
	}
	argMapMax := uint64(len(def.Arguments.Properties))
	if argMapMax == 0 {
		argMapMax = 1
	}
	usageMapMax := uint64(len(opts.Limits))
	if usageMapMax == 0 {
		usageMapMax = 1
	}
	var allChannels []string
	var mandatoryOut []Rule
	compiled := make([]compiledRule, 0, len(allInput))

	for i, r := range allInput {
		r = canonicalizeRule(r)
		if !validID.MatchString(r.ID) {
			return nil, fmt.Errorf("watch at index %d: invalid id %q", i, r.ID)
		}
		if seenIDs[r.ID] {
			return nil, fmt.Errorf("watch %q: duplicate watch id (cannot shadow another rule or platform mandatory watch)", r.ID)
		}
		seenIDs[r.ID] = true

		if r.Name == "" || len(r.Name) > MaxRuleNameBytes || !utf8.ValidString(r.Name) {
			return nil, fmt.Errorf("watch %q: name is required and must be at most %d UTF-8 bytes", r.ID, MaxRuleNameBytes)
		}
		if SeverityRank(r.Severity) == 0 {
			return nil, fmt.Errorf("watch %q: severity must be info, warning, high or critical", r.ID)
		}
		if r.Severity == SeverityInfo && len(r.Notify) > 0 {
			return nil, fmt.Errorf("watch %q: info severity records in console only and must not configure notify channels", r.ID)
		}

		hasKeywords := len(r.Fields) > 0 || len(r.Keywords) > 0
		hasCondition := r.Condition != ""
		if !hasKeywords && !hasCondition {
			return nil, fmt.Errorf("watch %q: must configure fields+keywords, condition, or both", r.ID)
		}
		if (len(r.Fields) > 0) != (len(r.Keywords) > 0) {
			return nil, fmt.Errorf("watch %q: fields and keywords must be set together", r.ID)
		}

		var patIdxs []int
		if hasKeywords {
			if len(r.Fields) > MaxFieldsPerRule {
				return nil, fmt.Errorf("watch %q: at most %d fields allowed", r.ID, MaxFieldsPerRule)
			}
			seenFields := map[string]bool{}
			for _, f := range r.Fields {
				if seenFields[f] {
					return nil, fmt.Errorf("watch %q: duplicate field %q", r.ID, f)
				}
				seenFields[f] = true
				if !allowedFields[f] {
					return nil, fmt.Errorf("watch %q: field %q is not a monitorable non-secret string field of %s", r.ID, f, def.Tool.Name)
				}
			}
			switch r.MatchMode {
			case MatchContains, MatchExact, MatchWord:
			default:
				return nil, fmt.Errorf("watch %q: invalid match_mode %q", r.ID, r.MatchMode)
			}
			switch r.KeywordOperator {
			case KeywordAny, KeywordAll:
			default:
				return nil, fmt.Errorf("watch %q: invalid keyword_operator %q", r.ID, r.KeywordOperator)
			}
			if len(r.Keywords) > MaxKeywordsPerRule {
				return nil, fmt.Errorf("watch %q: at most %d keywords per rule allowed", r.ID, MaxKeywordsPerRule)
			}
			totalKeywords += len(r.Keywords)
			if totalKeywords > MaxTotalKeywords {
				return nil, fmt.Errorf("watch %q: total keywords across tool exceed limit of %d", r.ID, MaxTotalKeywords)
			}
			seenNorm := map[string]string{}
			normKeywords := make([]string, 0, len(r.Keywords))
			for _, kw := range r.Keywords {
				if len(kw) > MaxKeywordBytes {
					return nil, fmt.Errorf("watch %q: keyword exceeds %d bytes", r.ID, MaxKeywordBytes)
				}
				normKW := NormalizeText(kw, 0)
				if normKW == "" || len(normKW) > MaxKeywordBytes {
					return nil, fmt.Errorf("watch %q: keyword %q is empty or excessive after normalization", r.ID, kw)
				}
				if prev, dup := seenNorm[normKW]; dup {
					return nil, fmt.Errorf("watch %q: keyword %q duplicates %q after normalization", r.ID, kw, prev)
				}
				seenNorm[normKW] = kw
				normKeywords = append(normKeywords, normKW)
				idx, exists := patternIndex[normKW]
				if !exists {
					idx = len(patterns)
					patternIndex[normKW] = idx
					patterns = append(patterns, normKW)
				}
				patIdxs = append(patIdxs, idx)
			}
			r.Keywords = normKeywords
		} else {
			r.MatchMode, r.KeywordOperator = "", ""
		}

		if len(r.Notify) > MaxNotifyPerRule {
			return nil, fmt.Errorf("watch %q: at most %d notify channels allowed", r.ID, MaxNotifyPerRule)
		}
		seenCh := map[string]bool{}
		for _, target := range r.Notify {
			if !validID.MatchString(target.Channel) {
				return nil, fmt.Errorf("watch %q: invalid notify channel %q", r.ID, target.Channel)
			}
			if seenCh[target.Channel] {
				return nil, fmt.Errorf("watch %q: duplicate notify channel %q", r.ID, target.Channel)
			}
			seenCh[target.Channel] = true
			if opts.CheckChannel != nil {
				if err := opts.CheckChannel(target.Channel, target.IncludeSummary, r.Mandatory); err != nil {
					return nil, fmt.Errorf("watch %q: %w", r.ID, err)
				}
			}
			if !slices.Contains(allChannels, target.Channel) {
				allChannels = append(allChannels, target.Channel)
			}
		}

		cr := compiledRule{Rule: r, patternIndices: patIdxs}
		if hasCondition {
			ast, issues := env.Compile(r.Condition)
			if err := issues.Err(); err != nil {
				return nil, fmt.Errorf("watch %q: %w", r.ID, err)
			}
			if !ast.OutputType().IsExactType(cel.BoolType) {
				return nil, fmt.Errorf("watch %q: condition must return bool", r.ID)
			}
			astInfo, err := inspectWatchAST(ast, opts.Limits)
			if err != nil {
				return nil, fmt.Errorf("watch %q: %w", r.ID, err)
			}
			ruleEst := watchCostEstimator{
				maxArgLen:   ruleMaxArgBytes(def, astInfo, defaultMaxArgLen),
				argMapMax:   argMapMax,
				factMapMax:  factMapMax,
				usageMapMax: usageMapMax,
			}
			est, err := env.EstimateCost(ast, ruleEst)
			if err != nil {
				return nil, fmt.Errorf("watch %q: estimate CEL cost: %w", r.ID, err)
			}
			if est.Min > RuleCostLimit {
				return nil, fmt.Errorf("watch %q: condition minimum CEL cost %d exceeds per-rule limit %d", r.ID, est.Min, RuleCostLimit)
			}
			ruleCap := est.Max
			if ruleCap > RuleCostLimit {
				ruleCap = RuleCostLimit
			}
			if ruleCap == 0 {
				ruleCap = 1
			}
			if r.Mandatory {
				var ok bool
				mandatoryCostBudget, ok = addBudget(mandatoryCostBudget, ruleCap)
				if !ok {
					mandatoryOverflow = true
				}
			} else {
				var ok bool
				tenantCostBudget, ok = addBudget(tenantCostBudget, ruleCap)
				if !ok {
					tenantOverflow = true
				}
			}
			prog, err := env.Program(ast,
				cel.CostLimit(RuleCostLimit),
				cel.MemoryLimit(MemoryLimit),
				cel.InterruptCheckFrequency(1),
				cel.EvalOptions(cel.OptTrackCost),
			)
			if err != nil {
				return nil, fmt.Errorf("watch %q: %w", r.ID, err)
			}
			cr.usesFacts = astInfo.usesFacts
			cr.usesInspect = astInfo.usesInspect
			cr.argKeys = astInfo.argKeys
			cr.dynamicArgKey = astInfo.dynamicArgKey
			cr.factKeys = astInfo.factKeys
			cr.dynamicFactKey = astInfo.dynamicFactKey
			cr.minCost = est.Min
			cr.estMax = est.Max
			cr.costCap = ruleCap
			cr.program = prog
			if est.Max > RuleCostLimit {
				cr.ast = ast
				hasDynamicCostRule = true
			}
		}

		if r.Mandatory {
			mandatoryOut = append(mandatoryOut, cloneRule(r))
		}
		compiled = append(compiled, cr)
	}

	// Order-invariant aggregate budget admission: evaluate total mandatory and
	// combined budgets only after all rules (including BaseMandatory and any
	// trailing mandatory rules) have been parsed and cost-estimated.
	if mandatoryOverflow || mandatoryCostBudget > TotalCostLimit {
		return nil, fmt.Errorf("watch set mandatory rules combined CEL cost budget %d exceeds total limit %d",
			mandatoryCostBudget, TotalCostLimit)
	}
	combinedBudget, combinedOK := addBudget(mandatoryCostBudget, tenantCostBudget)
	if tenantOverflow || !combinedOK || combinedBudget > TotalCostLimit {
		return nil, fmt.Errorf("watch set combined CEL cost budget %d (mandatory %d + tenant %d) exceeds total limit %d",
			combinedBudget, mandatoryCostBudget, tenantCostBudget, TotalCostLimit)
	}

	slices.Sort(allChannels)
	verRules := make([]Rule, len(compiled))
	for i, cr := range compiled {
		verRules[i] = cr.Rule
	}
	ver, err := computeWatchVersion(def.Tool, verRules)
	if err != nil {
		return nil, err
	}
	var retainedEnv *cel.Env
	if hasDynamicCostRule {
		retainedEnv = env
	}
	return &Engine{
		version:         ver,
		definition:      def,
		limits:          slices.Clone(opts.Limits),
		inspector:       opts.Inspector,
		hasInspector:    opts.Inspector != nil,
		env:             retainedEnv,
		mandatoryRules:  mandatoryOut,
		mandatoryBudget: mandatoryCostBudget,
		tenantBudget:    tenantCostBudget,
		rules:           compiled,
		automaton:       newAhoAutomaton(patterns),
		notifyChannels:  allChannels,
	}, nil
}

func canonicalizeRule(r Rule) Rule {
	r.ID = strings.TrimSpace(r.ID)
	r.Name = strings.Join(strings.Fields(strings.TrimSpace(r.Name)), " ")
	r.Severity = Severity(strings.ToLower(strings.TrimSpace(string(r.Severity))))
	r.Condition = strings.TrimSpace(r.Condition)
	if len(r.Fields) > 0 || len(r.Keywords) > 0 {
		if r.MatchMode == "" {
			r.MatchMode = MatchContains
		} else {
			r.MatchMode = MatchMode(strings.ToLower(strings.TrimSpace(string(r.MatchMode))))
		}
		if r.KeywordOperator == "" {
			r.KeywordOperator = KeywordAny
		} else {
			r.KeywordOperator = KeywordOp(strings.ToLower(strings.TrimSpace(string(r.KeywordOperator))))
		}
	}
	if len(r.Fields) > 0 {
		fields := make([]string, len(r.Fields))
		for i, f := range r.Fields {
			fields[i] = strings.TrimSpace(f)
		}
		r.Fields = fields
	}
	return r
}

func cloneRule(r Rule) Rule {
	r.Fields = slices.Clone(r.Fields)
	r.Keywords = slices.Clone(r.Keywords)
	r.Notify = slices.Clone(r.Notify)
	return r
}

func computeWatchVersion(tool envelope.ToolRef, rules []Rule) (string, error) {
	raw, err := envelope.CanonicalJSON(struct {
		Tool    envelope.ToolRef `json:"tool"`
		Watches []Rule           `json:"watches"`
	}{Tool: tool, Watches: rules})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "w1-" + hex.EncodeToString(sum[:]), nil
}

func rejectNullScalars(n *yaml.Node, path string) error {
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			if err := rejectNullScalars(c, path); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			nextPath := k
			if path != "" {
				nextPath = path + "." + k
			}
			v := n.Content[i+1]
			if v.Kind == yaml.ScalarNode && v.ShortTag() == "!!null" {
				return fmt.Errorf("%s has no value", nextPath)
			}
			if err := rejectNullScalars(v, nextPath); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			if c.Kind == yaml.ScalarNode && c.ShortTag() == "!!null" {
				return fmt.Errorf("%s[%d] has no value", path, i)
			}
			if err := rejectNullScalars(c, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

type watchASTInfo struct {
	usesFacts      bool
	usesInspect    bool
	argKeys        []string
	dynamicArgKey  bool
	factKeys       []string
	dynamicFactKey bool
}

func addBudget(a, b uint64) (uint64, bool) {
	if b > math.MaxUint64-a {
		return math.MaxUint64, false
	}
	return a + b, true
}

func inspectWatchAST(ast *cel.Ast, limits []staging.Limit) (watchASTInfo, error) {
	var info watchASTInfo
	nav := celast.NavigateAST(ast.NativeRep())
	idents := celast.MatchDescendants(nav, func(e celast.NavigableExpr) bool {
		return e.Kind() == celast.IdentKind
	})
	for _, id := range idents {
		name := id.AsIdent()
		switch {
		case name == "action.arguments":
			parent, ok := id.Parent()
			if ok && parent.Kind() == celast.CallKind && parent.AsCall().FunctionName() == operators.Index {
				args := parent.AsCall().Args()
				if len(args) == 2 && args[0].ID() == id.ID() && args[1].Kind() == celast.LiteralKind {
					if lit, ok := args[1].AsLiteral().Value().(string); ok {
						if !slices.Contains(info.argKeys, lit) {
							info.argKeys = append(info.argKeys, lit)
						}
						continue
					}
				}
			}
			info.dynamicArgKey = true
		case name == "facts":
			info.usesFacts = true
			parent, ok := id.Parent()
			if ok && parent.Kind() == celast.CallKind && parent.AsCall().FunctionName() == operators.Index {
				args := parent.AsCall().Args()
				if len(args) == 2 && args[0].ID() == id.ID() && args[1].Kind() == celast.LiteralKind {
					if lit, ok := args[1].AsLiteral().Value().(string); ok {
						if !slices.Contains(info.factKeys, lit) {
							info.factKeys = append(info.factKeys, lit)
						}
						continue
					}
				}
			}
			info.dynamicFactKey = true
		case name == "inspect" || strings.HasPrefix(name, "inspect."):
			info.usesInspect = true
		case name == usageVariable && len(limits) > 0:
			parent, ok := id.Parent()
			if !ok || parent.Kind() != celast.CallKind || parent.AsCall().FunctionName() != operators.Index {
				return watchASTInfo{}, errors.New(`usage can only be read with a constant name, as in usage["name"]`)
			}
			args := parent.AsCall().Args()
			if len(args) != 2 || args[0].ID() != id.ID() || args[1].Kind() != celast.LiteralKind {
				return watchASTInfo{}, errors.New(`usage can only be read with a constant name, as in usage["name"]`)
			}
			lit, ok := args[1].AsLiteral().Value().(string)
			if !ok || !slices.ContainsFunc(limits, func(l staging.Limit) bool { return l.Name == lit }) {
				return watchASTInfo{}, fmt.Errorf("usage of unknown limit %q", lit)
			}
		}
	}
	selects := celast.MatchDescendants(nav, func(e celast.NavigableExpr) bool {
		return e.Kind() == celast.SelectKind
	})
	for _, s := range selects {
		op := s.AsSelect().Operand()
		if op.Kind() == celast.IdentKind && op.AsIdent() == "inspect" {
			info.usesInspect = true
		}
	}
	return info, nil
}

var watchInspectVariables = []struct {
	name  string
	kind  *cel.Type
	value func(inspect.Report) any
}{
	{"inspect.statement", cel.StringType, func(r inspect.Report) any { return r.Statement }},
	{"inspect.has_where", cel.BoolType, func(r inspect.Report) any { return r.HasWhere }},
	{"inspect.where_is_constant", cel.BoolType, func(r inspect.Report) any { return r.WhereIsConstant }},
	{"inspect.has_limit", cel.BoolType, func(r inspect.Report) any { return r.HasLimit }},
	{"inspect.has_subquery", cel.BoolType, func(r inspect.Report) any { return r.HasSubquery }},
	{"inspect.locks_rows", cel.BoolType, func(r inspect.Report) any { return r.LocksRows }},
	{"inspect.table_count", cel.IntType, func(r inspect.Report) any { return int64(len(r.Tables)) }},
	{"inspect.tables", cel.ListType(cel.StringType), func(r inspect.Report) any { return r.Tables }},
	{"inspect.functions", cel.ListType(cel.StringType), func(r inspect.Report) any { return r.Functions }},
	{"inspect.bound_columns", cel.ListType(cel.StringType), func(r inspect.Report) any { return r.BoundColumns }},
}

// newWatchEnv builds the dedicated Watch CEL sandbox. Only this environment
// declares `action.intent_summary`; policy.Engine never exposes it.
func newWatchEnv(opts Options) (*cel.Env, error) {
	subset := &celenv.LibrarySubset{DisableMacros: true}
	for _, op := range []string{
		operators.LogicalAnd, operators.LogicalOr, operators.LogicalNot,
		operators.Equals, operators.NotEquals, operators.Less, operators.LessEquals,
		operators.Greater, operators.GreaterEquals, operators.Index, operators.In,
		operators.Add, operators.Subtract, operators.Negate,
	} {
		subset.IncludeFunctions = append(subset.IncludeFunctions, &celenv.Function{Name: op})
	}
	declarations := []cel.EnvOption{
		cel.StdLib(cel.StdLibSubset(subset)),
		cel.CrossTypeNumericComparisons(true),
		cel.ParserRecursionLimit(32),
		cel.ParserExpressionSizeLimit(512),
		cel.Variable("event.stage", cel.StringType),
		cel.Variable("event.state", cel.StringType),
		cel.Variable("context.tenant_id", cel.StringType),
		cel.Variable("context.actor.id", cel.StringType),
		cel.Variable("context.subject.id", cel.StringType),
		cel.Variable("context.agent.id", cel.StringType),
		cel.Variable("action.tool.name", cel.StringType),
		cel.Variable("action.tool.version", cel.StringType),
		cel.Variable("action.target.type", cel.StringType),
		cel.Variable("action.target.id", cel.StringType),
		cel.Variable(FieldSummary, cel.StringType),
		cel.Variable("action.arguments", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("facts", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("counters", cel.MapType(cel.StringType, cel.IntType)),
		cel.Variable("idempotency_key_seen", cel.BoolType),
		cel.Function("sql_op",
			cel.Overload("sql_op_string",
				[]*cel.Type{cel.StringType}, cel.StringType,
				cel.UnaryBinding(func(v ref.Val) ref.Val {
					s, ok := v.Value().(string)
					if !ok {
						return types.String("UNKNOWN")
					}
					return types.String(policy.SQLOp(s))
				}),
			),
		),
		cel.Function("sql_has_where",
			cel.Overload("sql_has_where_string",
				[]*cel.Type{cel.StringType}, cel.BoolType,
				cel.UnaryBinding(func(v ref.Val) ref.Val {
					s, ok := v.Value().(string)
					if !ok {
						return types.Bool(false)
					}
					return types.Bool(policy.SQLHasWhere(s))
				}),
			),
		),
		cel.Function("sql_multi_stmt",
			cel.Overload("sql_multi_stmt_string",
				[]*cel.Type{cel.StringType}, cel.BoolType,
				cel.UnaryBinding(func(v ref.Val) ref.Val {
					s, ok := v.Value().(string)
					if !ok {
						return types.Bool(true)
					}
					return types.Bool(policy.SQLMultiStmt(s))
				}),
			),
		),
	}
	if len(opts.Limits) > 0 {
		declarations = append(declarations, cel.Variable(usageVariable, cel.MapType(cel.StringType, cel.IntType)))
	}
	if opts.Inspector != nil {
		for _, v := range watchInspectVariables {
			declarations = append(declarations, cel.Variable(v.name, v.kind))
		}
	}
	return cel.NewCustomEnv(declarations...)
}

func maxMonitorableArgBytes(def envelope.ActionDefinition) uint64 {
	var maxLen uint64
	for name, prop := range def.Arguments.Properties {
		if prop.Type != "string" || redact.IsSensitiveKey(name) {
			continue
		}
		if prop.MaxLength > 0 {
			if uint64(prop.MaxLength) > maxLen {
				maxLen = uint64(prop.MaxLength)
			}
		} else {
			maxLen = MaxScannedFieldBytes
		}
	}
	if maxLen == 0 || maxLen > MaxScannedFieldBytes {
		maxLen = MaxScannedFieldBytes
	}
	return maxLen
}

func ruleMaxArgBytes(def envelope.ActionDefinition, info watchASTInfo, fallback uint64) uint64 {
	if info.dynamicArgKey || len(info.argKeys) == 0 {
		return fallback
	}
	var maxLen uint64
	for _, key := range info.argKeys {
		prop, ok := def.Arguments.Properties[key]
		if !ok {
			return fallback
		}
		if prop.Type == "string" {
			if prop.MaxLength > 0 {
				if uint64(prop.MaxLength) > maxLen {
					maxLen = uint64(prop.MaxLength)
				}
			} else {
				return MaxScannedFieldBytes
			}
		} else if maxLen < 32 {
			maxLen = 32
		}
	}
	if maxLen == 0 {
		return fallback
	}
	if maxLen > MaxScannedFieldBytes {
		return MaxScannedFieldBytes
	}
	return maxLen
}

// watchCostEstimator supplies truthful compile-time size and custom-function cost
// estimates for cel.Env.EstimateCost matched to actual runtime input bounds:
//   - action.arguments values: property MaxLength or MaxScannedFieldBytes (32 KiB)
//   - action.intent_summary: envelope.MaxSummaryBytes (512)
//   - identifiers (context.*, action.target.*, action.tool.*): 128 (envelope.ValidIdentifier)
//   - facts values: facts.DefaultMaxResponseBytes (256 KiB, since facts has no per-field string cap)
//   - counters / usage: map sizes bounded by known counters (6) / declared limits, scalar int64 values
//   - inspect.*: bounded enum/identifier lists
type watchCostEstimator struct {
	maxArgLen   uint64
	argMapMax   uint64
	factMapMax  uint64
	usageMapMax uint64
}

func (w watchCostEstimator) EstimateSize(element celcost.AstNode) *celcost.SizeEstimate {
	path := element.Path()
	if len(path) == 0 {
		return &celcost.SizeEstimate{Min: 0, Max: 128}
	}
	root := path[0]
	switch {
	case root == "action.arguments":
		if len(path) == 1 {
			return &celcost.SizeEstimate{Min: 0, Max: w.argMapMax}
		}
		return &celcost.SizeEstimate{Min: 0, Max: w.maxArgLen}
	case root == FieldSummary:
		return &celcost.SizeEstimate{Min: 0, Max: envelope.MaxSummaryBytes}
	case root == "facts":
		if len(path) == 1 {
			return &celcost.SizeEstimate{Min: 0, Max: w.factMapMax}
		}
		return &celcost.SizeEstimate{Min: 0, Max: facts.DefaultMaxResponseBytes}
	case root == "counters":
		if len(path) == 1 {
			return &celcost.SizeEstimate{Min: 0, Max: 6}
		}
		return &celcost.SizeEstimate{Min: 0, Max: 1}
	case root == usageVariable:
		if len(path) == 1 {
			return &celcost.SizeEstimate{Min: 0, Max: w.usageMapMax}
		}
		return &celcost.SizeEstimate{Min: 0, Max: 1}
	case root == "inspect.statement":
		return &celcost.SizeEstimate{Min: 0, Max: 16}
	case root == "inspect.tables" || root == "inspect.functions" || root == "inspect.bound_columns":
		if len(path) == 1 {
			return &celcost.SizeEstimate{Min: 0, Max: 64}
		}
		return &celcost.SizeEstimate{Min: 0, Max: 128}
	case strings.HasPrefix(root, "event.") || strings.HasPrefix(root, "context.") || strings.HasPrefix(root, "action.target.") || strings.HasPrefix(root, "action.tool."):
		return &celcost.SizeEstimate{Min: 0, Max: 128}
	default:
		return &celcost.SizeEstimate{Min: 0, Max: facts.DefaultMaxResponseBytes}
	}
}

func (watchCostEstimator) EstimateCallCost(function, _ string, _ *celcost.AstNode, _ []celcost.AstNode) *celcost.CallEstimate {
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
