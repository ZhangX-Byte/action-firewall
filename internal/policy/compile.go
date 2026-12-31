package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"cel.dev/cel-go/cel"
	celast "cel.dev/cel-go/common/ast"
	celenv "cel.dev/cel-go/common/env"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/ruleyaml"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"go.yaml.in/yaml/v3"
)

var validName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

type compiledRule struct {
	Rule
	routes               []string
	disallowSelfApproval bool
	notify               []string
	ast                  *cel.Ast // for RuleChanges
	program              cel.Program
}

// Engine is an immutable compiled policy bound to one action definition.
type Engine struct {
	source         string // exact immutable snapshot, including comments and inherited defaults
	version        string
	v1             string // empty if v0.4 could not have enforced the same
	definition     envelope.ActionDefinition
	limits         []staging.Limit
	inspector      inspect.Inspector
	inspected      inspect.Config
	slots          map[string]staging.MemberSlot
	rules          []compiledRule
	notifyChannels []string
}

func (e *Engine) Count() int                            { return len(e.rules) }
func (e *Engine) SourceYAML() string                    { return e.source }
func (e *Engine) Version() string                       { return e.version }
func (e *Engine) Definition() envelope.ActionDefinition { return e.definition }

// Accepts reports whether an action or a grant with this policy version was
// decided by the same policy. Compare stored versions only with it: actions
// submitted to v0.4 carry the v1 version of the same files.
func (e *Engine) Accepts(version string) bool {
	return version != "" && (version == e.version || version == e.v1)
}

// AcceptedVersions are those that Accepts knows, for a store that has to find others.
func (e *Engine) AcceptedVersions() []string {
	if e.v1 == "" {
		return []string{e.version}
	}
	return []string{e.version, e.v1}
}

// Limits returns what the submission has to reserve. The policy denies unless it
// is told the sum of each of them, see EvaluationInput.Usage.
func (e *Engine) Limits() []staging.Limit { return slices.Clone(e.limits) }

// Inspector is nil if the tool has none.
func (e *Engine) Inspector() inspect.Inspector { return e.inspector }

// Draft compiles another policy for the same tool, limits and inspection.
func (e *Engine) Draft(data []byte) (*Engine, error) {
	return CompileWith(data, e.definition, Options{Limits: e.limits, Inspector: e.inspector})
}

// AppendRule preserves document-level defaults, require clauses and advanced
// expressions even when the original file has changed since startup.
func (e *Engine) AppendRule(rule Rule) ([]byte, error) {
	return ruleyaml.Append(e.source, "policies", rule, nil)
}

// NotifyChannels returns the deduplicated list of logical notification channel
// IDs referenced anywhere in this compiled policy.
func (e *Engine) NotifyChannels() []string {
	return append([]string(nil), e.notifyChannels...)
}

// RuleSummaries returns read-only metadata for every compiled rule.
func (e *Engine) RuleSummaries() []RuleSummary {
	out := make([]RuleSummary, 0, len(e.rules))
	for _, r := range e.rules {
		out = append(out, RuleSummary{
			ID:                   r.ID,
			Decision:             r.Decision,
			Reason:               r.Reason,
			Route:                r.Route,
			Steps:                cloneSteps(r.Steps),
			DisallowSelfApproval: r.disallowSelfApproval,
			Notify:               append([]string(nil), r.notify...),
			Condition:            r.Condition,
			Require:              append([]string(nil), r.Require...),
		})
	}
	return out
}

// Options are the parts of a bundle that rules can read. Both are optional.
type Options struct {
	// Limits declare usage["name"]. Every one has to be used by a rule.
	Limits []staging.Limit
	// Inspector declares inspect.*. What it refuses is denied before any rule.
	Inspector inspect.Inspector
}

// Compile compiles a policy without limits and inspection.
func Compile(data []byte, def envelope.ActionDefinition) (*Engine, error) {
	return CompileWith(data, def, Options{})
}

// CompileWith strictly decodes a policy document and compiles every rule. Any
// error rejects the whole policy (fail-closed).
func CompileWith(data []byte, def envelope.ActionDefinition, opts Options) (*Engine, error) {
	if len(data) == 0 || len(data) > MaxPolicyBytes {
		return nil, fmt.Errorf("policy size must be between 1 and %d bytes", MaxPolicyBytes)
	}
	if def.Tool.Name == "" || def.Tool.Version == "" {
		return nil, errors.New("action definition is incomplete")
	}
	var doc Document
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("policy YAML: %w", err)
	}
	if dec.Decode(new(any)) != io.EOF || len(doc.Policies) == 0 || len(doc.Policies) > MaxRules {
		return nil, fmt.Errorf("expected a single document with 1 to %d rules", MaxRules)
	}
	if doc.Tool != def.Tool {
		return nil, fmt.Errorf("policy tool %s@%s does not match definition %s@%s",
			doc.Tool.Name, doc.Tool.Version, def.Tool.Name, def.Tool.Version)
	}
	if err := staging.CheckLimits(opts.Limits, def); err != nil {
		return nil, err
	}
	e := &Engine{source: string(data), definition: def, limits: slices.Clone(opts.Limits), inspector: opts.Inspector}
	if e.inspector != nil {
		e.inspected = e.inspector.Config().Canonical()
		if err := e.inspected.Check(def); err != nil {
			return nil, err
		}
	}
	env, err := newEnv(opts)
	if err != nil {
		return nil, err
	}
	usage := usageCheck{limits: opts.Limits, used: map[string]bool{}}
	rules := make([]compiledRule, 0, len(doc.Policies))
	seen := map[string]bool{}
	var allNotify []string
	for i, r := range doc.Policies {
		if r.Decision == "" && len(r.Require) > 0 {
			r.Decision = Deny
		}
		if !validName.MatchString(r.ID) || seen[r.ID] || !validName.MatchString(r.Reason) || priority[r.Decision] == 0 ||
			!r.validReviewTarget() {
			return nil, fmt.Errorf("invalid or duplicate policy at index %d", i)
		}
		routes, err := e.compileSteps(r)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		if r.DisallowSelfApproval != nil && r.Decision != Approve {
			return nil, fmt.Errorf("rule %s: disallow_self_approval is only valid on approve rules", r.ID)
		}
		disallowSelf := false
		if r.Decision == Approve {
			disallowSelf = doc.DisallowSelfApproval
			if r.DisallowSelfApproval != nil {
				disallowSelf = *r.DisallowSelfApproval
			}
		}
		var ruleNotify []string
		for _, ch := range r.Notify {
			if !validName.MatchString(ch) {
				return nil, fmt.Errorf("rule %s: invalid notify channel %q", r.ID, ch)
			}
			if !slices.Contains(ruleNotify, ch) {
				ruleNotify = append(ruleNotify, ch)
			}
			if !slices.Contains(allNotify, ch) {
				allNotify = append(allNotify, ch)
			}
		}
		seen[r.ID] = true
		condition, err := ruleCondition(r, def)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		ast, issues := env.Compile(condition)
		if err := issues.Err(); err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		if !ast.OutputType().IsExactType(cel.BoolType) {
			return nil, fmt.Errorf("rule %s must return bool", r.ID)
		}
		if err := usage.rule(ast); err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		program, err := env.Program(ast, cel.CostLimit(RuleCostLimit), cel.MemoryLimit(MemoryLimit),
			cel.InterruptCheckFrequency(1), cel.EvalOptions(cel.OptTrackCost))
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		rules = append(rules, compiledRule{
			Rule:                 r,
			routes:               routes,
			disallowSelfApproval: disallowSelf,
			notify:               ruleNotify,
			ast:                  ast,
			program:              program,
		})
	}
	if err := usage.unused(); err != nil {
		return nil, err
	}
	e.rules, e.notifyChannels = rules, allNotify
	if e.version, err = versionV2(doc, e); err != nil {
		return nil, err
	}
	if len(e.limits) == 0 && e.inspector == nil && !e.HasMemberSteps() {
		if e.v1, err = versionV1(data, def); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// versionV2 covers everything that the decision depends on, in a form that does
// not depend on how it was written down (ADR 0001 section 10). A new field of any
// of these types must be left out of the JSON when it is empty.
func versionV2(doc Document, e *Engine) (string, error) {
	limits := make([]staging.Limit, 0, len(e.limits))
	for _, l := range e.limits {
		limits = append(limits, l.Canonical())
	}
	slices.SortFunc(limits, func(a, b staging.Limit) int { return strings.Compare(a.Name, b.Name) })
	var inspected *inspect.Config
	if e.inspector != nil {
		inspected = &e.inspected
	}
	raw, err := envelope.CanonicalJSON(struct {
		Policy     Document                  `json:"policy"`
		Definition envelope.ActionDefinition `json:"definition"`
		Limits     []staging.Limit           `json:"limits,omitempty"`
		Inspect    *inspect.Config           `json:"inspect,omitempty"`
	}{doc, e.definition, limits, inspected})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "v2-" + hex.EncodeToString(sum[:]), nil
}

// versionV1 is the version that v0.4 gives the same files.
func versionV1(data []byte, def envelope.ActionDefinition) (string, error) {
	defJSON, err := json.Marshal(def)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(data)
	h.Write([]byte{0})
	h.Write(defJSON)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// usageCheck finds mistakes that would otherwise deny every action, or protect
// nothing: a limit that no rule reads and a name that no limit has.
type usageCheck struct {
	limits []staging.Limit
	used   map[string]bool
}

func (u usageCheck) rule(rule *cel.Ast) error {
	reads := celast.MatchDescendants(celast.NavigateAST(rule.NativeRep()), func(e celast.NavigableExpr) bool {
		return e.Kind() == celast.IdentKind && e.AsIdent() == usageVariable
	})
	if len(u.limits) == 0 {
		return nil // the name is not declared
	}
	for _, read := range reads {
		name, ok := indexedBy(read)
		if !ok {
			return errors.New(`usage can only be read with a constant name, as in usage["name"]`)
		}
		if !slices.ContainsFunc(u.limits, func(l staging.Limit) bool { return l.Name == name }) {
			return fmt.Errorf("usage of the unknown limit %q", name)
		}
		u.used[name] = true
	}
	return nil
}

// indexedBy returns the literal in e["literal"].
func indexedBy(e celast.NavigableExpr) (string, bool) {
	parent, ok := e.Parent()
	if !ok || parent.Kind() != celast.CallKind || parent.AsCall().FunctionName() != operators.Index {
		return "", false
	}
	args := parent.AsCall().Args()
	if len(args) != 2 || args[0].ID() != e.ID() || args[1].Kind() != celast.LiteralKind {
		return "", false
	}
	name, ok := args[1].AsLiteral().Value().(string)
	return name, ok
}

func (u usageCheck) unused() error {
	for _, l := range u.limits {
		if !u.used[l.Name] {
			return fmt.Errorf("limit %q is not used by any rule", l.Name)
		}
	}
	return nil
}

// ruleCondition turns `require` into an equivalent CEL condition that matches
// when any required boolean fact is not true.
func ruleCondition(r Rule, def envelope.ActionDefinition) (string, error) {
	if (r.Condition == "") == (len(r.Require) == 0) {
		return "", errors.New("exactly one of condition or require must be set")
	}
	if r.Condition != "" {
		return r.Condition, nil
	}
	parts := make([]string, 0, len(r.Require))
	for _, name := range r.Require {
		if !slices.Contains(def.Facts.Requested, name) {
			return "", fmt.Errorf("required fact %q is not registered in the action definition", name)
		}
		parts = append(parts, fmt.Sprintf("facts[%q] == true", name))
	}
	return "!(" + strings.Join(parts, " && ") + ")", nil
}

const usageVariable = "usage"

// inspectVariables are what rules read from a report.
var inspectVariables = []struct {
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

func newEnv(opts Options) (*cel.Env, error) {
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
		cel.Variable("context.tenant_id", cel.StringType),
		cel.Variable("context.actor.id", cel.StringType),
		cel.Variable("context.subject.id", cel.StringType),
		cel.Variable("context.agent.id", cel.StringType),
		cel.Variable("action.tool.name", cel.StringType),
		cel.Variable("action.tool.version", cel.StringType),
		cel.Variable("action.target.type", cel.StringType),
		cel.Variable("action.target.id", cel.StringType),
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
					return types.String(SQLOp(s))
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
					return types.Bool(SQLHasWhere(s))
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
					return types.Bool(SQLMultiStmt(s))
				}),
			),
		),
	}
	if len(opts.Limits) > 0 {
		declarations = append(declarations, cel.Variable(usageVariable, cel.MapType(cel.StringType, cel.IntType)))
	}
	if opts.Inspector != nil {
		for _, v := range inspectVariables {
			declarations = append(declarations, cel.Variable(v.name, v.kind))
		}
	}
	return cel.NewCustomEnv(declarations...)
}
