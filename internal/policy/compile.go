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

	"action-firewall/internal/envelope"
	"cel.dev/cel-go/cel"
	celenv "cel.dev/cel-go/common/env"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"go.yaml.in/yaml/v3"
)

var validName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

type compiledRule struct {
	Rule
	disallowSelfApproval bool
	notify               []string
	program              cel.Program
}

// Engine is an immutable compiled policy bound to one action definition.
type Engine struct {
	version        string
	definition     envelope.ActionDefinition
	rules          []compiledRule
	notifyChannels []string
}

func (e *Engine) Count() int                            { return len(e.rules) }
func (e *Engine) Version() string                       { return e.version }
func (e *Engine) Definition() envelope.ActionDefinition { return e.definition }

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
			DisallowSelfApproval: r.disallowSelfApproval,
			Notify:               append([]string(nil), r.notify...),
			Condition:            r.Condition,
			Require:              append([]string(nil), r.Require...),
		})
	}
	return out
}

// Compile strictly decodes a policy document and compiles every rule. Any
// error rejects the whole policy (fail-closed).
func Compile(data []byte, def envelope.ActionDefinition) (*Engine, error) {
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
	env, err := newEnv()
	if err != nil {
		return nil, err
	}
	rules := make([]compiledRule, 0, len(doc.Policies))
	seen := map[string]bool{}
	var allNotify []string
	for i, r := range doc.Policies {
		if r.Decision == "" && len(r.Require) > 0 {
			r.Decision = Deny
		}
		if !validName.MatchString(r.ID) || seen[r.ID] || !validName.MatchString(r.Reason) || priority[r.Decision] == 0 ||
			(r.Decision == Approve) != (r.Route != "") || (r.Route != "" && !validName.MatchString(r.Route)) {
			return nil, fmt.Errorf("invalid or duplicate policy at index %d", i)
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
		program, err := env.Program(ast, cel.CostLimit(RuleCostLimit), cel.MemoryLimit(MemoryLimit),
			cel.InterruptCheckFrequency(1), cel.EvalOptions(cel.OptTrackCost))
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		rules = append(rules, compiledRule{
			Rule:                 r,
			disallowSelfApproval: disallowSelf,
			notify:               ruleNotify,
			program:              program,
		})
	}
	defJSON, err := json.Marshal(def)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(data)
	h.Write([]byte{0})
	h.Write(defJSON)
	return &Engine{
		version:        hex.EncodeToString(h.Sum(nil)),
		definition:     def,
		rules:          rules,
		notifyChannels: allNotify,
	}, nil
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

func newEnv() (*cel.Env, error) {
	subset := &celenv.LibrarySubset{DisableMacros: true}
	for _, op := range []string{
		operators.LogicalAnd, operators.LogicalOr, operators.LogicalNot,
		operators.Equals, operators.NotEquals, operators.Less, operators.LessEquals,
		operators.Greater, operators.GreaterEquals, operators.Index, operators.In,
		operators.Add, operators.Subtract, operators.Negate,
	} {
		subset.IncludeFunctions = append(subset.IncludeFunctions, &celenv.Function{Name: op})
	}
	return cel.NewCustomEnv(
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
	)
}
