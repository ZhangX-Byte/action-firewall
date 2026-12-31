// Package policy compiles and evaluates a bounded, side-effect-free CEL policy
// set for one registered action definition. It contains no business fields:
// all business data arrives through facts, counters and action arguments.
package policy

import (
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
)

const (
	MaxPolicyBytes = 64 << 10
	MaxRules       = 64
	RuleCostLimit  = 100
	TotalCostLimit = 1000
	MemoryLimit    = 64 << 10
	// maxDuration is the last resort: the cost limits bound the work. It is generous
	// because it counts time in which the process does not run, too, and a container
	// that has used up its CPU quota is stopped for tens of milliseconds.
	maxDuration = time.Second
)

type Decision string

const (
	Allow      Decision = "allow"
	Approve    Decision = "approve"
	Quarantine Decision = "quarantine"
	Deny       Decision = "deny"
)

// priority implements deny > quarantine > approve > allow.
var priority = map[Decision]int{Allow: 1, Approve: 2, Quarantine: 3, Deny: 4}

// Document is the YAML policy file. The JSON form of it and of Rule goes into the
// policy version, see versionV2.
type Document struct {
	Tool                 envelope.ToolRef `yaml:"tool" json:"tool"`
	DisallowSelfApproval bool             `yaml:"disallow_self_approval,omitempty" json:"disallow_self_approval,omitempty"`
	Policies             []Rule           `yaml:"policies" json:"policies"`
}

// Rule is one policy rule. Either Condition (a CEL boolean expression) or
// Require (registered boolean facts that must all be true) is set.
type Rule struct {
	ID                   string         `yaml:"id" json:"id,omitempty"`
	Condition            string         `yaml:"condition,omitempty" json:"condition,omitempty"`
	Require              []string       `yaml:"require,omitempty" json:"require,omitempty"`
	Decision             Decision       `yaml:"decision" json:"decision,omitempty"`
	Reason               string         `yaml:"reason_code" json:"reason_code,omitempty"`
	Steps                []ApprovalStep `yaml:"approval_steps,omitempty" json:"approval_steps,omitempty"`
	Route                string         `yaml:"approval_route,omitempty" json:"approval_route,omitempty"`
	DisallowSelfApproval *bool          `yaml:"disallow_self_approval,omitempty" json:"disallow_self_approval,omitempty"`
	Notify               []string       `yaml:"notify,omitempty" json:"notify,omitempty"`
}

// EvaluationInput is the generic policy input. Facts come from the L2 Fact
// Provider, counters from the predefined time-window whitelist and
// IdempotencyKeySeen from the idempotency slot. Nil values fail closed.
// Usage is what earlier actions have reserved or settled, by limit name. An engine
// with limits denies if one of them is missing; the others ignore it.
type EvaluationInput struct {
	Envelope           envelope.ActionEnvelope `json:"envelope"`
	Facts              map[string]any          `json:"facts"`
	Counters           map[string]int64        `json:"counters"`
	IdempotencyKeySeen *bool                   `json:"idempotency_key_seen"`
	Usage              map[string]int64        `json:"usage,omitempty"`
}

// ApprovalGrant is the policy view of a recorded approval.
type ApprovalGrant struct {
	RouteID       string `json:"route_id"`
	ActionHash    string `json:"action_hash"`
	PolicyVersion string `json:"policy_version"`
}

// Hit records one matched rule for audit.
type Hit struct {
	RuleID   string   `json:"rule_id"`
	Decision Decision `json:"decision"`
	Reason   string   `json:"reason_code"`
}

// RuleSummary exposes non-executable metadata for console display and policy validation.
type RuleSummary struct {
	ID                   string         `json:"id"`
	Decision             Decision       `json:"decision"`
	Reason               string         `json:"reason_code"`
	Steps                []ApprovalStep `json:"approval_steps,omitempty"`
	Route                string         `json:"approval_route,omitempty"`
	DisallowSelfApproval bool           `json:"disallow_self_approval,omitempty"`
	Notify               []string       `json:"notify,omitempty"`
	Condition            string         `json:"condition,omitempty"`
	Require              []string       `json:"require,omitempty"`
}

type Result struct {
	Decision               Decision        `json:"decision"`
	Reason                 string          `json:"reason_code"`
	PolicyVersion          string          `json:"policy_version"`
	Matched                []string        `json:"matched_rules"`
	Hits                   []Hit           `json:"hits,omitempty"`
	ApprovalRoutes         []string        `json:"approval_routes,omitempty"`
	SelfApprovalDisallowed map[string]bool `json:"self_approval_disallowed,omitempty"`
	NotifyChannels         []string        `json:"notify_channels,omitempty"`
	Cost                   uint64          `json:"cel_cost"`
	// Inspection is what the inspector of the tool has read, if it accepted the
	// argument.
	Inspection *inspect.Report `json:"inspection,omitempty"`
}
