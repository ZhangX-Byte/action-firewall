// Package watch compiles and evaluates non-interfering observability rules
// (watches.yaml) alongside business policies. A Watch rule can never alter a
// business decision, policy_version, approval route, grant or idempotency slot.
package watch

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"go.yaml.in/yaml/v3"
)

const (
	APIVersion = "actionfirewall/v1"
	Kind       = "WatchSet"

	MaxWatchBytes        = 64 << 10 // 64 KiB YAML size cap
	MaxRules             = 64       // combined mandatory + tenant rules per tool
	MaxKeywordsPerRule   = 64       // keywords per rule
	MaxTotalKeywords     = 512      // global keyword cap across all rules in one WatchSet
	MaxKeywordBytes      = 128      // max UTF-8 bytes of one keyword
	MaxRuleNameBytes     = 256      // max UTF-8 bytes of rule display name
	MaxFieldsPerRule     = 8        // max monitored fields per rule
	MaxNotifyPerRule     = 8        // max notification targets per rule
	MaxScannedFieldBytes = 32 << 10 // 32 KiB per-field scan cap (matches envelope.MaxArgumentBytes)

	RuleCostLimit      = 100
	TotalCostLimit     = 1000
	MemoryLimit        = 64 << 10
	maxDuration        = 250 * time.Millisecond
	perRuleMaxDuration = 50 * time.Millisecond

	FieldSummary   = "action.intent_summary"
	FieldTargetID  = "action.target.id"
	FieldArgPrefix = "action.arguments."
)

var validID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

func SeverityRank(s Severity) int {
	switch s {
	case SeverityInfo:
		return 1
	case SeverityWarning:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	default:
		return 0
	}
}

type MatchMode string

const (
	MatchContains MatchMode = "contains"
	MatchExact    MatchMode = "exact"
	MatchWord     MatchMode = "word"
)

type KeywordOp string

const (
	KeywordAny KeywordOp = "any"
	KeywordAll KeywordOp = "all"
)

type Stage string

const (
	StageSubmitted Stage = "submitted"
)

// NotifyTarget binds a logical notification channel with an explicit privacy toggle
// controlling whether redacted intent_summary may leave the gateway for this watch.
type NotifyTarget struct {
	Channel        string `yaml:"channel" json:"channel"`
	IncludeSummary bool   `yaml:"include_summary,omitempty" json:"include_summary"`
}

func (n *NotifyTarget) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		if value.ShortTag() == "!!null" || strings.TrimSpace(value.Value) == "" {
			return errors.New("notify channel must not be empty")
		}
		*n = NotifyTarget{Channel: strings.TrimSpace(value.Value), IncludeSummary: false}
		return nil
	case yaml.MappingNode:
		for i := 0; i+1 < len(value.Content); i += 2 {
			if value.Content[i+1].Kind == yaml.ScalarNode && value.Content[i+1].ShortTag() == "!!null" {
				return fmt.Errorf("notify.%s has no value", value.Content[i].Value)
			}
		}
		type rawTarget struct {
			Channel        string `yaml:"channel"`
			IncludeSummary bool   `yaml:"include_summary"`
		}
		rawBytes, err := yaml.Marshal(value)
		if err != nil {
			return err
		}
		dec := yaml.NewDecoder(bytes.NewReader(rawBytes))
		dec.KnownFields(true)
		var parsed rawTarget
		if err := dec.Decode(&parsed); err != nil {
			return err
		}
		*n = NotifyTarget{Channel: strings.TrimSpace(parsed.Channel), IncludeSummary: parsed.IncludeSummary}
		return nil
	default:
		return errors.New("notify entry must be a channel name or {channel, include_summary}")
	}
}

// Rule is one watch definition in watches.yaml.
type Rule struct {
	ID              string         `yaml:"id" json:"id"`
	Name            string         `yaml:"name" json:"name"`
	Severity        Severity       `yaml:"severity" json:"severity"`
	Mandatory       bool           `yaml:"mandatory,omitempty" json:"mandatory,omitempty"`
	Fields          []string       `yaml:"fields,omitempty" json:"fields,omitempty"`
	MatchMode       MatchMode      `yaml:"match_mode,omitempty" json:"match_mode,omitempty"`
	KeywordOperator KeywordOp      `yaml:"keyword_operator,omitempty" json:"keyword_operator,omitempty"`
	Keywords        []string       `yaml:"keywords,omitempty" json:"keywords,omitempty"`
	Condition       string         `yaml:"condition,omitempty" json:"condition,omitempty"`
	Notify          []NotifyTarget `yaml:"notify,omitempty" json:"notify,omitempty"`
}

// Document is the top-level watches.yaml schema.
type Document struct {
	APIVersion string           `yaml:"apiVersion,omitempty" json:"apiVersion,omitempty"`
	Kind       string           `yaml:"kind,omitempty" json:"kind,omitempty"`
	Tool       envelope.ToolRef `yaml:"tool" json:"tool"`
	Watches    []Rule           `yaml:"watches" json:"watches"`
}

// FieldSpec describes a field that a Watch rule on a tool is allowed to scan.
type FieldSpec struct {
	Path        string `json:"path"`
	Kind        string `json:"kind"` // summary | target | argument
	Description string `json:"description,omitempty"`
}

// EvaluationInput holds the submission-time snapshot inspected by Watch rules.
type EvaluationInput struct {
	Stage              Stage
	State              string
	Envelope           envelope.ActionEnvelope
	Arguments          map[string]any // normalized arguments, if already decoded
	Facts              map[string]any
	FactsAvailable     bool
	Counters           map[string]int64
	IdempotencyKeySeen bool
	Usage              map[string]int64
	Inspection         *inspect.Report
}

// Hit records one matched Watch rule at submission time.
type Hit struct {
	WatchID       string         `json:"watch_id"`
	WatchName     string         `json:"watch_name"`
	WatchVersion  string         `json:"watch_version"`
	Severity      Severity       `json:"severity"`
	Stage         Stage          `json:"stage"`
	Mandatory     bool           `json:"mandatory,omitempty"`
	MatchedFields []string       `json:"matched_fields"`
	Notify        []NotifyTarget `json:"notify,omitempty"`
}

// EvalError records a non-blocking runtime failure of a single Watch rule.
type EvalError struct {
	WatchID string `json:"watch_id"`
	Reason  string `json:"reason_code"`
}

// Result is the non-interfering outcome of evaluating a Watch Engine.
type Result struct {
	WatchVersion string      `json:"watch_version"`
	Hits         []Hit       `json:"hits,omitempty"`
	Errors       []EvalError `json:"errors,omitempty"`
	Cost         uint64      `json:"cel_cost,omitempty"`
}

// RuleSummary exposes full rule configuration to watch_admin users.
type RuleSummary struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Severity        Severity       `json:"severity"`
	Mandatory       bool           `json:"mandatory,omitempty"`
	Fields          []string       `json:"fields,omitempty"`
	MatchMode       MatchMode      `json:"match_mode,omitempty"`
	KeywordOperator KeywordOp      `json:"keyword_operator,omitempty"`
	Keywords        []string       `json:"keywords,omitempty"`
	Condition       string         `json:"condition,omitempty"`
	Notify          []NotifyTarget `json:"notify,omitempty"`
}

// PublicRuleSummary exposes non-sensitive metadata to regular tenant approvers
// without disclosing secret keyword lists, CEL conditions, or channel targets.
type PublicRuleSummary struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Severity     Severity `json:"severity"`
	Mandatory    bool     `json:"mandatory,omitempty"`
	HasKeywords  bool     `json:"has_keywords"`
	HasCondition bool     `json:"has_condition"`
	HasNotify    bool     `json:"has_notify"`
}
