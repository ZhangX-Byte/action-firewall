package release

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Base names everything besides the policy text that a compiled policy depends on. It
// follows the rules of the policy version (ADR 0001 section 10): formatting and the
// order of limits do not matter. The inspection is nil for a tool without one.
func Base(def envelope.ActionDefinition, limits []staging.Limit, inspected *inspect.Config) (string, error) {
	sorted := make([]staging.Limit, 0, len(limits))
	for _, l := range limits {
		sorted = append(sorted, l.Canonical())
	}
	slices.SortFunc(sorted, func(a, b staging.Limit) int { return strings.Compare(a.Name, b.Name) })
	if inspected != nil {
		canonical := inspected.Canonical()
		inspected = &canonical
	}
	raw, err := envelope.CanonicalJSON(struct {
		Definition envelope.ActionDefinition `json:"definition"`
		Limits     []staging.Limit           `json:"limits,omitempty"`
		Inspect    *inspect.Config           `json:"inspect,omitempty"`
	}{def, sorted, inspected})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Report is the result of a validation. The text form is stored and shown; its hash
// is what an approver acknowledges. So everything that an approver has to know belongs
// here, and no field may be left out of the JSON unless it is empty.
type Report struct {
	At            time.Time `json:"at"`
	PolicyVersion string    `json:"policy_version"`
	Base          string    `json:"base"`
	// ActiveVersion is the policy that the release was compared with.
	ActiveVersion string `json:"active_version"`
	// Rules are the differences between the two texts. The replayed actions never cover
	// everything that a rule is about.
	Rules []RuleChange `json:"rules,omitempty"`

	// Replayed counts the actions that both policies were asked about, submitted From
	// to To. Each is in exactly one of the last four fields.
	Replayed int       `json:"replayed"`
	From     time.Time `json:"from,omitzero"`
	To       time.Time `json:"to,omitzero"`
	// Former tells for each decision that the latest actions had got before how many of
	// them there were and how many were replayed (staging.Intent.PolicyDecision).
	Former map[string]Former `json:"former,omitempty"`
	// OutOfTime means that the replay ended before all chosen actions had their turn.
	OutOfTime bool `json:"out_of_time,omitempty"`
	// Skipped counts the actions that could not be replayed, by reason (SkipRedacted
	// and so on).
	Skipped map[string]int `json:"skipped,omitempty"`
	// Unchanged counts the actions with the same answer, by decision. A decision that
	// is missing here was not put to the test.
	Unchanged map[string]int `json:"unchanged,omitempty"`
	Loosened  Changes        `json:"loosened"`
	Tightened Changes        `json:"tightened"`
	// Relabeled have the same permission but another reason code or other notifications.
	Relabeled Changes `json:"relabeled"`
}

// Why an action was not replayed. Its input is never guessed.
const (
	SkipRedacted   = "INPUT_REDACTED"  // a stored fact was redacted
	SkipTruncated  = "INPUT_TRUNCATED" // the facts were too large to be stored
	SkipFacts      = "FACTS_MISSING"
	SkipCounters   = "COUNTERS_MISSING"
	SkipUsage      = "USAGE_MISSING" // also if the limits are others now
	SkipUnreadable = "UNREADABLE"    // or not what was submitted
	// SkipNoRules means that the action is denied whatever the rules say: it does not
	// fit to the definition, the inspection refuses it or its idempotency slot was held.
	SkipNoRules = "NOT_DECIDED_BY_RULES"
	// SkipTimeout means that the evaluations of one action took too long.
	SkipTimeout = "TIMEOUT"
	// SkipOutOfTime counts the actions that were chosen when the whole time was up.
	SkipOutOfTime = "OUT_OF_TIME"
)

type Former struct {
	Found    int `json:"found"`
	Replayed int `json:"replayed"`
}

// Changes are the replayed actions with another answer.
type Changes struct {
	Total int `json:"total"`
	// Pairs splits the total by decisions, as in "deny to allow".
	Pairs    map[string]int `json:"pairs,omitempty"`
	Examples []Example      `json:"examples,omitempty"` // at most MaxExamples
}

// Example must not hold facts or arguments: a report is stored for policy admins of every
// tenant. Each of them sees the actions of other tenants as ReportFor shows them.
type Example struct {
	TenantID string   `json:"tenant_id,omitempty"`
	ActionID string   `json:"action_id,omitempty"`
	Before   Answer   `json:"before"`
	After    Answer   `json:"after"`
	Loosened []string `json:"loosened,omitempty"` // see Compare
	// Restricted is set by ReportFor and never stored.
	Restricted bool `json:"restricted,omitempty"`
}

// Answer is what of an evaluation matters for a comparison.
type Answer struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason_code,omitempty"`
	// Rules are the ids of those that matched.
	Rules []string `json:"rules,omitempty"`
	// Quarantine are the rules that a reviewer lifts by releasing the quarantine.
	Quarantine []string `json:"quarantine,omitempty"`
	// Routes tells for each required route whether requesters may not use it
	// themselves. In a quarantine they are those that are asked after its release.
	Routes map[string]bool `json:"routes,omitempty"`
	// Notify are the channels that get a message, sorted.
	Notify []string `json:"notify,omitempty"`
}

// Add records a replayed action.
func (r *Report) Add(tenantID, actionID string, before, after Answer) {
	r.Replayed++
	loosened, tightened := Compare(before, after)
	e := Example{TenantID: tenantID, ActionID: actionID, Before: before, After: after, Loosened: loosened}
	switch {
	case len(loosened) > 0:
		r.Loosened.add(e)
	case tightened:
		r.Tightened.add(e)
	case before.Reason != after.Reason || !slices.Equal(before.Notify, after.Notify):
		r.Relabeled.add(e)
	default:
		count(&r.Unchanged, after.Decision)
	}
}

// AddFormer counts actions that had got a decision when they were submitted.
func (r *Report) AddFormer(decision string, found, replayed int) {
	if r.Former == nil {
		r.Former = map[string]Former{}
	}
	f := r.Former[decision]
	r.Former[decision] = Former{Found: f.Found + found, Replayed: f.Replayed + replayed}
}

// Skip records an action that cannot be replayed.
func (r *Report) Skip(reason string) { count(&r.Skipped, reason) }

// End records that the time was up for the n actions that were left.
func (r *Report) End(n int) {
	r.OutOfTime = true
	if n > 0 {
		if r.Skipped == nil {
			r.Skipped = map[string]int{}
		}
		r.Skipped[SkipOutOfTime] += n
	}
}

func count(m *map[string]int, key string) {
	if *m == nil {
		*m = map[string]int{}
	}
	(*m)[key]++
}

// Sample chooses which of the latest actions are replayed and in which order. former are
// the decisions they had got, newest action first. Every decision keeps SampledEach
// places for its newest actions, so that thousands of allowed ones do not hide the few
// that were refused. The rest goes to the newest. The decisions take turns, so a replay
// that ends early has seen some of each.
func Sample(former []string) []int {
	byDecision := map[string][]int{}
	var others []int
	for i, decision := range former {
		if len(byDecision[decision]) < SampledEach {
			byDecision[decision] = append(byDecision[decision], i)
		} else {
			others = append(others, i)
		}
	}
	decisions := slices.Sorted(maps.Keys(byDecision))
	var out []int
	for turn := range SampledEach {
		for _, decision := range decisions {
			if turn < len(byDecision[decision]) {
				out = append(out, byDecision[decision][turn])
			}
		}
	}
	out = append(out, others...)
	return out[:min(len(out), MaxReplayed)]
}

func (e Example) pair() string { return e.Before.Decision + " to " + e.After.Decision }

// kind is what examples have in common that show the same.
func (e Example) kind() string { return e.pair() + " " + strings.Join(e.Loosened, " ") }

// add keeps the first examples. If there are too many, one of the most frequent kind
// makes room for a rare one, which nobody could look at otherwise.
func (c *Changes) add(e Example) {
	c.Total++
	count(&c.Pairs, e.pair())
	if len(c.Examples) == MaxExamples {
		shown, most := map[string]int{}, ""
		for _, old := range c.Examples {
			if shown[old.kind()]++; shown[old.kind()] > shown[most] {
				most = old.kind()
			}
		}
		if shown[most] <= shown[e.kind()]+1 {
			return
		}
		for i := len(c.Examples) - 1; ; i-- {
			if c.Examples[i].kind() == most {
				c.Examples = slices.Delete(c.Examples, i, i+1)
				break
			}
		}
	}
	c.Examples = append(c.Examples, e)
}

// What happened to a rule.
const (
	RuleAdded   = "added"
	RuleRemoved = "removed"
	RuleChanged = "changed"
	// RulesReordered concerns all rules and has no id.
	RulesReordered = "reordered"
)

// RuleChange is one difference between two policies of a tool, for a reader who does
// not know the language of the conditions.
type RuleChange struct {
	RuleID string `json:"rule_id,omitempty"`
	Kind   string `json:"kind"`
	// Fields are named as in the policy file. An added rule has no Before, a removed
	// one no After.
	Fields []FieldChange `json:"fields,omitempty"`
	// Constants is set if a condition differs in nothing else, such as an amount.
	Constants []Constant `json:"constants,omitempty"`
	// Reads and ReadBefore are the values that only the new or only the old condition
	// looks at.
	Reads      []string `json:"reads,omitempty"`
	ReadBefore []string `json:"read_before,omitempty"`
	// Loosens means that the release may permit more because of this, whatever the
	// replayed actions show.
	Loosens bool `json:"loosens,omitempty"`
	// Text says it in plain English.
	Text string `json:"text"`
}

type FieldChange struct {
	Field  string `json:"field"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// Constant is a number or a text in a condition.
type Constant struct {
	Before string `json:"before"`
	After  string `json:"after"`
}

// strictness of a decision. One that is not listed is taken for the weakest.
var strictness = map[string]int{"allow": 1, "approve": 2, "quarantine": 3, "deny": 4}

// Compare lists what an answer permits that the one before it did not: a weaker
// decision, or the same or a stricter one that no longer needs a route, another person
// than the requester or a quarantine rule. If there is nothing, tightened says whether
// it is stricter anywhere. One that is both counts as loosened, because that is what
// somebody has to look at.
func Compare(before, after Answer) (loosened []string, tightened bool) {
	from, to := strictness[before.Decision], strictness[after.Decision]
	if to < from {
		return []string{"decision"}, false
	}
	if to == strictness["deny"] { // whatever was needed before, nothing helps now
		return nil, to > from
	}
	tightened = to > from
	for route, banned := range before.Routes {
		stays, required := after.Routes[route]
		switch {
		case !required:
			loosened = append(loosened, "route:"+route)
		case banned && !stays:
			loosened = append(loosened, "self_approval:"+route)
		}
	}
	for route, banned := range after.Routes {
		was, required := before.Routes[route]
		tightened = tightened || !required || banned && !was
	}
	for _, rule := range before.Quarantine {
		if !slices.Contains(after.Quarantine, rule) {
			loosened = append(loosened, "quarantine_rule:"+rule)
		}
	}
	for _, rule := range after.Quarantine {
		tightened = tightened || !slices.Contains(before.Quarantine, rule)
	}
	slices.Sort(loosened)
	return loosened, tightened && len(loosened) == 0
}

const (
	// FoundLoosened means that the release permits more than the active policy.
	FoundLoosened = "LOOSENED"
	// FoundRulesLoosened means that the texts alone show that it may.
	FoundRulesLoosened = "RULES_LOOSENED"
	// FoundPartial means that the replay ran out of time or skipped more actions than it
	// replayed.
	FoundPartial = "PARTIAL"
	// FoundNothingReplayed means that the report proves nothing.
	FoundNothingReplayed = "NOTHING_REPLAYED"
)

// Findings are what an approver has to acknowledge.
func (r Report) Findings() []string {
	var out []string
	if r.Loosened.Total > 0 {
		out = append(out, FoundLoosened)
	}
	if slices.ContainsFunc(r.Rules, func(c RuleChange) bool { return c.Loosens }) {
		out = append(out, FoundRulesLoosened)
	}
	skipped := 0
	for _, n := range r.Skipped {
		skipped += n
	}
	unseen := false // most of the actions with one former decision
	for decision, f := range r.Former {
		unseen = unseen || strictness[decision] > 0 && 2*f.Replayed < min(f.Found, SampledEach)
	}
	if r.OutOfTime || skipped > r.Replayed || unseen {
		out = append(out, FoundPartial)
	}
	if r.Replayed == 0 {
		out = append(out, FoundNothingReplayed)
	}
	return out
}

// Encode returns the text of the report, which is canonical JSON, and the SHA-256 of its
// bytes. The text must be stored as it is.
func (r Report) Encode() (text, hash string, err error) {
	if r.At.IsZero() || r.PolicyVersion == "" || r.Base == "" || r.ActiveVersion == "" {
		return "", "", fmt.Errorf("%w: a report needs a time, a base and both policy versions", ErrInvalid)
	}
	b, err := envelope.CanonicalJSON(r)
	if err != nil {
		return "", "", err
	}
	return string(b), hashOf(b), nil
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ReportFor returns a stored report as a policy admin of one tenant may see it, and its
// findings. Policies are the same for all tenants, so everybody gets all totals and rules.
// But of an action in another tenant an example keeps only the decisions and the kinds of
// what was loosened. report_hash stays that of the stored text. Every place that shows a
// report has to use this function.
func ReportFor(text, tenantID string) (shown json.RawMessage, findings []string, err error) {
	r, err := ParseReport(text)
	if err != nil {
		return nil, nil, err
	}
	hidden := 0
	for _, c := range []*Changes{&r.Loosened, &r.Tightened, &r.Relabeled} {
		for i, e := range c.Examples {
			if e.TenantID == tenantID {
				continue
			}
			hidden++
			var kinds []string
			for _, name := range e.Loosened {
				kind, _, _ := strings.Cut(name, ":")
				kinds = append(kinds, kind)
			}
			c.Examples[i] = Example{Before: Answer{Decision: e.Before.Decision}, After: Answer{Decision: e.After.Decision},
				Loosened: slices.Compact(kinds), Restricted: true} // Compare sorts
		}
	}
	shown, err = envelope.CanonicalJSON(struct {
		Report
		// RestrictedExamples counts the examples of other tenants.
		RestrictedExamples int `json:"restricted_examples,omitempty"`
	}{r, hidden})
	return shown, r.Findings(), err
}

// ParseReport reads a stored report.
func ParseReport(text string) (Report, error) {
	var r Report
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		return Report{}, errors.Join(ErrOutdated, fmt.Errorf("the report is unreadable: %w", err))
	}
	return r, nil
}
