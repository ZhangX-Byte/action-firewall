package staging

import (
	"slices"
	"strings"
)

const MemberPrefix = "m."

func MemberRoute(route string) bool { return strings.HasPrefix(route, MemberPrefix) }

// MemberSlot is part of the immutable approval round, not a lookup against
// today's policy. Before counts all grants required by earlier steps of this rule.
type MemberSlot struct {
	RuleID  string   `json:"rule_id"`
	Step    int      `json:"step"`
	Before  int      `json:"before"`
	Members []string `json:"members"`
}

// MemberReady receives only grants from Intent.CurrentGrants. A missing or
// incomplete snapshot never falls back to ordinary wildcard authorization.
func (r ApprovalRules) MemberReady(route string, current []ApprovalGrant) bool {
	m := r.Routes[route].Member
	if m == nil || m.RuleID == "" || m.Step < 1 || m.Before < m.Step-1 || len(m.Members) == 0 {
		return false
	}
	count := 0
	for id, rule := range r.Routes {
		p := rule.Member
		if p == nil || p.RuleID != m.RuleID || p.Step >= m.Step {
			continue
		}
		if !slices.ContainsFunc(current, func(g ApprovalGrant) bool { return g.RouteID == id }) {
			return false
		}
		count++
	}
	return count == m.Before
}
