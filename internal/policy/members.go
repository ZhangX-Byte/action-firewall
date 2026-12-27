package policy

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// ApprovalStep names one or more workspace principals. Steps run in order
// within a rule. Separate matched rules are still independent requirements.
type ApprovalStep struct {
	Mode    string   `yaml:"mode" json:"mode"`
	Members []string `yaml:"members" json:"members"`
}

func (r Rule) validReviewTarget() bool {
	if r.Decision != Approve {
		return r.Route == "" && r.Steps == nil
	}
	if r.Steps != nil {
		return len(r.Steps) > 0 && r.Route == ""
	}
	return validName.MatchString(r.Route)
}

func cloneSteps(steps []ApprovalStep) []ApprovalStep {
	out := slices.Clone(steps)
	for i := range out {
		out[i].Members = slices.Clone(out[i].Members)
	}
	return out
}

func (r *compiledRule) reviewers() string {
	if len(r.Steps) == 0 {
		return r.Route
	}
	var labels []string
	for _, step := range r.Steps {
		labels = append(labels, step.Mode+"("+strings.Join(step.Members, ", ")+")")
	}
	return strings.Join(labels, " → ")
}

func (e *Engine) HasMemberSteps() bool { return len(e.slots) > 0 }
func (e *Engine) MemberSlot(route string) *staging.MemberSlot {
	slot, ok := e.slots[route]
	if !ok {
		return nil
	}
	slot.Members = slices.Clone(slot.Members)
	return &slot
}

// Reserve one grant for an any-of step and one per person for all-of.
// The dot cannot occur in a legacy route. Bind slot IDs to the entire plan
// so replay and release validation also see changes of approver or order.
func (e *Engine) compileSteps(r Rule) ([]string, error) {
	if len(r.Steps) == 0 {
		if r.Route != "" {
			return []string{r.Route}, nil
		}
		return nil, nil
	}
	if e.slots == nil {
		e.slots = make(map[string]staging.MemberSlot)
	}
	plan, _ := json.Marshal(r.Steps)
	hash := sha256.Sum256(append([]byte(r.ID+"\x00"), plan...))
	var people, routes []string
	for i, step := range r.Steps {
		if (step.Mode != "any" && step.Mode != "all") || len(step.Members) == 0 || len(people)+len(step.Members) > 64 {
			return nil, errors.New("approval_steps requires any or all, nonempty members and at most 64 people per rule")
		}
		for _, id := range step.Members {
			if !envelope.ValidIdentifier(id) || slices.ContainsFunc(people, func(p string) bool { return staging.SamePrincipal(p, id) }) {
				return nil, errors.New("invalid or repeated workspace member")
			}
			people = append(people, id)
		}
		before := len(routes)
		for j, id := range step.Members {
			route := fmt.Sprintf("%s%x.%d.%d", staging.MemberPrefix, hash[:12], i+1, j+1)
			members := []string{id}
			if step.Mode == "any" {
				members = step.Members
			}
			e.slots[route] = staging.MemberSlot{RuleID: r.ID, Step: i + 1, Before: before, Members: members}
			routes = append(routes, route)
			if step.Mode == "any" {
				break
			}
		}
	}
	if len(e.slots) > 64 {
		return nil, errors.New("too many member approvals")
	}
	return routes, nil
}
