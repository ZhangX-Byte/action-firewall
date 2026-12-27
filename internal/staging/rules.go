package staging

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// ErrUnreadableRules means that stored approval rules exist but cannot be
// trusted. Callers must treat every restriction as set.
var ErrUnreadableRules = errors.New("approval rules are unreadable")

// ApprovalRules are the routing constraints of the current approval round,
// stored in action_intents.approval_rules. They are stored without redaction,
// which would turn a restriction on a route such as "secret_ops" into text, and
// must therefore never carry anything but rule data.
type ApprovalRules struct {
	// Routes must list every required route: a missing one forbids self-approval.
	Routes map[string]RouteRule `json:"routes,omitempty"`
	// DistinctApprovers demands a different person for each route of a round.
	DistinctApprovers bool `json:"distinct_approvers,omitempty"`
	// QuarantineRuleIDs are the rules a quarantine release waives for this action
	// hash and policy version.
	QuarantineRuleIDs []string `json:"quarantine_rule_ids,omitempty"`
}

type RouteRule struct {
	Member               *MemberSlot `json:"member,omitempty"`
	DisallowSelfApproval bool        `json:"disallow_self_approval"`
}

// UnmarshalJSON reads a missing or null restriction as set.
func (r *RouteRule) UnmarshalJSON(b []byte) error {
	type plain RouteRule
	rule := plain{DisallowSelfApproval: true}
	if err := decodeStrict(b, &rule); err != nil {
		return err
	}
	*r = RouteRule(rule)
	return nil
}

// ParseApprovalRules decodes stored rules. An unknown field may be a
// restriction that this version cannot enforce, so it is an error too. On an
// error the returned zero value forbids self-approval on every route.
func ParseApprovalRules(raw json.RawMessage) (ApprovalRules, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		return ApprovalRules{}, ErrUnreadableRules
	}
	var rules ApprovalRules
	if err := decodeStrict(raw, &rules); err != nil {
		return ApprovalRules{}, fmt.Errorf("%w: %w", ErrUnreadableRules, err)
	}
	return rules, nil
}

func (r ApprovalRules) SelfApprovalForbidden(routeID string) bool {
	rule, listed := r.Routes[routeID]
	return !listed || rule.DisallowSelfApproval
}

func decodeStrict(raw []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// SamePrincipal decides whether two ids may name one person: an approver, an actor or a
// subject. It ignores case, surrounding space, invisible characters and how Unicode spells
// a character (NFC, NFD, compatibility forms). Empty ids match nobody.
//
// It is only for refusing something, such as an own approval or a second one by the same
// person, where one match too many is safe. Whoever wants to use a right, for example as
// the delegate of somebody, has to have exactly the stored id, or an account with a
// similar name would get it. So rights compare with ==, and the columns by bytes.
func SamePrincipal(a, b string) bool {
	a, b = plainID(a), plainID(b)
	return a != "" && strings.EqualFold(a, b)
}

func plainID(id string) string {
	if strings.ContainsFunc(id, func(r rune) bool { return r > unicode.MaxASCII }) {
		id = strings.Map(func(r rune) rune {
			if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) || r == '\u034f' { // the grapheme joiner
				return -1
			}
			return r
		}, id)
		id = strings.NewReplacer("ß", "ss", "ẞ", "ss").Replace(norm.NFKD.String(id))
	}
	return strings.TrimSpace(id)
}

// CurrentGrants selects the grants that count: those of the current round, hash
// and policy version. ExpiresAt is deliberately ignored. It limited the use of
// the token; afterwards the deadline of the action itself applies.
func (it Intent) CurrentGrants(grants []ApprovalGrant) []ApprovalGrant {
	return slices.DeleteFunc(slices.Clone(grants), func(g ApprovalGrant) bool {
		return max(g.Round, 1) != max(it.ApprovalRound, 1) || g.ActionHash != it.ActionHash || g.PolicyVersion != it.PolicyVersion
	})
}
