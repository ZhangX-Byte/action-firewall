package staging

import (
	"slices"
	"time"
)

// ApprovalGrant mirrors one row of approval_grants.
type ApprovalGrant struct {
	TenantID      string
	ActionID      string
	RouteID       string
	Round         uint32 // 0 means 1
	ActionHash    string
	PolicyVersion string
	ApprovedBy    string // who decided
	// OnBehalfOf is whose right was used, if that is somebody else, and DelegationID
	// what allowed it.
	OnBehalfOf   string
	DelegationID string
	TokenID      string
	TokenHash    string
	ApprovedAt   time.Time
	ExpiresAt    time.Time
}

// Involves says whether the person decided, or lent the right to. Both count as used
// wherever different people are required.
func (g ApprovalGrant) Involves(person string) bool {
	return SamePrincipal(g.ApprovedBy, person) || SamePrincipal(g.OnBehalfOf, person)
}

// SharesPerson says whether somebody is involved in both grants.
func (g ApprovalGrant) SharesPerson(o ApprovalGrant) bool {
	return g.Involves(o.ApprovedBy) || g.Involves(o.OnBehalfOf)
}

// Involves says whether the action was submitted by or on behalf of the person.
func (it Intent) Involves(person string) bool {
	return SamePrincipal(person, it.ActorID) || SamePrincipal(person, it.SubjectID)
}

// Reassignment says who alone decides a route in one round of an action.
type Reassignment struct {
	TenantID   string
	ActionID   string
	Round      uint32
	RouteID    string
	AssignedTo string
	AssignedBy string
	Reason     string
	AssignedAt time.Time
}

// AssigneeOf returns who alone may decide the route in the current round, or "" if every
// approver of the route may.
func (it Intent) AssigneeOf(route string, all []Reassignment) string {
	i := slices.IndexFunc(all, func(r Reassignment) bool { return r.RouteID == route && r.Round == max(it.ApprovalRound, 1) })
	if i < 0 {
		return ""
	}
	return all[i].AssignedTo
}

// MaxDelegation is the longest time for which a right can be lent.
const MaxDelegation = 14 * 24 * time.Hour

// Delegation lets one person decide a route in the place of another one.
type Delegation struct {
	TenantID  string
	ID        string
	RouteID   string
	Delegator string // whose right it is
	Delegate  string // who may use it
	Reason    string
	CreatedAt time.Time
	EndsAt    time.Time
	EndedAt   *time.Time // if somebody ended it before
	EndedBy   string
}

// ActiveAt says whether the delegation can be used.
func (d Delegation) ActiveAt(now time.Time) bool { return d.EndedAt == nil && now.Before(d.EndsAt) }
