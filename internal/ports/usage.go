package ports

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// SubmissionsLimit is the limit_name of rows that hold no sums. A submission with
// counters locks one per counted principal before it counts, so that two of them
// cannot miss each other.
const SubmissionsLimit = "#submissions"

// submissionsWindow is the same for every submission. With real windows two
// submissions around midnight would not wait for each other.
var submissionsWindow = time.Unix(0, 0).UTC()

// UsageKey is the primary key of usage_ledger.
type UsageKey struct {
	TenantID    string
	ToolName    string
	LimitName   string
	Spec        string // staging.Limit.Spec, empty for SubmissionsLimit
	Principal   string
	WindowStart time.Time // UTC
}

// Compare is the primary-key order, in which rows are locked. Strings compare by
// bytes, like the binary collations of the columns.
func (k UsageKey) Compare(o UsageKey) int {
	return cmp.Or(strings.Compare(k.TenantID, o.TenantID), strings.Compare(k.ToolName, o.ToolName), strings.Compare(k.LimitName, o.LimitName),
		strings.Compare(k.Spec, o.Spec), strings.Compare(k.Principal, o.Principal), k.WindowStart.Compare(o.WindowStart))
}

// LockOrder merges keys into primary-key order without duplicates.
func LockOrder(keys ...[]UsageKey) []UsageKey {
	all := slices.Concat(keys...)
	slices.SortFunc(all, UsageKey.Compare)
	return slices.CompactFunc(all, func(a, b UsageKey) bool { return a.Compare(b) == 0 })
}

// Usage is one row of usage_ledger. Neither sum is ever negative.
type Usage struct {
	UsageKey
	Reserved  int64 // by actions that may still execute, or may have
	Settled   int64 // by actions that succeeded
	UpdatedAt time.Time
}

// Sum is what the policy is told: everything reserved or settled, and at most the
// largest int64.
func (u Usage) Sum() int64 { return saturate(u.Reserved, u.Settled) }

// Reserve adds what a new action reserves.
func (u Usage) Reserve(amount int64) Usage {
	u.Reserved = saturate(u.Reserved, amount)
	return u
}

// Change moves an amount when the action that reserved it goes from one status to
// another. Only a held amount can move. A row that was deleted meanwhile does not
// have the amount any more; the sum stops at zero, since a negative one would
// permit too much.
func (u Usage) Change(from, to staging.ReservationStatus, amount int64) Usage {
	if from != staging.ReservationHeld || to == from {
		return u
	}
	u.Reserved = max(u.Reserved-amount, 0)
	if to == staging.ReservationSettled {
		u.Settled = saturate(u.Settled, amount)
	}
	return u
}

func saturate(a, b int64) int64 {
	if sum, ok := staging.AddUsage(max(a, 0), max(b, 0)); ok {
		return sum
	}
	return math.MaxInt64
}

// UsageKeyOf names the row of a reservation of it.
func UsageKeyOf(it staging.Intent, r staging.LimitReservation) UsageKey {
	return UsageKey{TenantID: it.TenantID, ToolName: it.ToolName, LimitName: r.Name, Spec: r.Spec, Principal: r.Principal, WindowStart: r.WindowStart.UTC()}
}

// UsageKeys returns the rows that StageIntent locks for the new action, in lock
// order: those of Limits and one of SubmissionsLimit per counted principal.
//
// Counters look only at the id of a principal and not at its type. So does the key,
// "actor/<id>" or "subject/<id>", or a user and a service with one id could miss
// each other.
func (in StageInput) UsageKeys() []UsageKey {
	var keys []UsageKey
	for _, r := range in.Limits {
		keys = append(keys, UsageKeyOf(in.Intent, r))
	}
	for _, c := range in.Counters {
		id := in.Intent.ActorID
		if c.Dimension == staging.DimensionSubject {
			id = in.Intent.SubjectID
		}
		if id != "" { // nobody is not counted
			keys = append(keys, UsageKey{TenantID: in.Intent.TenantID, ToolName: in.Intent.ToolName, LimitName: SubmissionsLimit,
				Principal: string(c.Dimension) + "/" + id, WindowStart: submissionsWindow})
		}
	}
	return LockOrder(keys)
}

// UsageKeysOf returns the rows of the reservations of a stored action, in lock
// order. They never change, so they may be read before anything is locked.
func UsageKeysOf(it staging.Intent) []UsageKey {
	seen, _ := staging.ParseReservations(it.Reservations)
	var keys []UsageKey
	for _, r := range seen.Limits {
		keys = append(keys, UsageKeyOf(it, r))
	}
	return LockOrder(keys)
}

// Reserved returns the reservations to store with an action that takes its slot:
// Limits with Before as Decide was told. A decision to permit a sum that exceeds an
// int64 is ErrInvalidDecision.
func (in StageInput) Reserved(usage map[string]int64) ([]staging.LimitReservation, error) {
	out := slices.Clone(in.Limits)
	for i := range out {
		out[i].Before = usage[out[i].Name]
		if _, ok := staging.AddUsage(out[i].Before, out[i].Amount); !ok {
			return nil, fmt.Errorf("%w: limit %s overflows", ErrInvalidDecision, out[i].Name)
		}
	}
	return out, nil
}

func (in StageInput) checkLimits() problem {
	if len(in.Limits) > staging.MaxLimits {
		return problem(fmt.Sprintf("at most %d limits", staging.MaxLimits))
	}
	seen := map[string]bool{}
	for _, r := range in.Limits {
		switch {
		case r.Name == "" || r.Name == SubmissionsLimit || seen[r.Name] || !asciiUpTo(r.Name, 64):
			return problem(fmt.Sprintf("limit name %q is missing, repeated or malformed", r.Name))
		case r.Spec == "" || !asciiUpTo(r.Spec, 32):
			return problem("limit " + r.Name + " needs a spec")
		case !staging.ValidLimitPrincipal(r.Principal):
			return problem("limit " + r.Name + " needs a principal that the ledger can hold")
		case r.WindowStart.IsZero() || r.WindowStart.After(in.Now) || r.WindowStart.Nanosecond() != 0:
			return problem("limit " + r.Name + " needs the start of the current window")
		case r.Amount < 0:
			return problem("limit " + r.Name + " cannot reserve a negative amount")
		}
		seen[r.Name] = true
	}
	return ""
}

func asciiUpTo(s string, n int) bool {
	return len(s) <= n && !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' })
}

// UsageReader reads the usage ledger for tests and the console.
type UsageReader interface {
	// ListUsage returns the rows of a tenant that match, latest window first and then
	// in primary-key order. It takes no locks.
	ListUsage(context.Context, UsageFilter) ([]Usage, error)
}

// UsageFilter selects rows by equality; empty fields match everything. A value
// that no column can hold finds nothing.
type UsageFilter struct {
	TenantID string // required
	ToolName string
	// LimitName leaves out the rows of SubmissionsLimit unless it names them.
	LimitName string
	Principal string
	// Limit is required and at most MaxBatch.
	Limit int
}

func (f UsageFilter) Validate() error {
	return firstOf(given("TenantID", f.TenantID), batch(f.Limit))
}
