package staging

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // the image and Windows have no zone files
	"unicode"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
)

const (
	DimensionTarget Dimension = "target"
	DimensionTenant Dimension = "tenant"
)

// Window is the period over which a limit adds up.
type Window string

const (
	WindowHour Window = "hour"
	WindowDay  Window = "day"
)

const (
	// MaxLimits is how many limits one tool may have.
	MaxLimits = 16
	// MaxPrincipalLength is how many characters usage_ledger.principal holds.
	MaxPrincipalLength = 255
	// MaxLimitedArgument is how large the maximum of an argument may be that a limit
	// adds up. A single action near the end of an int64 would make every other one
	// overflow, also while it only waits for an approval.
	MaxLimitedArgument = 1_000_000_000_000

	sumPrefix = "arguments."
)

var (
	// ErrSubjectRequired means that a limit adds up by subject and there is none.
	ErrSubjectRequired = errors.New("a limit requires a trusted subject")
	// ErrUnusablePrincipal means that a type/id does not fit the usage ledger.
	ErrUnusablePrincipal = errors.New("identity cannot be used by a limit")
)

// Limit adds up what one principal does with one tool in a window (ADR 0001
// section 10). Policies read the sum as usage["name"].
type Limit struct {
	Name      string    `yaml:"name" json:"name"`
	Dimension Dimension `yaml:"dimension" json:"dimension"`
	Window    Window    `yaml:"window" json:"window"`
	// Sum is "arguments.<name>" of a required integer argument with a minimum of 0 or
	// more and a maximum of at most MaxLimitedArgument. If it is empty, each action counts 1.
	Sum string `yaml:"sum" json:"sum,omitempty"`
	// Timezone is an IANA name. Empty means UTC.
	Timezone string `yaml:"timezone" json:"timezone,omitempty"`
}

var limitName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// CheckLimits validates the limits of one tool. That a rule uses each of them is
// checked by package policy.
func CheckLimits(limits []Limit, def envelope.ActionDefinition) error {
	if len(limits) > MaxLimits {
		return fmt.Errorf("at most %d limits", MaxLimits)
	}
	seen := map[string]bool{}
	for _, l := range limits {
		if err := l.Check(def); err != nil {
			return err
		}
		if seen[l.Name] {
			return fmt.Errorf("limit %s is defined twice", l.Name)
		}
		seen[l.Name] = true
	}
	return nil
}

// Check validates one limit of a tool.
func (l Limit) Check(def envelope.ActionDefinition) error {
	if !limitName.MatchString(l.Name) {
		return fmt.Errorf("invalid limit name %q", l.Name)
	}
	switch l.Dimension {
	case DimensionActor, DimensionSubject, DimensionTarget, DimensionTenant:
	default:
		return fmt.Errorf("limit %s: dimension must be actor, subject, target or tenant, not %q", l.Name, l.Dimension)
	}
	if l.Window != WindowHour && l.Window != WindowDay {
		return fmt.Errorf("limit %s: window must be hour or day, not %q", l.Name, l.Window)
	}
	if _, err := zone(l.Timezone); err != nil {
		return fmt.Errorf("limit %s: %w", l.Name, err)
	}
	if l.Sum == "" {
		return nil
	}
	arg, ok := strings.CutPrefix(l.Sum, sumPrefix)
	field, declared := def.Arguments.Properties[arg]
	switch {
	case !ok || !declared:
		return fmt.Errorf("limit %s: sum must be arguments.<name> of a declared argument, not %q", l.Name, l.Sum)
	case field.Type != "integer":
		return fmt.Errorf("limit %s: argument %q is not an integer", l.Name, arg)
	case !slices.Contains(def.Arguments.Required, arg):
		return fmt.Errorf("limit %s: argument %q is not required", l.Name, arg)
	case field.Minimum == nil || !(*field.Minimum >= 0): // also for NaN
		return fmt.Errorf("limit %s: argument %q needs a minimum of 0 or more", l.Name, arg)
	case field.Maximum == nil || !(*field.Maximum <= MaxLimitedArgument):
		return fmt.Errorf("limit %s: argument %q needs a maximum of at most %d", l.Name, arg, int64(MaxLimitedArgument))
	}
	return nil
}

// Canonical spells out the defaults, so that equal limits are equal values.
func (l Limit) Canonical() Limit {
	if l.Timezone == "" {
		l.Timezone = "UTC"
	}
	return l
}

// Spec identifies what is added up, whatever the limit is called. It is part of
// the key of the usage ledger, so a limit that is defined differently starts at
// zero.
func (l Limit) Spec() string {
	l = l.Canonical()
	raw, _ := json.Marshal([]string{string(l.Dimension), string(l.Window), l.Sum, l.Timezone})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// Amount is what one action adds. args are the normalized arguments.
func (l Limit) Amount(args map[string]any) (int64, error) {
	if l.Sum == "" {
		return 1, nil
	}
	n, ok := args[strings.TrimPrefix(l.Sum, sumPrefix)].(int64)
	if !ok || n < 0 {
		return 0, fmt.Errorf("limit %s: %s is not an integer of 0 or more", l.Name, l.Sum)
	}
	return n, nil
}

// Principal is type/id of whoever the limit adds up for. An id has no slash, so
// the last one separates them.
func (l Limit) Principal(env envelope.ActionEnvelope) (string, error) {
	tc := env.TrustedContext
	var key string
	switch l.Dimension {
	case DimensionActor:
		key = tc.Actor.Type + "/" + tc.Actor.ID
	case DimensionSubject:
		if tc.Subject == nil {
			return "", fmt.Errorf("limit %s: %w", l.Name, ErrSubjectRequired)
		}
		key = tc.Subject.Type + "/" + tc.Subject.ID
	case DimensionTarget:
		key = env.Action.Target.Type + "/" + env.Action.Target.ID
	case DimensionTenant:
		key = "tenant/" + tc.TenantID
	default:
		return "", fmt.Errorf("limit %s: unknown dimension %q", l.Name, l.Dimension)
	}
	if !ValidLimitPrincipal(key) {
		return "", fmt.Errorf("limit %s: %w", l.Name, ErrUnusablePrincipal)
	}
	return key, nil
}

// ValidLimitPrincipal reports whether the usage ledger can hold a principal.
func ValidLimitPrincipal(key string) bool {
	return key != "" && utf8.ValidString(key) && utf8.RuneCountInString(key) <= MaxPrincipalLength &&
		!strings.ContainsFunc(key, unicode.IsControl)
}

// Reservation is what an action submitted at now asks for. args are the
// normalized arguments. The store fills in Before.
func (l Limit) Reservation(env envelope.ActionEnvelope, args map[string]any, now time.Time) (LimitReservation, error) {
	principal, err := l.Principal(env)
	if err != nil {
		return LimitReservation{}, err
	}
	amount, err := l.Amount(args)
	if err != nil {
		return LimitReservation{}, err
	}
	start, err := l.WindowStart(now)
	if err != nil {
		return LimitReservation{}, err
	}
	return LimitReservation{Name: l.Name, Spec: l.Spec(), Principal: principal, WindowStart: start, Amount: amount}, nil
}

// AddUsage is false if the sum exceeds an int64 or a value is negative.
func AddUsage(before, amount int64) (int64, bool) {
	if before < 0 || amount < 0 || before > math.MaxInt64-amount {
		return 0, false
	}
	return before + amount, true
}

// ---------------------------------------------------------------------------
// Windows

// WindowStart returns the start of the window that t is in, in UTC.
func (l Limit) WindowStart(t time.Time) (time.Time, error) {
	loc, err := zone(l.Timezone)
	if err != nil {
		return time.Time{}, err
	}
	switch l.Window {
	case WindowHour:
		return hourStart(t.In(loc)).UTC(), nil
	case WindowDay:
		return dayStart(t.In(loc)).UTC(), nil
	}
	return time.Time{}, fmt.Errorf("unknown window %q", l.Window)
}

var zones sync.Map // name to *time.Location; time.LoadLocation reads a file each time

func zone(name string) (*time.Location, error) {
	if loc, ok := zones.Load(name); ok {
		return loc.(*time.Location), nil
	}
	if name == "Local" { // differs from host to host
		return nil, errors.New(`timezone must be an IANA name, not "Local"`)
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("unknown timezone %q", name)
	}
	zones.Store(name, loc)
	return loc, nil
}

// hourStart is the latest full hour that the clock of the zone has shown. If the
// clock was changed by half an hour, that window is longer.
func hourStart(t time.Time) time.Time {
	for {
		hour := t.Add(-time.Duration(t.Minute())*time.Minute - time.Duration(t.Second())*time.Second - time.Duration(t.Nanosecond()))
		changed, _ := t.ZoneBounds()
		if changed.IsZero() || !hour.Before(changed) {
			return hour
		}
		t = changed.Add(-1)
	}
}

// dayStart is the first moment at which the calendar of the zone has shown the
// date of t: midnight, or the clock change that skipped it. If the clock goes
// back over midnight, a date has still only one window.
func dayStart(t time.Time) time.Time {
	y, m, d := t.Date()
	midnight := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	earliest := midnight.Add(-26 * time.Hour) // no zone is further from UTC
	start := t
	// Go through the clock changes backwards. The end that ZoneBounds returns is
	// not usable: on December 31 of a leap year it may lie in the past.
	for at := t; ; {
		changed, _ := at.ZoneBounds()
		_, offset := at.Zone()
		first := midnight.Add(-time.Duration(offset) * time.Second).In(t.Location())
		if first.Before(changed) {
			first = changed
		}
		if fy, fm, fd := first.Date(); !first.After(at) && fy == y && fm == m && fd == d {
			start = first
		}
		if !changed.After(earliest) {
			return start
		}
		at = changed.Add(-1)
	}
}

// ---------------------------------------------------------------------------
// Reservations

// LimitReservation is what one action has set aside in one row of the usage
// ledger. The tenant and the tool are those of the action.
type LimitReservation struct {
	Name        string    `json:"name"`
	Spec        string    `json:"spec"`
	Principal   string    `json:"principal"`
	WindowStart time.Time `json:"window_start"`
	Amount      int64     `json:"amount"`
	// Before is what the policy was told: the sum of all earlier actions.
	Before int64 `json:"before"`
}

// ReservationStatus says what an action does with the amounts it reserved.
type ReservationStatus string

const (
	ReservationHeld     ReservationStatus = "held"
	ReservationSettled  ReservationStatus = "settled"
	ReservationReleased ReservationStatus = "released"
)

// ReservationOf derives the status from the state of an action. An amount is
// released exactly when the idempotency slot is.
func ReservationOf(s State, failureClass string) ReservationStatus {
	switch {
	case ReleasesIdempotencySlot(s, failureClass):
		return ReservationReleased
	case s == Succeeded:
		return ReservationSettled
	}
	return ReservationHeld
}

// ParseReservations reads Intent.Reservations. Nothing stored means none.
func ParseReservations(raw json.RawMessage) (Reservations, error) {
	var r Reservations
	if len(raw) == 0 {
		return r, nil
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return Reservations{}, fmt.Errorf("unreadable reservations: %w", err)
	}
	return r, nil
}

// SeenUsage returns the sums that the policy was told at the submission. A recheck
// uses them again, for the reason given at SeenCounters. ok is false if the row
// does not have all of them under the same definition: the recheck must then deny.
func (it Intent) SeenUsage(limits []Limit) (usage map[string]int64, ok bool) {
	seen, err := ParseReservations(it.Reservations)
	if err != nil {
		return nil, false
	}
	usage = make(map[string]int64, len(limits))
	for _, l := range limits {
		i := slices.IndexFunc(seen.Limits, func(r LimitReservation) bool { return r.Name == l.Name && r.Spec == l.Spec() })
		if i < 0 {
			return nil, false
		}
		usage[l.Name] = seen.Limits[i].Before
	}
	return usage, true
}
