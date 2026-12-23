package staging

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
)

func limitDef() envelope.ActionDefinition {
	zero, below, most := 0.0, -1.0, float64(MaxLimitedArgument)
	above := most + 1
	nan := math.NaN()
	var d envelope.ActionDefinition
	d.Arguments.Required = []string{"amount", "ratio", "signed", "open", "odd", "unbounded", "huge", "oddly_bounded"}
	d.Arguments.Properties = map[string]envelope.ArgumentField{
		"amount":        {Type: "integer", Minimum: &zero, Maximum: &most},
		"optional":      {Type: "integer", Minimum: &zero},
		"ratio":         {Type: "number", Minimum: &zero},
		"signed":        {Type: "integer", Minimum: &below},
		"open":          {Type: "integer"},
		"odd":           {Type: "integer", Minimum: &nan},
		"unbounded":     {Type: "integer", Minimum: &zero},
		"huge":          {Type: "integer", Minimum: &zero, Maximum: &above},
		"oddly_bounded": {Type: "integer", Minimum: &zero, Maximum: &nan},
	}
	return d
}

func dayAmount() Limit {
	return Limit{Name: "actor_day_amount", Dimension: DimensionActor, Window: WindowDay, Sum: "arguments.amount", Timezone: "Asia/Shanghai"}
}

func TestLimitValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*Limit)
		want string // part of the error
	}{
		"full":              {func(*Limit) {}, ""},
		"counts actions":    {func(l *Limit) { l.Sum = "" }, ""},
		"default zone":      {func(l *Limit) { l.Timezone = "" }, ""},
		"half hour zone":    {func(l *Limit) { l.Timezone, l.Window = "Asia/Kolkata", WindowHour }, ""},
		"target":            {func(l *Limit) { l.Dimension = DimensionTarget }, ""},
		"tenant":            {func(l *Limit) { l.Dimension = DimensionTenant }, ""},
		"no name":           {func(l *Limit) { l.Name = "" }, "name"},
		"internal name":     {func(l *Limit) { l.Name = "#submissions" }, "name"},
		"long name":         {func(l *Limit) { l.Name = strings.Repeat("a", 65) }, "name"},
		"dimension":         {func(l *Limit) { l.Dimension = "agent" }, "dimension"},
		"window":            {func(l *Limit) { l.Window = "week" }, "window"},
		"unknown zone":      {func(l *Limit) { l.Timezone = "Asia/Atlantis" }, "timezone"},
		"zone of the host":  {func(l *Limit) { l.Timezone = "Local" }, "timezone"},
		"path as a zone":    {func(l *Limit) { l.Timezone = "../UTC" }, "timezone"},
		"bare argument":     {func(l *Limit) { l.Sum = "amount" }, "arguments.<name>"},
		"unknown argument":  {func(l *Limit) { l.Sum = "arguments.total" }, "declared"},
		"fraction":          {func(l *Limit) { l.Sum = "arguments.ratio" }, "not an integer"},
		"optional argument": {func(l *Limit) { l.Sum = "arguments.optional" }, "not required"},
		"negative argument": {func(l *Limit) { l.Sum = "arguments.signed" }, "minimum"},
		"no minimum":        {func(l *Limit) { l.Sum = "arguments.open" }, "minimum"},
		"NaN as a minimum":  {func(l *Limit) { l.Sum = "arguments.odd" }, "minimum"},
		"no maximum":        {func(l *Limit) { l.Sum = "arguments.unbounded" }, "maximum"},
		"a large maximum":   {func(l *Limit) { l.Sum = "arguments.huge" }, "maximum"},
		"NaN as a maximum":  {func(l *Limit) { l.Sum = "arguments.oddly_bounded" }, "maximum"},
	} {
		l := dayAmount()
		tc.edit(&l)
		err := l.Check(limitDef())
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Check = %v, want an error about %q", name, err, tc.want)
		}
	}
	if err := CheckLimits([]Limit{dayAmount(), dayAmount()}, limitDef()); err == nil {
		t.Error("two limits with one name are accepted")
	}
	if err := CheckLimits(make([]Limit, MaxLimits+1), limitDef()); err == nil {
		t.Error("too many limits are accepted")
	}
}

// Stored keys depend on it, so it must never change.
func TestLimitSpec(t *testing.T) {
	base := dayAmount()
	if got := base.Spec(); got != "bd77bb63ee24d709" {
		t.Errorf("Spec = %s", got)
	}
	renamed, spelled := base, Limit{Dimension: DimensionActor, Window: WindowDay}
	renamed.Name = "other"
	utc := spelled
	utc.Timezone = "UTC"
	if renamed.Spec() != base.Spec() || utc.Spec() != spelled.Spec() {
		t.Error("the name or a default that is spelled out changes the spec")
	}
	seen := map[string]bool{base.Spec(): true}
	for _, edit := range []func(*Limit){
		func(l *Limit) { l.Dimension = DimensionSubject }, func(l *Limit) { l.Window = WindowHour },
		func(l *Limit) { l.Sum = "" }, func(l *Limit) { l.Timezone = "UTC" },
	} {
		l := base
		edit(&l)
		if seen[l.Spec()] {
			t.Errorf("%+v has the spec of another limit", l)
		}
		seen[l.Spec()] = true
	}
}

func TestWindowStart(t *testing.T) {
	for _, tc := range []struct {
		window Window
		zone   string
		at     string
		want   string
	}{
		{WindowDay, "", "2026-03-01T23:59:59.999999Z", "2026-03-01T00:00:00Z"},
		{WindowDay, "Asia/Shanghai", "2026-03-01T15:59:59Z", "2026-02-28T16:00:00Z"},
		{WindowDay, "Asia/Shanghai", "2026-03-01T16:00:00Z", "2026-03-01T16:00:00Z"},
		{WindowDay, "Asia/Kolkata", "2026-03-01T18:30:00Z", "2026-03-01T18:30:00Z"},
		// 23 and 25 hours long.
		{WindowDay, "America/New_York", "2026-03-09T03:59:59Z", "2026-03-08T05:00:00Z"},
		{WindowDay, "America/New_York", "2026-11-02T04:59:59Z", "2026-11-01T04:00:00Z"},
		// The clock jumped from 00:00 to 01:00.
		{WindowDay, "America/Sao_Paulo", "2017-10-15T12:00:00Z", "2017-10-15T03:00:00Z"},
		{WindowDay, "America/Sao_Paulo", "2017-10-15T02:59:59Z", "2017-10-14T03:00:00Z"},
		// Midnight came twice.
		{WindowDay, "America/Havana", "2025-11-02T05:30:00Z", "2025-11-02T04:00:00Z"},
		// At 00:01 the clock went back into the day before.
		{WindowDay, "America/St_Johns", "2010-11-07T02:45:00Z", "2010-11-06T02:30:00Z"},
		{WindowDay, "America/St_Johns", "2010-11-07T12:00:00Z", "2010-11-07T02:30:00Z"},
		// The last day of a leap year.
		{WindowDay, "America/New_York", "2028-12-31T12:00:00Z", "2028-12-31T05:00:00Z"},
		// December 30 did not exist.
		{WindowDay, "Pacific/Apia", "2011-12-31T09:00:00Z", "2011-12-30T10:00:00Z"},

		{WindowHour, "", "2026-03-01T10:59:59.5Z", "2026-03-01T10:00:00Z"},
		{WindowHour, "Asia/Kolkata", "2026-03-01T10:29:59Z", "2026-03-01T09:30:00Z"},
		{WindowHour, "Asia/Kathmandu", "2026-03-01T10:15:00Z", "2026-03-01T10:15:00Z"},
		// 01:20 before and after the clock was put back.
		{WindowHour, "America/New_York", "2026-11-01T05:20:00Z", "2026-11-01T05:00:00Z"},
		{WindowHour, "America/New_York", "2026-11-01T06:20:00Z", "2026-11-01T06:00:00Z"},
		{WindowHour, "America/New_York", "2026-03-08T07:10:00Z", "2026-03-08T07:00:00Z"},
		// By half an hour, from 02:00 to 01:30 and from 02:00 to 02:30.
		{WindowHour, "Australia/Lord_Howe", "2026-04-04T15:10:00Z", "2026-04-04T14:00:00Z"},
		{WindowHour, "Australia/Lord_Howe", "2026-04-04T15:30:00Z", "2026-04-04T15:30:00Z"},
		{WindowHour, "Australia/Lord_Howe", "2026-10-03T15:45:00Z", "2026-10-03T14:30:00Z"},
	} {
		at, err := time.Parse(time.RFC3339, tc.at)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Limit{Window: tc.window, Timezone: tc.zone}.WindowStart(at)
		if err != nil || got.Format(time.RFC3339Nano) != tc.want {
			t.Errorf("%s in %q at %s starts at %s, %v, want %s", tc.window, tc.zone, tc.at, got.Format(time.RFC3339Nano), err, tc.want)
		}
	}
	for _, l := range []Limit{{Window: "week"}, {Window: WindowDay, Timezone: "Nowhere"}} {
		if got, err := l.WindowStart(time.Now()); err == nil {
			t.Errorf("%+v starts at %s", l, got)
		}
	}
}

// Around every clock change one date has exactly one window, and an hour window
// never begins after or long before the time it is asked for.
func TestWindowsAroundClockChanges(t *testing.T) {
	for _, zone := range []string{"America/New_York", "America/Havana", "America/Sao_Paulo", "America/St_Johns",
		"Australia/Lord_Howe", "Pacific/Apia", "Africa/Cairo", "Asia/Beirut"} {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			t.Fatal(err)
		}
		day, hour := Limit{Window: WindowDay, Timezone: zone}, Limit{Window: WindowHour, Timezone: zone}
		dates, starts := map[string]time.Time{}, map[time.Time]string{}
		check := func(at time.Time) {
			date := at.In(loc).Format(time.DateOnly)
			got, err := day.WindowStart(at)
			if err != nil {
				t.Fatal(err)
			}
			if start, known := dates[date]; known && !start.Equal(got) || got.After(at) || got.In(loc).Format(time.DateOnly) != date {
				t.Fatalf("%s: %s is in the windows of %s and %s", zone, at, start, got)
			}
			if other, known := starts[got]; known && other != date {
				t.Fatalf("%s: %s and %s share a window", zone, other, date)
			}
			dates[date], starts[got] = got, date

			got, err = hour.WindowStart(at)
			if err != nil || got.After(at) || at.Sub(got) >= 90*time.Minute || got.In(loc).Minute() != 0 || got.In(loc).Second() != 0 {
				t.Fatalf("%s: the hour of %s starts at %s, %v", zone, at, got, err)
			}
		}
		_, offset := time.Date(2009, 1, 1, 0, 0, 0, 0, loc).Zone()
		for at := time.Date(2009, 1, 1, 0, 0, 0, 0, time.UTC); at.Year() < 2019; at = at.Add(30 * time.Minute) {
			_, now := at.In(loc).Zone()
			if now == offset {
				continue
			}
			offset = now
			for d := -49 * time.Hour; d < 49*time.Hour; d += 15 * time.Minute {
				check(at.Add(d))
			}
		}
		if len(dates) < 5 {
			t.Errorf("%s: only %d dates were checked", zone, len(dates))
		}
	}
}

func TestLimitReservation(t *testing.T) {
	now := time.Date(2026, 3, 1, 17, 0, 0, 0, time.UTC)
	env := envelope.ActionEnvelope{
		TrustedContext: envelope.TrustedContext{TenantID: "tenant_a", Actor: envelope.Principal{Type: "service", ID: "alice"},
			Subject: &envelope.Principal{Type: "customer", ID: "carol"}},
		Action: envelope.UntrustedAction{Target: envelope.TargetRef{Type: "order", ID: "o_1"}},
	}
	args := map[string]any{"amount": int64(700)}
	for dimension, principal := range map[Dimension]string{
		DimensionActor: "service/alice", DimensionSubject: "customer/carol", DimensionTarget: "order/o_1", DimensionTenant: "tenant/tenant_a",
	} {
		l := dayAmount()
		l.Dimension = dimension
		got, err := l.Reservation(env, args, now)
		want := LimitReservation{Name: "actor_day_amount", Spec: l.Spec(), Principal: principal, WindowStart: time.Date(2026, 3, 1, 16, 0, 0, 0, time.UTC), Amount: 700}
		if err != nil || got != want {
			t.Errorf("%s: %+v, %v, want %+v", dimension, got, err, want)
		}
	}
	count := dayAmount()
	count.Sum = ""
	if got, err := count.Reservation(env, nil, now); err != nil || got.Amount != 1 {
		t.Errorf("without a sum: %+v, %v, want the amount 1", got, err)
	}
	for _, bad := range []map[string]any{nil, {"amount": 7.5}, {"amount": int64(-1)}, {"amount": "7"}} {
		if got, err := dayAmount().Reservation(env, bad, now); err == nil {
			t.Errorf("%v reserves %+v", bad, got)
		}
	}
	bySubject := dayAmount()
	bySubject.Dimension = DimensionSubject
	noSubject := env
	noSubject.TrustedContext.Subject = nil
	if _, err := bySubject.Reservation(noSubject, args, now); !errors.Is(err, ErrSubjectRequired) {
		t.Errorf("without a subject: %v", err)
	}
	// Refused, not cut: two long identities would share a sum.
	for _, kind := range []string{strings.Repeat("角", 250), "a\nb", "\xff"} {
		odd := env
		odd.TrustedContext.Actor.Type = kind
		if _, err := dayAmount().Reservation(odd, args, now); !errors.Is(err, ErrUnusablePrincipal) {
			t.Errorf("actor type %.10q: %v", kind, err)
		}
	}
	fits := env
	fits.TrustedContext.Actor.Type = strings.Repeat("角", 249)
	if _, err := dayAmount().Reservation(fits, args, now); err != nil {
		t.Errorf("255 characters: %v", err)
	}
}

func TestAddUsage(t *testing.T) {
	for _, tc := range []struct {
		before, amount, want int64
		ok                   bool
	}{
		{0, 0, 0, true}, {5, 7, 12, true}, {math.MaxInt64 - 1, 1, math.MaxInt64, true}, {math.MaxInt64, 0, math.MaxInt64, true},
		{math.MaxInt64, 1, 0, false}, {1, math.MaxInt64, 0, false}, {-1, 5, 0, false}, {5, -1, 0, false},
	} {
		if got, ok := AddUsage(tc.before, tc.amount); got != tc.want || ok != tc.ok {
			t.Errorf("AddUsage(%d, %d) = %d, %v", tc.before, tc.amount, got, ok)
		}
	}
}

func TestReservationOf(t *testing.T) {
	want := map[State]map[string]ReservationStatus{
		Created: {"": ReservationHeld}, PendingApproval: {"": ReservationHeld}, Approved: {"": ReservationHeld},
		Rechecking: {"": ReservationHeld}, Executing: {"": ReservationHeld},
		Quarantined: {"": ReservationHeld, FailurePreExecution: ReservationHeld},
		Unknown:     {FailureDownstreamTimeout: ReservationHeld, FailureDownstreamPending: ReservationHeld},
		Succeeded:   {"": ReservationSettled, FailureManualReconciled: ReservationSettled},
		Rejected:    {"": ReservationReleased, FailureManualReconciled: ReservationReleased, FailurePreExecution: ReservationReleased},
		Expired:     {"": ReservationReleased},
		Failed: {FailurePreExecution: ReservationReleased, FailureDownstreamRejected: ReservationReleased, FailureNotApplied: ReservationReleased,
			FailureManualReconciled: ReservationHeld, FailureDownstreamTimeout: ReservationHeld, "": ReservationHeld},
	}
	for state, classes := range want {
		for class, status := range classes {
			got := ReservationOf(state, class)
			if got != status {
				t.Errorf("%s %s: %s, want %s", state, class, got, status)
			}
			if (got == ReservationReleased) != ReleasesIdempotencySlot(state, class) {
				t.Errorf("%s %s: the reservation and the slot disagree", state, class)
			}
		}
	}
}

func TestSeenUsage(t *testing.T) {
	day := dayAmount()
	raw, err := json.Marshal(Reservations{Counters: map[string]int64{"c": 3}, Limits: []LimitReservation{{Name: day.Name, Spec: day.Spec(),
		Principal: "user/alice", WindowStart: time.Date(2026, 3, 1, 16, 0, 0, 0, time.UTC), Amount: 700, Before: math.MaxInt64}}})
	if err != nil {
		t.Fatal(err)
	}
	const stored = `{"counters":{"c":3},"limits":[{"name":"actor_day_amount","spec":"bd77bb63ee24d709","principal":"user/alice",` +
		`"window_start":"2026-03-01T16:00:00Z","amount":700,"before":9223372036854775807}]}`
	if string(raw) != stored {
		t.Errorf("reservations are stored as %s", raw)
	}
	it := Intent{Reservations: raw}
	if usage, ok := it.SeenUsage([]Limit{day}); !ok || usage[day.Name] != math.MaxInt64 {
		t.Errorf("SeenUsage = %v, %v", usage, ok)
	}
	if counters, ok := it.SeenCounters([]CounterSpec{{Name: "c"}}); !ok || counters["c"] != 3 {
		t.Errorf("SeenCounters = %v, %v", counters, ok)
	}
	if usage, ok := (Intent{}).SeenUsage(nil); !ok || len(usage) != 0 {
		t.Errorf("without limits: %v, %v", usage, ok)
	}
	redefined, unknown := day, day
	redefined.Timezone, unknown.Name = "UTC", "other"
	for _, l := range []Limit{redefined, unknown} {
		if usage, ok := it.SeenUsage([]Limit{day, l}); ok {
			t.Errorf("%+v has seen %v", l, usage)
		}
	}
	if usage, ok := (Intent{Reservations: json.RawMessage(`[`)}).SeenUsage([]Limit{day}); ok {
		t.Errorf("unreadable reservations: %v", usage)
	}
}
