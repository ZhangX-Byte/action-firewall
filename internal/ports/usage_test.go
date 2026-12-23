package ports

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

var windowStart = time.Date(2026, 1, 1, 16, 0, 0, 0, time.UTC)

func reservation(name string, amount int64) staging.LimitReservation {
	return staging.LimitReservation{Name: name, Spec: "s1", Principal: "user/alice", WindowStart: windowStart, Amount: amount}
}

func TestUsageArithmetic(t *testing.T) {
	const held, settled, released = staging.ReservationHeld, staging.ReservationSettled, staging.ReservationReleased
	for _, tc := range []struct {
		from, to         staging.ReservationStatus
		reserved, amount int64
		want             [2]int64 // from 100 settled
	}{
		{held, held, 30, 10, [2]int64{30, 100}},
		{held, settled, 30, 10, [2]int64{20, 110}},
		{held, released, 30, 10, [2]int64{20, 100}},
		{held, released, 5, 10, [2]int64{0, 100}}, // the row was deleted and created again
		{held, settled, 0, 10, [2]int64{0, 110}},
		{held, settled, 30, math.MaxInt64, [2]int64{0, math.MaxInt64}},
		{settled, released, 30, 10, [2]int64{30, 100}},
		{released, settled, 30, 10, [2]int64{30, 100}},
	} {
		got := Usage{Reserved: tc.reserved, Settled: 100}.Change(tc.from, tc.to, tc.amount)
		if got.Reserved != tc.want[0] || got.Settled != tc.want[1] {
			t.Errorf("%s -> %s of %d: %+v, want %v", tc.from, tc.to, tc.amount, got, tc.want)
		}
	}
	if got := (Usage{Reserved: 3, Settled: 4}).Reserve(5); got.Reserved != 8 || got.Settled != 4 || got.Sum() != 12 {
		t.Errorf("Reserve = %+v with the sum %d", got, got.Sum())
	}
	if got := (Usage{Reserved: math.MaxInt64, Settled: 1}); got.Sum() != math.MaxInt64 || got.Reserve(1).Reserved != math.MaxInt64 {
		t.Errorf("a sum beyond an int64 is %d", got.Sum())
	}
}

func TestUsageKeys(t *testing.T) {
	in := StageInput{
		Intent: staging.Intent{TenantID: "t", ToolName: "refund", ActorID: "alice", SubjectID: "carol"},
		Limits: []staging.LimitReservation{reservation("b", 1), reservation("a", 1)},
		Counters: []staging.CounterSpec{{Name: "s", Dimension: staging.DimensionSubject}, {Name: "a10", Dimension: staging.DimensionActor},
			{Name: "a60", Dimension: staging.DimensionActor}},
	}
	print := func(keys []UsageKey) (out string) {
		for _, k := range keys {
			if k.TenantID != "t" || k.ToolName != "refund" {
				t.Errorf("key %+v", k)
			}
			out += fmt.Sprintf("%s %s %s %s; ", k.LimitName, k.Spec, k.Principal, k.WindowStart.Format(time.RFC3339))
		}
		return out
	}
	const counters = "#submissions  actor/alice 1970-01-01T00:00:00Z; #submissions  subject/carol 1970-01-01T00:00:00Z; "
	const limits = "a s1 user/alice 2026-01-01T16:00:00Z; b s1 user/alice 2026-01-01T16:00:00Z; "
	if got := print(in.UsageKeys()); got != counters+limits {
		t.Errorf("UsageKeys = %s", got)
	}
	in.Intent.SubjectID = ""
	if got := print(in.UsageKeys()); strings.Contains(got, "subject/") {
		t.Errorf("without a subject: %s", got)
	}
	stored := in.Intent
	stored.Reservations, _ = json.Marshal(staging.Reservations{Counters: map[string]int64{"s": 1}, Limits: in.Limits})
	if got := print(UsageKeysOf(stored)); got != limits {
		t.Errorf("UsageKeysOf = %s", got)
	}
	if got := print(LockOrder(UsageKeysOf(stored), in.UsageKeys())); got != strings.Split(counters, "; ")[0]+"; "+limits {
		t.Errorf("LockOrder = %s", got)
	}
	for _, raw := range []string{"", "null", "[", `{"limits":7}`} {
		stored.Reservations = json.RawMessage(raw)
		if got := UsageKeysOf(stored); len(got) != 0 {
			t.Errorf("UsageKeysOf(%q) = %v", raw, got)
		}
	}
}

func TestReserved(t *testing.T) {
	in := StageInput{Limits: []staging.LimitReservation{reservation("a", 5), reservation("b", 1)}}
	got, err := in.Reserved(map[string]int64{"a": 7, "b": math.MaxInt64 - 1})
	want := []staging.LimitReservation{reservation("a", 5), reservation("b", 1)}
	want[0].Before, want[1].Before = 7, math.MaxInt64-1
	if err != nil || !slices.Equal(got, want) || in.Limits[0].Before != 0 {
		t.Errorf("Reserved = %+v, %v; the input is %+v", got, err, in.Limits)
	}
	if _, err := in.Reserved(map[string]int64{"b": math.MaxInt64}); !errors.Is(err, ErrInvalidDecision) {
		t.Errorf("an overflow = %v", err)
	}
}

func TestStageInputChecksLimits(t *testing.T) {
	now := windowStart.Add(time.Hour)
	for name, tc := range map[string]struct {
		edit func(*staging.LimitReservation)
		ok   bool
	}{
		"valid":              {func(*staging.LimitReservation) {}, true},
		"nothing":            {func(r *staging.LimitReservation) { r.Amount = 0 }, true},
		"window just begun":  {func(r *staging.LimitReservation) { r.WindowStart = now }, true},
		"no name":            {func(r *staging.LimitReservation) { r.Name = "" }, false},
		"repeated name":      {func(r *staging.LimitReservation) { r.Name = "other" }, false},
		"internal name":      {func(r *staging.LimitReservation) { r.Name = SubmissionsLimit }, false},
		"no spec":            {func(r *staging.LimitReservation) { r.Spec = "" }, false},
		"no principal":       {func(r *staging.LimitReservation) { r.Principal = "" }, false},
		"long principal":     {func(r *staging.LimitReservation) { r.Principal = strings.Repeat("a", 256) }, false},
		"no window":          {func(r *staging.LimitReservation) { r.WindowStart = time.Time{} }, false},
		"window not begun":   {func(r *staging.LimitReservation) { r.WindowStart = now.Add(time.Second) }, false},
		"fraction of second": {func(r *staging.LimitReservation) { r.WindowStart = windowStart.Add(1) }, false},
		"negative amount":    {func(r *staging.LimitReservation) { r.Amount = -1 }, false},
	} {
		r := reservation("day", 5)
		tc.edit(&r)
		in := StageInput{Now: now, Limits: []staging.LimitReservation{reservation("other", 1), r},
			Decide:  func(staging.DecisionContext) (staging.InitialDecision, error) { return staging.InitialDecision{}, nil },
			Effects: func(staging.Intent) (Effects, error) { return Effects{}, nil }}
		if err := in.Validate(); (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
