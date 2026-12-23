package release

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

var (
	start   = time.Date(2026, 1, 2, 3, 4, 5, 6789, time.FixedZone("", 3600))
	process = Process{Base: "base-1", ActiveVersion: "v1"}
	states  = []State{Draft, Validated, Shadow, Approved, Active, Retired, Rejected}
	actions = []Action{Validate, Watch, Approve, Reject, Activate, Retire}
)

func clean() *Report {
	return &Report{PolicyVersion: "v2", Base: "base-1", ActiveVersion: "v1", Replayed: 3}
}

// good is a change that nothing but the state can refuse.
func good(do Action) Change {
	c := Change{Do: do, By: "boss", Reason: "because", Process: process}
	if do == Validate {
		c.Report = clean()
	}
	return c
}

func draft(t *testing.T) Release {
	t.Helper()
	r, err := New("refund", "rel_1", "tool: refund", "root", start)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func apply(t *testing.T, r Release, changes ...Change) Release {
	t.Helper()
	for _, c := range changes {
		next, err := Apply(r, c, r.UpdatedAt.Add(time.Minute))
		if err != nil {
			t.Fatalf("%s of a release in %s: %v", c.Do, r.State, err)
		}
		r = next
	}
	return r
}

func in(t *testing.T, s State) Release {
	t.Helper()
	path := map[State][]Action{Draft: nil, Validated: {Validate}, Shadow: {Validate, Watch}, Approved: {Validate, Watch, Approve},
		Active: {Validate, Watch, Approve, Activate}, Retired: {Validate, Watch, Approve, Activate, Retire}, Rejected: {Reject}}[s]
	r := draft(t)
	for _, do := range path {
		r = apply(t, r, good(do))
	}
	if r.State != s {
		t.Fatalf("the path to %s ends in %s", s, r.State)
	}
	return r
}

// Every pair is listed, so a new transition needs a decision here.
func TestTransitions(t *testing.T) {
	want := map[string]State{
		"DRAFT validate": Validated, "DRAFT reject": Rejected,
		"VALIDATED validate": Validated, "VALIDATED shadow": Shadow, "VALIDATED approve": Approved, "VALIDATED reject": Rejected,
		"SHADOW validate": Shadow, "SHADOW approve": Approved, "SHADOW reject": Rejected,
		"APPROVED validate": Validated, "APPROVED activate": Active, "APPROVED reject": Rejected,
		"ACTIVE retire": Retired, "RETIRED activate": Active,
	}
	for _, from := range states {
		for _, do := range actions {
			before := in(t, from)
			after, err := Apply(before, good(do), before.UpdatedAt.Add(time.Minute))
			to, allowed := want[string(from)+" "+string(do)]
			if next, nextErr := Next(from, do); next != to || (nextErr == nil) != allowed {
				t.Errorf("Next(%s, %s) = %q, %v, want %q", from, do, next, nextErr, to)
			}
			if !allowed {
				var refused *TransitionError
				if !errors.Is(err, ErrTransition) || !errors.As(err, &refused) || refused.From != from || refused.Do != do || !reflect.DeepEqual(after, Release{}) {
					t.Errorf("%s of %s: %+v, %v", do, from, after, err)
				}
				continue
			}
			if err != nil || after.State != to || after.Revision != before.Revision+1 || !after.UpdatedAt.Equal(before.UpdatedAt.Add(time.Minute)) {
				t.Errorf("%s of %s: %+v, %v", do, from, after, err)
			}
			if after.Policy != before.Policy || after.Author != before.Author || after.ID != before.ID || !after.CreatedAt.Equal(before.CreatedAt) {
				t.Errorf("%s of %s changed what never changes: %+v", do, from, after)
			}
		}
	}
	if _, err := Next("LIVE", Activate); !errors.Is(err, ErrTransition) {
		t.Errorf("unknown state: %v", err)
	}
}

func TestLifeOfARelease(t *testing.T) {
	r := draft(t)
	if r.State != Draft || r.Revision != 0 || r.CreatedAt.Location() != time.UTC || r.CreatedAt.Nanosecond()%1000 != 0 || r.Report != "" {
		t.Errorf("draft: %+v", r)
	}
	r = apply(t, r, good(Validate))
	if r.PolicyVersion != "v2" || r.Base != "base-1" || r.ReportHash != hashOf([]byte(r.Report)) || !r.ValidatedAt.Equal(r.UpdatedAt) {
		t.Errorf("validated: %+v", r)
	}
	first := r.ReportHash
	if again := apply(t, r, good(Validate)); again.ReportHash == first {
		t.Error("a new validation with the same result has the same hash")
	}
	r = apply(t, r, good(Watch))
	if !r.ShadowSince.Equal(r.UpdatedAt) || r.ReportHash != first {
		t.Errorf("shadow: %+v", r)
	}
	r = apply(t, r, Change{Do: Approve, By: "boss", Process: process})
	if r.Reviewer != "boss" || r.ReviewReason != "" || !r.ReviewedAt.Equal(r.UpdatedAt) {
		t.Errorf("approved: %+v", r)
	}
	if again := apply(t, r, good(Validate)); again.State != Validated || again.Reviewer != "" || again.ReviewedAt != nil {
		t.Errorf("a new validation keeps the approval: %+v", again)
	}
	r = apply(t, r, Change{Do: Activate, By: "root", Process: process})
	if r.Reviewer != "boss" {
		t.Errorf("active: %+v", r)
	}
	r = apply(t, r, Change{Do: Retire, By: "root"})

	// The rollback happens long after the validation, next to another active policy.
	_, err := Apply(r, Change{Do: Activate, By: "root", Process: process}, r.UpdatedAt)
	if !errors.Is(err, ErrReasonRequired) {
		t.Errorf("rollback without a reason: %v", err)
	}
	other := Change{Do: Activate, By: "root", Reason: "broken", Process: Process{Base: "base-2", ActiveVersion: "v9"}}
	if _, err := Apply(r, other, r.UpdatedAt); !errors.Is(err, ErrOutdated) {
		t.Errorf("rollback onto another base: %v", err)
	}
	other.Process.Base = "base-1"
	if back, err := Apply(r, other, r.UpdatedAt.Add(1000*time.Hour)); err != nil || back.State != Active {
		t.Errorf("rollback: %+v, %v", back, err)
	}
}

func TestApprovalRules(t *testing.T) {
	loose := clean()
	loose.Loosened.Total = 1
	empty := clean()
	empty.Replayed = 0
	for name, tc := range map[string]struct {
		report *Report
		edit   func(*Change, Release)
		after  time.Duration
		want   error
	}{
		"clean":                      {clean(), func(*Change, Release) {}, time.Minute, nil},
		"clean and acknowledged":     {clean(), func(c *Change, r Release) { c.Acknowledged = r.ReportHash }, time.Minute, nil},
		"clean, another report":      {clean(), func(c *Change, _ Release) { c.Acknowledged = "x" }, time.Minute, ErrNotAcknowledged},
		"by the author":              {clean(), func(c *Change, _ Release) { c.By = " Root" }, time.Minute, ErrSameAuthor},
		"without shadow or reason":   {clean(), func(c *Change, _ Release) { c.Reason = " " }, time.Minute, ErrReasonRequired},
		"just young enough":          {clean(), func(*Change, Release) {}, ValidationMaxAge - time.Microsecond, nil},
		"too old":                    {clean(), func(*Change, Release) {}, ValidationMaxAge, ErrOutdated},
		"another base":               {clean(), func(c *Change, _ Release) { c.Process.Base = "base-2" }, time.Minute, ErrOutdated},
		"unknown base":               {clean(), func(c *Change, _ Release) { c.Process.Base = "" }, time.Minute, ErrOutdated},
		"another active policy":      {clean(), func(c *Change, _ Release) { c.Process.ActiveVersion = "v0" }, time.Minute, ErrOutdated},
		"loosened":                   {loose, func(*Change, Release) {}, time.Minute, ErrNotAcknowledged},
		"loosened and acknowledged":  {loose, func(c *Change, r Release) { c.Acknowledged = r.ReportHash }, time.Minute, nil},
		"nothing replayed":           {empty, func(*Change, Release) {}, time.Minute, ErrNotAcknowledged},
		"nothing replayed, accepted": {empty, func(c *Change, r Release) { c.Acknowledged = r.ReportHash }, time.Minute, nil},
	} {
		r := apply(t, draft(t), Change{Do: Validate, By: "root", Report: tc.report})
		c := good(Approve)
		tc.edit(&c, r)
		if after, err := Apply(r, c, r.UpdatedAt.Add(tc.after)); !errors.Is(err, tc.want) || (err == nil) != (after.State == Approved) {
			t.Errorf("%s: %s, %v, want %v", name, after.State, err, tc.want)
		}
	}
	approved := in(t, Approved)
	for name, p := range map[string]Process{"base": {"base-2", "v1"}, "active policy": {"base-1", "v0"}} {
		c := good(Activate)
		c.Process = p
		if _, err := Apply(approved, c, approved.UpdatedAt); !errors.Is(err, ErrOutdated) {
			t.Errorf("activation with another %s: %v", name, err)
		}
	}
}

func TestInvalidChanges(t *testing.T) {
	for name, edit := range map[string]func(*Change){
		"nobody":      func(c *Change) { c.By = " " },
		"long reason": func(c *Change) { c.Reason = strings.Repeat("ä", MaxReason+1) },
		"bad reason":  func(c *Change) { c.Reason = "\xff" },
		"no report":   func(c *Change) { c.Report = nil },
		"no base":     func(c *Change) { c.Report.Base = "" },
		"no version":  func(c *Change) { c.Report.PolicyVersion = "" },
		"no active":   func(c *Change) { c.Report.ActiveVersion = "" },
	} {
		c := good(Validate)
		edit(&c)
		if _, err := Apply(draft(t), c, start); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c := good(Reject)
	c.Report = clean()
	if _, err := Apply(draft(t), c, start); !errors.Is(err, ErrInvalid) {
		t.Errorf("a report for a rejection: %v", err)
	}
	if _, err := Apply(draft(t), good(Reject), time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("no time: %v", err)
	}
	if _, err := Apply(draft(t), Change{Do: Reject, By: "boss"}, start); !errors.Is(err, ErrReasonRequired) {
		t.Errorf("a rejection without a reason: %v", err)
	}
	if _, err := New("refund", "rel_1", " ", "root", start); !errors.Is(err, ErrInvalid) {
		t.Errorf("an empty text: %v", err)
	}
	// Whoever cannot read the report cannot approve either.
	r := in(t, Shadow)
	r.Report = "{"
	if _, err := Apply(r, good(Approve), r.UpdatedAt); !errors.Is(err, ErrOutdated) {
		t.Errorf("an unreadable report: %v", err)
	}
}

func TestCompare(t *testing.T) {
	routes := func(list ...string) map[string]bool {
		m := map[string]bool{}
		for _, r := range list {
			name, open := strings.CutPrefix(r, "-")
			m[name] = !open
		}
		return m
	}
	for _, tc := range []struct {
		before, after Answer
		loosened      string
		tightened     bool
	}{
		{Answer{Decision: "allow"}, Answer{Decision: "allow", Reason: "OTHER"}, "[]", false},
		{Answer{Decision: "deny"}, Answer{Decision: "quarantine"}, "[decision]", false},
		{Answer{Decision: "quarantine"}, Answer{Decision: "approve", Routes: routes("ops")}, "[decision]", false},
		{Answer{Decision: "approve", Routes: routes("ops")}, Answer{Decision: "allow"}, "[decision]", false},
		{Answer{Decision: "allow"}, Answer{Decision: "approve", Routes: routes("-ops")}, "[]", true},
		{Answer{Decision: "deny"}, Answer{Decision: "typo"}, "[decision]", false},
		{Answer{Decision: "approve", Routes: routes("ops", "fin")}, Answer{Decision: "approve", Routes: routes("ops")}, "[route:fin]", false},
		{Answer{Decision: "approve", Routes: routes("ops")}, Answer{Decision: "approve", Routes: routes("ops", "fin")}, "[]", true},
		{Answer{Decision: "approve", Routes: routes("ops")}, Answer{Decision: "approve", Routes: routes("-ops")}, "[self_approval:ops]", false},
		{Answer{Decision: "approve", Routes: routes("-ops")}, Answer{Decision: "approve", Routes: routes("ops")}, "[]", true},
		{Answer{Decision: "approve", Routes: routes("b", "a")}, Answer{Decision: "approve", Routes: routes("c")}, "[route:a route:b]", false},
	} {
		loosened, tightened := Compare(tc.before, tc.after)
		if fmt.Sprint(loosened) != tc.loosened || tightened != tc.tightened {
			t.Errorf("%v -> %v: %v, %v, want %s, %v", tc.before, tc.after, loosened, tightened, tc.loosened, tc.tightened)
		}
	}
}

func TestReport(t *testing.T) {
	r := clean()
	r.At, r.Replayed = start, 0
	for i := range MaxExamples + 5 {
		r.Add("t", fmt.Sprint("act_", i), Answer{Decision: "deny"}, Answer{Decision: "allow"})
	}
	r.Add("t", "act_x", Answer{Decision: "allow"}, Answer{Decision: "deny"})
	r.Add("t", "act_y", Answer{Decision: "allow"}, Answer{Decision: "allow"})
	r.Skip("REDACTED")
	r.Skip("REDACTED")
	if r.Replayed != MaxExamples+7 || r.Loosened.Total != MaxExamples+5 || len(r.Loosened.Examples) != MaxExamples || r.Tightened.Total != 1 || r.Skipped["REDACTED"] != 2 {
		t.Errorf("report: %d %d %d %d", r.Replayed, r.Loosened.Total, len(r.Loosened.Examples), r.Tightened.Total)
	}
	if got := fmt.Sprint(r.Findings()); got != "[LOOSENED]" {
		t.Errorf("findings: %s", got)
	}
	if got := fmt.Sprint(Report{}.Findings()); got != "[NOTHING_REPLAYED]" {
		t.Errorf("findings of nothing: %s", got)
	}
	text, hash, err := r.Encode()
	if err != nil || hash != hashOf([]byte(text)) {
		t.Fatalf("Encode: %s, %v", hash, err)
	}
	back, err := ParseReport(text)
	if again, sameHash, _ := back.Encode(); err != nil || again != text || sameHash != hash {
		t.Errorf("the report changes when it is read back: %v", err)
	}
}

func TestBase(t *testing.T) {
	var def envelope.ActionDefinition
	if err := json.Unmarshal([]byte(`{"tool":{"name":"refund","version":"1"},"target_type":"order"}`), &def); err != nil {
		t.Fatal(err)
	}
	a := staging.Limit{Name: "a", Dimension: staging.DimensionActor}
	b := staging.Limit{Name: "b", Dimension: staging.DimensionActor}
	sql := &inspect.Config{Kind: inspect.KindMySQL, Argument: "sql", AllowStatements: []string{"SELECT", "INSERT"}}
	base := func(def envelope.ActionDefinition, limits []staging.Limit, c *inspect.Config) string {
		t.Helper()
		h, err := Base(def, limits, c)
		if err != nil || len(h) != 64 {
			t.Fatal(h, err)
		}
		return h
	}
	one := base(def, []staging.Limit{a, b}, sql)
	if base(def, []staging.Limit{b, a}, &inspect.Config{Kind: inspect.KindMySQL, Argument: "sql", AllowStatements: []string{"INSERT", "SELECT", "SELECT"}}) != one {
		t.Error("the order of limits or statements matters")
	}
	if sql.AllowStatements[0] != "SELECT" {
		t.Error("Base changed its argument")
	}
	other := def
	other.TargetType = "payment"
	for name, h := range map[string]string{"definition": base(other, []staging.Limit{a, b}, sql), "limits": base(def, []staging.Limit{a}, sql), "inspection": base(def, []staging.Limit{a, b}, nil)} {
		if h == one {
			t.Errorf("another %s has the same base", name)
		}
	}
	if got := base(def, nil, nil); got != base(def, []staging.Limit{}, nil) || got != goldenBase {
		t.Errorf("base = %s, want %s", got, goldenBase)
	}
}

// It is stored with releases, so it must never change.
const goldenBase = "e98bc68908bdc0148cff6902bc3244871a29dc923412dacf4e4966cd0241714c"
