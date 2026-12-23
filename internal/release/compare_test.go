package release

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// needs lists what has to happen before an action is executed. It is another way to say
// what loosened means: something is not needed any more.
func needs(a Answer) map[string]bool {
	out := map[string]bool{}
	if a.Decision == "quarantine" {
		out["release"] = true
		for _, rule := range a.Quarantine {
			out["rule "+rule] = true
		}
	}
	for route, banned := range a.Routes {
		out["route "+route] = true
		if banned {
			out["not the requester on "+route] = true
		}
	}
	return out
}

func looserThan(before, after Answer) bool {
	if before.Decision == "deny" || after.Decision == "deny" {
		return before.Decision == "deny" && after.Decision != "deny"
	}
	now := needs(after)
	for what := range needs(before) {
		if !now[what] {
			return true
		}
	}
	return false
}

func randomAnswer(r *rand.Rand) Answer {
	a := Answer{Decision: []string{"allow", "approve", "quarantine", "deny"}[r.IntN(4)], Reason: fmt.Sprint("R", r.IntN(2))}
	pick := func(names ...string) (out []string) {
		for _, n := range names {
			if r.IntN(2) == 0 {
				out = append(out, n)
			}
		}
		return out
	}
	a.Notify = pick("chat")
	if a.Decision == "approve" || a.Decision == "quarantine" {
		routes := pick("finance", "security")
		if a.Decision == "approve" && len(routes) == 0 {
			routes = []string{"finance"}
		}
		for _, route := range routes {
			if a.Routes == nil {
				a.Routes = map[string]bool{}
			}
			a.Routes[route] = r.IntN(2) == 0
		}
	}
	if a.Decision == "quarantine" {
		if a.Quarantine = pick("odd", "often"); a.Quarantine == nil {
			a.Quarantine = []string{"odd"}
		}
	}
	return a
}

func TestCompareIsAboutWhatAnActionNeeds(t *testing.T) {
	r := rand.New(rand.NewPCG(6, 1))
	seen := map[string]int{}
	for range 20_000 {
		a, b := randomAnswer(r), randomAnswer(r)
		loosened, tightened := Compare(a, b)
		wantLoosened, wantTightened := looserThan(a, b), looserThan(b, a)
		if (len(loosened) > 0) != wantLoosened || tightened != (wantTightened && !wantLoosened) {
			t.Fatalf("%+v -> %+v: %v, %v, want %v, %v", a, b, loosened, tightened, wantLoosened, wantTightened)
		}
		back, backTightened := Compare(b, a)
		both := wantLoosened && wantTightened
		if !both && ((len(loosened) > 0) != backTightened || tightened != (len(back) > 0)) || both && (len(back) == 0 || backTightened) {
			t.Fatalf("%+v <-> %+v: %v, %v and back %v, %v", a, b, loosened, tightened, back, backTightened)
		}
		if same, stricter := Compare(a, a); len(same) > 0 || stricter {
			t.Fatalf("%+v differs from itself: %v, %v", a, same, stricter)
		}
		seen[fmt.Sprint(len(loosened) > 0, tightened, both)]++
	}
	if len(seen) != 4 { // the same, looser, stricter, both
		t.Errorf("the answers do not cover every kind: %v", seen)
	}
}

func TestCompareNamesWhatIsGone(t *testing.T) {
	quarantine := func(rules []string, routes map[string]bool) Answer {
		return Answer{Decision: "quarantine", Quarantine: rules, Routes: routes}
	}
	finance := map[string]bool{"finance": true}
	for _, tc := range []struct {
		before, after Answer
		want          string
		tightened     bool
	}{
		{quarantine([]string{"odd", "often"}, nil), quarantine([]string{"odd"}, nil), "[quarantine_rule:often]", false},
		{quarantine([]string{"odd"}, nil), quarantine([]string{"odd", "often"}, nil), "[]", true},
		{quarantine([]string{"odd"}, nil), quarantine([]string{"odder"}, nil), "[quarantine_rule:odd]", false},
		// After the release the approvals are asked for, so they count here, too.
		{quarantine([]string{"odd"}, finance), quarantine([]string{"odd"}, nil), "[route:finance]", false},
		{quarantine([]string{"odd"}, finance), quarantine([]string{"odd"}, map[string]bool{"finance": false}), "[self_approval:finance]", false},
		{Answer{Decision: "approve", Routes: finance}, quarantine([]string{"odd"}, finance), "[]", true},
		// Stricter, but the route that people relied on is not asked any more.
		{Answer{Decision: "approve", Routes: finance}, quarantine([]string{"odd"}, nil), "[route:finance]", false},
		{Answer{Decision: "approve", Routes: finance}, Answer{Decision: "deny"}, "[]", true},
		{Answer{Decision: "allow"}, quarantine(nil, nil), "[]", true}, // whatever the lists say
		{quarantine([]string{"odd"}, finance), Answer{Decision: "deny"}, "[]", true},
	} {
		loosened, tightened := Compare(tc.before, tc.after)
		if fmt.Sprint(loosened) != tc.want || tightened != tc.tightened {
			t.Errorf("%+v -> %+v: %v, %v, want %s, %v", tc.before, tc.after, loosened, tightened, tc.want, tc.tightened)
		}
	}
}

func TestReportSortsTheChanges(t *testing.T) {
	r := clean()
	r.Replayed = 0
	allow, deny := Answer{Decision: "allow", Reason: "A", Notify: []string{"chat"}}, Answer{Decision: "deny", Reason: "D"}
	other, quiet, rule := allow, allow, allow
	other.Reason, quiet.Notify, rule.Rules = "B", nil, []string{"another"}
	r.Add("t", "a1", allow, allow)
	r.Add("t", "a2", deny, allow)
	r.Add("t", "a3", allow, deny)
	r.Add("t", "a4", allow, other)
	r.Add("t", "a5", allow, quiet)
	r.Add("t", "a6", allow, rule) // nobody notices
	r.Add("t", "a7", deny, deny)
	if r.Replayed != 7 || !maps.Equal(r.Unchanged, map[string]int{"allow": 2, "deny": 1}) {
		t.Errorf("replayed %d, unchanged %v", r.Replayed, r.Unchanged)
	}
	for name, tc := range map[string]struct {
		got  Changes
		want map[string]int
		ids  string
	}{
		"loosened":  {r.Loosened, map[string]int{"deny to allow": 1}, "[a2]"},
		"tightened": {r.Tightened, map[string]int{"allow to deny": 1}, "[a3]"},
		"relabeled": {r.Relabeled, map[string]int{"allow to allow": 2}, "[a4 a5]"},
	} {
		var ids []string
		for _, e := range tc.got.Examples {
			ids = append(ids, e.ActionID)
		}
		if !maps.Equal(tc.got.Pairs, tc.want) || tc.got.Total != len(ids) || fmt.Sprint(ids) != tc.ids {
			t.Errorf("%s: %+v", name, tc.got)
		}
	}
	if got := fmt.Sprint(r.Findings()); got != "[LOOSENED]" {
		t.Errorf("findings: %s", got)
	}
	r.Loosened = Changes{}
	if got := r.Findings(); len(got) > 0 {
		t.Errorf("a stricter policy or another reason needs an acknowledgement: %v", got)
	}
}

// Nobody can look at a change that has no example.
func TestARareChangeHasAnExample(t *testing.T) {
	r := clean()
	approve := Answer{Decision: "approve", Routes: map[string]bool{"finance": true, "security": true}}
	open := Answer{Decision: "approve", Routes: map[string]bool{"finance": false, "security": true}}
	for i := range 3 * MaxExamples {
		r.Add("t", fmt.Sprint("frequent_", i), Answer{Decision: "quarantine", Quarantine: []string{"odd"}}, approve)
	}
	r.Add("t", "rare", Answer{Decision: "deny"}, Answer{Decision: "allow"})
	r.Add("t", "same decision", approve, open)
	r.Add("t", "same decision, other route", approve, Answer{Decision: "approve", Routes: map[string]bool{"finance": true}})
	r.Add("t", "frequent again", Answer{Decision: "quarantine", Quarantine: []string{"odd"}}, approve)
	var ids []string
	for _, e := range r.Loosened.Examples {
		ids = append(ids, e.ActionID)
	}
	if len(ids) != MaxExamples || !slices.Contains(ids, "frequent_0") || slices.Contains(ids, "frequent again") ||
		fmt.Sprint(ids[len(ids)-3:]) != "[rare same decision same decision, other route]" {
		t.Errorf("examples: %d, %v", len(ids), ids)
	}
	if want := map[string]int{"quarantine to approve": 3*MaxExamples + 1, "deny to allow": 1, "approve to approve": 2}; !maps.Equal(r.Loosened.Pairs, want) {
		t.Errorf("pairs: %v", r.Loosened.Pairs)
	}
}

func fullReport() Report {
	answer := func(s string) Answer {
		return Answer{Decision: s, Reason: s, Rules: []string{s}, Quarantine: []string{s}, Routes: map[string]bool{s: true}, Notify: []string{s}}
	}
	changes := func(s string) Changes {
		return Changes{Total: 1, Pairs: map[string]int{s: 1}, Examples: []Example{{TenantID: s, ActionID: s, Before: answer(s), After: answer(s), Loosened: []string{s}}}}
	}
	return Report{
		At: start.UTC(), PolicyVersion: "v2", Base: "base-1", ActiveVersion: "v1",
		Rules: []RuleChange{{RuleID: "r", Kind: RuleChanged, Fields: []FieldChange{{Field: "decision", Before: "deny", After: "allow"}},
			Constants: []Constant{{Before: "1", After: "2"}}, Reads: []string{"a"}, ReadBefore: []string{"b"}, Loosens: true, Text: "x"}},
		Former: map[string]Former{"deny": {Found: 9, Replayed: 4}}, OutOfTime: true,
		Replayed: 4, From: start.UTC(), To: start.UTC().Add(time.Hour), Skipped: map[string]int{"X": 1}, Unchanged: map[string]int{"allow": 1},
		Loosened: changes("l"), Tightened: changes("t"), Relabeled: changes("n"),
	}
}

// leaves calls visit for every value below v that can be changed, with a way to do so.
func leaves(path string, v reflect.Value, visit func(path string, change func())) {
	switch v.Kind() {
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			visit(path, func() { v.Set(reflect.ValueOf(v.Interface().(time.Time).Add(time.Second))) })
			return
		}
		for i := range v.NumField() {
			leaves(path+"."+v.Type().Field(i).Name, v.Field(i), visit)
		}
	case reflect.Slice:
		if v.Len() == 0 {
			visit(path+" is empty", nil)
		}
		for i := range v.Len() {
			leaves(fmt.Sprint(path, "[", i, "]"), v.Index(i), visit)
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			value := reflect.New(v.Type().Elem()).Elem()
			value.Set(v.MapIndex(k))
			leaves(path+"["+k.String()+"]", value, func(p string, change func()) {
				visit(p, func() { change(); v.SetMapIndex(k, value) })
			})
			visit(path+" key", func() { v.SetMapIndex(k, reflect.Value{}); v.SetMapIndex(reflect.ValueOf("other"), value) })
		}
	case reflect.String:
		visit(path, func() { v.SetString(v.String() + "x") })
	case reflect.Int:
		visit(path, func() { v.SetInt(v.Int() + 1) })
	case reflect.Bool:
		visit(path, func() { v.SetBool(!v.Bool()) })
	default:
		visit(path+" has the unknown kind "+v.Kind().String(), nil)
	}
}

// Whatever is in a report belongs to its hash, also a field that is added later.
func TestTheHashCoversTheWholeReport(t *testing.T) {
	text, original, err := fullReport().Encode()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := ParseReport(text); err != nil || !reflect.DeepEqual(again, fullReport()) {
		t.Errorf("the text does not hold everything: %+v, %v", again, err)
	}
	total := 0
	probe := fullReport()
	leaves("Report", reflect.ValueOf(&probe).Elem(), func(string, func()) { total++ })
	hashes := map[string]string{original: "nothing"}
	for i := range total {
		r, n := fullReport(), 0
		leaves("Report", reflect.ValueOf(&r).Elem(), func(path string, change func()) {
			if n++; n != i+1 {
				return
			}
			if change == nil {
				t.Errorf("%s: extend fullReport", path)
				return
			}
			change()
			_, hash, err := r.Encode()
			if other, taken := hashes[hash]; err != nil || taken {
				t.Errorf("a change of %s has the hash of a change of %s (%v)", path, other, err)
			}
			hashes[hash] = path
		})
	}
	if total < 60 {
		t.Errorf("only %d values were tried", total)
	}
}

func TestTheTextIsCanonical(t *testing.T) {
	text, _, err := fullReport().Encode()
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(text), &fields); err != nil {
		t.Fatal(err)
	}
	if sorted, _ := json.Marshal(fields); string(sorted) != text {
		t.Errorf("somebody who reads and writes the report gets another hash:\n%s\n%s", text, sorted)
	}
}

func TestSample(t *testing.T) {
	many := func(decision string, n int) []string { return slices.Repeat([]string{decision}, n) }
	count := func(former []string, chosen []int) map[string]int {
		out := map[string]int{}
		for _, i := range chosen {
			out[former[i]]++
		}
		return out
	}
	for name, tc := range map[string]struct {
		former []string // newest first
		want   map[string]int
	}{
		"nothing":            {nil, map[string]int{}},
		"all of a few":       {append(many("allow", 3), "deny"), map[string]int{"allow": 3, "deny": 1}},
		"a rare old refusal": {append(many("allow", 5000), many("deny", 7)...), map[string]int{"allow": MaxReplayed - 7, "deny": 7}},
		"kept places":        {slices.Concat(many("allow", 5000), many("deny", 5000)), map[string]int{"allow": 1500, "deny": 500}},
		"four decisions": {slices.Concat(many("allow", 5000), many("deny", 5000), many("approve", 5000), many("quarantine", 5000)),
			map[string]int{"allow": 500, "deny": 500, "approve": 500, "quarantine": 500}},
	} {
		chosen := Sample(tc.former)
		if got := count(tc.former, chosen); !maps.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
		if unique := slices.Compact(slices.Sorted(slices.Values(chosen))); len(unique) != len(chosen) {
			t.Errorf("%s: %d of %d are different", name, len(unique), len(chosen))
		}
	}
	former := slices.Concat(many("allow", 3000), many("deny", 600))
	chosen := Sample(former)
	// Half of a replay has seen both, and the newest of each.
	if got := count(former, chosen[:200]); got["deny"] != 100 || chosen[0] != 0 || chosen[1] != 3000 {
		t.Errorf("the first 200: %v, beginning with %v", got, chosen[:2])
	}
	if last := chosen[len(chosen)-1]; last != 1499 || !slices.IsSorted(chosen[1000:]) {
		t.Errorf("the rest ends at %d", last)
	}
}

func TestFindings(t *testing.T) {
	loosens := []RuleChange{{RuleID: "a", Kind: RuleChanged}, {RuleID: "b", Kind: RuleRemoved, Loosens: true}}
	for name, tc := range map[string]struct {
		report Report
		want   []string
	}{
		"nothing to say":        {Report{Replayed: 5, Rules: loosens[:1], Skipped: map[string]int{SkipUsage: 3, SkipFacts: 2}}, nil},
		"loosened":              {Report{Replayed: 5, Loosened: Changes{Total: 1}}, []string{FoundLoosened}},
		"a rule":                {Report{Replayed: 5, Rules: loosens}, []string{FoundRulesLoosened}},
		"more skipped":          {Report{Replayed: 5, Skipped: map[string]int{SkipUsage: 3, SkipFacts: 3}}, []string{FoundPartial}},
		"out of time":           {Report{Replayed: 5, OutOfTime: true}, []string{FoundPartial}},
		"nothing replayed":      {Report{}, []string{FoundNothingReplayed}},
		"everything at once":    {Report{Rules: loosens, Loosened: Changes{Total: 1}, OutOfTime: true}, []string{FoundLoosened, FoundRulesLoosened, FoundPartial, FoundNothingReplayed}},
		"all that were refused": {Report{Skipped: map[string]int{SkipUsage: 1}}, []string{FoundPartial, FoundNothingReplayed}},
	} {
		if got := tc.report.Findings(); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	var r Report
	r.End(0)
	r.End(7)
	r.End(2)
	if !r.OutOfTime || !maps.Equal(r.Skipped, map[string]int{SkipOutOfTime: 9}) {
		t.Errorf("%+v", r)
	}
}

// Policy admins of every tenant see all totals and rules, but of the actions of others
// nothing that says whose they are or which route or rule was involved.
func TestAReportForOneTenant(t *testing.T) {
	r := Report{At: start.UTC(), PolicyVersion: "v2", Base: "b", ActiveVersion: "v1", Rules: []RuleChange{{RuleID: "shared", Kind: RuleAdded, Text: "x"}}}
	before := Answer{Decision: "quarantine", Reason: "SECRET_REASON", Rules: []string{"secret_rule"}, Quarantine: []string{"secret_rule", "secret_rule_2"},
		Routes: map[string]bool{"secret_route": true, "secret_route_2": true}, Notify: []string{"secret_channel"}}
	after := Answer{Decision: "quarantine", Reason: "SECRET_REASON", Quarantine: []string{"secret_rule_3"}, Routes: map[string]bool{"secret_route_2": false}}
	relabeled := before
	relabeled.Reason = "SECRET_REASON_2"
	for _, tenant := range []string{"mine", "secret_tenant"} {
		r.Add(tenant, tenant+"_act_1", before, after)
		r.Add(tenant, tenant+"_act_2", Answer{Decision: "allow"}, before)
		r.Add(tenant, tenant+"_act_3", before, relabeled)
	}
	text, hash, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	mine, findings, err := ReportFor(text, "mine")
	if err != nil || !slices.Equal(findings, r.Findings()) {
		t.Fatal(findings, err)
	}
	// Tenants are compared exactly: Mine is not mine.
	var other struct {
		RestrictedExamples int `json:"restricted_examples"`
	}
	if raw, _, err := ReportFor(text, "Mine"); err != nil || json.Unmarshal(raw, &other) != nil || other.RestrictedExamples != 6 {
		t.Errorf("%d of 6 examples are restricted for a tenant with another spelling, %v", other.RestrictedExamples, err)
	}
	full, _, _ := strings.Cut(string(mine), "secret_tenant")
	if full != string(mine) {
		t.Error("the other tenant is named")
	}
	var shown struct {
		Report
		RestrictedExamples int `json:"restricted_examples"`
	}
	if err := json.Unmarshal(mine, &shown); err != nil {
		t.Fatal(err)
	}
	if shown.RestrictedExamples != 3 || shown.Loosened.Total != 2 || shown.Tightened.Total != 2 || shown.Relabeled.Total != 2 || len(shown.Rules) != 1 ||
		shown.Loosened.Pairs["quarantine to quarantine"] != 2 {
		t.Errorf("shown: %+v", shown)
	}
	for _, c := range []struct{ shown, stored Changes }{{shown.Loosened, r.Loosened}, {shown.Tightened, r.Tightened}, {shown.Relabeled, r.Relabeled}} {
		if len(c.shown.Examples) != 2 || !reflect.DeepEqual(c.shown.Examples[0], c.stored.Examples[0]) {
			t.Errorf("the example of the own tenant is %+v, stored is %+v", c.shown.Examples, c.stored.Examples)
		}
		other, _ := json.Marshal(c.shown.Examples[1])
		if strings.Contains(strings.ToLower(string(other)), "secret") || !c.shown.Examples[1].Restricted {
			t.Errorf("the example of another tenant shows %s", other)
		}
	}
	if got := shown.Loosened.Examples[1]; !slices.Equal(got.Loosened, []string{"quarantine_rule", "route", "self_approval"}) || got.Before.Decision != "quarantine" || got.After.Decision != "quarantine" {
		t.Errorf("kinds: %+v", got)
	}

	// What is stored is what an approver acknowledges, and it is the same for everybody.
	stranger, _, err := ReportFor(text, "")
	if err != nil || strings.Contains(string(stranger), "mine") || strings.Contains(string(stranger), "secret") {
		t.Errorf("somebody without actions sees %s, %v", stranger, err)
	}
	if hashOf([]byte(text)) != hash || strings.Contains(text, "restricted") {
		t.Errorf("the stored report has changed: %s", text)
	}
	if shown, _, err := ReportFor(`{"loosened":7,"tenant":"secret_tenant"}`, "mine"); err == nil || len(shown) > 0 {
		t.Errorf("an unreadable report is shown as %s", shown)
	}
}
