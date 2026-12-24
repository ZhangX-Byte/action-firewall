package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func rule(id, condition string, decision Decision) string {
	out := fmt.Sprintf("  - id: %s\n    condition: '%s'\n    decision: %s\n    reason_code: %s\n", id, condition, decision, strings.ToUpper(id))
	if decision == Approve {
		out += "    approval_route: finance\n"
	}
	return out
}

func policyOf(rules ...string) []byte {
	return []byte("tool: { name: adjust_budget, version: \"1\" }\npolicies:\n" + strings.Join(rules, ""))
}

func dayLimit(name string) staging.Limit {
	return staging.Limit{Name: name, Dimension: staging.DimensionActor, Window: staging.WindowDay, Sum: "arguments.delta", Timezone: "Asia/Shanghai"}
}

// limitedDef has the bounds that an argument needs before a limit may add it up.
func limitedDef() envelope.ActionDefinition {
	d := genericDef()
	most := 1000.0
	delta := d.Arguments.Properties["delta"]
	delta.Maximum = &most
	d.Arguments.Properties["delta"] = delta
	return d
}

func compileLimits(t *testing.T, limits []staging.Limit, rules ...string) *Engine {
	t.Helper()
	engine, err := CompileWith(policyOf(rules...), limitedDef(), Options{Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func TestUsageNamesAreCheckedAtCompileTime(t *testing.T) {
	for name, tc := range map[string]struct {
		condition string
		limits    []string
		want      string // part of the error
	}{
		"read":                     {`usage["day"] + action.arguments["delta"] > 1000`, []string{"day"}, ""},
		"nested":                   {`!(true && (1 > 2 || usage["day"] > 5))`, []string{"day"}, ""},
		"as an index":              {`facts["x"] == [1, 2][usage["day"]]`, []string{"day"}, ""},
		"absolute name":            {`.usage["day"] > 1`, []string{"day"}, ""},
		"two limits":               {`usage["day"] > 1 || usage["hour"] > 1`, []string{"day", "hour"}, ""},
		"unknown":                  {`usage["dya"] > 1`, []string{"day"}, `unknown limit "dya"`},
		"unknown next to a known":  {`usage["day"] > 1 && usage["dya"] > 1`, []string{"day"}, `unknown limit "dya"`},
		"unused":                   {`true`, []string{"day"}, `limit "day" is not used`},
		"second unused":            {`usage["day"] > 1`, []string{"day", "hour"}, `limit "hour" is not used`},
		"in a string only":         {`"usage" != "day"`, []string{"day"}, `limit "day" is not used`},
		"computed":                 {`usage["d" + "ay"] > 1`, []string{"day"}, "constant name"},
		"from an argument":         {`usage["day"] > 1 || usage[action.arguments["delta"]] > 1`, []string{"day"}, "constant name"},
		"membership":               {`"day" in usage`, []string{"day"}, "constant name"},
		"the whole map":            {`usage == {"day": 1}`, []string{"day"}, "constant name"},
		"inside a map":             {`{"a": usage}["a"]["day"] > 1`, []string{"day"}, "constant name"},
		"as a field":               {`usage.day > 1`, []string{"day"}, "constant name"},
		"without limits":           {`usage["day"] > 1`, nil, "undeclared reference"},
		"inspect without a parser": {`inspect.has_where`, nil, "undeclared reference"},
	} {
		var limits []staging.Limit
		for _, l := range tc.limits {
			limits = append(limits, dayLimit(l))
		}
		_, err := CompileWith(policyOf(rule("r", tc.condition, Allow)), limitedDef(), Options{Limits: limits})
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, tc.want)
		}
	}
	invalid := dayLimit("day")
	invalid.Sum = "arguments.other"
	if _, err := CompileWith(policyOf(rule("r", `usage["day"] > 1`, Allow)), limitedDef(), Options{Limits: []staging.Limit{invalid}}); err == nil {
		t.Error("an invalid limit is accepted")
	}
}

func TestUsageInRules(t *testing.T) {
	count := dayLimit("hour_count")
	count.Window, count.Sum = staging.WindowHour, ""
	engine := compileLimits(t, []staging.Limit{dayLimit("day"), count},
		rule("over", `usage["day"] + action.arguments["delta"] > 1000`, Deny),
		rule("often", `usage["hour_count"] >= 3`, Approve),
		rule("fine", `true`, Allow))
	for name, tc := range map[string]struct {
		usage    map[string]int64
		decision Decision
		reason   string
	}{
		"below":           {map[string]int64{"day": 800, "hour_count": 2}, Allow, "FINE"},
		"above":           {map[string]int64{"day": 801, "hour_count": 2}, Deny, "OVER"},
		"often":           {map[string]int64{"day": 0, "hour_count": 3}, Approve, "OFTEN"},
		"nothing told":    {nil, Deny, "MISSING_OR_INVALID_USAGE"},
		"one missing":     {map[string]int64{"day": 1}, Deny, "MISSING_OR_INVALID_USAGE"},
		"negative":        {map[string]int64{"day": -1, "hour_count": 0}, Deny, "MISSING_OR_INVALID_USAGE"},
		"largest sum":     {map[string]int64{"day": math.MaxInt64 - 200, "hour_count": 0}, Deny, "OVER"},
		"overflow":        {map[string]int64{"day": math.MaxInt64 - 199, "hour_count": 0}, Deny, "LIMIT_OVERFLOW"},
		"count overflows": {map[string]int64{"day": 0, "hour_count": math.MaxInt64}, Deny, "LIMIT_OVERFLOW"},
	} {
		in := sampleInput("alice", "alice", true, 200, 0, false)
		in.Usage = tc.usage
		if res := engine.Evaluate(context.Background(), in); res.Decision != tc.decision || res.Reason != tc.reason {
			t.Errorf("%s: %s %s, want %s %s", name, res.Decision, res.Reason, tc.decision, tc.reason)
		}
	}
	// An engine without limits does not ask for sums.
	plain, err := Compile(policyOf(rule("fine", `true`, Allow)), genericDef())
	if err != nil {
		t.Fatal(err)
	}
	if res := plain.Evaluate(context.Background(), sampleInput("alice", "alice", true, 200, 0, false)); res.Decision != Allow {
		t.Errorf("without limits: %+v", res)
	}
}

// ---------------------------------------------------------------------------
// Inspection

type fakeInspector struct {
	config inspect.Config
	answer func(text string) (inspect.Report, error)
	calls  int
}

func (f *fakeInspector) Config() inspect.Config { return f.config }
func (f *fakeInspector) Inspect(text string) (inspect.Report, error) {
	f.calls++
	return f.answer(text)
}

func sqlDef() envelope.ActionDefinition {
	d := limitedDef()
	d.Arguments.Required = []string{"delta", "sql"}
	d.Arguments.Properties["sql"] = envelope.ArgumentField{Type: "string"}
	return d
}

func sqlInput(sql string) EvaluationInput {
	in := sampleInput("alice", "alice", true, 1, 0, false)
	in.Envelope.Action.Arguments, _ = json.Marshal(map[string]any{"delta": 1, "sql": sql})
	return in
}

func newInspector(answer func(string) (inspect.Report, error)) *fakeInspector {
	return &fakeInspector{answer: answer, config: inspect.Config{Kind: inspect.KindMySQL, Argument: "sql", AllowStatements: []string{"SELECT", "UPDATE"}}}
}

func TestInspectInRules(t *testing.T) {
	full := inspect.Report{Statement: "UPDATE", HasWhere: true, WhereIsConstant: true, HasLimit: true, HasSubquery: true, LocksRows: true,
		Tables: []string{"orders", "shop.items"}, Functions: []string{"now"}, BoundColumns: []string{"id"}}
	inspector := newInspector(func(text string) (inspect.Report, error) {
		if text == "full" {
			return full, nil
		}
		return inspect.Report{Statement: "SELECT"}, nil
	})
	for condition, want := range map[string][2]bool{ // for the full and for the empty report
		`inspect.statement == "UPDATE"`:     {true, false},
		`inspect.has_where`:                 {true, false},
		`inspect.where_is_constant`:         {true, false},
		`inspect.has_limit`:                 {true, false},
		`inspect.has_subquery`:              {true, false},
		`inspect.locks_rows`:                {true, false},
		`inspect.table_count == 2`:          {true, false},
		`"shop.items" in inspect.tables`:    {true, false},
		`"now" in inspect.functions`:        {true, false},
		`"id" in inspect.bound_columns`:     {true, false},
		`!("id" in inspect.bound_columns)`:  {false, true},
		`inspect.tables == ["orders"]`:      {false, false},
		`inspect.table_count == 0`:          {false, true},
		`action.arguments["sql"] == "full"`: {true, false},
	} {
		engine, err := CompileWith(policyOf(rule("r", condition, Allow)), sqlDef(), Options{Inspector: inspector})
		if err != nil {
			t.Errorf("%s: %v", condition, err)
			continue
		}
		for i, sql := range []string{"full", "empty"} {
			if res := engine.Evaluate(context.Background(), sqlInput(sql)); (res.Decision == Allow) != want[i] || res.Reason == "EVALUATION_ERROR" {
				t.Errorf("%s of the %s report: %+v", condition, sql, res)
			}
		}
	}
	noSQL := genericDef()
	if _, err := CompileWith(policyOf(rule("r", `true`, Allow)), noSQL, Options{Inspector: inspector}); err == nil {
		t.Error("an inspector for an argument that does not exist is accepted")
	}
}

// No rule, grant or waiver lifts a refusal, and it is found once per evaluation.
func TestARefusedInspectionAlwaysDenies(t *testing.T) {
	boom := errors.New("boom")
	for name, tc := range map[string]struct {
		answer func(string) (inspect.Report, error)
		want   inspect.Refusal
	}{
		"refusal": {func(string) (inspect.Report, error) { return inspect.Report{Statement: "SELECT"}, inspect.FileAccess }, inspect.FileAccess},
		"wrapped refusal": {func(string) (inspect.Report, error) {
			return inspect.Report{}, fmt.Errorf("sleep: %w", inspect.FunctionNotAllowed)
		}, inspect.FunctionNotAllowed},
		"other error":   {func(string) (inspect.Report, error) { return inspect.Report{Statement: "SELECT"}, boom }, inspect.Unparseable},
		"empty refusal": {func(string) (inspect.Report, error) { return inspect.Report{Statement: "SELECT"}, inspect.Refusal("") }, inspect.Unparseable},
		"panic":         {func(string) (inspect.Report, error) { panic("index out of range") }, inspect.Unparseable},
		// An inspector that forgets to refuse.
		"no answer":       {func(string) (inspect.Report, error) { return inspect.Report{}, nil }, inspect.StatementNotAllowed},
		"other statement": {func(string) (inspect.Report, error) { return inspect.Report{Statement: "DELETE"}, nil }, inspect.StatementNotAllowed},
	} {
		inspector := newInspector(tc.answer)
		engine, err := CompileWith(policyOf(rule("all", `true`, Allow), rule("ask", `true`, Approve), rule("odd", `true`, Quarantine)),
			sqlDef(), Options{Inspector: inspector})
		if err != nil {
			t.Fatal(err)
		}
		in := sqlInput("x")
		hash, err := in.Envelope.ActionHash()
		if err != nil {
			t.Fatal(err)
		}
		grants := []ApprovalGrant{{RouteID: "finance", ActionHash: hash, PolicyVersion: engine.Version()}}
		for path, evaluate := range map[string]func() Result{
			"Evaluate": func() Result { return engine.Evaluate(context.Background(), in) },
			"Recheck":  func() Result { return engine.Recheck(context.Background(), in, grants) },
			"RecheckAfterQuarantineRelease": func() Result {
				return engine.RecheckAfterQuarantineRelease(context.Background(), in, hash, engine.Version(), grants, []string{"odd"})
			},
		} {
			inspector.calls = 0
			res := evaluate()
			if res.Decision != Deny || res.Reason != string(tc.want) || len(res.Hits) != 0 || len(res.ApprovalRoutes) != 0 {
				t.Errorf("%s, %s: %+v, want %s", name, path, res, tc.want)
			}
			if inspector.calls != 1 {
				t.Errorf("%s, %s: inspected %d times", name, path, inspector.calls)
			}
		}
	}
}

func TestDraftUsesTheOptionsOfTheEngine(t *testing.T) {
	inspector := newInspector(func(string) (inspect.Report, error) { return inspect.Report{Statement: "SELECT"}, nil })
	engine, err := CompileWith(policyOf(rule("r", `usage["day"] > 1 && inspect.has_where`, Allow)), sqlDef(),
		Options{Limits: []staging.Limit{dayLimit("day")}, Inspector: inspector})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(engine.Limits(), []staging.Limit{dayLimit("day")}) || engine.Inspector() != inspector {
		t.Errorf("the engine has %+v and %v", engine.Limits(), engine.Inspector())
	}
	if draft, err := engine.Draft(policyOf(rule("r", `usage["day"] > 2 && inspect.has_limit`, Allow))); err != nil || draft.Version() == engine.Version() {
		t.Errorf("Draft = %v, %v", draft, err)
	}
	if _, err := engine.Draft(policyOf(rule("r", `inspect.has_limit`, Allow))); err == nil {
		t.Error("a draft that ignores a limit is accepted")
	}
}
