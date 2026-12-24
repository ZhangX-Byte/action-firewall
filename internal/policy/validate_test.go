package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

var submitted = time.Date(2020, 2, 3, 4, 5, 6, 0, time.UTC)

// storedRow is what a store keeps of an action that was evaluated with this input.
func storedRow(t *testing.T, id string, in EvaluationInput, limits ...staging.Limit) staging.Intent {
	t.Helper()
	in.Envelope.ActionID = id
	in.Envelope.TrustedContext.ExpiresAt = submitted.Add(time.Minute)
	hash, err := in.Envelope.ActionHash()
	if err != nil {
		t.Fatal(err)
	}
	seen := staging.Reservations{Counters: in.Counters}
	for _, l := range limits {
		seen.Limits = append(seen.Limits, staging.LimitReservation{Name: l.Name, Spec: l.Spec(), Before: in.Usage[l.Name]})
	}
	encode := func(v any) json.RawMessage {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	return staging.Intent{TenantID: "tenant_a", ActionID: id, ToolName: "adjust_budget", ActionHash: hash, State: staging.Approved,
		ActionPayload: encode(in.Envelope), FactSnapshot: columns.FactSnapshot(encode(in.Facts)), Reservations: encode(seen), CreatedAt: submitted}
}

func validate(t *testing.T, active, candidate *Engine, rows ...staging.Intent) *release.Report {
	t.Helper()
	v, err := NewValidation(active, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Replay(t.Context(), rows); err != nil {
		t.Fatal(err)
	}
	r, err := v.Report()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func idsOf(c release.Changes) (ids []string) {
	for _, e := range c.Examples {
		ids = append(ids, e.ActionID)
	}
	return ids
}

func TestValidationReplaysStoredActions(t *testing.T) {
	limits := []staging.Limit{dayLimit("day")}
	inspector := newInspector(func(sql string) (inspect.Report, error) {
		if sql == "drop" {
			return inspect.Report{}, inspect.StatementNotAllowed
		}
		return inspect.Report{Statement: "UPDATE", HasWhere: sql == "bound"}, nil
	})
	compile := func(rules ...string) *Engine {
		return versionOf(t, string(policyOf(rules...)), sqlDef(), Options{Limits: limits, Inspector: inspector})
	}
	active := compile(
		rule("over", `usage["day"] + action.arguments["delta"] > 100`, Deny),
		rule("unbound", `!inspect.has_where`, Deny),
		rule("often", `counters["actor_tool_10m"] >= 5`, Approve),
		rule("fine", `facts["account_active"] == true`, Allow))
	candidate, err := active.Draft(policyOf(
		rule("over", `usage["day"] + action.arguments["delta"] > 1000`, Deny),
		rule("unbound", `!inspect.has_where`, Quarantine),
		rule("often", `counters["actor_tool_10m"] >= 3`, Approve),
		rule("fine", `facts["account_active"] == true`, Allow)))
	if err != nil {
		t.Fatal(err)
	}
	row := func(id, sql string, usage, count int64, at time.Duration) staging.Intent {
		in := sqlInput(sql)
		in.Usage, in.Counters = map[string]int64{"day": usage}, map[string]int64{"actor_tool_10m": count}
		it := storedRow(t, id, in, limits...)
		it.CreatedAt = submitted.Add(at).In(time.FixedZone("", 3600))
		return it
	}
	rows := []staging.Intent{
		row("same", "bound", 5, 0, 5*time.Minute),
		row("usage", "bound", 100, 0, 4*time.Minute),
		row("inspected", "unbound", 5, 0, time.Minute),
		row("counted", "bound", 5, 4, 6*time.Minute),
		row("refused", "drop", 5, 0, time.Hour),
	}
	r := validate(t, active, candidate, rows...)
	if got := fmt.Sprint(idsOf(r.Loosened), r.Loosened.Pairs, idsOf(r.Tightened), r.Tightened.Pairs); got != "[usage inspected] map[deny to allow:1 deny to quarantine:1] [counted] map[allow to approve:1]" {
		t.Errorf("changes: %s", got)
	}
	if r.Replayed != 4 || !maps.Equal(r.Unchanged, map[string]int{"allow": 1}) || !maps.Equal(r.Skipped, map[string]int{release.SkipNoRules: 1}) {
		t.Errorf("replayed %d, unchanged %v, skipped %v", r.Replayed, r.Unchanged, r.Skipped)
	}
	if r.From != submitted.Add(time.Minute) || r.To != submitted.Add(6*time.Minute) {
		t.Errorf("from %s to %s: an action that was skipped proves nothing", r.From, r.To)
	}
	base, err := candidate.Base()
	if err != nil || r.PolicyVersion != candidate.Version() || r.ActiveVersion != active.Version() || r.Base != base || !r.At.IsZero() {
		t.Errorf("report: %+v, %v", r, err)
	}
	if want, err := release.Base(sqlDef(), limits, &inspector.config); err != nil || base != want {
		t.Errorf("base %s, want %s, %v", base, want, err)
	}
	if len(r.Rules) != 3 || !slices.Equal(r.Rules[0].Constants, []release.Constant{{Before: "100", After: "1000"}}) {
		t.Errorf("rules: %+v", r.Rules)
	}
	e := r.Loosened.Examples[1]
	if e.TenantID != "tenant_a" || !slices.Equal(e.Before.Rules, []string{"unbound", "fine"}) || e.Before.Reason != "UNBOUND" ||
		!slices.Equal(e.After.Quarantine, []string{"unbound"}) || !slices.Equal(e.Loosened, []string{"decision"}) {
		t.Errorf("example: %+v", e)
	}

	// Pages give the same report as one list.
	v, err := NewValidation(active, candidate)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range rows {
		if err := v.Replay(t.Context(), []staging.Intent{it}); err != nil {
			t.Fatal(err)
		}
	}
	paged, err := v.Report()
	if err != nil {
		t.Fatal(err)
	}
	r.At, paged.At = submitted, submitted
	text, _, _ := r.Encode()
	if again, _, _ := paged.Encode(); again != text {
		t.Errorf("in pages:\n%s\n%s", again, text)
	}
}

func TestValidationSkipsWhatItDoesNotKnow(t *testing.T) {
	limits := []staging.Limit{dayLimit("day")}
	active := compileLimits(t, limits, rule("over", `usage["day"] > 100`, Deny), rule("fine", `true`, Allow))
	// It would permit everything, so a guess shows up as loosened.
	candidate := compileLimits(t, limits, rule("fine", `usage["day"] >= 0`, Allow))
	facts := func(v any) func(*staging.Intent) {
		return func(it *staging.Intent) {
			raw, _ := json.Marshal(map[string]any{"owner_id": v, "account_active": true})
			it.FactSnapshot = columns.FactSnapshot(raw)
		}
	}
	reservations := func(text string) func(*staging.Intent) {
		return func(it *staging.Intent) { it.Reservations = json.RawMessage(text) }
	}
	replaced := func(old, new string) func(*staging.Intent) {
		return func(it *staging.Intent) {
			it.ActionPayload = json.RawMessage(strings.Replace(string(it.ActionPayload), old, new, 1))
		}
	}
	rehashed := func(edit func(*staging.Intent)) func(*staging.Intent) {
		return func(it *staging.Intent) {
			edit(it)
			var in EvaluationInput
			if err := json.Unmarshal(it.ActionPayload, &in.Envelope); err != nil {
				t.Fatal(err)
			}
			it.ActionHash, _ = in.Envelope.ActionHash()
		}
	}
	for name, tc := range map[string]struct {
		edit func(*staging.Intent)
		want string // empty: replayed
	}{
		"complete":                      {func(*staging.Intent) {}, ""},
		"another state":                 {func(it *staging.Intent) { it.State, it.FailureReason = staging.Rejected, "CALLER_CANCELLED" }, ""},
		"a redacted fact":               {facts("Bearer abcdefgh"), release.SkipRedacted},
		"a redacted fact inside a list": {facts([]any{"a", map[string]any{"password": "x"}}), release.SkipRedacted},
		"facts that were too large":     {facts(strings.Repeat("x", 20<<10)), release.SkipTruncated},
		"no facts":                      {func(it *staging.Intent) { it.FactSnapshot = nil }, release.SkipFacts},
		"a fact that is missing":        {func(it *staging.Intent) { it.FactSnapshot = json.RawMessage(`{"owner_id":"a"}`) }, release.SkipFacts},
		"facts that are no object":      {func(it *staging.Intent) { it.FactSnapshot = json.RawMessage(`null`) }, release.SkipUnreadable},
		"facts that are no JSON":        {func(it *staging.Intent) { it.FactSnapshot = json.RawMessage(`{`) }, release.SkipUnreadable},
		"nothing reserved, as in v0.3":  {reservations(``), release.SkipCounters},
		"another counter":               {reservations(`{"counters":{"actor_tool_1h":1},"limits":[]}`), release.SkipCounters},
		"unreadable reservations":       {reservations(`{"counters":`), release.SkipCounters},
		"no usage, as if refused":       {reservations(`{"counters":{"actor_tool_10m":1}}`), release.SkipUsage},
		"usage of another limit":        {reservations(`{"counters":{"actor_tool_10m":1},"limits":[{"name":"day","spec":"other","before":1}]}`), release.SkipUsage},
		"an overflow":                   {reservations(fmt.Sprintf(`{"counters":{"actor_tool_10m":1},"limits":[{"name":"day","spec":%q,"before":9223372036854775807}]}`, dayLimit("day").Spec())), release.SkipNoRules},
		"no payload":                    {func(it *staging.Intent) { it.ActionPayload = nil }, release.SkipUnreadable},
		"another payload":               {replaced(`"delta":1`, `"delta":2`), release.SkipUnreadable},
		"another version of the tool":   {rehashed(replaced(`"version":"1"`, `"version":"0"`)), release.SkipNoRules},
		"arguments that do not fit":     {rehashed(replaced(`"delta":1`, `"gamma":1`)), release.SkipNoRules},
		"a held slot":                   {func(it *staging.Intent) { it.State, it.FailureReason = staging.Rejected, "DUPLICATE_ACTION" }, release.SkipNoRules},
	} {
		in := sampleInput("alice", "alice", true, 1, 0, false)
		in.Usage = map[string]int64{"day": 500}
		it := storedRow(t, "act_1", in, limits...)
		tc.edit(&it)
		r := validate(t, active, candidate, it)
		if tc.want == "" {
			if r.Loosened.Total != 1 || len(r.Skipped) != 0 {
				t.Errorf("%s: %+v", name, r)
			}
			continue
		}
		if !maps.Equal(r.Skipped, map[string]int{tc.want: 1}) || r.Replayed != 0 || len(r.Unchanged) != 0 || r.Loosened.Total+r.Tightened.Total+r.Relabeled.Total != 0 || !r.From.IsZero() {
			t.Errorf("%s: %+v, want %s", name, r, tc.want)
		}
		if got := fmt.Sprint(r.Findings()); got != "[RULES_LOOSENED PARTIAL NOTHING_REPLAYED]" { // the rule "over" is gone
			t.Errorf("%s: findings %s", name, got)
		}
	}
}

// What is no change, and a reason code that a rule shares with the engine.
func TestValidationIsNotMisledByNames(t *testing.T) {
	compile := func(rules ...string) *Engine {
		return versionOf(t, string(policyOf(rules...)), genericDef(), Options{})
	}
	it := storedRow(t, "act_1", sampleInput("alice", "alice", true, 1, 0, false))
	first, second := ruleText("a", `true`, Allow, ", notify: [ops, chat]"), ruleText("b", `true`, Allow, ", notify: [chat, ops]")
	if r := validate(t, compile(first), compile(strings.Replace(second, "id: b, ", "id: a, ", 1)), it); r.Relabeled.Total != 1 || r.Relabeled.Examples[0].Before.Reason != "A" {
		t.Errorf("another reason: %+v", r)
	}
	if r := validate(t, compile(first), compile(strings.Replace(first, "[ops, chat]", "[chat, ops]", 1)), it); !maps.Equal(r.Unchanged, map[string]int{"allow": 1}) {
		t.Errorf("the order of channels is a change: %+v", r)
	}
	for _, reason := range []string{"LIMIT_OVERFLOW", "EVALUATION_TIMEOUT", "EVALUATION_ERROR"} {
		deny := strings.Replace(ruleText("a", `true`, Deny, ""), "code: A", "code: "+reason, 1)
		if r := validate(t, compile(deny), compile(first), it); r.Loosened.Total != 1 {
			t.Errorf("a rule with the reason %s: %+v", reason, r)
		}
	}
}

// Facts are not stored if the inspection has refused the action before anybody was asked.
func TestARefusedStatementIsNotAMissingFact(t *testing.T) {
	inspector := newInspector(func(string) (inspect.Report, error) { return inspect.Report{}, inspect.FileAccess })
	engine := versionOf(t, string(policyOf(rule("fine", `true`, Allow))), sqlDef(), Options{Inspector: inspector})
	it := storedRow(t, "act_1", sqlInput("x"))
	it.FactSnapshot = nil
	if r := validate(t, engine, engine, it); !maps.Equal(r.Skipped, map[string]int{release.SkipNoRules: 1}) {
		t.Errorf("skipped: %v", r.Skipped)
	}
}

// A fact that nobody asks for any more is missing in production, too.
func TestValidationShowsRulesOnlyTheRequestedFacts(t *testing.T) {
	compile := func(condition string) *Engine {
		return versionOf(t, string(policyOf(rule("r", condition, Allow))), genericDef(), Options{})
	}
	it := storedRow(t, "act_1", sampleInput("alice", "alice", true, 1, 0, false))
	it.FactSnapshot = json.RawMessage(`{"owner_id":"alice","account_active":true,"old":true}`)
	if r := validate(t, compile(`facts["account_active"] == true`), compile(`facts["old"] == true`), it); r.Tightened.Total != 1 || r.Tightened.Examples[0].After.Reason != "EVALUATION_ERROR" {
		t.Errorf("%+v", r)
	}
}

func TestValidationNeedsTheSameBase(t *testing.T) {
	plain := versionOf(t, string(policyOf(rule("r", `true`, Allow))), genericDef(), Options{})
	limited := compileLimits(t, []staging.Limit{dayLimit("day")}, rule("r", `usage["day"] > 1`, Allow))
	if _, err := NewValidation(plain, limited); !errors.Is(err, release.ErrInvalid) {
		t.Errorf("another definition: %v", err)
	}
	if _, err := NewValidation(nil, plain); !errors.Is(err, release.ErrInvalid) {
		t.Errorf("no active policy: %v", err)
	}
}

// Every evaluation is a denial once the context has ended, so half a replay would say
// that the candidate is stricter.
func TestAnInterruptedValidationHasNoReport(t *testing.T) {
	engine := versionOf(t, string(policyOf(rule("r", `true`, Allow))), genericDef(), Options{})
	rows := []staging.Intent{storedRow(t, "act_1", sampleInput("alice", "alice", true, 1, 0, false))}
	v, err := NewValidation(engine, engine)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Replay(t.Context(), rows); err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := v.Replay(ended, rows); !errors.Is(err, context.Canceled) {
		t.Errorf("Replay: %v", err)
	}
	if r, err := v.Report(); !errors.Is(err, context.Canceled) || r != nil {
		t.Errorf("Report: %+v, %v", r, err)
	}
	if err := v.Replay(t.Context(), rows); !errors.Is(err, context.Canceled) {
		t.Errorf("it goes on without the missing actions: %v", err)
	}
}

// The process may stand still during an evaluation. That is no answer of the policy.
func TestATimeoutIsNotAnAnswer(t *testing.T) {
	timeout, failure := Result{Decision: Deny, Reason: "EVALUATION_TIMEOUT"}, Result{Decision: Deny, Reason: "EVALUATION_ERROR"}
	if skip := timeout.unusable(); skip != release.SkipTimeout {
		t.Errorf("a timeout counts as an answer: %q", skip)
	}
	if skip := failure.unusable(); skip != "" {
		t.Errorf("a rule that fails denies in production, too: %q", skip)
	}
}

// Both evaluations of an action together have the time of one. Otherwise the denial for
// lack of time would be compared with the real answer.
func TestAnActionThatTakesTooLongIsSkipped(t *testing.T) {
	engine := versionOf(t, string(policyOf(rule("a", `true`, Allow))), genericDef(), Options{})
	v, err := NewValidation(engine, engine)
	if err != nil {
		t.Fatal(err)
	}
	if v.perAction != maxDuration {
		t.Errorf("an action has %s, one evaluation %s", v.perAction, maxDuration)
	}
	rows := []staging.Intent{storedRow(t, "act_1", sampleInput("alice", "alice", true, 1, 0, false))}
	v.perAction = 0
	if err := v.Replay(t.Context(), rows); err != nil {
		t.Fatal(err)
	}
	v.perAction = time.Minute
	if err := v.Replay(t.Context(), rows); err != nil {
		t.Fatal(err)
	}
	r, err := v.Report()
	if err != nil || !maps.Equal(r.Skipped, map[string]int{release.SkipTimeout: 1}) || !maps.Equal(r.Unchanged, map[string]int{"allow": 1}) || r.Replayed != 1 || r.OutOfTime {
		t.Errorf("%+v, %v", r, err)
	}
}

// When the whole time is up, the report says how many actions are missing.
func TestAValidationThatRunsOutOfTime(t *testing.T) {
	engine := versionOf(t, string(policyOf(rule("a", `true`, Allow))), genericDef(), Options{})
	v, err := NewValidation(engine, engine)
	if err != nil {
		t.Fatal(err)
	}
	it := storedRow(t, "act_1", sampleInput("alice", "alice", true, 1, 0, false))
	v.Found("allow", 5)
	if err := v.Replay(t.Context(), []staging.Intent{it}); err != nil {
		t.Fatal(err)
	}
	late, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if err := v.Replay(late, []staging.Intent{it, it, it}); err != nil {
		t.Fatal(err)
	}
	v.OutOfTime(1)
	r, err := v.Report()
	if err != nil || !r.OutOfTime || !maps.Equal(r.Skipped, map[string]int{release.SkipOutOfTime: 4}) || r.Replayed != 1 || r.Former["allow"] != (release.Former{Found: 5, Replayed: 1}) {
		t.Errorf("%+v, %v", r, err)
	}
}

func TestTheReportHasNoFactsOrArguments(t *testing.T) {
	def := limitedDef()
	compile := func(d Decision) *Engine {
		return versionOf(t, string(policyOf(rule("ask", `facts["owner_id"] != "" && action.arguments["delta"] > 0`, d))), def, Options{})
	}
	in := sampleInput("alice_actor", "owner_fact", true, 987, 654, false)
	r := validate(t, compile(Deny), compile(Allow), storedRow(t, "act_1", in))
	r.At = submitted
	text, _, err := r.Encode()
	if err != nil || r.Loosened.Total != 1 {
		t.Fatalf("%+v, %v", r, err)
	}
	for _, private := range []string{"owner_fact", "987", "654", "alice_actor", "acct_1"} {
		if strings.Contains(text, private) {
			t.Errorf("the report contains %s: %s", private, text)
		}
	}
}

// ---------------------------------------------------------------------------
// Properties

func randomPolicy(r *rand.Rand) string {
	conditions := []string{
		fmt.Sprintf(`action.arguments["delta"] > %d`, r.IntN(4)*100), fmt.Sprintf(`action.arguments["delta"] <= %d`, r.IntN(4)*100),
		fmt.Sprintf(`counters["actor_tool_10m"] >= %d`, r.IntN(3)), fmt.Sprintf(`usage["day"] + action.arguments["delta"] > %d`, r.IntN(4)*100),
		`facts["account_active"] == true`, `context.actor.id != facts["owner_id"]`, `true`, `facts["nobody_knows"] == 1`,
	}
	var rules []string
	for _, id := range r.Perm(6)[:1+r.IntN(5)] {
		condition := conditions[r.IntN(len(conditions)-1+r.IntN(20)/19)] // the last one fails, so it is rare
		if r.IntN(3) == 0 {
			condition += []string{" && ", " || "}[r.IntN(2)] + conditions[r.IntN(len(conditions)-1)]
		}
		d, more := []Decision{Allow, Approve, Quarantine, Deny}[r.IntN(4)], ""
		if d == Approve {
			more = ", approval_route: " + []string{"finance", "security"}[r.IntN(2)] + ", disallow_self_approval: " + fmt.Sprint(r.IntN(2) == 0)
		}
		if r.IntN(3) == 0 {
			more += ", notify: [chat]"
		}
		text := ruleText(fmt.Sprint("r", id), condition, d, more)
		if r.IntN(4) == 0 {
			text = strings.Replace(text, "code: R", "code: X", 1)
		}
		rules = append(rules, text)
	}
	return string(policyOf(append(rules, rule("limit", `usage["day"] > 450`, Deny))...))
}

// mutated changes at most one rule, so that the two policies often agree.
func mutated(r *rand.Rand, text string) string {
	lines := strings.SplitAfter(text, "\n")
	from := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "- {id:") })
	i := from + r.IntN(strings.Count(text, "- {id:"))
	switch r.IntN(4) {
	case 0:
		lines[from], lines[i] = lines[i], lines[from]
	case 1:
		lines[i] = strings.Replace(lines[i], "reason_code: ", "reason_code: M", 1)
	case 2:
		lines[i] = strings.Replace(lines[i], " > ", ">", 1)
	default:
		lines[i] = strings.Replace(lines[i], "disallow_self_approval: true", "disallow_self_approval: false", 1)
	}
	return strings.Join(lines, "")
}

func TestPropertiesOfAValidation(t *testing.T) {
	limits := []staging.Limit{dayLimit("day")}
	r := rand.New(rand.NewPCG(2026, 6))
	var rows []staging.Intent
	for i := range 40 {
		in := sampleInput("alice", []string{"alice", "bob"}[r.IntN(2)], r.IntN(4) > 0, int64(r.IntN(8)*50), int64(r.IntN(3)), false)
		in.Usage = map[string]int64{"day": int64(r.IntN(10) * 50)}
		rows = append(rows, storedRow(t, fmt.Sprint("act_", i), in, limits...))
	}
	set := func(c release.Changes) map[string]bool {
		out := map[string]bool{}
		for _, id := range idsOf(c) {
			out[id] = true
		}
		if len(out) != c.Total {
			t.Fatalf("%d examples of %d", len(out), c.Total)
		}
		return out
	}
	seen := map[string]int{}
	for range 150 {
		textA := randomPolicy(r)
		textB := randomPolicy(r)
		if r.IntN(2) == 0 {
			textB = mutated(r, textA)
		}
		a, b := versionOf(t, textA, limitedDef(), Options{Limits: limits}), versionOf(t, textB, limitedDef(), Options{Limits: limits})

		self := validate(t, a, a, rows...)
		if self.Loosened.Total+self.Tightened.Total+self.Relabeled.Total != 0 || len(self.Rules) != 0 || len(self.Skipped) != 0 || self.Replayed != len(rows) {
			t.Fatalf("a policy differs from itself: %+v\n%s", self, textA)
		}
		ab, ba := validate(t, a, b, rows...), validate(t, b, a, rows...)
		loosened, tightened, back, backTightened := set(ab.Loosened), set(ab.Tightened), set(ba.Loosened), set(ba.Tightened)
		unchanged := 0
		for _, n := range ab.Unchanged {
			unchanged += n
		}
		if ab.Replayed != len(rows) || unchanged+ab.Loosened.Total+ab.Tightened.Total+ab.Relabeled.Total != ab.Replayed {
			t.Fatalf("the kinds do not add up: %+v", ab)
		}
		both := 0
		for _, it := range rows {
			id := it.ActionID
			isBoth := loosened[id] && back[id]
			if isBoth {
				both++
			} else if loosened[id] != backTightened[id] || tightened[id] != back[id] {
				t.Fatalf("%s: %v %v and back %v %v\n%s\n%s", id, loosened[id], tightened[id], back[id], backTightened[id], textA, textB)
			}
		}
		if !maps.Equal(ab.Unchanged, ba.Unchanged) || !maps.Equal(set(ab.Relabeled), set(ba.Relabeled)) {
			t.Fatalf("other labels depend on the direction: %+v %+v", ab, ba)
		}
		for kind, n := range map[string]int{"loosened": len(loosened) - both, "tightened": len(tightened), "both": both, "relabeled": ab.Relabeled.Total, "unchanged": unchanged} {
			seen[kind] += n
		}
		checkRuleChanges(t, ab, ba)

		// The answer has the same routes as the evaluation, which knows them only
		// without a quarantine.
		for _, it := range rows {
			in, skip := a.stored(it)
			if skip != "" {
				t.Fatal(skip)
			}
			res := a.Evaluate(t.Context(), in)
			if answer := a.answer(res); res.Decision == Approve {
				if len(answer.Routes) != len(res.ApprovalRoutes) {
					t.Fatalf("%+v, %+v", answer, res)
				}
				for _, route := range res.ApprovalRoutes {
					if banned, ok := answer.Routes[route]; !ok || banned != res.SelfApprovalDisallowed[route] {
						t.Fatalf("%+v, %+v", answer, res)
					}
				}
			}
		}
	}
	for _, kind := range []string{"loosened", "tightened", "both", "relabeled", "unchanged"} {
		if seen[kind] < 50 {
			t.Errorf("only %d actions are %s", seen[kind], kind)
		}
	}
}

// checkRuleChanges compares both directions, and what the text says with what the
// replay has found: if only labels differ no permission may.
func checkRuleChanges(t *testing.T, ab, ba *release.Report) {
	t.Helper()
	mirror := map[string]string{release.RuleAdded: release.RuleRemoved, release.RuleRemoved: release.RuleAdded,
		release.RuleChanged: release.RuleChanged, release.RulesReordered: release.RulesReordered}
	if len(ab.Rules) != len(ba.Rules) {
		t.Fatalf("%+v\n%+v", ab.Rules, ba.Rules)
	}
	labels := true
	for _, c := range ab.Rules {
		i := slices.IndexFunc(ba.Rules, func(o release.RuleChange) bool {
			return o.RuleID == c.RuleID && o.Kind == mirror[c.Kind] && len(o.Fields) == len(c.Fields) && len(o.Constants) == len(c.Constants) &&
				slices.Equal(o.Reads, c.ReadBefore) && slices.Equal(o.ReadBefore, c.Reads)
		})
		if i < 0 || c.Text == "" {
			t.Fatalf("no mirror of %+v in %+v", c, ba.Rules)
		}
		for _, f := range c.Fields {
			labels = labels && (f.Field == "reason_code" || f.Field == "notify" || f.Field == "condition" && strings.Contains(c.Text, "means the same"))
		}
		labels = labels && (c.Kind == release.RuleChanged || c.Kind == release.RulesReordered)
	}
	// A new rule that asks a person permits more than no rule at all, and an allow rule that
	// failed has denied everything. Only the replay can show both.
	if ab.Loosened.Total > 0 && !slices.ContainsFunc(ab.Rules, func(c release.RuleChange) bool {
		return c.Loosens || c.Kind == release.RuleAdded || strings.Contains(fmt.Sprint(c.Fields), "nobody_knows")
	}) {
		t.Fatalf("no rule of %+v says that the release is weaker: %+v", ab.Rules, ab.Loosened)
	}
	if labels && ab.Loosened.Total+ab.Tightened.Total > 0 {
		t.Fatalf("%+v hide a change of what is permitted: %+v", ab.Rules, ab)
	}
}
