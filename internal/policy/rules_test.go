package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// ruleText is a rule in flow style. more holds further keys.
func ruleText(id, condition string, decision Decision, more string) string {
	return fmt.Sprintf("  - {id: %s, condition: '%s', decision: %s, reason_code: %s%s}\n", id, condition, decision, strings.ToUpper(id), more)
}

func changesOf(t *testing.T, before, after string, opts Options) []release.RuleChange {
	t.Helper()
	return RuleChanges(versionOf(t, string(policyOf(before)), limitedDef(), opts), versionOf(t, string(policyOf(after)), limitedDef(), opts))
}

func TestRuleChanges(t *testing.T) {
	const finance = ", approval_route: finance"
	keep := rule("keep", `true`, Allow)
	for name, tc := range map[string]struct {
		before, after string
		fields        string // field:before>after
		text          string
	}{
		"a new deny rule": {"", ruleText("r", `action.arguments["delta"] > 5`, Deny, ""),
			`[decision:>deny condition:>action.arguments["delta"] > 5 reason_code:>R]`,
			`New rule: it denies the actions that it applies to. It looks at action.arguments["delta"].`},
		"a new allow rule": {"", ruleText("r", `true`, Allow, ""),
			`[decision:>allow condition:>true reason_code:>R]`,
			`New rule: it allows the actions that it applies to, unless a stricter rule applies. What no rule applied to was denied before.`},
		"a new approve rule": {"", ruleText("r", `true`, Approve, finance+", disallow_self_approval: true, notify: [ops, chat]"),
			`[decision:>approve condition:>true reason_code:>R approval_route:>finance disallow_self_approval:>true notify:>chat, ops]`,
			`New rule: it asks for an approval on route finance for the actions that it applies to, unless a stricter rule applies. What no rule applied to was denied before.`},
		"a new quarantine rule": {"", ruleText("r", `true`, Quarantine, ""),
			`[decision:>quarantine condition:>true reason_code:>R]`,
			`New rule: it quarantines the actions that it applies to, unless a stricter rule applies. What no rule applied to was denied before.`},
		"a rule that is gone": {ruleText("r", `counters["actor_tool_10m"] > 5`, Deny, ""), "",
			`[decision:deny> condition:counters["actor_tool_10m"] > 5> reason_code:R>]`,
			`Removed: it denied actions. The other rules decide about them now, and what no rule applies to is denied.`},
		"an approve rule that is gone": {ruleText("r", `true`, Approve, finance), "",
			`[decision:approve> condition:true> reason_code:R> approval_route:finance> disallow_self_approval:false>]`,
			`Removed: it asked for an approval on route finance. The other rules decide about them now, and what no rule applies to is denied.`},
		"a weaker decision": {ruleText("r", `true`, Deny, ""), ruleText("r", `true`, Approve, finance),
			`[decision:deny>approve approval_route:>finance disallow_self_approval:>false]`,
			`It asks for an approval on route finance now. Before, it denied, which is stricter.`},
		"a stricter decision": {ruleText("r", `true`, Allow, ""), ruleText("r", `true`, Quarantine, ""),
			`[decision:allow>quarantine]`,
			`It quarantines now. Before, it allowed, which is weaker.`},
		"another amount": {ruleText("r", `action.arguments["delta"] > 500 && facts["owner_id"] != "root"`, Deny, ""), ruleText("r", `action.arguments["delta"] > 5000 && facts["owner_id"] != "root"`, Deny, ""),
			`[condition:action.arguments["delta"] > 500 && facts["owner_id"] != "root">action.arguments["delta"] > 5000 && facts["owner_id"] != "root"]`,
			`Where its condition said 500 it says 5000 now.`},
		"another operator": {ruleText("r", `action.arguments["delta"] > 500`, Deny, ""), ruleText("r", `action.arguments["delta"] >= 500`, Deny, ""),
			`[condition:action.arguments["delta"] > 500>action.arguments["delta"] >= 500]`,
			`It applies to other actions than before.`},
		"another fact": {ruleText("r", `facts["owner_id"] == "root"`, Deny, ""), ruleText("r", `facts["owner_id"] == "root" && context.actor.id != facts["other"]`, Deny, ""),
			`[condition:facts["owner_id"] == "root">facts["owner_id"] == "root" && context.actor.id != facts["other"]]`,
			`It applies to other actions than before. It also looks at context.actor.id, facts["other"].`},
		"another layout": {ruleText("r", `action.arguments["delta"]>500`, Deny, ""), ruleText("r", `(action.arguments["delta"]) > 500`, Deny, ""),
			`[condition:action.arguments["delta"]>500>(action.arguments["delta"]) > 500]`,
			`Its condition is written differently but means the same.`},
		"required facts": {"  - {id: r, require: [account_active], reason_code: R}\n", "  - {id: r, require: [owner_id], reason_code: R}\n",
			`[require:account_active>owner_id]`,
			`It applies to other actions than before. It also looks at facts["owner_id"]. It does not look at facts["account_active"] any more.`},
		"another order of required facts": {"  - {id: r, require: [account_active, owner_id], reason_code: R}\n", "  - {id: r, require: [owner_id, account_active], reason_code: R}\n", `[]`, ""},
		"a condition instead of facts": {"  - {id: r, require: [account_active], reason_code: R}\n", ruleText("r", `facts["account_active"] != true`, Deny, ""),
			`[condition:>facts["account_active"] != true require:account_active>]`,
			`It applies to other actions than before.`},
		"another route": {ruleText("r", `true`, Approve, finance), ruleText("r", `true`, Approve, ", approval_route: security"),
			`[approval_route:finance>security]`, `It asks route security instead of finance.`},
		"own approval": {ruleText("r", `true`, Approve, finance+", disallow_self_approval: true"), ruleText("r", `true`, Approve, finance),
			`[disallow_self_approval:true>false]`, `Requesters may approve their own actions on this route now, unless a bundle forbids it.`},
		"no own approval": {ruleText("r", `true`, Approve, finance), ruleText("r", `true`, Approve, finance+", disallow_self_approval: true"),
			`[disallow_self_approval:false>true]`, `Requesters may not approve their own actions on this route any more.`},
		"labels": {strings.Replace(ruleText("r", `true`, Allow, ", notify: [ops]"), "code: R", "code: OLD", 1), ruleText("r", `true`, Allow, ""),
			`[reason_code:OLD>R notify:ops>]`, `Its reason code is R instead of OLD. It notifies nobody instead of ops.`},
		"channels in another order": {ruleText("r", `true`, Allow, ", notify: [a, b, a]"), ruleText("r", `true`, Allow, ", notify: [b, a]"), `[]`, ""},
		"nothing":                   {ruleText("r", `true`, Allow, ""), rule("r", `true`, Allow), `[]`, ""},
	} {
		changes := changesOf(t, keep+tc.before, keep+tc.after, Options{})
		if len(changes) == 0 && tc.fields == "[]" {
			continue
		}
		if len(changes) != 1 {
			t.Errorf("%s: %+v", name, changes)
			continue
		}
		var fields []string
		for _, f := range changes[0].Fields {
			fields = append(fields, f.Field+":"+f.Before+">"+f.After)
		}
		kind := release.RuleChanged
		if tc.before == "" {
			kind = release.RuleAdded
		} else if tc.after == "" {
			kind = release.RuleRemoved
		}
		if c := changes[0]; fmt.Sprint(fields) != tc.fields || c.Text != tc.text || c.RuleID != "r" || c.Kind != kind {
			t.Errorf("%s: %s %s\n got %v\nwant %s\n got %s\nwant %s", name, c.RuleID, c.Kind, fields, tc.fields, c.Text, tc.text)
		}
	}
}

func TestChangedConstants(t *testing.T) {
	for _, tc := range []struct{ before, after, want string }{
		{`action.arguments["delta"] > 500`, `action.arguments["delta"] > 5000`, "[{500 5000}]"},
		{`action.arguments["delta"] > 5 || counters["actor_tool_10m"] > 5`, `action.arguments["delta"] > 6 || counters["actor_tool_10m"] > 6`, "[{5 6}]"},
		{`action.arguments["delta"] > 5 || counters["actor_tool_10m"] > 5`, `action.arguments["delta"] > 6 || counters["actor_tool_10m"] > 7`, "[{5 6} {5 7}]"},
		{`context.actor.id in ["a", "b"]`, `context.actor.id in ["a", "c"]`, `[{"b" "c"}]`},
		{`facts["owner_id"] == "a"`, `facts["account_active"] == "a"`, `[{"owner_id" "account_active"}]`},
		{`facts["x"] == 5`, `facts["x"] == 5.0`, "[{5 (int) 5 (double)}]"},
		{`facts["x"] == -5`, `facts["x"] == 5`, "[{-5 5}]"},
		{`facts["x"] == true`, `facts["x"] == "true"`, `[{true "true"}]`},
		{`facts.x == 1`, `facts.x == 2`, "[{1 2}]"},
		// Something else changed, too, so the constants alone would hide it.
		{`action.arguments["delta"] > 500`, `action.arguments["delta"] >= 5000`, "[]"},
		{`action.arguments["delta"] > 500`, `!(action.arguments["delta"] > 5000)`, "[]"},
		{`action.arguments["delta"] > 500`, `counters["delta"] > 500`, "[]"},
		{`facts.x == 1`, `facts.y == 1`, "[]"},
		{`context.actor.id in ["a"]`, `context.actor.id in ["a", "b"]`, "[]"},
		{`{"a": 1}["a"] == 1`, `{"a": 1}["a"] == 2`, "[]"}, // not worth it
		{`true`, `true || true`, "[]"},
	} {
		changes := changesOf(t, rule("r", tc.before, Allow), rule("r", tc.after, Allow), Options{})
		if len(changes) != 1 || fmt.Sprint(changes[0].Constants) != tc.want {
			t.Errorf("%s -> %s: %+v, want %s", tc.before, tc.after, changes, tc.want)
			continue
		}
		if strings.Contains(changes[0].Text, "means the same") || (tc.want == "[]") != strings.Contains(changes[0].Text, "other actions") {
			t.Errorf("%s -> %s: %s", tc.before, tc.after, changes[0].Text)
		}
	}
}

func TestWhatARuleReads(t *testing.T) {
	opts := Options{Limits: []staging.Limit{dayLimit("day")}}
	unread := rule("limit", `usage["day"] > 1`, Deny)
	changes := changesOf(t, unread, unread+rule("r", `usage["day"] + action.arguments["delta"] > 5 && facts.owner_id == "a" && !idempotency_key_seen && facts["owner" + "_id"] != "" && facts.owner_id != "b"`, Allow), opts)
	if want := []string{`action.arguments["delta"]`, "facts", "facts.owner_id", "idempotency_key_seen", `usage["day"]`}; len(changes) != 1 || !slices.Equal(changes[0].Reads, want) || changes[0].ReadBefore != nil {
		t.Errorf("reads: %+v, want %v", changes, want)
	}
	back := changesOf(t, unread+rule("r", `facts["owner_id"] == "a"`, Allow), unread, opts)
	if len(back) != 1 || !slices.Equal(back[0].ReadBefore, []string{`facts["owner_id"]`}) || back[0].Reads != nil {
		t.Errorf("read before: %+v", back)
	}
}

func TestTheOrderOfRules(t *testing.T) {
	a, b, c, d := rule("a", `true`, Allow), rule("b", `true`, Allow), rule("c", `true`, Allow), rule("d", `true`, Allow)
	kinds := func(changes []release.RuleChange) (out []string) {
		for _, c := range changes {
			out = append(out, c.RuleID+" "+c.Kind)
		}
		return out
	}
	for _, tc := range []struct{ before, after, want string }{
		{a + b + c, a + b + c, "[]"},
		{a + b, b + a, "[ reordered]"},
		{a + b + c, d + a + c, "[d added b removed]"},
		{a + b + c, c + d + a, "[d added b removed  reordered]"},
	} {
		if got := kinds(changesOf(t, tc.before, tc.after, Options{})); fmt.Sprint(got) != tc.want {
			t.Errorf("%v, want %s", got, tc.want)
		}
	}
}

// A document that forbids own approval says it for every approve rule.
func TestTheDocumentForbidsOwnApproval(t *testing.T) {
	open := string(policyOf(rule("ask", `true`, Approve), rule("ok", `true`, Allow)))
	banned := "disallow_self_approval: true\n" + open
	changes := RuleChanges(versionOf(t, banned, limitedDef(), Options{}), versionOf(t, open, limitedDef(), Options{}))
	if len(changes) != 1 || changes[0].RuleID != "ask" || len(changes[0].Fields) != 1 || changes[0].Fields[0] != (release.FieldChange{Field: "disallow_self_approval", Before: "true", After: "false"}) {
		t.Errorf("%+v", changes)
	}
}

func TestRulesThatLoosen(t *testing.T) {
	const small, large = `action.arguments["delta"] > 5`, `action.arguments["delta"] > 500`
	ask := func(condition, route string, banned bool) string {
		return ruleText("r", condition, Approve, fmt.Sprintf(", approval_route: %s, disallow_self_approval: %t", route, banned))
	}
	plain := func(d Decision, condition string) string { return ruleText("r", condition, d, "") }
	for name, tc := range map[string]struct {
		before, after string
		want          bool
	}{
		"no deny rule any more":       {plain(Deny, small), "", true},
		"no quarantine any more":      {plain(Quarantine, small), "", true},
		"no approval any more":        {ask(small, "ops", false), "", true},
		"no allow rule any more":      {plain(Allow, small), "", true}, // without its error nothing is refused any more
		"a new allow rule":            {"", plain(Allow, small), true},
		"a new approve rule":          {"", ask(small, "ops", false), false},
		"a new quarantine rule":       {"", plain(Quarantine, small), false},
		"a new deny rule":             {"", plain(Deny, small), false},
		"deny to quarantine":          {plain(Deny, small), plain(Quarantine, small), true},
		"quarantine to approve":       {plain(Quarantine, small), ask(small, "ops", true), true},
		"approve to allow":            {ask(small, "ops", false), plain(Allow, small), true},
		"allow to deny":               {plain(Allow, small), plain(Deny, small), false},
		"allow to approve":            {plain(Allow, small), ask(small, "ops", false), false},
		"approve to deny":             {ask(small, "ops", true), plain(Deny, small), false},
		"approve to quarantine":       {ask(small, "ops", false), plain(Quarantine, small), true}, // whoever releases it needs no approval
		"fewer denied":                {plain(Deny, small), plain(Deny, large), true},
		"more denied":                 {plain(Deny, large), plain(Deny, small), true}, // nobody can tell that from the text
		"another approval threshold":  {ask(small, "ops", false), ask(large, "ops", false), true},
		"another quarantine":          {plain(Quarantine, small), plain(Quarantine, large), true},
		"denied for something else":   {ask(small, "ops", false), plain(Deny, large), true},
		"allowed for something else":  {plain(Allow, small), plain(Allow, large), true},
		"allow to deny something":     {plain(Allow, small), plain(Deny, large), false},
		"the same condition, spelled": {plain(Deny, small), plain(Deny, `(action.arguments["delta"])>5`), true},
		"other required facts":        {"  - {id: r, require: [account_active, owner_id], reason_code: R}\n", "  - {id: r, require: [owner_id], reason_code: R}\n", true},
		"another route":               {ask(small, "ops", false), ask(small, "finance", false), true},
		"own approval":                {ask(small, "ops", true), ask(small, "ops", false), true},
		"no own approval":             {ask(small, "ops", false), ask(small, "ops", true), false},
		"another label":               {plain(Deny, small), strings.Replace(plain(Deny, small), "code: R", "code: X", 1), false},
	} {
		changes := changesOf(t, rule("keep", `true`, Allow)+tc.before, rule("keep", `true`, Allow)+tc.after, Options{})
		if len(changes) != 1 || changes[0].Loosens != tc.want {
			t.Errorf("%s: %+v, want %v", name, changes, tc.want)
		}
	}
	other := func(rules ...string) string { return strings.Join(rules, "") }
	first, second := ruleText("a", small, Deny, ""), ruleText("b", large, Deny, "")
	if changes := changesOf(t, other(first, second), other(second, first), Options{}); len(changes) != 1 || changes[0].Loosens {
		t.Errorf("another order: %+v", changes)
	}
}
