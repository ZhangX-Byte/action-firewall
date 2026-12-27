package policy

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	celast "cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
)

// RuleChanges describes how the rules of two policies for the same tool differ (ADR
// 0001 section 11): the new policy from top to bottom, then the rules that are gone.
// Replayed actions show only what happened in the last days, this shows the rest.
func RuleChanges(before, after *Engine) []release.RuleChange {
	old := map[string]*compiledRule{}
	for i := range before.rules {
		old[before.rules[i].ID] = &before.rules[i]
	}
	var out []release.RuleChange
	var order, oldOrder []string // of the rules that both have
	for i := range after.rules {
		r := &after.rules[i]
		was := old[r.ID]
		if was != nil {
			order = append(order, r.ID)
		}
		if c := ruleChange(was, r); len(c.Fields) > 0 {
			out = append(out, c)
		}
	}
	for i := range before.rules {
		r := &before.rules[i]
		if slices.Contains(order, r.ID) {
			oldOrder = append(oldOrder, r.ID)
		} else {
			out = append(out, ruleChange(r, nil))
		}
	}
	if !slices.Equal(order, oldOrder) {
		out = append(out, release.RuleChange{Kind: release.RulesReordered,
			Text: "The rules are in another order. Of several with the same decision the first one gives the reason code."})
	}
	return out
}

// ruleFields are the keys of a rule in the policy file, in the order of a report.
var ruleFields = []string{"decision", "condition", "require", "reason_code", "approval_route", "disallow_self_approval", "notify"}

// fields leaves out what has no meaning, such as the order of channels.
func (r *compiledRule) fields() map[string]string {
	if r == nil {
		return nil
	}
	sorted := func(list []string) string {
		list = slices.Clone(list)
		slices.Sort(list)
		return strings.Join(slices.Compact(list), ", ")
	}
	out := map[string]string{"decision": string(r.Decision), "condition": strings.TrimSpace(r.Condition), "require": sorted(r.Require),
		"reason_code": r.Reason, "approval_route": r.reviewers(), "notify": sorted(r.notify)}
	if r.Decision == Approve {
		out["disallow_self_approval"] = strconv.FormatBool(r.disallowSelfApproval)
	}
	return out
}

// ruleChange compares two rules, one of which may be nil. Without a difference it has
// no fields.
func ruleChange(before, after *compiledRule) release.RuleChange {
	was, is := before.fields(), after.fields()
	var c release.RuleChange
	changed := map[string]bool{}
	for _, name := range ruleFields {
		if was[name] != is[name] {
			changed[name] = true
			c.Fields = append(c.Fields, release.FieldChange{Field: name, Before: was[name], After: is[name]})
		}
	}
	read, reads := before.reads(), after.reads()
	c.Reads, c.ReadBefore = without(reads, read), without(read, reads)
	var text []string
	say := func(format string, args ...any) { text = append(text, fmt.Sprintf(format, args...)) }
	switch {
	case before == nil:
		c.RuleID, c.Kind = after.ID, release.RuleAdded
		if after.Decision == Deny {
			say("New rule: it denies the actions that it applies to.")
		} else {
			say("New rule: it %s the actions that it applies to, unless a stricter rule applies. What no rule applied to was denied before.", after.does(" for"))
		}
		if len(c.Reads) > 0 {
			say("It looks at %s.", strings.Join(c.Reads, ", "))
		}
	case after == nil:
		c.RuleID, c.Kind = before.ID, release.RuleRemoved
		object := " actions"
		if before.Decision == Approve {
			object = ""
		}
		say("Removed: it %s%s. The other rules decide about them now, and what no rule applies to is denied.", before.did(), object)
	default:
		c.RuleID, c.Kind = after.ID, release.RuleChanged
		if changed["decision"] {
			than := "weaker"
			if priority[before.Decision] > priority[after.Decision] {
				than = "stricter"
			}
			say("It %s now. Before, it %s, which is %s.", after.does(""), before.did(), than)
		}
		if changed["condition"] || changed["require"] {
			explainCondition(&c, before, after, say)
		}
		if before.Decision == Approve && after.Decision == Approve {
			if changed["approval_route"] {
				say("It asks route %s instead of %s.", after.reviewers(), before.reviewers())
			}
			switch {
			case !changed["disallow_self_approval"]:
			case after.disallowSelfApproval:
				say("Requesters may not approve their own actions on this route any more.")
			default:
				say("Requesters may approve their own actions on this route now, unless a bundle forbids it.")
			}
		}
		if changed["reason_code"] {
			say("Its reason code is %s instead of %s.", after.Reason, before.Reason)
		}
		if changed["notify"] {
			say("It notifies %s instead of %s.", orNobody(is["notify"]), orNobody(was["notify"]))
		}
	}
	c.Text = strings.Join(text, " ")
	c.Loosens = loosens(before, after, changed)
	return c
}

// loosens reads the texts only: whether a rule that got another condition applies to more
// or to fewer actions is nothing that a program can tell. A new rule that asks for an
// approval or quarantines is not reported, although no rule may have permitted these
// actions before: it permits nothing without a person.
func loosens(before, after *compiledRule, changed map[string]bool) bool {
	switch {
	case after == nil:
		return true // that of an allow rule may have been the error that refused everything
	case before == nil:
		return after.Decision == Allow
	case priority[after.Decision] < priority[before.Decision]:
		return true
	case (changed["condition"] || changed["require"]) && !(before.Decision == Allow && after.Decision == Deny):
		return true
	case before.Decision == Approve && after.Decision != Deny:
		return changed["approval_route"] || before.disallowSelfApproval && !after.disallowSelfApproval
	}
	return false
}

func (r *compiledRule) does(link string) string {
	switch r.Decision {
	case Allow:
		return "allows"
	case Approve:
		return "asks for an approval on route " + r.reviewers() + link
	case Quarantine:
		return "quarantines"
	}
	return "denies"
}

func (r *compiledRule) did() string {
	switch r.Decision {
	case Allow:
		return "allowed"
	case Approve:
		return "asked for an approval on route " + r.reviewers()
	case Quarantine:
		return "quarantined"
	}
	return "denied"
}

func orNobody(list string) string {
	if list == "" {
		return "nobody"
	}
	return list
}

// explainCondition finds the constants that differ, if nothing else does.
func explainCondition(c *release.RuleChange, before, after *compiledRule, say func(string, ...any)) {
	var constants []release.Constant
	same := before.Condition != "" && after.Condition != "" && sameShape(before.ast.NativeRep().Expr(), after.ast.NativeRep().Expr(), &constants)
	switch {
	case same && len(constants) == 0:
		say("Its condition is written differently but means the same.")
		return
	case same:
		c.Constants = constants
		for _, k := range constants {
			say("Where its condition said %s it says %s now.", k.Before, k.After)
		}
		return
	}
	say("It applies to other actions than before.")
	if len(c.Reads) > 0 {
		say("It also looks at %s.", strings.Join(c.Reads, ", "))
	}
	if len(c.ReadBefore) > 0 {
		say("It does not look at %s any more.", strings.Join(c.ReadBefore, ", "))
	}
}

// sameShape reports whether two conditions differ in nothing but constants, and adds
// those to found. It says no to whatever it does not know.
func sameShape(a, b celast.Expr, found *[]release.Constant) bool {
	if a.Kind() != b.Kind() {
		return false
	}
	switch a.Kind() {
	case celast.LiteralKind:
		x, y := a.AsLiteral(), b.AsLiteral()
		if x.Type() == y.Type() && x.Equal(y) == types.True {
			return true
		}
		k := release.Constant{Before: literal(x), After: literal(y)}
		if k.Before == k.After { // 5 and 5.0
			k.Before, k.After = k.Before+" ("+x.Type().TypeName()+")", k.After+" ("+y.Type().TypeName()+")"
		}
		if !slices.Contains(*found, k) {
			*found = append(*found, k)
		}
		return true
	case celast.IdentKind:
		return a.AsIdent() == b.AsIdent()
	case celast.SelectKind:
		x, y := a.AsSelect(), b.AsSelect()
		return x.FieldName() == y.FieldName() && x.IsTestOnly() == y.IsTestOnly() && sameShape(x.Operand(), y.Operand(), found)
	case celast.CallKind:
		x, y := a.AsCall(), b.AsCall()
		return x.FunctionName() == y.FunctionName() && !x.IsMemberFunction() && !y.IsMemberFunction() && sameShapes(x.Args(), y.Args(), found)
	case celast.ListKind:
		return sameShapes(a.AsList().Elements(), b.AsList().Elements(), found)
	}
	return false
}

func sameShapes(a, b []celast.Expr, found *[]release.Constant) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !sameShape(a[i], b[i], found) {
			return false
		}
	}
	return true
}

func literal(v ref.Val) string {
	if s, ok := v.Value().(string); ok {
		return strconv.Quote(s)
	}
	return fmt.Sprint(v.Value())
}

// reads lists the values that a condition looks at, as they are written there.
func (r *compiledRule) reads() []string {
	if r == nil {
		return nil
	}
	var out []string
	for _, e := range celast.MatchDescendants(celast.NavigateAST(r.ast.NativeRep()), celast.KindMatcher(celast.IdentKind)) {
		name := strings.TrimPrefix(e.AsIdent(), ".")
		if key, ok := indexedBy(e); ok {
			name += "[" + strconv.Quote(key) + "]"
		} else if parent, ok := e.Parent(); ok && parent.Kind() == celast.SelectKind {
			name += "." + parent.AsSelect().FieldName()
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func without(list, other []string) (out []string) {
	for _, s := range list {
		if !slices.Contains(other, s) {
			out = append(out, s)
		}
	}
	return out
}
