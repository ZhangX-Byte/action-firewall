package policy

import (
	"os"
	"reflect"
	"testing"
	"time"
)

// FuzzCompile compiles any text as a policy. What compiles has one version, answers the same
// action in the same way, and never allows what one of its rules denies.
func FuzzCompile(f *testing.F) {
	f.Add([]byte(genericPolicy))
	f.Add([]byte("tool: {name: adjust_budget, version: '1'}\ndisallow_self_approval: true\npolicies:\n- {id: a, condition: 'true', decision: approve, reason_code: A, approval_route: ops, notify: [x]}\n- {id: b, condition: 'facts[\"owner_id\"].matches(\"^(a+)+$\")', decision: deny, reason_code: B}\n"))
	f.Add([]byte("tool: &t {name: adjust_budget, version: '1'}\npolicies:\n- &r {id: a, condition: 'action.arguments[\"delta\"] > 1', decision: allow, reason_code: A}\n- {<<: *r, id: b, decision: quarantine}\n"))
	for _, name := range []string{"../../policies/refund.yaml", "../../blueprints/team-sql-write.yaml"} {
		text, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		def := genericDef()
		began := time.Now()
		e, err := Compile(text, def)
		if took := time.Since(began); took > 20*time.Second {
			t.Fatalf("%d bytes took %s to compile", len(text), took)
		}
		if err != nil {
			return
		}
		again, err := Compile(text, def)
		if err != nil || again.Version() != e.Version() || e.Version() == "" || e.Count() == 0 || !reflect.DeepEqual(e.RuleSummaries(), again.RuleSummaries()) {
			t.Fatalf("compiled twice: %q and %q, %v", e.Version(), again.Version(), err)
		}
		for _, in := range []EvaluationInput{sampleInput("alice", "alice", true, 10, 0, false), sampleInput("alice", "bob", false, 1<<40, 9, true)} {
			first, second := e.Evaluate(t.Context(), in), again.Evaluate(t.Context(), in)
			if first.Reason != ReasonTimeout && second.Reason != ReasonTimeout && !reflect.DeepEqual(first, second) {
				t.Fatalf("one action, two answers: %+v and %+v", first, second)
			}
			if priority[first.Decision] == 0 || first.PolicyVersion != e.Version() {
				t.Fatalf("no answer: %+v", first)
			}
			allowed := false
			for _, hit := range first.Hits {
				if priority[hit.Decision] > priority[first.Decision] {
					t.Fatalf("%s says %s, the policy %s", hit.RuleID, hit.Decision, first.Decision)
				}
				allowed = allowed || hit.Decision == Allow
			}
			if first.Decision == Allow && !allowed {
				t.Fatalf("no rule allows it: %+v", first)
			}
		}
	})
}
