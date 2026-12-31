package ruleyaml_test

import (
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ruleyaml"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
	"go.yaml.in/yaml/v3"
)

func TestAppendKeepsPolicyDefaults(t *testing.T) {
	for _, rules := range []string{
		`policies: [{id: old, decision: approve, reason_code: OLD, approval_route: ops, condition: 'true', disallow_self_approval: false}] # retained`,
		"policies:\n- id: old # retained\n  decision: approve\n  reason_code: OLD\n  approval_route: ops\n  disallow_self_approval: false\n  condition: 'true'\n...\n",
	} {
		source := "tool: {name: test, version: '1'}\ndisallow_self_approval: true\n" + rules
		out, err := ruleyaml.Append(source, "policies", policy.Rule{ID: "next", Decision: policy.Deny, Condition: "true", Reason: "NEXT"}, nil)
		var doc policy.Document
		if err != nil || yaml.Unmarshal(out, &doc) != nil || len(doc.Policies) != 2 || !doc.DisallowSelfApproval ||
			doc.Policies[0].DisallowSelfApproval == nil || *doc.Policies[0].DisallowSelfApproval || !strings.Contains(string(out), "# retained") {
			t.Fatal(err, string(out))
		}
	}
}

func TestAppendTenantWatch(t *testing.T) {
	source := `tool: {name: credit, version: '1'}
watches:
  - {id: platform, mandatory: true, name: Platform, condition: 'true', severity: high}
  - id: old # keep this
    name: Existing
    condition: 'facts["risk"] == true'
    severity: high
    notify: [{channel: ops, include_summary: true}]
`
	out, err := ruleyaml.Append(source, "watches", watch.Rule{ID: "new", Name: "New", Condition: "true", Severity: watch.SeverityWarning}, func(r watch.Rule) bool { return !r.Mandatory })
	var doc watch.Document
	if err != nil || yaml.Unmarshal(out, &doc) != nil || len(doc.Watches) != 2 || doc.Watches[0].ID != "old" ||
		!doc.Watches[0].Notify[0].IncludeSummary || !strings.Contains(string(out), "# keep this") || strings.Contains(string(out), "platform") {
		t.Fatal(err, string(out))
	}
}
