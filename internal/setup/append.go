package setup

import (
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
	"go.yaml.in/yaml/v3"
)

var errBaseline = errors.New("could not preserve the active rules, inspect the gateway and review the baseline")

// Decode the server's document strictly so a newer, unknown feature cannot be
// silently dropped. Never return its source or implementation details to the agent.
func baseline(raw string, dst any) bool {
	if len(raw) > 64<<10 {
		return false
	}
	dec := yaml.NewDecoder(strings.NewReader(raw))
	dec.KnownFields(true)
	return dec.Decode(dst) == nil && dec.Decode(new(any)) == io.EOF
}

func (g *gateway) appendRule(r Request, a registered, tenant string) ([]byte, error) {
	if r.Kind == "watch" {
		var rule watch.Rule
		if parse(r.Input, &rule) != nil || rule.Mandatory || slices.ContainsFunc(rule.Notify, func(n watch.NotifyTarget) bool { return n.IncludeSummary }) {
			return nil, errors.New("expected one tenant watch JSON rule without summary forwarding")
		}
		var item struct {
			Tenant  string `json:"tenant_id"`
			Tool    string `json:"tool"`
			Version string `json:"watch_version"`
			Source  string `json:"watches_yaml"`
		}
		if err := g.call("watches/"+a.Tool, nil, &item); err != nil {
			return nil, err
		}
		var doc watch.Document
		if item.Tenant != tenant || item.Tool != a.Tool || item.Version != a.Watches || !baseline(item.Source, &doc) ||
			doc.Tool.Name != a.Tool || doc.Tool.Version != a.Version {
			return nil, errBaseline
		}
		// The gateway always prepends platform-mandatory rules to a tenant
		// candidate and refuses an attempt to define them in a tenant file.
		doc.Watches = slices.DeleteFunc(doc.Watches, func(w watch.Rule) bool { return w.Mandatory })
		doc.Watches = append(doc.Watches, rule)
		return yaml.Marshal(doc)
	}

	var rule policy.Rule
	if parse(r.Input, &rule) != nil || rule.ID == "" || rule.Decision == "" {
		return nil, errors.New("expected one policy JSON rule with id and decision")
	}
	var active struct {
		Items []struct {
			Tool        string `json:"tool"`
			Version     string `json:"policy_version"`
			Source      string `json:"yaml"`
			Unavailable bool   `json:"unavailable"`
		} `json:"policies"`
	}
	if err := g.call("policies/active", nil, &active); err != nil {
		return nil, err
	}
	for _, item := range active.Items {
		if item.Tool != a.Tool {
			continue
		}
		var doc policy.Document
		if item.Unavailable || item.Version != a.Policy || !baseline(item.Source, &doc) || len(doc.Policies) != a.RuleCount {
			return nil, errBaseline
		}
		// A file on disk may have changed since the running engine loaded it.
		// Verify the normalized document still compiles to the live version.
		raw, err := yaml.Marshal(doc)
		if err != nil {
			return nil, errBaseline
		}
		var v validation
		if err := g.call("policies/validate", map[string]string{"tool": a.Tool, "yaml": string(raw)}, &v); err != nil {
			return nil, err
		}
		if !v.Valid || v.Tool != a.Tool || v.PolicyVersion != a.Policy {
			return nil, errBaseline
		}
		doc.Policies = append(doc.Policies, rule)
		return yaml.Marshal(doc)
	}
	return nil, errBaseline
}
