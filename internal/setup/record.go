package setup

import (
	"errors"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/release"
)

// Never return the gateway's policy, watch text or individual records to a
// model. Only the typed change supplied by the user and aggregate counts leave
// this adapter. The server compiles the rule against the actual record.
func (g *gateway) fromRecord(r Request, m meta, a registered) (any, error) {
	var fields map[string]string
	if parse(r.Input, &fields) != nil || r.Handoff == nil && !idPattern.MatchString(fields["id"]) {
		return nil, errors.New("expected one JSON rule change with an id")
	}
	if r.Handoff != nil {
		_, id := fields["id"]
		_, name := fields["name"]
		if id || name || fields["kind"] != r.Handoff.Kind || fields["channel"] != "" && !r.Handoff.Notify {
			return nil, errHandoff
		}
	}
	change := map[string]any{}
	for k, v := range fields {
		switch k {
		case "id", "kind", "source", "field", "operator", "value", "currency", "member", "route", "channel", "name":
			if !validText(v, 128) {
				return nil, errors.New("invalid change field")
			}
			change[k] = v
		default:
			return nil, errors.New("unexpected change field")
		}
	}
	if (fields["kind"] == "watch") != (r.Kind == "watch") {
		return nil, errors.New("rule kind does not match the selected track")
	}
	if r.Kind == "watch" {
		var current struct {
			Tenant  string  `json:"tenant_id"`
			Tool    string  `json:"tool"`
			Version string  `json:"watch_version"`
			Seq     *uint64 `json:"seq"`
		}
		if err := g.call("watches/"+r.Tool, nil, &current); err != nil {
			return nil, err
		}
		if current.Tenant != m.Who.Tenant || current.Tool != r.Tool || current.Seq == nil || current.Version == "" {
			return nil, errBaseline
		}
		change["watch_version"], change["watch_seq"] = current.Version, *current.Seq
	}
	body := map[string]any{"tool": r.Tool, "action_id": r.FromRecord, "policy_version": a.Policy, "policy_seq": a.Seq, "change": change}
	if r.Handoff != nil {
		delete(body, "action_id")
		body["handoff"] = true
	}
	var key, original string
	if r.Command == "apply" && r.Kind == "policy" {
		var ok bool
		key, original, ok = strings.Cut(r.Confirm, ".")
		if !ok || !idPattern.MatchString(original) || !a.CanRelease {
			return nil, errBaseline
		}
	}
	confirmation := func(scope, yaml, handoff string) string {
		if r.Handoff != nil {
			return digest("handoff", g.origin, m, r.Tool, r.Handoff, a.Policy, a.Seq, change, scope, yaml, handoff)
		}
		return digest("from-record", g.origin, m, r.Tool, r.FromRecord, a.Policy, a.Seq, change, scope, yaml)
	}
	if original != "" {
		body["confirm_preview_id"] = original
	}
	var p struct {
		Tenant   string          `json:"tenant_id"`
		Tool     string          `json:"tool"`
		Scope    string          `json:"scope"`
		YAML     string          `json:"yaml"`
		ID       string          `json:"preview_id"`
		Handoff  string          `json:"handoff_id"`
		Days     int             `json:"window_days"`
		Findings []string        `json:"findings"`
		Report   *release.Report `json:"report"`
		Watch    *struct {
			Days      int            `json:"window_days"`
			Total     int            `json:"total_samples"`
			Replayed  *int           `json:"replayed_samples"`
			Decisions *int           `json:"business_decisions_changed"`
			Added     int            `json:"alerts_added"`
			Errors    int            `json:"evaluation_errors"`
			Skipped   map[string]int `json:"skipped_samples,omitempty"`
			Findings  []string       `json:"findings,omitempty"`
		} `json:"watch"`
	}
	if err := g.call("policies/impact", body, &p); err != nil {
		return nil, err
	}
	if p.Tenant != m.Who.Tenant || p.Tool != r.Tool || p.Scope != "workspace" && p.Scope != "shared" {
		return nil, errBaseline
	}
	out := map[string]any{"gateway": g.origin, "identity": m, "tool": r.Tool, "scope": p.Scope, "operation": "append_rule", "sample_source": "history", "status": "preview_only"}
	if r.Handoff != nil {
		out["operation"] = "handoff"
		out["target_change"] = change
		out["base_policy"] = a.Policy
		if r.Kind == "policy" && a.CanRelease {
			if !receiptPattern.MatchString(p.Handoff) {
				return nil, errBaseline
			}
			out["handoff_id"] = p.Handoff
		}
	}
	if original != "" {
		if p.YAML == "" || p.ID != "" || key != confirmation(p.Scope, p.YAML, p.Handoff) {
			return nil, errBaseline
		}
		out["effect"] = "create_policy_draft_only"
		save := map[string]string{"tool": r.Tool, "yaml": p.YAML, "preview_id": original}
		if r.Handoff != nil {
			save["handoff_id"] = p.Handoff
		}
		return g.save(r, a, out, "policies/releases", save)
	}
	if r.Kind == "watch" {
		if p.Scope != "workspace" || p.Watch == nil || p.Watch.Replayed == nil || p.Watch.Decisions == nil || *p.Watch.Decisions != 0 {
			return nil, errors.New("missing replay evidence or watch interference")
		}
		out["replay"] = p.Watch
		return out, nil
	}
	rep := p.Report
	if rep == nil || rep.ActiveVersion != a.Policy || rep.PolicyVersion == "" || p.Days <= 0 {
		return nil, errBaseline
	}
	out["replay"] = map[string]any{"window_days": p.Days, "replayed": rep.Replayed, "skipped": rep.Skipped, "loosened": rep.Loosened.Total, "tightened": rep.Tightened.Total, "relabeled": rep.Relabeled.Total, "findings": p.Findings}
	if p.ID == "" || p.YAML == "" || !a.CanRelease {
		if r.Command == "apply" {
			return nil, errors.New("no permission to create a policy draft")
		}
		return out, nil
	}
	out["effect"] = "create_policy_draft_only"
	if r.Command == "plan" {
		out["confirm"] = confirmation(p.Scope, p.YAML, p.Handoff) + "." + p.ID
		out["status"] = "preview"
	}
	return out, nil
}
