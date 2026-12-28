package setup

import (
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

type validation struct {
	Valid         bool   `json:"valid"`
	Tool          string `json:"tool"`
	PolicyVersion string `json:"policy_version,omitempty"`
	WatchVersion  string `json:"watch_version,omitempty"`
	Count         int    `json:"rule_count"`
}

// Use the gateway's compilers, facts vocabulary and channel authorization.
// Only report aggregates. A validation or replay must never submit an action.
func (g *gateway) checkRules(r Request, base registered, result map[string]any) error {
	if !utf8.Valid(r.Input) || len(r.Input) > 64<<10 || strings.TrimSpace(string(r.Input)) == "" || redact.Text(string(r.Input)) != string(r.Input) {
		return errors.New("expected nonempty UTF-8 rule YAML without credentials (max 64 KiB)")
	}
	if r.Cases != nil && (!utf8.Valid(r.Cases) || strings.TrimSpace(string(r.Cases)) == "" || redact.Text(string(r.Cases)) != string(r.Cases)) {
		return errors.New("empty or invalid cases file")
	}
	candidate := string(r.Input)
	path := "policies/validate"
	body := map[string]string{"tool": r.Tool, "yaml": candidate}
	if r.Kind == "watch" {
		path = "watches/" + r.Tool + "/validate"
		body = map[string]string{"watches_yaml": candidate}
	}
	var v validation
	if err := g.call(path, body, &v); err != nil {
		return err
	}
	if !v.Valid || v.Tool != r.Tool || r.Kind == "watch" && v.WatchVersion == "" || r.Kind == "policy" && v.PolicyVersion == "" {
		return errors.New("gateway did not validate this candidate")
	}
	if r.AddRule {
		if r.Kind == "policy" && v.Count != base.RuleCount+1 || r.Kind == "watch" && v.Count != base.WatchCount+1 {
			return errBaseline
		}
	}
	result["validation"] = v
	if r.Kind == "watch" {
		body["source"] = "history"
		if r.Cases != nil {
			body["source"] = "upload"
			body["cases_jsonl"] = string(r.Cases)
		}
		var rep struct {
			Tool      string   `json:"tool"`
			Replayed  *int     `json:"replayed_samples"`
			Decisions *int     `json:"business_decisions_changed"`
			Added     int      `json:"alerts_added"`
			Removed   int      `json:"alerts_removed"`
			Errors    int      `json:"evaluation_errors"`
			Findings  []string `json:"findings"`
		}
		if err := g.call("watches/"+r.Tool+"/replay", body, &rep); err != nil {
			return err
		}
		if rep.Tool != r.Tool || rep.Replayed == nil || rep.Decisions == nil || *rep.Decisions != 0 {
			return errors.New("missing replay evidence or watch interference")
		}
		result["sample_source"] = body["source"]
		result["replay"] = rep
	} else if r.Cases != nil {
		var rep struct {
			Total   int `json:"total"`
			Changed int `json:"changed"`
		}
		if err := g.call("replay", map[string]string{"tool": r.Tool, "draft_yaml": candidate, "cases_jsonl": string(r.Cases)}, &rep); err != nil {
			return err
		}
		if rep.Total < 1 {
			return errors.New("no cases replayed")
		}
		result["sample_source"] = "upload"
		result["replay"] = rep
	} else {
		result["sample_source"] = "none"
	}
	return nil
}
