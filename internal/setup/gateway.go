package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
)

// No URL or token is accepted from model-authored files or CLI arguments.
type gateway struct {
	origin string
	token  string
	client http.Client
}

func connect() (*gateway, error) {
	raw := os.Getenv("AF_CONSOLE_URL")
	tok := os.Getenv("AF_CONSOLE_TOKEN")
	if !ValidOrigin(raw) {
		return nil, errors.New("set AF_CONSOLE_URL to a trusted HTTPS origin or an HTTP loopback IP origin")
	}
	if tok == "" || strings.ContainsAny(tok, " \r\n\t") {
		return nil, errors.New("set AF_CONSOLE_TOKEN outside the conversation")
	}
	return &gateway{strings.TrimSuffix(raw, "/"), tok, http.Client{Timeout: 45 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// ValidOrigin is shared by the CLI and explicit, user-configured team links.
// Never accept paths, credentials, query strings or browser URL backslashes.
func ValidOrigin(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Hostname() != "" && u.User == nil && u.RawPath == "" && (u.Path == "" || u.Path == "/") &&
		!strings.ContainsAny(raw, "?#\\%") && !strings.HasSuffix(u.Host, ":") &&
		(u.Scheme == "https" || u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())
}

func (g *gateway) call(path string, body, dst any) error {
	method := http.MethodGet
	var in io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil || len(b) > sizeLimit {
			return errors.New("invalid management request size")
		}
		method = http.MethodPost
		in = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, g.origin+"/api/v1/"+path, in)
	if err != nil {
		return errors.New("invalid management request")
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return errors.New("gateway unreachable or response lost, inspect before retrying")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("management request failed (HTTP %d), inspect permissions and current state before retrying", resp.StatusCode)
	}
	const limit = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit || bytes.Contains(raw, []byte(g.token)) || json.Unmarshal(raw, dst) != nil {
		return errors.New("unexpected gateway response, inspect before retrying")
	}
	return nil
}

// Keep only fields the skill needs. In particular omit paths, raw policies,
// watch keywords, receipts, and credentials from gateway output.
type meta struct {
	Demo   bool `json:"demo_mode"`
	Shadow bool `json:"shadow_mode"`
	Who    struct {
		Tenant  string `json:"tenant_id"`
		ID      string `json:"approver_id"`
		Admin   bool   `json:"policy_admin"`
		Watches bool   `json:"watch_admin"`
	} `json:"approver"`
}
type remoteScenario struct {
	ID          string   `json:"id,omitempty"`
	Revision    uint64   `json:"revision,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Tools       []string `json:"tools"`
}
type catalog struct {
	Items  []remoteScenario `json:"items"`
	Edit   bool             `json:"can_edit"`
	Create bool             `json:"can_create_action"`
}
type registered struct {
	Tool       string                    `json:"tool"`
	Version    string                    `json:"tool_version"`
	Target     string                    `json:"target_type"`
	KeyFields  []string                  `json:"key_arguments,omitempty"`
	HasMembers bool                      `json:"member_approvals"`
	Name       string                    `json:"description"`
	Origin     string                    `json:"origin"`
	Loaded     bool                      `json:"loaded"`
	Revision   uint64                    `json:"revision,omitempty"`
	CanEdit    bool                      `json:"can_edit,omitempty"`
	CanRelease bool                      `json:"can_release,omitempty"`
	Policy     string                    `json:"policy_version,omitempty"`
	Scope      string                    `json:"policy_scope,omitempty"`
	Seq        uint64                    `json:"policy_seq,omitempty"`
	Watches    string                    `json:"watch_version,omitempty"`
	RuleCount  int                       `json:"rule_count"`
	WatchCount int                       `json:"watch_count"`
	Arguments  *envelope.ArgumentSchema  `json:"arguments,omitempty"`
	Facts      []string                  `json:"facts,omitempty"`
	Routes     []string                  `json:"approval_routes,omitempty"`
	Rules      []policy.RuleSummary      `json:"rules,omitempty"`
	Alerts     []watch.PublicRuleSummary `json:"public_watches,omitempty"`
	Connection *struct {
		Mode   string            `json:"mode"`
		Query  bool              `json:"supports_query"`
		Direct string            `json:"direct_access"`
		Last   *time.Time        `json:"last_received_at,omitempty"`
		State  string            `json:"last_state,omitempty"`
		Types  map[string]string `json:"fact_types"`
	} `json:"connection,omitempty"`
}

type Request struct {
	Command, Kind, Tool, Confirm string
	Input, Cases                 []byte
	AddRule                      bool
	FromRecord                   string
	Handoff                      *HandoffItem
	Receipt                      string
}

func (r Request) check() error {
	if r.Receipt != "" && (!receiptPattern.MatchString(r.Receipt) || r.Tool == "" || r.Command != "inspect" || r.Kind != "") {
		return errors.New("--receipt requires an online handoff release id and --tool")
	}
	if r.Handoff != nil && (r.Command == "inspect" || r.Kind != "policy" && r.Kind != "watch" || r.FromRecord != "" || r.Cases != nil || r.AddRule || r.Handoff.Kind == "record") {
		return errors.New("use one online policy or watch change; recording needs only inspect --online --tool NAME")
	}
	if r.FromRecord != "" && (!idPattern.MatchString(r.FromRecord) || r.Command == "inspect" || r.Kind != "policy" && r.Kind != "watch" || r.AddRule || r.Cases != nil) {
		return errors.New("--from-record requires one online policy or watch change and no fixture")
	}
	if r.Tool != "" && (!toolPattern.MatchString(r.Tool) || redact.Text(r.Tool) != r.Tool) {
		return errors.New("invalid tool name")
	}
	if r.Command == "inspect" {
		if r.Kind != "" && (r.Kind != "watch" || r.Tool == "") {
			return errors.New("watch details require --tool")
		}
	} else {
		switch r.Kind {
		case "scenario", "gate":
			if r.Tool != "" {
				return errors.New("unexpected --tool")
			}
		case "rename", "policy", "watch":
			if r.Tool == "" {
				return errors.New("--tool required")
			}
		default:
			return errors.New("choose --kind scenario, gate, rename, policy or watch")
		}
		if (r.Cases != nil || r.AddRule) && r.Kind != "policy" && r.Kind != "watch" {
			return errors.New("--cases and --add-rule require policy or watch")
		}
		if r.Kind == "watch" && r.Command == "apply" {
			return errors.New("watches are preview-only here, use the console to review and publish")
		}
	}
	return nil
}

func Online(r Request) (any, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	g, err := connect()
	if err != nil {
		return nil, err
	}
	var m meta
	if err := g.call("meta", nil, &m); err != nil {
		return nil, err
	}
	if m.Who.ID == "" || m.Who.Tenant == "" {
		return nil, errors.New("missing gateway identity")
	}
	if (r.Handoff != nil || r.Receipt != "") && m.Demo {
		return nil, errors.New("handoffs require a team workspace")
	}
	result := map[string]any{"gateway": g.origin, "identity": m}
	var a registered
	var sc catalog
	var tools struct {
		Items []registered `json:"items"`
	}
	if r.Tool != "" {
		path := "actions/" + r.Tool
		if r.Command != "inspect" || r.Receipt != "" {
			path += "?view=contract"
		}
		if err := g.call(path, nil, &a); err != nil {
			return nil, err
		}
		if a.Tool != r.Tool {
			return nil, errors.New("unexpected tool in response")
		}
		result["action"] = a
	} else {
		if err := g.call("scenarios", nil, &sc); err != nil {
			return nil, err
		}
		if err := g.call("actions", nil, &tools); err != nil {
			return nil, err
		}
		result["scenarios"] = sc
		result["actions"] = tools.Items
	}
	if r.Command == "inspect" {
		if r.Receipt != "" {
			var v struct {
				Tenant  string `json:"tenant_id"`
				Release struct {
					ID       string `json:"release_id"`
					Tool     string `json:"tool"`
					State    string `json:"state"`
					Author   string `json:"author"`
					Revision uint64 `json:"revision"`
				} `json:"release"`
			}
			if err := g.call("policies/releases/"+r.Tool+"/"+r.Receipt, nil, &v); err != nil {
				return nil, err
			}
			if v.Tenant != m.Who.Tenant || v.Release.ID != r.Receipt || v.Release.Tool != r.Tool || v.Release.Author == "" || v.Release.State == "" {
				return nil, errBaseline
			}
			return map[string]any{"identity": m, "gateway": g.origin, "receipt": v.Release, "own_draft": v.Release.Author == m.Who.ID}, nil
		}
		if r.Kind == "watch" {
			var options struct {
				Tenant   string            `json:"tenant_id"`
				Tool     string            `json:"tool"`
				Fields   []watch.FieldSpec `json:"allowed_fields"`
				Channels []struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"authorized_channels"`
			}
			if err := g.call("watches/"+r.Tool, nil, &options); err != nil {
				return nil, err
			}
			if options.Tenant != m.Who.Tenant || options.Tool != r.Tool {
				return nil, errBaseline
			}
			result["watch_options"] = options
		}
		return result, nil
	}

	var path string
	var body any
	switch r.Kind {
	case "gate":
		var gate firewall.Gate
		if !sc.Create {
			return nil, errors.New("no permission to create a local gate")
		}
		if parse(r.Input, &gate) != nil || !validGate(gate) {
			return nil, errors.New("invalid gate contract (a required key field is needed)")
		}
		path, body = "actions", gate
		result["effect"] = "create_receipt_only_gate_default_deny"
	case "rename":
		var change struct {
			Name     string `json:"name"`
			Revision uint64 `json:"revision"`
		}
		if parse(r.Input, &change) != nil || !validText(change.Name, 160) || change.Revision == 0 || change.Revision != a.Revision || a.Origin != "local_gate" || !a.CanEdit {
			return nil, errors.New("expected an editable local gate, valid name and current revision")
		}
		path, body = "actions/"+r.Tool+"/rename", change
		result["effect"] = "rename_gate"
	case "scenario":
		item, err := sc.scenario(r.Input, tools.Items)
		if err != nil {
			return nil, err
		}
		path, body = "scenarios", item
		if item.ID != "" {
			path += "/" + item.ID
		}
		result["effect"] = "save_scenario"
	case "watch", "policy":
		return g.prepareRules(r, m, a, result)
	}
	result["candidate"] = body
	return g.previewOrSave(r, a, result, path, body)
}

func (sc catalog) scenario(input []byte, tools []registered) (remoteScenario, error) {
	var item remoteScenario
	if !sc.Edit {
		return remoteScenario{}, errors.New("no permission to change scenarios")
	}
	if parse(input, &item) != nil || !validText(item.Name, 160) || item.Description != "" && !validText(item.Description, 1000) || item.Tools == nil || len(item.Tools) > 128 {
		return remoteScenario{}, errors.New("invalid scenario")
	}
	visible := map[string]bool{}
	for _, t := range tools {
		visible[t.Tool] = true
	}
	if !unique(item.Tools, func(t string) bool { return visible[t] }) {
		return remoteScenario{}, errors.New("unknown or duplicate scenario tool")
	}

	matched := false
	for _, old := range sc.Items {
		if old.ID != item.ID && strings.EqualFold(strings.TrimSpace(old.Name), strings.TrimSpace(item.Name)) {
			return remoteScenario{}, errors.New("scenario name already in use, inspect before editing")
		}
		if old.ID == item.ID && item.ID != "" && idPattern.MatchString(item.ID) && old.Revision == item.Revision && old.Revision > 0 {
			matched = true
		}
	}
	if !matched && (item.ID != "" || item.Revision != 0) {
		return remoteScenario{}, errors.New("stale scenario, inspect again")
	}
	return item, nil
}

func (g *gateway) prepareRules(r Request, m meta, a registered, result map[string]any) (any, error) {
	if !a.Loaded || a.Policy == "" {
		return nil, errors.New("unavailable action")
	}
	if r.FromRecord != "" || r.Handoff != nil {
		return g.fromRecord(r, m, a)
	}
	if r.AddRule {
		raw, err := g.appendRule(r, a, m.Who.Tenant)
		if err != nil {
			return nil, err
		}
		r.Input = raw
		result["operation"] = "append_rule"
	}
	if err := g.checkRules(r, a, result); err != nil {
		return nil, err
	}
	if r.Kind == "watch" {
		result["status"] = "preview_only"
		return result, nil
	}
	body := map[string]string{"tool": r.Tool, "yaml": string(r.Input)}
	result["effect"] = "create_policy_draft_only"
	result["may_affect_other_tenants"] = a.Origin != "local_gate"
	if !m.Who.Admin && !a.CanRelease {
		if r.Command == "apply" {
			return nil, errors.New("no permission to create a policy draft")
		}
		result["status"] = "preview_only"
		return result, nil
	}
	return g.previewOrSave(r, a, result, "policies/releases", body)
}

func (g *gateway) previewOrSave(r Request, a registered, result map[string]any, path string, body any) (any, error) {
	// Bind the preview to the origin, actor, current configuration and exact candidate.
	key := digest("online", path, body, r.Cases, result)
	if r.Command != "apply" {
		result["status"] = "preview"
		if r.Command == "plan" {
			result["confirm"] = key
		}
		return result, nil
	}
	if r.Confirm != key {
		return nil, errors.New("gateway change or baseline differs from preview, run plan again")
	}
	return g.save(r, a, result, path, body)
}

func (g *gateway) save(r Request, a registered, result map[string]any, path string, body any) (any, error) {
	var receipt struct {
		Tenant   string `json:"tenant_id,omitempty"`
		Tool     string `json:"tool,omitempty"`
		ID       string `json:"id,omitempty"`
		Revision uint64 `json:"revision,omitempty"`
		Release  *struct {
			Author string `json:"author,omitempty"`
			ID     string `json:"release_id"`
			State  string `json:"state"`
			Tool   string `json:"tool"`
		} `json:"release,omitempty"`
	}
	if err := g.call(path, body, &receipt); err != nil {
		return nil, err
	}
	if r.Handoff != nil {
		m, ok := result["identity"].(meta)
		if !ok || receipt.Tenant != m.Who.Tenant || receipt.Release == nil || receipt.Release.ID != result["handoff_id"] || receipt.Release.Author != m.Who.ID {
			return nil, errors.New("uncertain handoff receipt, inspect the previewed id; do not resubmit")
		}
	}
	if r.Kind == "policy" && (receipt.Release == nil || receipt.Release.ID == "" || receipt.Release.Tool != r.Tool || !strings.EqualFold(receipt.Release.State, "draft")) ||
		r.Kind == "scenario" && (receipt.ID == "" || receipt.Revision == 0) || r.Kind == "gate" && !firewall.GateToolName(receipt.Tool) ||
		r.Kind == "rename" && (receipt.Tool != r.Tool || receipt.Revision != a.Revision+1) {
		return nil, errors.New("incomplete write receipt, inspect before retrying")
	}
	return map[string]any{"effect": result["effect"], "receipt": receipt, "identity": result["identity"], "gateway": g.origin}, nil
}

func validGate(g firewall.Gate) bool {
	if !validText(g.Name, 160) || len(g.Key) > 40 || !toolPattern.MatchString(g.Key) {
		return false
	}
	d := envelope.ActionDefinition{Tool: envelope.ToolRef{Name: g.Key, Version: "1"}, TargetType: g.Target}
	d.Arguments.Properties = map[string]envelope.ArgumentField{}
	for _, f := range g.Fields {
		if _, ok := d.Arguments.Properties[f.Name]; ok || redact.IsSensitiveKey(f.Name) {
			return false
		}
		d.Arguments.Properties[f.Name] = envelope.ArgumentField{Type: f.Type}
		if f.Required {
			d.Arguments.Required = append(d.Arguments.Required, f.Name)
		}
		if f.Key {
			d.Idempotency.KeyArguments = append(d.Idempotency.KeyArguments, f.Name)
		}
	}
	return d.Check(nil) == nil
}
