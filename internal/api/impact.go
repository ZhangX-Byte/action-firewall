package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/ruleyaml"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
)

// Confirmation is short lived and process-local. A restart, a different
// replica or eviction requires a fresh preview, never an unguarded insert.
type draftPreview struct {
	tenant, actor, issuer, tool string
	handoff                     string
	sum                         [32]byte
	head                        release.Head
	until                       time.Time
}
type draftPreviews struct {
	mu    sync.Mutex
	items map[string]draftPreview
}

const (
	previewActorLimit  = 8
	previewTenantLimit = 32
	previewGlobalLimit = 1024
)

func (p *draftPreviews) issue(a identity.ApproverIdentity, reg firewall.ActionRegistration, text string) (string, error) {
	return p.issueFor(a, reg, text, "")
}

func (p *draftPreviews) issueFor(a identity.ApproverIdentity, reg firewall.ActionRegistration, text, handoff string) (string, error) {
	id, err := identity.RandomID("preview_")
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.items == nil {
		p.items = make(map[string]draftPreview)
	}
	now := time.Now()
	var actorCount, tenantCount int
	var oldestActor, oldestTenant string
	older := func(k, prior string) bool { return prior == "" || p.items[k].until.Before(p.items[prior].until) }
	for k, item := range p.items {
		if !now.Before(item.until) {
			delete(p.items, k)
			continue
		}
		if item.tenant == a.TenantID {
			tenantCount++
			if older(k, oldestTenant) {
				oldestTenant = k
			}
			if item.actor == a.ApproverID && item.issuer == a.Issuer {
				actorCount++
				if older(k, oldestActor) {
					oldestActor = k
				}
			}
		}
	}
	switch {
	case actorCount >= previewActorLimit:
		delete(p.items, oldestActor)
	case tenantCount >= previewTenantLimit || len(p.items) >= previewGlobalLimit && tenantCount > 0:
		delete(p.items, oldestTenant)
	case len(p.items) >= previewGlobalLimit:
		// A new tenant can claim a slot from the busiest tenant, never
		// another tenant's last confirmation. Subsequent churn is local.
		counts := make(map[string]int)
		for _, item := range p.items {
			counts[item.tenant]++
		}
		var victim string
		maxCount := 1
		for k, item := range p.items {
			n := counts[item.tenant]
			if n > maxCount || n == maxCount && n > 1 && older(k, victim) {
				victim, maxCount = k, n
			}
		}
		if victim == "" {
			return "", errors.New("no preview capacity available")
		}
		delete(p.items, victim)
	}
	p.items[id] = draftPreview{a.TenantID, a.ApproverID, a.Issuer, reg.Engine.Definition().Tool.Name, handoff, sha256.Sum256([]byte(text)),
		release.Head{Seq: reg.Policy().Seq, Current: reg.Engine.Version()}, now.Add(10 * time.Minute)}
	return id, nil
}
func (p *draftPreviews) consume(id string, a identity.ApproverIdentity, tool, text string) *release.Head {
	return p.check(id, a, tool, text, "", true)
}

func (p *draftPreviews) check(id string, a identity.ApproverIdentity, tool, text, handoff string, consume bool) *release.Head {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.items[id]
	if !ok || v.handoff != handoff || v.tenant != a.TenantID || v.actor != a.ApproverID || v.issuer != a.Issuer || v.tool != tool || v.sum != sha256.Sum256([]byte(text)) || !time.Now().Before(v.until) {
		return nil
	}
	if consume {
		delete(p.items, id)
	}
	return &v.head
}

// Limit interactive work separately from privileged release validation. Keep at
// most one request per tenant in flight, with a small tenant-wide burst budget.
type impactAdmission struct {
	mu      sync.Mutex
	tenants map[string]impactTenant
	inUse   int
}

type impactTenant struct {
	busy bool
	next time.Time
}

func (p *impactAdmission) begin(tenant string, now time.Time) (func(), bool) {
	const interval = time.Second
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.inUse >= 2 {
		return nil, false
	}
	if p.tenants == nil {
		p.tenants = make(map[string]impactTenant)
	}
	for k, v := range p.tenants {
		if !v.busy && !v.next.After(now) {
			delete(p.tenants, k)
		}
	}
	v := p.tenants[tenant]
	if v.busy || v.next.After(now.Add(7*interval)) || len(p.tenants) >= 1024 && v.next.IsZero() {
		return nil, false
	}
	p.tenants[tenant] = impactTenant{true, maxTime(now, v.next).Add(interval)}
	p.inUse++
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		v := p.tenants[tenant]
		v.busy = false
		p.tenants[tenant] = v
		p.inUse--
	}, true
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func policyScope(reg firewall.ActionRegistration) string {
	if reg.WorkspaceScoped() {
		return "workspace"
	}
	return "shared"
}

type impactRequest struct {
	Handoff   bool          `json:"handoff,omitempty"`
	Tool      string        `json:"tool"`
	Version   string        `json:"policy_version"`
	Seq       *uint64       `json:"policy_seq"`
	YAML      string        `json:"yaml,omitempty"`
	Unchanged []string      `json:"unchanged_rules,omitempty"`
	ActionID  string        `json:"action_id,omitempty"`
	Change    *recordChange `json:"change,omitempty"`
	Confirm   string        `json:"confirm_preview_id,omitempty"`
}
type recordChange struct {
	ID           string  `json:"id"`
	Kind         string  `json:"kind"`
	Source       string  `json:"source"`
	Field        string  `json:"field"`
	Operator     string  `json:"operator"`
	Value        string  `json:"value"`
	Currency     string  `json:"currency,omitempty"`
	Route        string  `json:"route,omitempty"`
	Member       string  `json:"member,omitempty"`
	Channel      string  `json:"channel,omitempty"`
	Name         string  `json:"name,omitempty"`
	WatchVersion string  `json:"watch_version,omitempty"`
	WatchSeq     *uint64 `json:"watch_seq,omitempty"`
}

var isoCode = regexp.MustCompile(`^[A-Z]{3}$`)
var moneyField = regexp.MustCompile(`(?i)(^|_)(amount|price|balance|minor|cents|refund|payout|total|subtotal|fee|credit|cost|tax|discount|revenue|debit|charge)(_|$)`)
var nonMoneyField = regexp.MustCompile(`(?i)^(minor_version|retry_balance)$`)
var privateField = regexp.MustCompile(`(?i)(^|_)(id|password|passwd|token|secret|api_key|credential|signature|authorization|name|email|phone|sql|command|date|timestamp|time|at|summary|nonce|address|recipient|note|notes|remark|remarks|comment|memo|(order|invoice|ticket|account|customer|user)_?(no|number|id|name))(_|$)`)
var ruleName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Generate a small typed comparison, never accept CEL or literal values
// copied out of the request. Only verified facts may expand permissions.
func (c recordChange) condition(reg firewall.ActionRegistration, it intentSummary) (string, bool) {
	return c.typedCondition(reg, &it, nil)
}

// The record editor requires a value in that record. A handoff has no source
// record: use the target schema and only types observed by this gateway.
func (c recordChange) typedCondition(reg firewall.ActionRegistration, it *intentSummary, factTypes map[string]string) (string, bool) {
	if c.Kind != "approve" && (c.Member != "" || c.Route != "") ||
		c.Kind != "watch" && (c.Channel != "" || c.Name != "" || c.WatchSeq != nil || c.WatchVersion != "") {
		return "", false
	}
	if (c.Kind == "watch" || it == nil && c.Kind != "allow") && c.Source == "all" {
		return "true", c.Field == "" && c.Operator == "" && c.Value == "" && c.Currency == ""
	}
	if c.Field == "" || privateField.MatchString(c.Field) || redact.IsSensitiveKey(c.Field) || redact.Text(c.Value) != c.Value || strings.ContainsAny(c.Value, "\x00\r\n") {
		return "", false
	}
	def := reg.Engine.Definition()
	var action struct {
		Arguments map[string]any `json:"arguments"`
	}
	if it != nil {
		dec := json.NewDecoder(bytes.NewReader(it.Action))
		dec.UseNumber()
		if dec.Decode(&action) != nil {
			return "", false
		}
	}
	ns, data := "action.arguments", action.Arguments
	field, declared := def.Arguments.Properties[c.Field]
	kind := field.Type
	switch c.Source {
	case "facts":
		if !slices.Contains(def.Facts.Requested, c.Field) {
			return "", false
		}
		ns = "facts"
		if it == nil {
			kind = factTypes[c.Field]
			break
		}
		dec := json.NewDecoder(bytes.NewReader(it.FactSnapshot))
		dec.UseNumber()
		var facts map[string]any
		if dec.Decode(&facts) != nil {
			return "", false
		}
		data = facts
		switch facts[c.Field].(type) {
		case json.Number:
			kind = "integer"
		case bool:
			kind = "boolean"
		case string:
			kind = "string"
		default:
			return "", false
		}
	case "arguments":
		if !declared || c.Kind == "allow" {
			return "", false
		}
	default:
		return "", false
	}
	value, ok := data[c.Field]
	if it != nil && (!ok || value == nil) || !slices.Contains([]string{"==", "!=", ">", ">=", "<", "<="}, c.Operator) {
		return "", false
	}
	literal := c.Value
	switch kind {
	case "integer":
		if it != nil {
			num, ok := value.(json.Number)
			if !ok {
				return "", false
			}
			if _, err := num.Int64(); err != nil {
				return "", false
			}
		}
		n, err := strconv.ParseInt(literal, 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != literal {
			return "", false
		}
	case "boolean":
		if _, ok := value.(bool); it != nil && !ok || (literal != "true" && literal != "false") || c.Operator != "==" {
			return "", false
		}
	case "string":
		v, ok := value.(string)
		if it != nil && (!ok || v == "" || v == redact.Marker || redact.Text(v) != v) || literal == "" || len(literal) > 128 || c.Operator != "==" || c.Kind == "allow" {
			return "", false
		}
		// Facts have no declared string vocabulary. Never turn free text
		// from a request, a fact or a client (including the CLI) into CEL.
		if c.Source != "arguments" || !slices.Contains(field.Enum, literal) || it != nil && !slices.Contains(field.Enum, v) {
			return "", false
		}
		literal = strconv.Quote(literal)
	default:
		return "", false
	}
	key := strconv.Quote(c.Field)
	expr := key + " in " + ns + " && " + ns + "[" + key + "] " + c.Operator + " " + literal
	declaredCurrency := c.Source == "facts" && slices.Contains(def.Facts.Requested, "currency") ||
		c.Source == "arguments" && def.Arguments.Properties["currency"].Type == "string"
	// Ambiguous integer units in a currency-bearing schema default to one
	// currency. Don't infer that an unfamiliar field name is unitless.
	if kind == "integer" && !nonMoneyField.MatchString(c.Field) && (declaredCurrency || moneyField.MatchString(c.Field)) {
		if !isoCode.MatchString(c.Currency) || it != nil && data["currency"] != c.Currency ||
			it == nil && c.Source == "facts" && factTypes["currency"] != "currency" {
			return "", false
		}
		if !declaredCurrency {
			return "", false
		}
		expr = `"currency" in ` + ns + ` && ` + ns + `["currency"] == ` + strconv.Quote(c.Currency) + " && " + expr
	} else if c.Currency != "" {
		return "", false
	}
	return expr, true
}

func (s *Server) handleImpact(w http.ResponseWriter, r *http.Request, a identity.ApproverIdentity) {
	var b impactRequest
	invalid := func() { writeJSON(w, 422, map[string]string{"error": "invalid_rule_change"}) }
	stale := func() { writeJSON(w, 409, map[string]string{"error": "preview_outdated"}) }
	if decodeStrictJSON(r.Body, 128<<10, &b) != nil || b.Tool == "" || b.Seq == nil || (b.Change == nil) == (b.YAML == "") {
		invalid()
		return
	}
	if b.Handoff && (s.opts.DemoMode || b.Change == nil || b.Change.ID != "" || b.Change.Name != "" || b.ActionID != "" || len(b.Unchanged) != 0) {
		invalid()
		return
	}
	reg, ok := s.pickRegistration(a.TenantID, b.Tool)
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "unknown_tool"})
		return
	}
	if reg.Policy().Unavailable != nil || b.Version != reg.Engine.Version() || *b.Seq != reg.Policy().Seq {
		stale()
		return
	}
	canSave := s.canReleaseTool(a, b.Tool)
	if b.Confirm != "" && (b.Change == nil || b.Change.Kind == "watch" || !canSave) {
		invalid()
		return
	}
	// Authorize the actual operation before reserving any privileged capacity.
	// Confirmation rebuilds and checks the same change but never scans history.
	pool := &s.impact
	switch {
	case b.Confirm != "":
		pool = &s.confirmImpact
	case b.Change != nil && b.Change.Kind == "watch":
		if !a.WatchAdmin {
			writeJSON(w, 403, map[string]string{"error": "watch_admin_required"})
			return
		}
	case !canSave:
		if b.Change == nil {
			writeJSON(w, 403, map[string]string{"error": "policy_admin_required"})
			return
		}
		pool = &s.readImpact
	}
	releaseSlot, ok := pool.begin(a.TenantID, time.Now())
	if !ok {
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "impact_busy"})
		return
	}
	defer releaseSlot()
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if c := b.Change; c != nil {
		var condition string
		var valid bool
		if b.Handoff {
			var err error
			condition, valid, err = s.handoffCondition(ctx, a.TenantID, reg, *c)
			if err != nil {
				writeStoreError(w, r, err)
				return
			}
			c.ID = handoffKey("team-", b.Tool, c.Kind, condition, c.Route, c.Member, c.Channel)
			if c.Kind == "watch" {
				c.Name = c.ID
			}
		} else {
			if b.ActionID == "" || !ruleName.MatchString(c.ID) || redact.Text(c.ID) != c.ID {
				invalid()
				return
			}
			it, err := s.opts.Service.Store().GetIntent(r.Context(), a.TenantID, b.ActionID)
			if err != nil || it.ToolName != b.Tool || it.TenantID != a.TenantID {
				writeJSON(w, 404, map[string]string{"error": "unknown_action"})
				return
			}
			condition, valid = c.condition(reg, toIntentSummary(it, true))
		}
		if !valid {
			invalid()
			return
		}
		if c.Kind == "watch" {
			s.watchImpact(w, r, a, b, reg, condition)
			return
		}
		rule := policy.Rule{ID: c.ID, Decision: policy.Decision(c.Kind), Reason: c.ID, Condition: condition}
		switch rule.Decision {
		case policy.Approve:
			blockSelf := true
			rule.DisallowSelfApproval = &blockSelf
			if c.Member != "" && c.Route == "" && reg.WorkspaceScoped() {
				if b.Handoff {
					people, _ := s.workspacePeople(a)
					if !slices.ContainsFunc(people, func(p identity.ApproverIdentity) bool {
						return p.ApproverID == c.Member && canBeNamed(p)
					}) {
						invalid()
						return
					}
				}
				rule.Steps = []policy.ApprovalStep{{Mode: "any", Members: []string{c.Member}}}
			} else if c.Route != "" && c.Member == "" && slices.ContainsFunc(reg.Engine.RuleSummaries(), func(rule policy.RuleSummary) bool { return rule.Route == c.Route }) {
				rule.Route = c.Route
			} else {
				invalid()
				return
			}
		case policy.Quarantine:
			if !b.Handoff {
				invalid()
				return
			}
		case policy.Allow, policy.Deny:
		default:
			invalid()
			return
		}
		text, err := reg.Engine.AppendRule(rule)
		if err != nil {
			invalid()
			return
		}
		b.YAML = string(text)
	}
	engine, err := reg.Engine.Draft([]byte(b.YAML))
	if err != nil || s.opts.Service.ValidateNotifyChannels(engine.NotifyChannels()) != nil {
		invalid()
		return
	}
	if !s.validateMembers(w, a, reg, engine, false) {
		return
	}
	// Check the compiled semantics, including inherited self-approval and
	// ordered approval steps, before issuing a receipt for a visual edit.
	if b.Change != nil || len(b.Unchanged) > 0 {
		before, after := reg.Engine.RuleSummaries(), engine.RuleSummaries()
		if b.Change != nil && (len(after) != len(before)+1 || !reflect.DeepEqual(before, after[:len(before)])) {
			invalid()
			return
		}
		if len(b.Unchanged) > len(before) {
			invalid()
			return
		}
		for _, id := range b.Unchanged {
			match := func(r policy.RuleSummary) bool { return r.ID == id }
			i, j := slices.IndexFunc(before, match), slices.IndexFunc(after, match)
			if i < 0 || j < 0 || !reflect.DeepEqual(before[i], after[j]) {
				invalid()
				return
			}
		}
	}
	var handoff string
	if b.Handoff && canSave {
		handoff = firewall.HandoffID(a.TenantID, reg, b.YAML)
	}
	if b.Confirm != "" {
		head := s.previews.check(b.Confirm, a, b.Tool, b.YAML, handoff, false)
		if head == nil || head.Seq != *b.Seq || head.Current != b.Version {
			stale()
			return
		}
		out := map[string]any{"tool": b.Tool, "tenant_id": a.TenantID, "scope": policyScope(reg), "yaml": b.YAML}
		if handoff != "" {
			out["handoff_id"] = handoff
		}
		writeJSON(w, 200, out)
		return
	}
	report, err := s.opts.Service.PreviewImpact(r.Context(), a.TenantID, reg, engine)
	if err != nil {
		writeReleaseError(w, r, err)
		return
	}
	text, _, err := report.Encode()
	if err != nil {
		writeReleaseError(w, r, err)
		return
	}
	view, findings, err := release.ReportFor(text, a.TenantID)
	if err != nil {
		writeReleaseError(w, r, err)
		return
	}
	out := map[string]any{"tool": b.Tool, "tenant_id": a.TenantID, "scope": policyScope(reg), "report": view, "findings": findings, "window_days": int(release.ReplayWindow / (24 * time.Hour))}
	if canSave {
		id, err := s.previews.issueFor(a, reg, b.YAML, handoff)
		if err != nil {
			writeJSON(w, 503, map[string]string{"error": "preview_busy"})
			return
		}
		out["preview_id"], out["yaml"], out["base_yaml"] = id, b.YAML, reg.Engine.SourceYAML()
		if handoff != "" {
			out["handoff_id"] = handoff
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) watchImpact(w http.ResponseWriter, r *http.Request, a identity.ApproverIdentity, b impactRequest, reg firewall.ActionRegistration, condition string) {
	svc := s.opts.Service
	v, err := svc.GetTenantWatch(r.Context(), a.TenantID, b.Tool, false)
	if err != nil {
		writeWatchError(w, r, err)
		return
	}
	c := b.Change
	if c.WatchSeq == nil || *c.WatchSeq != v.Seq || c.WatchVersion != v.WatchVersion || v.PolicyVersion != b.Version || v.Tool != b.Tool {
		writeJSON(w, 409, map[string]string{"error": "preview_outdated"})
		return
	}
	rule := watch.Rule{ID: c.ID, Name: c.Name, Condition: condition, Severity: watch.SeverityWarning}
	if c.Channel != "" {
		rule.Notify = []watch.NotifyTarget{{Channel: c.Channel}}
	}
	if redact.Text(c.Name) != c.Name {
		writeJSON(w, 422, map[string]string{"error": "invalid_rule_change"})
		return
	}
	raw, err := ruleyaml.Append(v.WatchesYAML, "watches", rule, func(r watch.Rule) bool { return !r.Mandatory })
	if err != nil {
		writeJSON(w, 422, map[string]string{"error": "invalid_rule_change"})
		return
	}
	rep, err := svc.ReplayTenantWatch(r.Context(), firewall.WatchReplayRequest{TenantID: a.TenantID, Tool: b.Tool, DraftYAML: string(raw), Source: "history"})
	if err != nil {
		writeWatchError(w, r, err)
		return
	}
	// The catalog represents an absent file as "watch-empty". Replay and
	// publication use the compiled empty set's version, even for the first rule.
	base := v.WatchVersion
	if v.Source == "file" && base == "watch-empty" {
		empty, err := watch.EmptyEngine(reg.Engine.Definition(), watch.Options{Limits: reg.Engine.Limits(), Inspector: reg.Engine.Inspector()})
		if err != nil {
			writeWatchError(w, r, err)
			return
		}
		base = empty.Version()
	}
	if rep.BaseSeq != v.Seq || rep.BaseWatchVersion != base || rep.PolicyVersion != b.Version {
		writeJSON(w, 409, map[string]string{"error": "preview_outdated"})
		return
	}
	writeJSON(w, 200, map[string]any{"tool": b.Tool, "tenant_id": a.TenantID, "scope": v.Scope, "watch": rep, "yaml": string(raw), "base_yaml": v.WatchesYAML, "added": rule})
}
