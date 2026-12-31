package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// This is evidence from the gateway, not a connectivity probe. In particular,
// neither a configured executor nor a recent request proves exclusive routing.
type connectionView struct {
	Mode         string            `json:"mode"`
	Direct       string            `json:"direct_access"`
	Query        bool              `json:"supports_query"`
	LastReceived *time.Time        `json:"last_received_at,omitempty"`
	LastState    staging.State     `json:"last_state,omitempty"`
	FactTypes    map[string]string `json:"fact_types"`
}

func (s *Server) connection(ctx context.Context, tenant string, reg firewall.ActionRegistration) (connectionView, error) {
	if tenant == "" {
		return connectionView{}, ports.ErrNotFound
	}
	v := connectionView{Mode: "downstream", Direct: "unverified", FactTypes: map[string]string{}}
	switch {
	case s.opts.DemoMode:
		v.Mode = "demo"
	case reg.Policy().Unavailable != nil:
		v.Mode = "unavailable"
	case s.opts.Service.ShadowMode():
		v.Mode = "shadow"
	case reg.LocalGate():
		v.Mode = "admission"
	case reg.Executor == nil:
		v.Mode = "unconfigured"
	default:
		_, v.Query = reg.Executor.(executor.Querier)
	}
	d := reg.Engine.Definition()
	store := s.opts.Service.Store()
	recent, err := store.RecentDecisions(ctx, ports.RecentFilter{TenantID: tenant, ToolName: d.Tool.Name, Limit: 10})
	if err != nil || len(recent) == 0 {
		return v, err
	}
	ids := make([]ports.IntentID, len(recent))
	for i, row := range recent {
		if row.TenantID != tenant {
			return v, ports.ErrNotFound
		}
		ids[i] = row.IntentID
	}
	rows, err := store.GetIntents(ctx, ids)
	if err != nil || len(rows) == 0 {
		return v, err
	}
	v.LastReceived, v.LastState = &rows[0].CreatedAt, rows[0].State
	var previous string
	if p := reg.Policy(); p.ReleaseID != "" && p.Unavailable == nil && slices.ContainsFunc(rows, func(it staging.Intent) bool {
		return !reg.Engine.Accepts(it.PolicyVersion) && len(it.FactSnapshot) > 0
	}) {
		r, err := store.GetRelease(ctx, d.Tool.Name, p.ReleaseID)
		if err != nil {
			return v, err
		}
		previous = verifiedBaseline(reg, r)
	}
	for _, it := range rows {
		if it.TenantID != tenant || it.ToolName != d.Tool.Name {
			return connectionView{}, ports.ErrNotFound
		}
		if reg.Engine.Accepts(it.PolicyVersion) || previous != "" && it.PolicyVersion == previous {
			mergeFactTypes(v.FactTypes, d.Facts.Requested, it.FactSnapshot)
		}
	}
	for k, typ := range v.FactTypes {
		if typ == "" {
			delete(v.FactTypes, k)
		}
	}
	return v, nil
}

// Only the version compared in this release's reviewed report shares a known
// contract. A tool name alone does not establish compatibility across versions.
func verifiedBaseline(reg firewall.ActionRegistration, r release.Release) string {
	base, err := reg.Engine.Base()
	if err != nil || r.ID != reg.Policy().ReleaseID || r.ToolName != reg.Engine.Definition().Tool.Name ||
		r.State != release.Active || r.Base != base || r.PolicyVersion != reg.Engine.Version() ||
		fmt.Sprintf("%x", sha256.Sum256([]byte(r.Report))) != r.ReportHash {
		return ""
	}
	report, err := release.ParseReport(r.Report)
	if err != nil || report.Base != base || report.PolicyVersion != r.PolicyVersion {
		return ""
	}
	return report.ActiveVersion
}

func mergeFactTypes(types map[string]string, requested []string, raw json.RawMessage) {
	var facts map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if !json.Valid(raw) || dec.Decode(&facts) != nil {
		return
	}
	for _, field := range requested {
		value, present := facts[field]
		if !present || privateField.MatchString(field) || redact.IsSensitiveKey(field) {
			continue
		}
		var typ string
		switch n := value.(type) {
		case bool:
			typ = "boolean"
		case json.Number:
			if _, err := n.Int64(); err == nil {
				typ = "integer"
			}
		case string:
			if field == "currency" && isoCode.MatchString(n) {
				typ = "currency"
			}
		}
		if old, seen := types[field]; seen && old != typ {
			typ = "" // Sticky conflict, even if an older row has a supported type.
		}
		types[field] = typ
	}
}

// Stable IDs give a lost response a read-only recovery path. No client-supplied
// request id, source path, machine id or source record is used as a key.
func handoffKey(prefix string, parts ...any) string {
	b, _ := json.Marshal(parts)
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%s%x", prefix, sum[:16])
}

func (s *Server) handoffCondition(ctx context.Context, tenant string, reg firewall.ActionRegistration, c recordChange) (string, bool, error) {
	var types map[string]string
	if c.Source == "facts" {
		connection, err := s.connection(ctx, tenant, reg)
		if err != nil {
			return "", false, err
		}
		types = connection.FactTypes
	}
	if !slices.Contains([]string{"approve", "deny", "quarantine", "watch", "allow"}, c.Kind) {
		return "", false, nil
	}
	expr, ok := c.typedCondition(reg, nil, types)
	return expr, ok, nil
}
