package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// A gate has no outbound connection. Its only effect is a receipt stored in
// the intent by the normal executor pipeline. A downstream write is never implied.
type gateLabel struct {
	Name     string
	Revision uint64
}
type localGate struct{ label atomic.Pointer[gateLabel] }

func newLocalGate(name string, rev uint64) *localGate {
	g := &localGate{}
	g.label.Store(&gateLabel{name, rev})
	return g
}
func (r ActionRegistration) GateLabel() (string, uint64) {
	if g, ok := r.Executor.(*localGate); ok {
		v := g.label.Load()
		return v.Name, v.Revision
	}
	return "", 0
}

func (*localGate) Execute(_ context.Context, r executor.Request) (json.RawMessage, error) {
	return json.Marshal(map[string]any{"admitted": true, "external_write": false, "receipt_id": r.Envelope.ActionID})
}
func (*localGate) Query(context.Context, executor.QueryRequest) (executor.QueryResult, error) {
	// There is no remote side effect to reconcile or to repeat.
	return executor.QueryResult{Status: executor.QueryNotApplied, VerifiesCredential: true}, nil
}

type Gate struct {
	Name   string      `json:"name"`
	Key    string      `json:"key"`
	Target string      `json:"target_type"`
	Fields []GateField `json:"fields"`
}
type GateField struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Required bool   `json:"required"`
	Key      bool   `json:"key"`
}

var ErrInvalidCatalog = errors.New("invalid catalog entry")
var gateKey = regexp.MustCompile("^[a-z][a-z0-9_]{0,39}$")

// Namespace console tools because policy heads, worker registries and release
// histories are keyed globally by tool, even in a multi-tenant installation.
func gatePrefix(tenant string) string {
	sum := sha256.Sum256([]byte(tenant))
	return fmt.Sprintf("gate_%x_", sum[:8])
}
func (r ActionRegistration) LocalGate() bool { _, ok := r.Executor.(*localGate); return ok }
func (s *Service) OwnGate(tenant, tool string) bool {
	reg, ok := s.tools.get(tool)
	return ok && reg.LocalGate() && reg.bundle.Access.PermitsTenant(tenant)
}
func (g Gate) contract(tenant string) (bundle.Bundle, error) {
	var d envelope.ActionDefinition
	if tenant == "" || tenant == "*" || !gateKey.MatchString(g.Key) || strings.TrimSpace(g.Name) == "" || len(g.Name) > 160 || redact.Text(g.Name) != g.Name || strings.ContainsAny(g.Name, "\r\n\x00") {
		return bundle.Bundle{}, ErrInvalidCatalog
	}
	d.Tool = envelope.ToolRef{Name: gatePrefix(tenant) + g.Key, Version: "1"}
	d.TargetType = g.Target
	d.Description = "Local admission check. No external write."
	d.Arguments.Properties = map[string]envelope.ArgumentField{}
	for _, f := range g.Fields {
		if _, dup := d.Arguments.Properties[f.Name]; dup || f.Key && !f.Required {
			return bundle.Bundle{}, ErrInvalidCatalog
		}
		d.Arguments.Properties[f.Name] = envelope.ArgumentField{Type: f.Type}
		if f.Required {
			d.Arguments.Required = append(d.Arguments.Required, f.Name)
		}
		if f.Key {
			d.Idempotency.KeyArguments = append(d.Idempotency.KeyArguments, f.Name)
		}
	}
	if err := d.Check(staging.IsKnownCounter); err != nil {
		return bundle.Bundle{}, ErrInvalidCatalog
	}
	// An empty rule list is invalid. Leave the implicit deny in effect until
	// a reviewed policy is activated. This rule never grants a permission.
	raw := []byte(fmt.Sprintf("tool:\n  name: %s\n  version: \"1\"\npolicies:\n  - id: unconfigured\n    condition: \"false\"\n    decision: deny\n    reason_code: UNCONFIGURED\n", d.Tool.Name))
	eng, err := policy.Compile(raw, d)
	if err != nil {
		return bundle.Bundle{}, err
	}
	b := bundle.Bundle{Engine: eng, PolicyYAML: raw, Access: bundle.Access{Tenants: []string{tenant}, Callers: []string{bundle.Everyone}}}
	b.Executor.Protocol = "local_gate"
	b.Approval.DistinctApprovers = true
	return b, nil
}

func (s *Service) SaveCatalogEntry(ctx context.Context, e ports.CatalogEntry, actor string) error {
	ev := audit.Event{OccurredAt: s.clock(), TenantID: e.Tenant, ActionID: "catalog_" + e.ID, ActorID: actor, EventType: "catalog." + e.Kind + "_saved", Details: map[string]any{"revision": e.Revision}}
	if e.Kind == "gate" {
		ev.Tool = e.ID
	}
	if err := s.store.SaveCatalog(ctx, e, ev); err != nil {
		return err
	}
	s.mirror(ev)
	return nil
}

func (s *Service) CreateGate(ctx context.Context, tenant, actor string, g Gate) (string, error) {
	b, err := g.contract(tenant)
	if err != nil {
		return "", err
	}
	name := b.Engine.Definition().Tool.Name
	s.catalogMu.Lock()
	defer s.catalogMu.Unlock()
	if _, exists := s.tools.get(name); exists {
		return "", ports.ErrConflict
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return "", err
	}
	if err = s.SaveCatalogEntry(ctx, ports.CatalogEntry{Tenant: tenant, Kind: "gate", ID: name, Revision: 1, Payload: string(raw)}, actor); err != nil {
		return "", err
	}
	return name, s.RegisterBundle(b, nil, newLocalGate(g.Name, 1), nil)
}

// A worker must load the same immutable definitions as the HTTP process.
func (s *Service) loadGates(ctx context.Context) error {
	s.catalogMu.Lock()
	defer s.catalogMu.Unlock()
	entries, err := s.store.CatalogEntries(ctx, "", "gate")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if old, ok := s.tools.get(e.ID); ok {
			if !old.LocalGate() || !s.OwnGate(e.Tenant, e.ID) {
				return ports.ErrConflict
			}
			if _, rev := old.GateLabel(); rev < e.Revision {
				var g Gate
				if err := json.Unmarshal([]byte(e.Payload), &g); err != nil {
					return err
				}
				old.Executor.(*localGate).label.Store(&gateLabel{g.Name, e.Revision})
			}
			continue
		}
		var g Gate
		if err := json.Unmarshal([]byte(e.Payload), &g); err != nil {
			return err
		}
		b, err := g.contract(e.Tenant)
		if err != nil || b.Engine.Definition().Tool.Name != e.ID {
			return ErrInvalidCatalog
		}
		if err := s.RegisterBundle(b, nil, newLocalGate(g.Name, e.Revision), nil); err != nil {
			return err
		}
	}
	return nil
}

// ResetGates is called only under the in-memory demo's exclusive reset lock.
func (s *Service) ResetGates() {
	s.catalogMu.Lock()
	defer s.catalogMu.Unlock()
	s.tools.mu.Lock()
	defer s.tools.mu.Unlock()
	keep := s.tools.order[:0]
	for _, name := range s.tools.order {
		if s.tools.tools[name].files.LocalGate() {
			delete(s.tools.tools, name)
		} else {
			keep = append(keep, name)
		}
	}
	s.tools.order = keep
}

var gateName = regexp.MustCompile("^gate_[a-f0-9]{16}_")

func GateToolName(name string) bool { return gateName.MatchString(name) }

// RenameGate edits only the user-facing label. Replacing the parameter contract
// or idempotency keys would invalidate existing reviews and in-flight requests.
func (s *Service) RenameGate(ctx context.Context, tenant, actor, tool, name string, rev uint64) error {
	s.catalogMu.Lock()
	defer s.catalogMu.Unlock()
	if !s.OwnGate(tenant, tool) {
		return ports.ErrNotFound
	}
	entries, err := s.store.CatalogEntries(ctx, tenant, "gate")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.ID != tool {
			continue
		}
		if e.Revision != rev {
			return ports.ErrConflict
		}
		var g Gate
		if err := json.Unmarshal([]byte(e.Payload), &g); err != nil {
			return err
		}
		g.Name = strings.TrimSpace(name)
		if _, err := g.contract(tenant); err != nil {
			return err
		}
		raw, err := json.Marshal(g)
		if err != nil {
			return err
		}
		e.Payload = string(raw)
		e.Revision++
		if err := s.SaveCatalogEntry(ctx, e, actor); err != nil {
			return err
		}
		reg, _ := s.tools.get(tool)
		reg.Executor.(*localGate).label.Store(&gateLabel{g.Name, e.Revision})
		return nil
	}
	return ports.ErrNotFound
}
