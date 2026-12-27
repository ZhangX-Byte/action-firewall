package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

type scenario struct {
	ID          string   `json:"id,omitempty"`
	Revision    uint64   `json:"revision,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Tools       []string `json:"tools"`
}

// SeedDemoScenarios runs only during demo startup/reset. Stable per-round IDs
// let a second API process resume a partially seeded round without overwriting
// edits, even when a user has removed every linked action.
func SeedDemoScenarios(ctx context.Context, svc *firewall.Service, tenant string) error {
	if tenant == "" {
		return errors.New("missing demo tenant")
	}
	hash := sha256.Sum256([]byte(tenant))
	suffix := fmt.Sprintf("%x", hash[:12])
	defaults := []scenario{
		{ID: "sc_demo_eng_" + suffix, Revision: 1, Name: "Engineering & Operations", Tools: []string{"execute_sql", "merge_pull_request"}},
		{ID: "sc_demo_pay_" + suffix, Revision: 1, Name: "Payments & Finance", Tools: []string{"refund_order", "settle_payee_balance"}},
	}
	entries, err := svc.Store().CatalogEntries(ctx, tenant, "scenario")
	if err != nil {
		return err
	}
	for _, item := range defaults {
		if slices.ContainsFunc(entries, func(e ports.CatalogEntry) bool { return e.ID == item.ID }) {
			continue
		}
		if err := persistScenario(ctx, svc, tenant, "demo_seed", item); err != nil && !errors.Is(err, ports.ErrConflict) {
			return err
		}
	}
	return nil
}

func persistScenario(ctx context.Context, svc *firewall.Service, tenant, actor string, item scenario) error {
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	return svc.SaveCatalogEntry(ctx, ports.CatalogEntry{Tenant: tenant, Kind: "scenario", ID: item.ID, Revision: item.Revision, Payload: string(raw)}, actor)
}

func (s *Server) mountCatalog() {
	s.mux.Handle("GET /api/v1/scenarios", s.requireApprover(s.listScenarios))
	s.mux.Handle("POST /api/v1/scenarios", s.requireApprover(s.saveScenario))
	s.mux.Handle("POST /api/v1/scenarios/{id}", s.requireApprover(s.saveScenario))
	s.mux.Handle("POST /api/v1/actions/{tool_name}/rename", s.requireApprover(s.renameGate))
	s.mux.Handle("POST /api/v1/actions", s.requireApprover(s.createAction))
}

func (s *Server) listScenarios(w http.ResponseWriter, r *http.Request, a identity.ApproverIdentity) {
	items, err := s.workspaceScenarios(r.Context(), a.TenantID)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "can_edit": a.CanManage || a.PolicyAdmin, "can_create_action": s.canCreateGate(a)})
}

func (s *Server) workspaceScenarios(ctx context.Context, tenant string) ([]scenario, error) {
	entries, err := s.opts.Service.Store().CatalogEntries(ctx, tenant, "scenario")
	if err != nil {
		return nil, err
	}
	items := []scenario{}
	visible := s.visibleTools(tenant)
	for _, e := range entries {
		var item scenario
		if err := json.Unmarshal([]byte(e.Payload), &item); err != nil {
			return nil, err
		}
		item.Tools = slices.DeleteFunc(item.Tools, func(t string) bool { return !visible[t] })
		items = append(items, item)
	}
	return items, nil
}

func (s *Server) scenarioTools(ctx context.Context, tenant, id string) (map[string]bool, error) {
	items, err := s.workspaceScenarios(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if id == "__unassigned__" {
		tools := s.visibleTools(tenant)
		for _, item := range items {
			for _, tool := range item.Tools {
				delete(tools, tool)
			}
		}
		return tools, nil
	}
	for _, item := range items {
		if item.ID == id {
			tools := make(map[string]bool, len(item.Tools))
			for _, tool := range item.Tools {
				tools[tool] = true
			}
			return tools, nil
		}
	}
	return nil, ports.ErrNotFound
}
func (s *Server) visibleTools(tenant string) map[string]bool {
	tools := map[string]bool{}
	for _, reg := range s.opts.Service.VisibleTo(tenant) {
		tools[reg.Engine.Definition().Tool.Name] = true
	}
	return tools
}
func invalidCatalog(w http.ResponseWriter) {
	writeJSON(w, 400, map[string]string{"error": "invalid_catalog_entry"})
}
func (s *Server) saveScenario(w http.ResponseWriter, r *http.Request, a identity.ApproverIdentity) {
	if !a.CanManage && !a.PolicyAdmin {
		writeJSON(w, 403, map[string]string{"error": "manager_required"})
		return
	}
	var item scenario
	if decodeStrictJSON(r.Body, 16<<10, &item) != nil {
		invalidCatalog(w)
		return
	}
	item.Name = strings.TrimSpace(item.Name)
	item.Description = strings.TrimSpace(item.Description)
	if item.Name == "" || len(item.Name) > 160 || len(item.Description) > 1000 || len(item.Tools) > 128 || redact.Text(item.Name) != item.Name || redact.Text(item.Description) != item.Description {
		invalidCatalog(w)
		return
	}
	visible := s.visibleTools(a.TenantID)
	for _, t := range item.Tools {
		if !visible[t] {
			invalidCatalog(w)
			return
		}
		delete(visible, t)
	}
	if item.Tools == nil {
		item.Tools = []string{}
	}
	status := 200
	if r.PathValue("id") == "" {
		if item.ID != "" || item.Revision != 0 {
			invalidCatalog(w)
			return
		}
		var err error
		item.ID, err = identity.RandomID("sc_")
		if err != nil {
			writeStoreError(w, r, err)
			return
		}
		status = 201
	} else {
		if item.Revision == 0 || item.ID != r.PathValue("id") || !strings.HasPrefix(item.ID, "sc_") || !envelope.ValidIdentifier(item.ID) {
			invalidCatalog(w)
			return
		}
	}
	item.Revision++
	if err := persistScenario(r.Context(), s.opts.Service, a.TenantID, a.ApproverID, item); err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, status, item)
}

func (s *Server) canCreateGate(a identity.ApproverIdentity) bool {
	return a.PolicyAdmin || s.opts.DemoMode && s.opts.Demo != nil && a.CanManage
}
func (s *Server) demoGateReviewer(a identity.ApproverIdentity) bool {
	return s.opts.DemoMode && s.opts.Demo != nil && (a.CanManage || len(a.AllowedRoutes) > 0)
}
func (s *Server) canReleaseTool(a identity.ApproverIdentity, tool string) bool {
	if s.opts.Service.OwnGate(a.TenantID, tool) {
		return a.PolicyAdmin || s.demoGateReviewer(a)
	}
	if !a.PolicyAdmin || firewall.GateToolName(tool) {
		return false
	}
	// A release for a workspace-specific tool can contain a list of its members.
	if reg, ok := s.opts.Service.Registration(tool); ok && reg.WorkspaceScoped() {
		b, _ := reg.Bundle()
		return b.Access.PermitsTenant(a.TenantID)
	}
	return true
}
func (s *Server) createAction(w http.ResponseWriter, r *http.Request, a identity.ApproverIdentity) {
	if !s.canCreateGate(a) {
		writeJSON(w, 403, map[string]string{"error": "policy_admin_required"})
		return
	}
	var g firewall.Gate
	if decodeStrictJSON(r.Body, 16<<10, &g) != nil {
		invalidCatalog(w)
		return
	}
	g.Name = strings.TrimSpace(g.Name)
	name, err := s.opts.Service.CreateGate(r.Context(), a.TenantID, a.ApproverID, g)
	if errors.Is(err, firewall.ErrInvalidCatalog) {
		invalidCatalog(w)
		return
	}
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]string{"tool": name})
}

func (s *Server) renameGate(w http.ResponseWriter, r *http.Request, a identity.ApproverIdentity) {
	if !s.canCreateGate(a) {
		writeJSON(w, 403, map[string]string{"error": "policy_admin_required"})
		return
	}
	var input struct {
		Name     string `json:"name"`
		Revision uint64 `json:"revision"`
	}
	if decodeStrictJSON(r.Body, 2048, &input) != nil || input.Revision == 0 {
		invalidCatalog(w)
		return
	}
	err := s.opts.Service.RenameGate(r.Context(), a.TenantID, a.ApproverID, r.PathValue("tool_name"), input.Name, input.Revision)
	if errors.Is(err, firewall.ErrInvalidCatalog) {
		invalidCatalog(w)
		return
	}
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	s.handleActions(w, r, a)
}
