package memory

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

func (s *Store) Queue(ctx context.Context, f ports.QueueFilter) (ports.QueuePage, error) {
	page := ports.NewQueuePage()
	if !columns.ValidUTF8ID(f.TenantID) {
		return page, fmt.Errorf("%w: invalid tenant_id", ports.ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	search := strings.ToLower(f.Search)
	for _, it := range s.intents {
		if err := ctx.Err(); err != nil {
			return page, err
		}
		if it.TenantID != f.TenantID || f.ToolName != "" && it.ToolName != f.ToolName || f.ActorID != "" && it.ActorID != f.ActorID || f.State != "" && it.State != f.State {
			continue
		}
		if f.ScenarioTools != nil && !f.ScenarioTools[it.ToolName] {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(it.ActionID), search) && !strings.Contains(strings.ToLower(it.ActorID), search) {
			var e envelope.ActionEnvelope
			if json.Unmarshal(it.ActionPayload, &e) != nil || !strings.Contains(strings.ToLower(e.Action.Target.ID), search) && !strings.Contains(strings.ToLower(e.RequestID), search) {
				continue
			}
		}
		tool := ""
		if f.Overview {
			tool = it.ToolName
		}
		page.CountState(tool, it.State, 1)
		view := ""
		switch it.State {
		case staging.PendingApproval:
			view = page.CountPending(f.CanApprove(it, s.grants[pairKey(it.TenantID, it.ActionID)], s.reassignmentsOf(it.TenantID, it.ActionID)))
		case staging.Quarantined:
			view = ports.QuarantineQueue
		case staging.Unknown:
			view = ports.UnknownQueue
		case staging.Succeeded, staging.Failed, staging.Rejected, staging.Expired:
			if f.Overview {
				page.Recent = append(page.Recent, it)
			}
		}
		if !f.CountsOnly && (f.View == ports.AllQueue || view == f.View ||
			f.View == ports.AttentionQueue && view != "" ||
			f.View == ports.ExceptionsQueue && (view == ports.QuarantineQueue || view == ports.UnknownQueue)) {
			page.Items = append(page.Items, it)
		}
	}
	if f.Overview {
		slices.SortFunc(page.Recent, func(a, b staging.Intent) int {
			return cmp.Or(b.UpdatedAt.Compare(a.UpdatedAt), cmp.Compare(b.ActionID, a.ActionID))
		})
		page.Recent = page.Recent[:min(len(page.Recent), ports.RecentLimit)]
		for i, it := range page.Recent {
			page.Recent[i] = cloneIntent(it)
		}
	}
	slices.SortFunc(page.Items, func(a, b staging.Intent) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.ActionID, a.ActionID))
	})
	start := min(max(0, f.Offset), len(page.Items))
	page.Items = page.Items[start:min(start+columns.ListLimit(f.Limit), len(page.Items))]
	for i, it := range page.Items {
		page.Items[i] = cloneIntent(it)
		if it.State == staging.PendingApproval {
			page.Reviews[it.ActionID] = ports.QueueReview{
				Grants:   slices.Clone(s.grants[pairKey(it.TenantID, it.ActionID)]),
				Assigned: s.reassignmentsOf(it.TenantID, it.ActionID),
			}
		}
	}
	return page, nil
}
