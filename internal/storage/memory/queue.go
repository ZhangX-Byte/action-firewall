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
		if search != "" && !strings.Contains(strings.ToLower(it.ActionID), search) && !strings.Contains(strings.ToLower(it.ActorID), search) {
			var e envelope.ActionEnvelope
			if json.Unmarshal(it.ActionPayload, &e) != nil || !strings.Contains(strings.ToLower(e.Action.Target.ID), search) && !strings.Contains(strings.ToLower(e.RequestID), search) {
				continue
			}
		}
		page.CountState(it.State, 1)
		view := ""
		switch it.State {
		case staging.PendingApproval:
			view = page.CountPending(f.CanApprove(it, s.grants[pairKey(it.TenantID, it.ActionID)], s.reassignmentsOf(it.TenantID, it.ActionID)))
		case staging.Quarantined:
			view = ports.QuarantineQueue
		case staging.Unknown:
			view = ports.UnknownQueue
		}
		if !f.CountsOnly && (f.View == ports.AllQueue || view == f.View) {
			page.Items = append(page.Items, it)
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
