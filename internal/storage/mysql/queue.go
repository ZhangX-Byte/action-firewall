package mysql

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

// Queue uses one repeatable snapshot for counts, decisions and the selected
// page. Only pending rows need route evaluation. Read those in bounded batches
// without fetching wide payloads, and load the full page only after filtering.
func (s *Store) Queue(ctx context.Context, f ports.QueueFilter) (ports.QueuePage, error) {
	page := ports.NewQueuePage()
	if !columns.ValidUTF8ID(f.TenantID) {
		return page, fmt.Errorf("%w: invalid tenant_id", ports.ErrInvalidInput)
	}
	if !inASCII(string(f.State), f.ToolName) {
		return page, nil
	}
	if f.ScenarioTools != nil && len(f.ScenarioTools) == 0 {
		return page, nil
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return page, err
	}
	defer tx.Rollback()
	where := "tenant_id = ?"
	args := []any{f.TenantID}
	if f.ScenarioTools != nil {
		where += " AND tool_name IN (" + placeholdersForQueue(len(f.ScenarioTools)) + ")"
		for name := range f.ScenarioTools {
			args = append(args, name)
		}
	}
	for _, field := range []struct{ name, v string }{{"tool_name", f.ToolName}, {"state", string(f.State)}, {"actor_id", f.ActorID}} {
		if field.v != "" {
			where += " AND " + field.name + " = ?"
			args = append(args, field.v)
		}
	}
	if f.Search != "" {
		var terms []string
		for _, field := range []string{"action_id", "actor_id", "action_payload->>'$.untrusted_action.target.id'", "action_payload->>'$.request_id'"} {
			terms = append(terms, "LOCATE(CAST(? AS BINARY), CAST(LOWER("+field+") AS BINARY)) > 0")
			args = append(args, strings.ToLower(f.Search))
		}
		where += " AND (" + strings.Join(terms, " OR ") + ")"
	}
	// Only the overview needs a breakdown by tool. Keep ordinary queue reads
	// grouped by state and use the same snapshot for the two overview lists.
	group, toolColumn := "state", "''"
	if f.Overview {
		group, toolColumn = "state,tool_name", "tool_name"
	}
	rows, err := tx.QueryContext(ctx, "SELECT state,"+toolColumn+",COUNT(*) FROM action_intents WHERE "+where+" GROUP BY "+group, args...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	var pending int64
	for rows.Next() {
		var st staging.State
		var tool string
		var n int64
		if err := rows.Scan(&st, &tool, &n); err != nil {
			return page, err
		}
		page.CountState(tool, st, n)
		if st == staging.PendingApproval {
			pending += n
		}
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	limit, offset := columns.ListLimit(f.Limit), max(f.Offset, 0)
	if f.Overview {
		rows, err := tx.QueryContext(ctx, "SELECT "+intentColumns+" FROM action_intents WHERE "+where+
			" AND state IN ('SUCCEEDED','FAILED','REJECTED','EXPIRED') ORDER BY updated_at DESC,action_id DESC LIMIT ?", append(args, ports.RecentLimit)...)
		page.Recent, err = collect(rows, err, "recent activity", scanIntent)
		if err != nil {
			return page, err
		}
	}
	const order = " ORDER BY created_at DESC,action_id DESC"
	// For non-personal views pagination is independent of route access.
	// Mark just the pending IDs on this page for the batched review read.
	total, _ := page.Total(f.View)
	if !f.CountsOnly && f.View != ports.Mine && f.View != ports.Others && total > int64(offset) {
		clause := where
		switch f.View {
		case ports.QuarantineQueue:
			clause += " AND state='QUARANTINED'"
		case ports.UnknownQueue:
			clause += " AND state='UNKNOWN'"
		case ports.AttentionQueue:
			clause += " AND state IN ('PENDING_APPROVAL','QUARANTINED','UNKNOWN')"
		case ports.ExceptionsQueue:
			clause += " AND state IN ('QUARANTINED','UNKNOWN')"
		}
		rows, err := tx.QueryContext(ctx, "SELECT "+intentColumns+" FROM action_intents WHERE "+clause+order+" LIMIT ? OFFSET ?", append(args, limit, offset)...)
		page.Items, err = collect(rows, err, "queue page", scanIntent)
		if err != nil {
			return page, err
		}
		for _, it := range page.Items {
			if it.State == staging.PendingApproval {
				page.Reviews[it.ActionID] = ports.QueueReview{}
			}
		}
	}
	var selected []any
	var last staging.Intent
	for pending > 0 {
		clause := where + " AND state='PENDING_APPROVAL'"
		params := append([]any(nil), args...)
		if last.ActionID != "" {
			clause += " AND (created_at < ? OR (created_at = ? AND action_id < ?))"
			params = append(params, last.CreatedAt, last.CreatedAt, last.ActionID)
		}
		// Older intents store the self-review restriction only in the evaluation.
		rows, err := tx.QueryContext(ctx, `SELECT tenant_id,action_id,actor_id,COALESCE(subject_id,''),tool_name,
            action_hash,policy_version,state,required_routes,expires_at,approval_rules,approval_round,created_at,
            CASE WHEN approval_rules IS NULL THEN result_payload END FROM action_intents WHERE `+clause+order+" LIMIT 256", params...)
		batch, err := collect(rows, err, "queue candidates", func(row interface{ Scan(...any) error }) (it staging.Intent, err error) {
			var routes, rules, legacy []byte
			err = row.Scan(&it.TenantID, &it.ActionID, &it.ActorID, &it.SubjectID, &it.ToolName, &it.ActionHash, &it.PolicyVersion, &it.State, &routes, &it.ExpiresAt, &rules, &it.ApprovalRound, &it.CreatedAt, &legacy)
			if err == nil {
				err = json.Unmarshal(routes, &it.RequiredRoutes)
			}
			it.ApprovalRules, it.ResultPayload = rules, legacy
			return
		})
		if err != nil {
			return page, err
		}
		if len(batch) == 0 {
			break
		}
		pending -= int64(len(batch))
		last = batch[len(batch)-1]
		params = []any{f.TenantID}
		for _, it := range batch {
			params = append(params, it.ActionID)
		}
		match := " WHERE tenant_id=? AND action_id IN (" + placeholdersForQueue(len(batch)) + ")"
		grants := map[string][]staging.ApprovalGrant{}
		assigned := map[string][]staging.Reassignment{}
		rows, err = tx.QueryContext(ctx, "SELECT action_id,route_id,round,action_hash,policy_version,approved_by,COALESCE(on_behalf_of,'') FROM approval_grants"+match, params...)
		gs, err := collect(rows, err, "queue grants", func(row interface{ Scan(...any) error }) (g staging.ApprovalGrant, err error) {
			return g, row.Scan(&g.ActionID, &g.RouteID, &g.Round, &g.ActionHash, &g.PolicyVersion, &g.ApprovedBy, &g.OnBehalfOf)
		})
		if err != nil {
			return page, err
		}
		for _, g := range gs {
			grants[g.ActionID] = append(grants[g.ActionID], g)
		}
		rows, err = tx.QueryContext(ctx, "SELECT action_id,route_id,round,assigned_to FROM approval_reassignments"+match, params...)
		rs, err := collect(rows, err, "queue assignments", func(row interface{ Scan(...any) error }) (a staging.Reassignment, err error) {
			return a, row.Scan(&a.ActionID, &a.RouteID, &a.Round, &a.AssignedTo)
		})
		if err != nil {
			return page, err
		}
		for _, a := range rs {
			assigned[a.ActionID] = append(assigned[a.ActionID], a)
		}
		for _, it := range batch {
			view := page.CountPending(f.CanApprove(it, grants[it.ActionID], assigned[it.ActionID]))
			if !f.CountsOnly && view == f.View && page.Counts[view] > int64(offset) && len(selected) < limit {
				selected = append(selected, it.ActionID)
				page.Reviews[it.ActionID] = ports.QueueReview{}
			}
			if _, include := page.Reviews[it.ActionID]; include {
				page.Reviews[it.ActionID] = ports.QueueReview{Grants: grants[it.ActionID], Assigned: assigned[it.ActionID]}
			}
		}
	}
	if len(selected) == 0 {
		return page, nil
	}
	where = "tenant_id=? AND action_id IN (" + placeholdersForQueue(len(selected)) + ")"
	rows, err = tx.QueryContext(ctx, "SELECT "+intentColumns+" FROM action_intents WHERE "+where+order, append([]any{f.TenantID}, selected...)...)
	page.Items, err = collect(rows, err, "queue page", scanIntent)
	return page, err
}

func placeholdersForQueue(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }
