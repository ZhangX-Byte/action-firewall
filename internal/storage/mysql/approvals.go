package mysql

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// ListGrants returns every recorded approval grant for an intent.
func (s *Store) ListGrants(ctx context.Context, tenantID, actionID string) ([]staging.ApprovalGrant, error) {
	return listGrants(ctx, s.db, tenantID, actionID)
}

func listGrants(ctx context.Context, q querier, tenantID, actionID string) ([]staging.ApprovalGrant, error) {
	if !inASCII(actionID) {
		return nil, nil
	}
	rows, err := q.QueryContext(ctx, `
SELECT tenant_id, action_id, route_id, round, action_hash, policy_version, approved_by, on_behalf_of, delegation_id, token_id, token_hash, approved_at, expires_at
FROM approval_grants
WHERE tenant_id = ? AND action_id = ?
ORDER BY route_id ASC, round ASC`, tenantID, actionID)
	if err != nil {
		return nil, fmt.Errorf("list approval grants: %w", err)
	}
	defer rows.Close()
	var out []staging.ApprovalGrant
	for rows.Next() {
		var g staging.ApprovalGrant
		var tokenID, tokenHash, behalf, delegation sql.NullString
		if err := rows.Scan(&g.TenantID, &g.ActionID, &g.RouteID, &g.Round, &g.ActionHash, &g.PolicyVersion,
			&g.ApprovedBy, &behalf, &delegation, &tokenID, &tokenHash, &g.ApprovedAt, &g.ExpiresAt); err != nil {
			return nil, fmt.Errorf("scan approval grant: %w", err)
		}
		g.TokenID, g.TokenHash = tokenID.String, tokenHash.String
		g.OnBehalfOf, g.DelegationID = behalf.String, delegation.String
		out = append(out, g)
	}
	return out, rows.Err()
}
