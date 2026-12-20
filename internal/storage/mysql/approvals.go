package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"action-firewall/internal/redact"
	"action-firewall/internal/staging"
)

// ApproveInput records one route approval against a PENDING_APPROVAL intent.
type ApproveInput struct {
	TenantID        string
	ActionID        string
	RouteID         string
	ExpectedVersion uint64
	ActionHash      string
	PolicyVersion   string
	ApprovedBy      string
	TokenID         string
	TokenHash       string
	GrantExpires    time.Time
	Now             time.Time
}

// Approve Outcome tells the caller whether all required routes are now
// satisfied (intent transitioned to APPROVED).
type ApproveResult struct {
	Intent        staging.Intent
	Grant         staging.ApprovalGrant
	FullyApproved bool
}

// Approve atomically records a single-use approval grant and transitions the
// intent to APPROVED once every required route has a valid grant. Concurrent
// approvals serialize on the intent row lock; the second approver receives a
// ConflictError carrying the already-updated state.
func (s *Store) Approve(ctx context.Context, in ApproveInput) (ApproveResult, error) {
	if in.TenantID == "" || in.ActionID == "" || in.RouteID == "" || in.ApprovedBy == "" {
		return ApproveResult{}, errors.New("missing approval identity")
	}
	if in.TokenID == "" && in.TokenHash == "" {
		return ApproveResult{}, errors.New("approval requires token_id or token_hash")
	}
	ts := now(in.Now)
	grantExp := utc(in.GrantExpires)
	if in.GrantExpires.IsZero() {
		grantExp = ts.Add(15 * time.Minute)
	}
	if !ts.Before(grantExp) {
		return ApproveResult{}, staging.ErrInvalidToken
	}

	var out ApproveResult
	var expired bool
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		intent, err := getIntent(ctx, tx, in.TenantID, in.ActionID, true)
		if err != nil {
			return err
		}
		intent, err = expireIfDue(ctx, tx, intent, ts)
		if err != nil {
			return err
		}
		if intent.State == staging.Expired {
			out.Intent = intent
			expired = true
			return nil
		}
		if intent.State != staging.PendingApproval {
			out.Intent = intent
			return &ConflictError{Current: intent.State, CurrentVersion: intent.Version}
		}
		if in.ActionHash != intent.ActionHash || in.PolicyVersion != intent.PolicyVersion {
			return ErrGrantMismatch
		}
		if intent.Version != in.ExpectedVersion {
			out.Intent = intent
			return &ConflictError{Current: intent.State, CurrentVersion: intent.Version}
		}
		if !slices.Contains(intent.RequiredRoutes, in.RouteID) {
			return ErrInvalidRoute
		}

		_, err = tx.ExecContext(ctx, `
INSERT INTO approval_grants (
  tenant_id, action_id, route_id, action_hash, policy_version,
  approved_by, token_id, token_hash, approved_at, expires_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			in.TenantID, in.ActionID, in.RouteID, in.ActionHash, in.PolicyVersion,
			in.ApprovedBy, nullString(in.TokenID), nullString(in.TokenHash), ts, grantExp)
		if msg, dup := duplicateKey(err); dup {
			if strings.Contains(msg, "uq_grant_token_id") || strings.Contains(msg, "uq_grant_token_hash") {
				return ErrTokenReused
			}
			out.Intent = intent
			return &ConflictError{Current: intent.State, CurrentVersion: intent.Version}
		}
		if err != nil {
			return fmt.Errorf("insert approval grant: %w", err)
		}

		grants, err := listGrants(ctx, tx, in.TenantID, in.ActionID)
		if err != nil {
			return err
		}
		var validRoutes []string
		for _, g := range grants {
			if g.ActionHash == intent.ActionHash && g.PolicyVersion == intent.PolicyVersion && ts.Before(g.ExpiresAt) {
				validRoutes = append(validRoutes, g.RouteID)
			}
		}
		nextState := staging.PendingApproval
		var approvedAt any
		if containsAll(validRoutes, intent.RequiredRoutes) {
			nextState = staging.Approved
			approvedAt = ts
			out.FullyApproved = true
		}
		res, err := tx.ExecContext(ctx, `
UPDATE action_intents SET state = ?, approved_at = COALESCE(?, approved_at), version = version + 1, updated_at = ?
WHERE tenant_id = ? AND action_id = ? AND state = 'PENDING_APPROVAL' AND version = ? AND action_hash = ? AND policy_version = ?`,
			string(nextState), approvedAt, ts, in.TenantID, in.ActionID, in.ExpectedVersion, intent.ActionHash, intent.PolicyVersion)
		if err != nil {
			return fmt.Errorf("update intent on approval: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			current, getErr := getIntent(ctx, tx, in.TenantID, in.ActionID, false)
			if getErr != nil {
				return getErr
			}
			out.Intent = current
			return &ConflictError{Current: current.State, CurrentVersion: current.Version}
		}
		updated, err := getIntent(ctx, tx, in.TenantID, in.ActionID, false)
		if err != nil {
			return err
		}
		out.Intent = updated
		out.Grant = staging.ApprovalGrant{
			TenantID: in.TenantID, ActionID: in.ActionID, RouteID: in.RouteID,
			ActionHash: in.ActionHash, PolicyVersion: in.PolicyVersion, ApprovedBy: in.ApprovedBy,
			TokenID: in.TokenID, TokenHash: in.TokenHash, ApprovedAt: ts, ExpiresAt: grantExp,
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	if expired {
		return out, ErrExpired
	}
	return out, nil
}

// RejectInput records an explicit human rejection of a PENDING_APPROVAL intent.
type RejectInput struct {
	TenantID        string
	ActionID        string
	ExpectedVersion uint64
	ActionHash      string
	PolicyVersion   string
	RejectedBy      string
	Reason          string
	Now             time.Time
}

func (s *Store) Reject(ctx context.Context, in RejectInput) (staging.Intent, error) {
	if in.TenantID == "" || in.ActionID == "" || in.RejectedBy == "" {
		return staging.Intent{}, errors.New("missing rejection identity")
	}
	if in.ActionHash == "" || in.PolicyVersion == "" {
		return staging.Intent{}, errors.New("rejection requires action hash and policy version binding")
	}
	reason := redact.Text(strings.TrimSpace(in.Reason))
	if reason == "" {
		reason = "APPROVAL_REJECTED"
	}
	if len(reason) > 128 {
		reason = reason[:128]
	}
	ts := now(in.Now)
	var updated staging.Intent
	var expired bool
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		intent, err := getIntent(ctx, tx, in.TenantID, in.ActionID, true)
		if err != nil {
			return err
		}
		intent, err = expireIfDue(ctx, tx, intent, ts)
		if err != nil {
			return err
		}
		if intent.State == staging.Expired {
			updated = intent
			expired = true
			return nil
		}
		if intent.State != staging.PendingApproval {
			updated = intent
			return &ConflictError{Current: intent.State, CurrentVersion: intent.Version}
		}
		if in.ActionHash != intent.ActionHash || in.PolicyVersion != intent.PolicyVersion {
			return ErrGrantMismatch
		}
		if intent.Version != in.ExpectedVersion {
			updated = intent
			return &ConflictError{Current: intent.State, CurrentVersion: intent.Version}
		}
		res, err := tx.ExecContext(ctx, `
UPDATE action_intents SET state = 'REJECTED', failure_reason = ?, version = version + 1, updated_at = ?
WHERE tenant_id = ? AND action_id = ? AND state = 'PENDING_APPROVAL' AND version = ? AND action_hash = ? AND policy_version = ?`,
			reason, ts, in.TenantID, in.ActionID, in.ExpectedVersion, intent.ActionHash, intent.PolicyVersion)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			current, getErr := getIntent(ctx, tx, in.TenantID, in.ActionID, false)
			if getErr != nil {
				return getErr
			}
			updated = current
			return &ConflictError{Current: current.State, CurrentVersion: current.Version}
		}
		updated, err = getIntent(ctx, tx, in.TenantID, in.ActionID, false)
		return err
	})
	if err != nil {
		return updated, err
	}
	if expired {
		return updated, ErrExpired
	}
	return updated, nil
}

// ListGrants returns every recorded approval grant for an intent.
func (s *Store) ListGrants(ctx context.Context, tenantID, actionID string) ([]staging.ApprovalGrant, error) {
	return listGrants(ctx, s.db, tenantID, actionID)
}

func listGrants(ctx context.Context, q querier, tenantID, actionID string) ([]staging.ApprovalGrant, error) {
	rows, err := q.QueryContext(ctx, `
SELECT tenant_id, action_id, route_id, action_hash, policy_version, approved_by, token_id, token_hash, approved_at, expires_at
FROM approval_grants
WHERE tenant_id = ? AND action_id = ?
ORDER BY route_id ASC`, tenantID, actionID)
	if err != nil {
		return nil, fmt.Errorf("list approval grants: %w", err)
	}
	defer rows.Close()
	var out []staging.ApprovalGrant
	for rows.Next() {
		var g staging.ApprovalGrant
		var tokenID, tokenHash sql.NullString
		if err := rows.Scan(&g.TenantID, &g.ActionID, &g.RouteID, &g.ActionHash, &g.PolicyVersion,
			&g.ApprovedBy, &tokenID, &tokenHash, &g.ApprovedAt, &g.ExpiresAt); err != nil {
			return nil, fmt.Errorf("scan approval grant: %w", err)
		}
		g.TokenID, g.TokenHash = tokenID.String, tokenHash.String
		out = append(out, g)
	}
	return out, rows.Err()
}

// RequestReapproval transitions a RECHECKING intent back to PENDING_APPROVAL
// when a recheck discovers an additional required approval route.
func (s *Store) RequestReapproval(ctx context.Context, tenantID, actionID string, expectedVersion uint64,
	actionHash, policyVersion string, routes []string, result []byte, ts time.Time) (staging.Intent, error) {
	return s.Transition(ctx, TransitionInput{
		TenantID: tenantID, ActionID: actionID, From: staging.Rechecking, To: staging.PendingApproval,
		ExpectedVersion: expectedVersion, ActionHash: actionHash, PolicyVersion: policyVersion,
		RequiredRoutes: routes, Result: result, Now: ts,
	})
}
