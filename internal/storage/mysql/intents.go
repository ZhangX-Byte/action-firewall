package mysql

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

const intentColumns = `tenant_id, action_id, actor_id, subject_id, tool_name, idempotency_key, nonce_hash,
action_hash, policy_version, state, failure_class, failure_reason, action_payload, required_routes,
result_payload, fact_snapshot_hash, fact_source_version, fact_snapshot, executor_id, execution_attempt_id, approved_at,
expires_at, manual_resolved_by, manual_resolved_at, manual_resolve_evidence_ref, quarantine_reviewed_by, quarantine_review_reason, quarantine_reviewed_at,
approval_rules, approval_round, round_started_at, escalated_at, reservations, lease_owner, lease_until, next_run_at, claim_count, reconcile_count,
version, created_at, updated_at`

func scanIntent(row interface{ Scan(...any) error }) (staging.Intent, error) {
	var (
		in                                                     staging.Intent
		subject, nonce, failureClass, failureReason            sql.NullString
		factHash, factVersion, executorID, attemptID, manualBy sql.NullString
		evidenceRef, qrBy, qrReason, leaseOwner                sql.NullString
		payload, routes, result, factSnap, rules, reservations []byte
		approvedAt, manualAt, qrAt, leaseUntil, nextRunAt      sql.NullTime
		roundAt, escalatedAt                                   sql.NullTime
		state                                                  string
	)
	err := row.Scan(&in.TenantID, &in.ActionID, &in.ActorID, &subject, &in.ToolName, &in.IdempotencyKey, &nonce,
		&in.ActionHash, &in.PolicyVersion, &state, &failureClass, &failureReason, &payload, &routes,
		&result, &factHash, &factVersion, &factSnap, &executorID, &attemptID, &approvedAt,
		&in.ExpiresAt, &manualBy, &manualAt, &evidenceRef, &qrBy, &qrReason, &qrAt,
		&rules, &in.ApprovalRound, &roundAt, &escalatedAt, &reservations, &leaseOwner, &leaseUntil, &nextRunAt, &in.ClaimCount, &in.ReconcileCount,
		&in.Version, &in.CreatedAt, &in.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return staging.Intent{}, ports.ErrNotFound
	}
	if err != nil {
		return staging.Intent{}, fmt.Errorf("scan intent: %w", err)
	}
	in.State = staging.State(state)
	in.SubjectID, in.NonceHash = subject.String, nonce.String
	in.FailureClass, in.FailureReason = failureClass.String, failureReason.String
	in.FactSnapshotHash, in.FactSourceVersion = factHash.String, factVersion.String
	in.ExecutorID, in.ExecutionAttemptID, in.ManualResolvedBy = executorID.String, attemptID.String, manualBy.String
	in.ManualResolveEvidenceRef = evidenceRef.String
	in.QuarantineReviewedBy, in.QuarantineReviewReason = qrBy.String, qrReason.String
	in.ActionPayload = json.RawMessage(payload)
	if len(result) > 0 {
		in.ResultPayload = json.RawMessage(result)
	}
	if len(factSnap) > 0 {
		in.FactSnapshot = json.RawMessage(factSnap)
	}
	if err := json.Unmarshal(routes, &in.RequiredRoutes); err != nil {
		return staging.Intent{}, fmt.Errorf("decode required_routes: %w", err)
	}
	in.ApprovalRules, in.Reservations, in.LeaseOwner = rules, reservations, leaseOwner.String
	in.ApprovedAt, in.ManualResolvedAt, in.QuarantineReviewedAt = timeOf(approvedAt), timeOf(manualAt), timeOf(qrAt)
	in.LeaseUntil, in.NextRunAt = timeOf(leaseUntil), timeOf(nextRunAt)
	in.RoundStartedAt, in.EscalatedAt = timeOf(roundAt), timeOf(escalatedAt)
	return in, nil
}

func timeOf(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	return &t.Time
}

func nullTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: utc(*t), Valid: true}
}

func getIntent(ctx context.Context, q querier, tenantID, actionID string, forUpdate bool) (staging.Intent, error) {
	if !inASCII(actionID) {
		return staging.Intent{}, ports.ErrNotFound
	}
	query := `SELECT ` + intentColumns + ` FROM action_intents WHERE tenant_id = ? AND action_id = ?`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	return scanIntent(q.QueryRowContext(ctx, query, tenantID, actionID))
}

// GetIntent reads the latest committed intent row.
func (s *Store) GetIntent(ctx context.Context, tenantID, actionID string) (staging.Intent, error) {
	return getIntent(ctx, s.db, tenantID, actionID, false)
}

// countIntents evaluates whitelisted time-window counters with the
// ix_intents_actor_tool_time / ix_intents_subject_tool_time indexes. Counter
// names map to fixed SQL; policies cannot contribute SQL.
func countIntents(ctx context.Context, q querier, specs []staging.CounterSpec, tenantID, actorID, subjectID, tool string,
	ts time.Time, excludeActionID string) (map[string]int64, error) {
	out := make(map[string]int64, len(specs))
	for _, spec := range specs {
		var column, principal string
		switch spec.Dimension {
		case staging.DimensionActor:
			column, principal = "actor_id", actorID
		case staging.DimensionSubject:
			column, principal = "subject_id", subjectID
		default:
			return nil, fmt.Errorf("unsupported counter dimension %q", spec.Dimension)
		}
		if principal == "" {
			out[spec.Name] = 0
			continue
		}
		var n int64
		err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM action_intents
WHERE tenant_id = ? AND `+column+` = ? AND tool_name = ? AND created_at >= ? AND action_id <> ?`,
			tenantID, principal, tool, utc(ts.Add(-spec.Window)), excludeActionID).Scan(&n)
		if err != nil {
			return nil, fmt.Errorf("counter %s: %w", spec.Name, err)
		}
		out[spec.Name] = n
	}
	return out, nil
}

// CountIntents evaluates counters outside a creation transaction, excluding
// the intent being rechecked.
func (s *Store) CountIntents(ctx context.Context, specs []staging.CounterSpec, tenantID, actorID, subjectID, tool string,
	ts time.Time, excludeActionID string) (map[string]int64, error) {
	return countIntents(ctx, s.db, specs, tenantID, actorID, subjectID, tool, now(ts), excludeActionID)
}

func (s *Store) ListUsage(ctx context.Context, f ports.UsageFilter) ([]ports.Usage, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	if !inASCII(f.ToolName, f.LimitName) {
		return nil, nil
	}
	where, args := "tenant_id = ?", []any{f.TenantID}
	for _, c := range [][2]string{{"tool_name", f.ToolName}, {"limit_name", f.LimitName}, {"principal", f.Principal}} {
		if c[1] != "" {
			where, args = where+" AND "+c[0]+" = ?", append(args, c[1])
		}
	}
	if f.LimitName == "" {
		where, args = where+" AND limit_name <> ?", append(args, ports.SubmissionsLimit)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT tenant_id, tool_name, limit_name, spec, principal, window_start, reserved, settled, updated_at
FROM usage_ledger WHERE `+where+` ORDER BY window_start DESC, tool_name, limit_name, spec, principal LIMIT ?`, append(args, f.Limit)...)
	if err != nil {
		return nil, fmt.Errorf("list usage: %w", err)
	}
	defer rows.Close()
	var out []ports.Usage
	for rows.Next() {
		var u ports.Usage
		if err := rows.Scan(&u.TenantID, &u.ToolName, &u.LimitName, &u.Spec, &u.Principal, &u.WindowStart, &u.Reserved, &u.Settled, &u.UpdatedAt); err != nil {
			return nil, fmt.Errorf("list usage: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// SlotHolder returns the current holder of an idempotency slot and whether it
// blocks execution for an intent other than selfActionID.
func (s *Store) SlotHolder(ctx context.Context, tenantID, key, selfActionID string) (*staging.Intent, bool, error) {
	if !inASCII(key) {
		return nil, false, nil
	}
	var holderID sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT current_action_id FROM idempotency_slots
WHERE tenant_id = ? AND idempotency_key = ?`, tenantID, key).Scan(&holderID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !holderID.Valid) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	holder, err := s.GetIntent(ctx, tenantID, holderID.String)
	if errors.Is(err, ports.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	blocks := holder.ActionID != selfActionID && !staging.ReleasesIdempotencySlot(holder.State, holder.FailureClass)
	return &holder, blocks, nil
}

// ListIntents returns matching intents ordered newest-first plus total count.
func (s *Store) ListIntents(ctx context.Context, f ports.ListIntentsFilter) ([]staging.Intent, int64, error) {
	if !columns.ValidUTF8ID(f.TenantID) {
		return nil, 0, fmt.Errorf("%w: invalid tenant_id", ports.ErrInvalidInput)
	}
	if !inASCII(string(f.State), f.ToolName) {
		return []staging.Intent{}, 0, nil
	}
	where := []string{"tenant_id = ?"}
	args := []any{f.TenantID}
	if f.State != "" {
		where = append(where, "state = ?")
		args = append(args, string(f.State))
	}
	if f.ToolName != "" {
		where = append(where, "tool_name = ?")
		args = append(args, f.ToolName)
	}
	if f.ActorID != "" {
		where = append(where, "actor_id = ?")
		args = append(args, f.ActorID)
	}
	if f.Since != nil {
		where = append(where, "created_at >= ?")
		args = append(args, f.Since.UTC().Truncate(time.Microsecond))
	}
	clause := strings.Join(where, " AND ")
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM action_intents WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count intents: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, listQuery(clause, len(where) == 1), append(args, columns.ListLimit(f.Limit), max(f.Offset, 0))...)
	if err != nil {
		return nil, 0, fmt.Errorf("list intents: %w", err)
	}
	defer rows.Close()
	out := make([]staging.Intent, 0)
	for rows.Next() {
		it, err := scanIntent(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	slices.SortFunc(out, func(a, b staging.Intent) int { // a join has no order
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.ActionID, a.ActionID))
	})
	return out, total, nil
}

// listQuery finds the page first and reads the wide columns only of its rows. Without a filter
// the index has the order, so that no other action is read either.
func listQuery(where string, unfiltered bool) string {
	index := ""
	if unfiltered {
		index = " FORCE INDEX (ix_intents_created)"
	}
	return `SELECT ` + intentColumns + ` FROM (SELECT tenant_id AS t, action_id AS a FROM action_intents` + index + ` WHERE ` + where + `
  ORDER BY created_at DESC, action_id DESC LIMIT ? OFFSET ?) page JOIN action_intents ON tenant_id = t AND action_id = a`
}

// CountByState returns the number of intents per state for a tenant.
func (s *Store) CountByState(ctx context.Context, tenantID string) (map[staging.State]int64, error) {
	if !columns.ValidUTF8ID(tenantID) {
		return nil, fmt.Errorf("%w: invalid tenant_id", ports.ErrInvalidInput)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT state, COUNT(*) FROM action_intents WHERE tenant_id = ? GROUP BY state`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("count intents by state: %w", err)
	}
	defer rows.Close()
	out := make(map[staging.State]int64)
	for rows.Next() {
		var st string
		var n int64
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[staging.State(st)] = n
	}
	return out, rows.Err()
}
