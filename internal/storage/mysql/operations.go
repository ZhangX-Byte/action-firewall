package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
)

// The tables and columns of migration 008.

func collect[T any](rows *sql.Rows, err error, what string, scan func(interface{ Scan(...any) error }) (T, error)) ([]T, error) {
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	return out, nil
}

func (s *Store) ListReassignments(ctx context.Context, tenantID, actionID string) ([]staging.Reassignment, error) {
	return listReassignments(ctx, s.db, tenantID, actionID)
}

func (t tx) Reassignments(ctx context.Context, tenantID, actionID string) ([]staging.Reassignment, error) {
	return listReassignments(ctx, t, tenantID, actionID)
}

func listReassignments(ctx context.Context, q querier, tenantID, actionID string) ([]staging.Reassignment, error) {
	if !inASCII(actionID) {
		return nil, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT tenant_id, action_id, round, route_id, assigned_to, assigned_by, reason, assigned_at
FROM approval_reassignments WHERE tenant_id = ? AND action_id = ? ORDER BY route_id, round`, tenantID, actionID)
	return collect(rows, err, "list reassignments", func(row interface{ Scan(...any) error }) (r staging.Reassignment, err error) {
		return r, row.Scan(&r.TenantID, &r.ActionID, &r.Round, &r.RouteID, &r.AssignedTo, &r.AssignedBy, &r.Reason, &r.AssignedAt)
	})
}

func (t tx) PutReassignment(ctx context.Context, r staging.Reassignment) error {
	if _, err := t.ExecContext(ctx, `
INSERT INTO approval_reassignments (tenant_id, action_id, route_id, round, assigned_to, assigned_by, reason, assigned_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) AS new
ON DUPLICATE KEY UPDATE assigned_to = new.assigned_to, assigned_by = new.assigned_by, reason = new.reason, assigned_at = new.assigned_at`,
		r.TenantID, r.ActionID, r.RouteID, r.Round, r.AssignedTo, r.AssignedBy, r.Reason, r.AssignedAt); err != nil {
		return fmt.Errorf("store reassignment: %w", err)
	}
	return nil
}

const delegationColumns = `tenant_id, delegation_id, route_id, delegator, delegate, reason, created_at, ends_at, ended_at, ended_by`

func scanDelegation(row interface{ Scan(...any) error }) (staging.Delegation, error) {
	var d staging.Delegation
	var endedAt sql.NullTime
	var endedBy sql.NullString
	err := row.Scan(&d.TenantID, &d.ID, &d.RouteID, &d.Delegator, &d.Delegate, &d.Reason, &d.CreatedAt, &d.EndsAt, &endedAt, &endedBy)
	d.EndedAt, d.EndedBy = timeOf(endedAt), endedBy.String
	return d, err
}

func (t tx) Delegation(ctx context.Context, tenantID, id string, lock lifecycle.RowLock) (staging.Delegation, error) {
	if !inASCII(id) {
		return staging.Delegation{}, ports.ErrDelegationInvalid
	}
	how := ` FOR SHARE`
	if lock == lifecycle.WriteLock {
		how = ` FOR UPDATE`
	}
	d, err := scanDelegation(t.QueryRowContext(ctx, `SELECT `+delegationColumns+` FROM approval_delegations WHERE tenant_id = ? AND delegation_id = ?`+how, tenantID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return staging.Delegation{}, ports.ErrDelegationInvalid
	}
	if err != nil {
		return staging.Delegation{}, fmt.Errorf("lock delegation: %w", err)
	}
	return d, nil
}

func (t tx) InsertDelegation(ctx context.Context, d staging.Delegation) error {
	err := t.one(ctx, "insert delegation", `
INSERT INTO approval_delegations (tenant_id, delegation_id, route_id, delegator, delegate, reason, created_at, ends_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		d.TenantID, d.ID, d.RouteID, d.Delegator, d.Delegate, d.Reason, d.CreatedAt, d.EndsAt)
	if taken(err, "PRIMARY") {
		return fmt.Errorf("%w: the delegation id already exists", ports.ErrConflict)
	}
	return err
}

func (t tx) EndDelegation(ctx context.Context, d staging.Delegation) error {
	return t.one(ctx, "end delegation", `UPDATE approval_delegations SET ended_at = ?, ended_by = ? WHERE tenant_id = ? AND delegation_id = ? AND ended_at IS NULL`,
		nullTime(d.EndedAt), d.EndedBy, d.TenantID, d.ID)
}

func (s *Store) ListDelegations(ctx context.Context, f ports.DelegationFilter) ([]staging.Delegation, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	if !inASCII(f.DelegationID, f.RouteID) {
		return nil, nil
	}
	where, args := []string{"tenant_id = ?"}, []any{f.TenantID}
	for _, c := range [][2]string{{"delegation_id", f.DelegationID}, {"route_id", f.RouteID}, {"delegator", f.Delegator}, {"delegate", f.Delegate}} {
		if c[1] != "" {
			where, args = append(where, c[0]+" = ?"), append(args, c[1])
		}
	}
	if !f.ActiveAt.IsZero() {
		where, args = append(where, "ended_at IS NULL AND ends_at > ?"), append(args, utc(f.ActiveAt))
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+delegationColumns+` FROM approval_delegations WHERE `+strings.Join(where, " AND ")+
		` ORDER BY created_at DESC, delegation_id DESC LIMIT ?`, append(args, f.Limit)...)
	return collect(rows, err, "list delegations", scanDelegation)
}

// The queries of Escalatable, see DueIntents. The rounds of older versions have no time.
const (
	escalatableOldQuery = `SELECT ` + intentColumns + ` FROM action_intents FORCE INDEX (ix_intents_escalation)
WHERE state = 'PENDING_APPROVAL' AND tool_name = ? AND escalated_at IS NULL AND round_started_at IS NULL AND created_at <= ? AND expires_at > ?
ORDER BY created_at LIMIT ? FOR UPDATE SKIP LOCKED`

	escalatableQuery = `SELECT ` + intentColumns + ` FROM action_intents FORCE INDEX (ix_intents_escalation)
WHERE state = 'PENDING_APPROVAL' AND tool_name = ? AND escalated_at IS NULL AND round_started_at <= ? AND expires_at > ?
ORDER BY round_started_at LIMIT ? FOR UPDATE SKIP LOCKED`
)

func (t tx) escalatable(ctx context.Context, due lifecycle.Due, limit int) ([]staging.Intent, error) {
	out, err := t.lockIntents(ctx, escalatableOldQuery, due.ToolName, due.WaitingSince, due.Now, limit)
	if err != nil || len(out) == limit {
		return out, err
	}
	more, err := t.lockIntents(ctx, escalatableQuery, due.ToolName, due.WaitingSince, due.Now, limit-len(out))
	return append(out, more...), err
}

func (t tx) SetEscalated(ctx context.Context, tenantID, actionID string, at time.Time) error {
	return t.one(ctx, "mark an escalated round", `UPDATE action_intents SET escalated_at = ? WHERE tenant_id = ? AND action_id = ? AND escalated_at IS NULL`, at, tenantID, actionID)
}

// CreateJob looks first, because an INSERT would wait for whoever has locked the row.
func (t tx) CreateJob(ctx context.Context, name string) error {
	var one int
	err := t.QueryRowContext(ctx, `SELECT 1 FROM audit_jobs WHERE job = ?`, name).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = t.ExecContext(ctx, `INSERT INTO audit_jobs (job) VALUES (?) ON DUPLICATE KEY UPDATE job = job`, name)
	}
	if err != nil {
		return fmt.Errorf("create job: %w", err)
	}
	return nil
}

const jobQuery = `SELECT job, owner, lease_until, finished_at, result FROM audit_jobs WHERE job = ?`

func scanJob(row interface{ Scan(...any) error }) (lifecycle.Job, error) {
	var j lifecycle.Job
	var owner sql.NullString
	var lease, finished sql.NullTime
	var result []byte
	err := row.Scan(&j.Name, &owner, &lease, &finished, &result)
	j.Owner, j.LeaseUntil, j.FinishedAt, j.Result = owner.String, timeOf(lease), timeOf(finished), result
	return j, err
}

func (t tx) LockJob(ctx context.Context, name string, wait bool) (lifecycle.Job, bool, error) {
	how := ` FOR UPDATE SKIP LOCKED`
	if wait {
		how = ` FOR UPDATE`
	}
	j, err := scanJob(t.QueryRowContext(ctx, jobQuery+how, name))
	if errors.Is(err, sql.ErrNoRows) {
		return lifecycle.Job{}, false, nil
	}
	if err != nil {
		return lifecycle.Job{}, false, fmt.Errorf("lock job: %w", err)
	}
	return j, true, nil
}

func (t tx) UpdateJob(ctx context.Context, j lifecycle.Job) error {
	if _, err := t.ExecContext(ctx, `UPDATE audit_jobs SET owner = ?, lease_until = ?, finished_at = ?, result = ? WHERE job = ?`,
		nullString(j.Owner), nullTime(j.LeaseUntil), nullTime(j.FinishedAt), nullJSON(j.Result), j.Name); err != nil {
		return fmt.Errorf("update job: %w", err)
	}
	return nil
}

func (s *Store) LastVerification(ctx context.Context) (ports.Verification, bool, error) {
	j, err := scanJob(s.db.QueryRowContext(ctx, jobQuery, lifecycle.VerificationJob))
	if errors.Is(err, sql.ErrNoRows) {
		return ports.Verification{}, false, nil
	}
	if err != nil {
		return ports.Verification{}, false, fmt.Errorf("read the last verification: %w", err)
	}
	return lifecycle.VerificationOf(j)
}

const anchorColumns = `hour, chains, events, root, previous_root, closed_at`

func scanAnchor(row interface{ Scan(...any) error }) (a ports.Anchor, err error) {
	return a, row.Scan(&a.Hour, &a.Chains, &a.Events, &a.Root, &a.PreviousRoot, &a.ClosedAt)
}

func latestAnchor(ctx context.Context, q querier) (ports.Anchor, bool, error) {
	a, err := scanAnchor(q.QueryRowContext(ctx, `SELECT `+anchorColumns+` FROM audit_anchors ORDER BY hour DESC LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		return ports.Anchor{}, false, nil
	}
	if err != nil {
		return ports.Anchor{}, false, fmt.Errorf("read the latest anchor: %w", err)
	}
	return a, true, nil
}

func (s *Store) LatestAnchor(ctx context.Context) (ports.Anchor, bool, error) {
	return latestAnchor(ctx, s.db)
}

func (t tx) LatestAnchor(ctx context.Context) (ports.Anchor, bool, error) {
	return latestAnchor(ctx, t)
}

// earliest is the first date that DATETIME holds.
var earliest = time.Date(1000, 1, 1, 0, 0, 0, 0, time.UTC)

func notBefore(t time.Time) time.Time {
	if t.Before(earliest) {
		return earliest
	}
	return utc(t)
}

func (s *Store) ListAnchors(ctx context.Context, after time.Time, limit int) ([]ports.Anchor, error) {
	if err := columns.CheckPage(limit); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+anchorColumns+` FROM audit_anchors WHERE hour > ? ORDER BY hour LIMIT ?`, notBefore(after), limit)
	return collect(rows, err, "list anchors", scanAnchor)
}

const anchoredChainsQuery = `SELECT c.hour, c.tenant_id, c.action_id, c.last_seq, c.last_hash, c.events, e.event_hash
FROM audit_anchor_chains c FORCE INDEX (uq_anchor_line)
LEFT JOIN audit_events e ON e.tenant_id = c.tenant_id AND e.action_id = c.action_id AND e.seq = c.last_seq
WHERE c.hour = ? AND (c.tenant_id > ? OR c.tenant_id = ? AND c.action_id > ?)
ORDER BY c.tenant_id, c.action_id LIMIT ?`

func (s *Store) AnchoredChains(ctx context.Context, hour time.Time, after audit.ChainHead, limit int) ([]ports.AnchoredChain, error) {
	if err := columns.CheckPage(limit); err != nil {
		return nil, err
	}
	if !inASCII(after.ActionID) {
		return nil, fmt.Errorf("%w: malformed action id", ports.ErrInvalidInput)
	}
	rows, err := s.db.QueryContext(ctx, anchoredChainsQuery, notBefore(hour), after.TenantID, after.TenantID, after.ActionID, limit)
	return collect(rows, err, "list anchored chains", func(row interface{ Scan(...any) error }) (c ports.AnchoredChain, err error) {
		var stored sql.NullString
		err = row.Scan(&c.Hour, &c.TenantID, &c.ActionID, &c.Seq, &c.Hash, &c.Events, &stored)
		c.Stored = stored.String
		return c, err
	})
}

func (t tx) InsertAnchor(ctx context.Context, a ports.Anchor) error {
	return t.one(ctx, "insert anchor", `INSERT INTO audit_anchors (`+anchorColumns+`) VALUES (?, ?, ?, ?, ?, ?)`,
		a.Hour, a.Chains, a.Events, a.Root, a.PreviousRoot, a.ClosedAt)
}

// At READ COMMITTED the SELECT is a consistent read, so it holds up no submission.
const anchorChainsQuery = `INSERT INTO audit_anchor_chains (tenant_id, action_id, last_seq, hour, last_hash, events)
SELECT n.tenant_id, n.action_id, n.seq, ?, e.event_hash, n.seq - n.known FROM (
  SELECT c.tenant_id, c.action_id, c.seq, COALESCE((SELECT MAX(a.last_seq) FROM audit_anchor_chains a WHERE a.tenant_id = c.tenant_id AND a.action_id = c.action_id), 0) AS known
  FROM (
    SELECT tenant_id, action_id, MAX(seq) AS seq FROM audit_events FORCE INDEX (ix_audit_occurred)
    WHERE occurred_at >= ? AND occurred_at < ? GROUP BY tenant_id, action_id
  ) c
) n JOIN audit_events e ON e.tenant_id = n.tenant_id AND e.action_id = n.action_id AND e.seq = n.seq
WHERE n.seq > n.known`

func (t tx) AnchorChains(ctx context.Context, hour, from, to time.Time, each func(ports.AnchoredChain)) error {
	if _, err := t.ExecContext(ctx, anchorChainsQuery, hour, notBefore(from), to); err != nil {
		return fmt.Errorf("find the chains of an anchor: %w", err)
	}
	rows, err := t.QueryContext(ctx, `SELECT hour, tenant_id, action_id, last_seq, last_hash, events FROM audit_anchor_chains FORCE INDEX (uq_anchor_line)
WHERE hour = ? ORDER BY tenant_id, action_id`, hour)
	if err != nil {
		return fmt.Errorf("read the chains of an anchor: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var c ports.AnchoredChain
		if err := rows.Scan(&c.Hour, &c.TenantID, &c.ActionID, &c.Seq, &c.Hash, &c.Events); err != nil {
			return fmt.Errorf("read the chains of an anchor: %w", err)
		}
		each(c)
	}
	return rows.Err()
}

const deliveredQuery = `SELECT event_id FROM outbox_events FORCE INDEX (ix_outbox_due)
WHERE delivered_at < ? ORDER BY delivered_at LIMIT ? FOR UPDATE SKIP LOCKED`

func (t tx) PurgeMessages(ctx context.Context, before time.Time, limit int) (int, error) {
	rows, err := t.QueryContext(ctx, deliveredQuery, before, limit)
	ids, err := collect(rows, err, "find delivered messages", func(row interface{ Scan(...any) error }) (id any, err error) {
		var s string
		err = row.Scan(&s)
		return s, err
	})
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	return t.deleted(ctx, `DELETE FROM outbox_events WHERE event_id IN (?`+strings.Repeat(", ?", len(ids)-1)+`)`, ids...)
}

// Rows of ports.SubmissionsLimit have the first window of all, so the range leaves them out.
const endedUsageQuery = `SELECT tenant_id, tool_name, limit_name, spec, principal, window_start FROM usage_ledger FORCE INDEX (ix_usage_window)
WHERE window_start > '1970-01-01' AND window_start < ? AND reserved = 0 AND limit_name <> '` + ports.SubmissionsLimit + `'
ORDER BY window_start LIMIT ? FOR UPDATE SKIP LOCKED`

func (t tx) PurgeUsage(ctx context.Context, before time.Time, limit int) (int, error) {
	rows, err := t.QueryContext(ctx, endedUsageQuery, before, limit)
	keys, err := collect(rows, err, "find ended windows", func(row interface{ Scan(...any) error }) (k ports.UsageKey, err error) {
		return k, row.Scan(&k.TenantID, &k.ToolName, &k.LimitName, &k.Spec, &k.Principal, &k.WindowStart)
	})
	if err != nil {
		return 0, err
	}
	for _, k := range keys {
		if _, err := t.deleted(ctx, `DELETE FROM usage_ledger`+usageKeyIs, k.TenantID, k.ToolName, k.LimitName, k.Spec, k.Principal, k.WindowStart); err != nil {
			return 0, err
		}
	}
	return len(keys), nil
}

func (t tx) deleted(ctx context.Context, query string, args ...any) (int, error) {
	res, err := t.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("delete old rows: %w", err)
	}
	n, err := res.RowsAffected()
	return int(n), err
}
