package mysql

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

// ListAttempts returns the attempts of an action, oldest first.
func (s *Store) ListAttempts(ctx context.Context, tenantID, actionID string) ([]ports.Attempt, error) {
	if !inASCII(actionID) {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+attemptColumns+` FROM execution_attempts
WHERE tenant_id = ? AND action_id = ? ORDER BY created_at, attempt_id`, tenantID, actionID)
	if err != nil {
		return nil, fmt.Errorf("list execution attempts: %w", err)
	}
	defer rows.Close()
	var out []ports.Attempt
	for rows.Next() {
		a, err := scanAttempt(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

const auditColumns = `tenant_id, action_id, seq, event_id, event_type, occurred_at, payload, prev_hash, event_hash, format_version`

func scanRecord(rows *sql.Rows, more ...any) (audit.Record, error) {
	var r audit.Record
	err := rows.Scan(append([]any{&r.TenantID, &r.ActionID, &r.Seq, &r.EventID, &r.EventType, &r.OccurredAt, &r.Payload,
		&r.PrevHash, &r.EventHash, &r.FormatVersion}, more...)...)
	if err != nil {
		return r, fmt.Errorf("scan audit event: %w", err)
	}
	return r, nil
}

// AuditChain also compares the search columns, which the hash does not cover, with
// the payload: whoever changes them hides an event from a search.
func (s *Store) AuditChain(ctx context.Context, tenantID, actionID string, afterSeq uint64, limit int) ([]audit.Record, error) {
	if err := columns.CheckPage(limit); err != nil {
		return nil, err
	}
	if !inASCII(actionID) {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+auditColumns+`, actor_id, tool, state, decision FROM audit_events
WHERE tenant_id = ? AND action_id = ? AND seq > ? ORDER BY seq LIMIT ?`, tenantID, actionID, afterSeq, limit)
	if err != nil {
		return nil, fmt.Errorf("read audit chain: %w", err)
	}
	defer rows.Close()
	var out []audit.Record
	for rows.Next() {
		var actor, tool, state, decision sql.NullString
		r, err := scanRecord(rows, &actor, &tool, &state, &decision)
		if err != nil {
			return nil, err
		}
		// VerifyChain reports a payload that is no event.
		if ev, err := r.Event(); err == nil && (actor.String != columns.SearchText(ev.ActorID) || tool.String != columns.SearchText(ev.Tool) ||
			state.String != columns.SearchText(ev.State) || decision.String != columns.SearchText(ev.Decision)) {
			return nil, &audit.BreakError{TenantID: r.TenantID, ActionID: r.ActionID, Seq: r.Seq, Kind: audit.BreakEdited, Detail: "search columns do not match the payload"}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

const auditHeadsQuery = `SELECT h.tenant_id, h.action_id, h.seq, e.event_hash FROM (
  SELECT tenant_id, action_id, MAX(seq) AS seq FROM audit_events
  WHERE tenant_id > ? OR tenant_id = ? AND action_id > ?
  GROUP BY tenant_id, action_id ORDER BY tenant_id, action_id LIMIT ?
) h JOIN audit_events e USING (tenant_id, action_id, seq) ORDER BY h.tenant_id, h.action_id`

func (s *Store) AuditHeads(ctx context.Context, after audit.ChainHead, limit int) ([]audit.ChainHead, error) {
	if err := columns.CheckPage(limit); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, auditHeadsQuery, after.TenantID, after.TenantID, after.ActionID, limit)
	if err != nil {
		return nil, fmt.Errorf("read audit heads: %w", err)
	}
	defer rows.Close()
	var out []audit.ChainHead
	for rows.Next() {
		var h audit.ChainHead
		if err := rows.Scan(&h.TenantID, &h.ActionID, &h.Seq, &h.Hash); err != nil {
			return nil, fmt.Errorf("scan audit head: %w", err)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func auditFilter(q audit.Query) (string, []any, error) {
	if q.TenantID == "" {
		return "", nil, fmt.Errorf("%w: missing tenant_id", ports.ErrInvalidInput)
	}
	where, args := []string{"tenant_id = ?"}, []any{q.TenantID}
	if !inASCII(q.ActionID, q.EventType) {
		return "FALSE", nil, nil
	}
	for _, f := range [][2]string{{"action_id", q.ActionID}, {"event_type", q.EventType}, {"actor_id", q.ActorID}, {"tool", q.Tool}, {"state", q.State}, {"decision", q.Decision}} {
		if f[1] != "" {
			where, args = append(where, f[0]+" = ?"), append(args, columns.SearchText(f[1]))
		}
	}
	return strings.Join(where, " AND "), args, nil
}

// auditIndex names the index that yields newest events first without a sort. An
// action has few events, so there the primary key and a sort are cheaper.
func auditIndex(q audit.Query) string {
	if q.ActionID != "" {
		return "FORCE INDEX (PRIMARY)"
	}
	return "FORCE INDEX (ix_audit_time)"
}

const newestFirst = ` ORDER BY occurred_at DESC, action_id DESC, seq DESC LIMIT ?`

func (s *Store) auditPage(ctx context.Context, query string, args ...any) ([]audit.Record, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("search audit events: %w", err)
	}
	defer rows.Close()
	var out []audit.Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SearchAudit(ctx context.Context, q audit.Query) ([]audit.Event, int, error) {
	where, args, err := auditFilter(q)
	if err != nil {
		return nil, 0, err
	}
	order := newestFirst
	if !q.OldestSince.IsZero() {
		where += ` AND occurred_at >= ?`
		// DATETIME(6) cannot represent a fractional microsecond. Round the
		// lower bound up, never back into the previous activation.
		lower := utc(q.OldestSince)
		if lower.Before(q.OldestSince) {
			lower = lower.Add(time.Microsecond)
			if lower.Year() > 9999 {
				return []audit.Event{}, 0, nil
			}
		}
		args = append(args, lower)
		order = ` ORDER BY occurred_at ASC, action_id ASC, seq ASC LIMIT ?`
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events `+auditIndex(q)+` WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count audit events: %w", err)
	}
	out := []audit.Event{}
	if total == 0 {
		return out, 0, nil
	}
	records, err := s.auditPage(ctx, `SELECT `+auditColumns+` FROM audit_events `+auditIndex(q)+` WHERE `+where+order+` OFFSET ?`,
		append(args, columns.SearchLimit(q.Limit), max(q.Offset, 0))...)
	if err != nil {
		return nil, 0, err
	}
	for _, r := range records {
		ev, err := r.Event()
		if err != nil {
			return nil, 0, err
		}
		out = append(out, ev)
	}
	return out, total, nil
}

const exportPage = 500

// ExportAudit reads page by page, each starting after the last event of the
// previous one. No connection is in use while each runs.
func (s *Store) ExportAudit(ctx context.Context, q audit.Query, each func(audit.Event) error) error {
	where, args, err := auditFilter(q)
	if err != nil {
		return err
	}
	base := len(args)
	for left := q.Limit; ; {
		page := exportPage
		if q.Limit > 0 {
			page = min(page, left)
		}
		records, err := s.auditPage(ctx, `SELECT `+auditColumns+` FROM audit_events `+auditIndex(q)+` WHERE `+where+newestFirst, append(args, page)...)
		if err != nil {
			return err
		}
		for _, r := range records {
			ev, err := r.Event()
			if err != nil {
				return err
			}
			if err := each(ev); err != nil {
				return err
			}
		}
		left -= len(records)
		if len(records) < page || q.Limit > 0 && left == 0 {
			return nil
		}
		last := records[len(records)-1]
		if len(args) == base {
			where += ` AND occurred_at <= ? AND (occurred_at < ? OR action_id < ? OR action_id = ? AND seq < ?)`
		}
		at := last.OccurredAt
		args = append(args[:base:base], at, at, last.ActionID, last.ActionID, last.Seq)
	}
}

var _ ports.Store = (*Store)(nil)
