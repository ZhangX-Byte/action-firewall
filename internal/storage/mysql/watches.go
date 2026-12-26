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

const alertColumns = `tenant_id, alert_id, action_id, tool_name, actor_id, target_type, target_id,
watch_id, watch_name, watch_version, severity, stage, matched_fields, decision_at_alert, state_at_alert,
shadow_mode, notify_status, created_at, updated_at, notified_at`

func scanAlert(row interface{ Scan(...any) error }, more ...any) (ports.ActionAlert, error) {
	var a ports.ActionAlert
	var fieldsRaw []byte
	var status string
	var notifiedAt sql.NullTime
	dest := []any{
		&a.TenantID, &a.AlertID, &a.ActionID, &a.ToolName, &a.ActorID, &a.TargetType, &a.TargetID,
		&a.WatchID, &a.WatchName, &a.WatchVersion, &a.Severity, &a.Stage, &fieldsRaw,
		&a.DecisionAtAlert, &a.StateAtAlert, &a.ShadowMode, &status, &a.CreatedAt, &a.UpdatedAt, &notifiedAt,
	}
	dest = append(dest, more...)
	if err := row.Scan(dest...); err != nil {
		return ports.ActionAlert{}, err
	}
	a.NotifyStatus = ports.AlertNotifyStatus(status)
	a.NotifiedAt = timeOf(notifiedAt)
	if len(fieldsRaw) > 0 {
		if err := json.Unmarshal(fieldsRaw, &a.MatchedFields); err != nil {
			return ports.ActionAlert{}, fmt.Errorf("decode alert matched_fields: %w", err)
		}
	}
	if a.MatchedFields == nil {
		a.MatchedFields = []string{}
	}
	return a, nil
}

const deliveryColumns = `tenant_id, alert_id, action_id, channel_id, include_summary, outbox_event_id,
status, attempts, last_error, created_at, updated_at, delivered_at, dead_at`

func scanAlertDelivery(row interface{ Scan(...any) error }) (ports.AlertDelivery, error) {
	var d ports.AlertDelivery
	var outboxID, status, lastErr sql.NullString
	var deliveredAt, deadAt sql.NullTime
	if err := row.Scan(&d.TenantID, &d.AlertID, &d.ActionID, &d.ChannelID, &d.IncludeSummary, &outboxID,
		&status, &d.Attempts, &lastErr, &d.CreatedAt, &d.UpdatedAt, &deliveredAt, &deadAt); err != nil {
		return ports.AlertDelivery{}, fmt.Errorf("scan alert delivery: %w", err)
	}
	d.OutboxEventID = outboxID.String
	d.Status = ports.AlertDeliveryStatus(status.String)
	d.LastError = lastErr.String
	d.DeliveredAt = timeOf(deliveredAt)
	d.DeadAt = timeOf(deadAt)
	return d, nil
}

func (t tx) InsertAlertIfAbsent(ctx context.Context, a ports.ActionAlert) (string, bool, error) {
	var existingID string
	err := t.QueryRowContext(ctx, `SELECT alert_id FROM action_alerts WHERE tenant_id = ? AND action_id = ? AND watch_id = ? AND stage = ?`,
		a.TenantID, a.ActionID, a.WatchID, a.Stage).Scan(&existingID)
	if err == nil {
		return existingID, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", false, fmt.Errorf("check existing alert: %w", err)
	}
	fieldsJSON, err := json.Marshal(a.MatchedFields)
	if err != nil {
		return "", false, err
	}
	_, err = t.ExecContext(ctx, `
INSERT INTO action_alerts (
  tenant_id, alert_id, action_id, tool_name, actor_id, target_type, target_id,
  watch_id, watch_name, watch_version, severity, stage, matched_fields,
  decision_at_alert, state_at_alert, shadow_mode, notify_status, created_at, updated_at, notified_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.TenantID, a.AlertID, a.ActionID, a.ToolName, a.ActorID, a.TargetType, a.TargetID,
		a.WatchID, a.WatchName, a.WatchVersion, a.Severity, a.Stage, string(fieldsJSON),
		a.DecisionAtAlert, a.StateAtAlert, a.ShadowMode, string(a.NotifyStatus), a.CreatedAt, a.UpdatedAt, nullTime(a.NotifiedAt))
	if err != nil {
		if taken(err, "uq_action_watch_stage") {
			if scanErr := t.QueryRowContext(ctx, `SELECT alert_id FROM action_alerts WHERE tenant_id = ? AND action_id = ? AND watch_id = ? AND stage = ?`,
				a.TenantID, a.ActionID, a.WatchID, a.Stage).Scan(&existingID); scanErr == nil {
				return existingID, false, nil
			}
		}
		if taken(err, "PRIMARY") {
			return "", false, fmt.Errorf("%w: alert %s already exists", ports.ErrConflict, a.AlertID)
		}
		return "", false, fmt.Errorf("insert alert: %w", err)
	}
	return a.AlertID, true, nil
}

func (t tx) LockAlert(ctx context.Context, tenantID, alertID string) (ports.ActionAlert, error) {
	if !inASCII(alertID) {
		return ports.ActionAlert{}, ports.ErrNotFound
	}
	a, err := scanAlert(t.QueryRowContext(ctx, `SELECT `+alertColumns+` FROM action_alerts WHERE tenant_id = ? AND alert_id = ? FOR UPDATE`, tenantID, alertID))
	if errors.Is(err, sql.ErrNoRows) {
		return ports.ActionAlert{}, ports.ErrNotFound
	}
	if err != nil {
		return ports.ActionAlert{}, fmt.Errorf("lock alert: %w", err)
	}
	return a, nil
}

func (t tx) UpdateAlertStatus(ctx context.Context, tenantID, alertID string, status ports.AlertNotifyStatus, notifiedAt *time.Time, updatedAt time.Time) error {
	return t.one(ctx, "update alert status", `
UPDATE action_alerts SET notify_status = ?, notified_at = ?, updated_at = ? WHERE tenant_id = ? AND alert_id = ?`,
		string(status), nullTime(notifiedAt), updatedAt, tenantID, alertID)
}

func (t tx) InsertAlertDeliveryIfAbsent(ctx context.Context, d ports.AlertDelivery) error {
	_, err := t.ExecContext(ctx, `
INSERT INTO alert_deliveries (
  tenant_id, alert_id, action_id, channel_id, include_summary, outbox_event_id,
  status, attempts, last_error, created_at, updated_at, delivered_at, dead_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE tenant_id = tenant_id`,
		d.TenantID, d.AlertID, d.ActionID, d.ChannelID, d.IncludeSummary, nullString(d.OutboxEventID),
		string(d.Status), d.Attempts, nullString(d.LastError), d.CreatedAt, d.UpdatedAt, nullTime(d.DeliveredAt), nullTime(d.DeadAt))
	if err != nil {
		return fmt.Errorf("insert alert delivery: %w", err)
	}
	return nil
}

func (t tx) AlertDeliveriesByOutbox(ctx context.Context, outboxEventID string) ([]ports.AlertDelivery, error) {
	if outboxEventID == "" || !inASCII(outboxEventID) {
		return nil, nil
	}
	rows, err := t.QueryContext(ctx, `SELECT `+deliveryColumns+` FROM alert_deliveries
WHERE outbox_event_id = ? ORDER BY tenant_id, alert_id, channel_id`, outboxEventID)
	if err != nil {
		return nil, fmt.Errorf("list alert deliveries by outbox: %w", err)
	}
	defer rows.Close()
	var out []ports.AlertDelivery
	for rows.Next() {
		d, err := scanAlertDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (t tx) AlertDeliveriesByAlert(ctx context.Context, tenantID, alertID string) ([]ports.AlertDelivery, error) {
	return queryDeliveriesForAlerts(ctx, t, tenantID, []string{alertID})
}

func (t tx) UpdateAlertDelivery(ctx context.Context, d ports.AlertDelivery) error {
	return t.one(ctx, "update alert delivery", `
UPDATE alert_deliveries SET include_summary = ?, status = ?, attempts = ?, last_error = ?, updated_at = ?, delivered_at = ?, dead_at = ?
WHERE tenant_id = ? AND alert_id = ? AND channel_id = ?`,
		d.IncludeSummary, string(d.Status), d.Attempts, nullString(d.LastError), d.UpdatedAt, nullTime(d.DeliveredAt), nullTime(d.DeadAt),
		d.TenantID, d.AlertID, d.ChannelID)
}

func (t tx) WatchHead(ctx context.Context, tenantID, toolName string, lock bool) (ports.WatchHead, bool, error) {
	if !inASCII(toolName) {
		return ports.WatchHead{TenantID: tenantID, ToolName: toolName}, false, nil
	}
	if lock {
		// Ensure a row exists under READ COMMITTED so concurrent seq=0 publishers
		// serialize strictly on the watch_heads primary key instead of racing into
		// uq_watch_release_active.
		if _, err := t.ExecContext(ctx, `
INSERT INTO watch_heads (tenant_id, tool_name, seq, release_id, watch_version, updated_at)
VALUES (?, ?, 0, NULL, 'watch-empty', UTC_TIMESTAMP(6))
ON DUPLICATE KEY UPDATE tenant_id = tenant_id`, tenantID, toolName); err != nil {
			return ports.WatchHead{}, false, fmt.Errorf("ensure watch head: %w", err)
		}
	}
	query := `SELECT seq, release_id, watch_version, updated_at FROM watch_heads WHERE tenant_id = ? AND tool_name = ?`
	if lock {
		query += ` FOR UPDATE`
	}
	h := ports.WatchHead{TenantID: tenantID, ToolName: toolName}
	var releaseID sql.NullString
	err := t.QueryRowContext(ctx, query, tenantID, toolName).Scan(&h.Seq, &releaseID, &h.WatchVersion, &h.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return h, false, nil
	}
	if err != nil {
		return h, false, fmt.Errorf("read watch head: %w", err)
	}
	h.ReleaseID = releaseID.String
	return h, true, nil
}

func (t tx) UpsertWatchHead(ctx context.Context, h ports.WatchHead) error {
	_, err := t.ExecContext(ctx, `
INSERT INTO watch_heads (tenant_id, tool_name, seq, release_id, watch_version, updated_at)
VALUES (?, ?, ?, ?, ?, ?) AS new
ON DUPLICATE KEY UPDATE seq = new.seq, release_id = new.release_id, watch_version = new.watch_version, updated_at = new.updated_at`,
		h.TenantID, h.ToolName, h.Seq, nullString(h.ReleaseID), h.WatchVersion, h.UpdatedAt)
	if err != nil {
		return fmt.Errorf("upsert watch head: %w", err)
	}
	return nil
}

func (t tx) RetireActiveWatchRelease(ctx context.Context, tenantID, toolName string, updatedAt time.Time) error {
	_, err := t.ExecContext(ctx, `
UPDATE watch_releases SET state = 'RETIRED', updated_at = ? WHERE tenant_id = ? AND tool_name = ? AND state = 'ACTIVE'`,
		updatedAt, tenantID, toolName)
	if err != nil {
		return fmt.Errorf("retire active watch release: %w", err)
	}
	return nil
}

func (t tx) InsertWatchRelease(ctx context.Context, r ports.WatchRelease) error {
	err := t.one(ctx, "insert watch release", `
INSERT INTO watch_releases (
  tenant_id, tool_name, release_id, state, watches_text, watch_version, base_version,
  report, report_hash, author, reason, created_at, activated_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.TenantID, r.ToolName, r.ReleaseID, r.State, r.WatchesText, r.WatchVersion, r.BaseVersion,
		r.Report, r.ReportHash, r.Author, r.Reason, r.CreatedAt, r.ActivatedAt, r.UpdatedAt)
	if taken(err, "uq_watch_release_active") {
		cur, _, _ := t.WatchHead(ctx, r.TenantID, r.ToolName, false)
		return &ports.WatchHeadMovedError{CurrentSeq: cur.Seq}
	}
	if taken(err, "PRIMARY") {
		return fmt.Errorf("%w: watch release %s already exists", ports.ErrConflict, r.ReleaseID)
	}
	return err
}

func (t tx) InsertWatchActivation(ctx context.Context, a ports.WatchActivation) error {
	return t.one(ctx, "insert watch activation", `
INSERT INTO watch_activations (tenant_id, tool_name, seq, release_id, watch_version, activated_by, reason, activated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		a.TenantID, a.ToolName, a.Seq, nullString(a.ReleaseID), a.WatchVersion, a.ActivatedBy, a.Reason, a.ActivatedAt)
}

func queryDeliveriesForAlerts(ctx context.Context, q querier, tenantID string, alertIDs []string) ([]ports.AlertDelivery, error) {
	if len(alertIDs) == 0 {
		return []ports.AlertDelivery{}, nil
	}
	args := make([]any, 0, 1+len(alertIDs))
	args = append(args, tenantID)
	for _, id := range alertIDs {
		args = append(args, id)
	}
	rows, err := q.QueryContext(ctx, `SELECT `+deliveryColumns+` FROM alert_deliveries
WHERE tenant_id = ? AND alert_id IN (?`+strings.Repeat(", ?", len(alertIDs)-1)+`)
ORDER BY alert_id, channel_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("list alert deliveries: %w", err)
	}
	defer rows.Close()
	out := []ports.AlertDelivery{}
	for rows.Next() {
		d, err := scanAlertDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) AlertCounts(ctx context.Context, tenantID, viewerID string) (ports.AlertCounts, error) {
	if !columns.ValidUTF8ID(tenantID) {
		return ports.AlertCounts{}, fmt.Errorf("%w: invalid tenant_id", ports.ErrInvalidInput)
	}
	if viewerID != "" && !columns.ValidPerson(viewerID) {
		return ports.AlertCounts{}, fmt.Errorf("%w: invalid viewer_id", ports.ErrInvalidInput)
	}
	counts := ports.NewAlertCounts()
	rows, err := s.db.QueryContext(ctx, `
SELECT a.severity, COUNT(*) AS total,
  COALESCE(SUM(CASE WHEN r.read_at IS NULL THEN 1 ELSE 0 END), 0) AS unread
FROM action_alerts a
LEFT JOIN alert_reads r ON r.tenant_id = a.tenant_id AND r.approver_id = ? AND r.alert_id = a.alert_id
WHERE a.tenant_id = ?
GROUP BY a.severity`, viewerID, tenantID)
	if err != nil {
		return ports.AlertCounts{}, fmt.Errorf("count alerts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var sev string
		var tot, unread int
		if err := rows.Scan(&sev, &tot, &unread); err != nil {
			return ports.AlertCounts{}, fmt.Errorf("scan alert counts: %w", err)
		}
		counts.Total += tot
		counts.BySeverity[sev] = tot
		if viewerID == "" {
			unread = tot
		}
		counts.UnreadTotal += unread
		counts.UnreadBySeverity[sev] = unread
		if sev == "critical" || sev == "high" {
			counts.UnreadHighCritical += unread
		}
	}
	return counts, rows.Err()
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func (s *Store) ListAlerts(ctx context.Context, q ports.AlertQuery) (ports.AlertPage, error) {
	if !columns.ValidUTF8ID(q.TenantID) {
		return ports.AlertPage{}, fmt.Errorf("%w: invalid tenant_id", ports.ErrInvalidInput)
	}
	if q.ViewerID != "" && !columns.ValidPerson(q.ViewerID) {
		return ports.AlertPage{}, fmt.Errorf("%w: invalid viewer_id", ports.ErrInvalidInput)
	}
	counts, err := s.AlertCounts(ctx, q.TenantID, q.ViewerID)
	if err != nil {
		return ports.AlertPage{}, err
	}
	if !inASCII(q.Severity, string(q.NotifyStatus), q.ToolName, q.ActionID) {
		return ports.AlertPage{Total: 0, Counts: counts, Items: []ports.ActionAlert{}}, nil
	}

	indexHint := "FORCE INDEX (ix_alerts_tenant_time)"
	switch {
	case q.ActionID != "":
		indexHint = "FORCE INDEX (ix_alerts_action)"
	case q.Severity != "":
		indexHint = "FORCE INDEX (ix_alerts_tenant_sev_time)"
	case q.NotifyStatus != "":
		indexHint = "FORCE INDEX (ix_alerts_tenant_status_time)"
	}

	where := []string{"a.tenant_id = ?"}
	args := []any{q.TenantID}
	if q.Severity != "" {
		where = append(where, "a.severity = ?")
		args = append(args, q.Severity)
	}
	if q.NotifyStatus != "" {
		where = append(where, "a.notify_status = ?")
		args = append(args, string(q.NotifyStatus))
	}
	if q.ToolName != "" {
		where = append(where, "a.tool_name = ?")
		args = append(args, q.ToolName)
	}
	if q.ActionID != "" {
		where = append(where, "a.action_id = ?")
		args = append(args, q.ActionID)
	}
	if q.Since != nil {
		where = append(where, "a.created_at >= ?")
		args = append(args, utc(*q.Since))
	}
	if search := strings.TrimSpace(q.Search); search != "" {
		like := "%" + strings.ToLower(escapeLike(search)) + "%"
		where = append(where, `(LOWER(a.alert_id) LIKE ? OR LOWER(a.action_id) LIKE ? OR LOWER(a.tool_name) LIKE ? OR LOWER(a.actor_id) LIKE ? OR LOWER(a.target_id) LIKE ? OR LOWER(a.watch_id) LIKE ? OR LOWER(a.watch_name) LIKE ?)`)
		args = append(args, like, like, like, like, like, like, like)
	}
	joinRead := "LEFT JOIN alert_reads r ON r.tenant_id = a.tenant_id AND r.approver_id = ? AND r.alert_id = a.alert_id"
	joinArgs := []any{q.ViewerID}
	if q.UnreadOnly && q.ViewerID != "" {
		where = append(where, "r.read_at IS NULL")
	}

	whereSQL := strings.Join(where, " AND ")
	var total int
	countArgs := append(slices.Clone(joinArgs), args...)
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM action_alerts a `+indexHint+` `+joinRead+` WHERE `+whereSQL, countArgs...).Scan(&total); err != nil {
		return ports.AlertPage{}, fmt.Errorf("count filtered alerts: %w", err)
	}
	if total == 0 {
		return ports.AlertPage{Total: 0, Counts: counts, Items: []ports.ActionAlert{}}, nil
	}

	pageArgs := append(append(slices.Clone(joinArgs), args...), columns.ListLimit(q.Limit), max(q.Offset, 0))
	rows, err := s.db.QueryContext(ctx, `
SELECT a.tenant_id, a.alert_id, a.action_id, a.tool_name, a.actor_id, a.target_type, a.target_id,
  a.watch_id, a.watch_name, a.watch_version, a.severity, a.stage, a.matched_fields,
  a.decision_at_alert, a.state_at_alert, a.shadow_mode, a.notify_status, a.created_at, a.updated_at, a.notified_at,
  r.read_at, i.state, i.failure_reason
FROM action_alerts a `+indexHint+`
`+joinRead+`
LEFT JOIN action_intents i ON i.tenant_id = a.tenant_id AND i.action_id = a.action_id
WHERE `+whereSQL+`
ORDER BY a.created_at DESC, a.alert_id DESC LIMIT ? OFFSET ?`, pageArgs...)
	if err != nil {
		return ports.AlertPage{}, fmt.Errorf("list alerts: %w", err)
	}
	defer rows.Close()

	items := []ports.ActionAlert{}
	var ids []string
	for rows.Next() {
		var readAt sql.NullTime
		var curState, curReason sql.NullString
		a, err := scanAlert(rows, &readAt, &curState, &curReason)
		if err != nil {
			return ports.AlertPage{}, fmt.Errorf("scan alert: %w", err)
		}
		if q.ViewerID != "" && readAt.Valid {
			a.Read = true
			a.ReadAt = timeOf(readAt)
		}
		a.CurrentState = staging.State(curState.String)
		a.CurrentFailureReason = curReason.String
		a.Deliveries = []ports.AlertDelivery{}
		items = append(items, a)
		ids = append(ids, a.AlertID)
	}
	if err := rows.Err(); err != nil {
		return ports.AlertPage{}, err
	}
	if err := s.attachDeliveries(ctx, q.TenantID, items, ids); err != nil {
		return ports.AlertPage{}, err
	}
	return ports.AlertPage{Total: total, Counts: counts, Items: items}, nil
}

func (s *Store) attachDeliveries(ctx context.Context, tenantID string, items []ports.ActionAlert, ids []string) error {
	deliveries, err := queryDeliveriesForAlerts(ctx, s.db, tenantID, ids)
	if err != nil {
		return err
	}
	byAlert := make(map[string][]ports.AlertDelivery, len(items))
	for _, d := range deliveries {
		byAlert[d.AlertID] = append(byAlert[d.AlertID], d)
	}
	for i := range items {
		if list := byAlert[items[i].AlertID]; list != nil {
			items[i].Deliveries = list
		} else {
			items[i].Deliveries = []ports.AlertDelivery{}
		}
	}
	return nil
}

func (s *Store) AlertsForAction(ctx context.Context, tenantID, actionID, viewerID string) ([]ports.ActionAlert, error) {
	if !columns.ValidUTF8ID(tenantID) || !columns.ValidASCIIID(actionID) {
		return nil, fmt.Errorf("%w: invalid tenant_id or action_id", ports.ErrInvalidInput)
	}
	if viewerID != "" && !columns.ValidPerson(viewerID) {
		return nil, fmt.Errorf("%w: invalid viewer_id", ports.ErrInvalidInput)
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT a.tenant_id, a.alert_id, a.action_id, a.tool_name, a.actor_id, a.target_type, a.target_id,
  a.watch_id, a.watch_name, a.watch_version, a.severity, a.stage, a.matched_fields,
  a.decision_at_alert, a.state_at_alert, a.shadow_mode, a.notify_status, a.created_at, a.updated_at, a.notified_at,
  r.read_at, i.state, i.failure_reason
FROM action_alerts a FORCE INDEX (ix_alerts_action)
LEFT JOIN alert_reads r ON r.tenant_id = a.tenant_id AND r.approver_id = ? AND r.alert_id = a.alert_id
LEFT JOIN action_intents i ON i.tenant_id = a.tenant_id AND i.action_id = a.action_id
WHERE a.tenant_id = ? AND a.action_id = ?`, viewerID, tenantID, actionID)
	if err != nil {
		return nil, fmt.Errorf("list alerts for action: %w", err)
	}
	defer rows.Close()
	items := []ports.ActionAlert{}
	var ids []string
	for rows.Next() {
		var readAt sql.NullTime
		var curState, curReason sql.NullString
		a, err := scanAlert(rows, &readAt, &curState, &curReason)
		if err != nil {
			return nil, fmt.Errorf("scan alert for action: %w", err)
		}
		if viewerID != "" && readAt.Valid {
			a.Read = true
			a.ReadAt = timeOf(readAt)
		}
		a.CurrentState = staging.State(curState.String)
		a.CurrentFailureReason = curReason.String
		items = append(items, a)
		ids = append(ids, a.AlertID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachDeliveries(ctx, tenantID, items, ids); err != nil {
		return nil, err
	}
	sevRank := func(sev string) int {
		switch sev {
		case "critical":
			return 4
		case "high":
			return 3
		case "warning":
			return 2
		default:
			return 1
		}
	}
	slices.SortFunc(items, func(a, b ports.ActionAlert) int {
		return cmp.Or(cmp.Compare(sevRank(b.Severity), sevRank(a.Severity)), a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.AlertID, b.AlertID))
	})
	return items, nil
}

func (s *Store) MarkAlertsRead(ctx context.Context, in ports.MarkAlertsReadInput) (int, error) {
	if !columns.ValidUTF8ID(in.TenantID) || !columns.ValidPerson(in.ApproverID) || in.Now.IsZero() {
		return 0, fmt.Errorf("%w: invalid mark read input", ports.ErrInvalidInput)
	}
	if len(in.AlertIDs) > ports.MaxBatch {
		return 0, fmt.Errorf("%w: at most %d alert_ids per request", ports.ErrInvalidInput, ports.MaxBatch)
	}
	for _, id := range in.AlertIDs {
		if !columns.ValidASCIIID(id) {
			return 0, fmt.Errorf("%w: invalid alert_id %q", ports.ErrInvalidInput, id)
		}
	}
	if !in.AllFiltered && len(in.AlertIDs) == 0 {
		return 0, nil
	}
	ts := utc(in.Now)
	if !in.AllFiltered {
		args := []any{in.ApproverID, ts, in.TenantID}
		for _, id := range in.AlertIDs {
			args = append(args, id)
		}
		res, err := s.db.ExecContext(ctx, `
INSERT IGNORE INTO alert_reads (tenant_id, approver_id, alert_id, read_at)
SELECT tenant_id, ?, alert_id, ? FROM action_alerts
WHERE tenant_id = ? AND alert_id IN (?`+strings.Repeat(", ?", len(in.AlertIDs)-1)+`)`, args...)
		if err != nil {
			return 0, fmt.Errorf("mark alerts read: %w", err)
		}
		n, _ := res.RowsAffected()
		return int(n), nil
	}

	if !inASCII(in.Severity, in.ToolName) {
		return 0, nil
	}
	where := []string{"tenant_id = ?"}
	args := []any{in.ApproverID, ts, in.TenantID}
	if in.Severity != "" {
		where = append(where, "severity = ?")
		args = append(args, in.Severity)
	}
	if in.ToolName != "" {
		where = append(where, "tool_name = ?")
		args = append(args, in.ToolName)
	}
	if in.Before != nil {
		where = append(where, "created_at <= ?")
		args = append(args, utc(*in.Before))
	}
	res, err := s.db.ExecContext(ctx, `
INSERT IGNORE INTO alert_reads (tenant_id, approver_id, alert_id, read_at)
SELECT tenant_id, ?, alert_id, ? FROM action_alerts
WHERE `+strings.Join(where, " AND "), args...)
	if err != nil {
		return 0, fmt.Errorf("mark filtered alerts read: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (s *Store) WatchHead(ctx context.Context, tenantID, toolName string) (ports.WatchHead, bool, error) {
	if !columns.ValidUTF8ID(tenantID) || !columns.ValidASCIIID(toolName) {
		return ports.WatchHead{}, false, fmt.Errorf("%w: invalid tenant_id or tool_name", ports.ErrInvalidInput)
	}
	h := ports.WatchHead{TenantID: tenantID, ToolName: toolName}
	var releaseID sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT seq, release_id, watch_version, updated_at FROM watch_heads WHERE tenant_id = ? AND tool_name = ?`,
		tenantID, toolName).Scan(&h.Seq, &releaseID, &h.WatchVersion, &h.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return h, false, nil
	}
	if err != nil {
		return ports.WatchHead{}, false, fmt.Errorf("read watch head: %w", err)
	}
	h.ReleaseID = releaseID.String
	return h, true, nil
}

func (s *Store) ListWatchHeads(ctx context.Context) ([]ports.WatchHead, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tenant_id, tool_name, seq, release_id, watch_version, updated_at FROM watch_heads ORDER BY tenant_id, tool_name`)
	if err != nil {
		return nil, fmt.Errorf("list watch heads: %w", err)
	}
	defer rows.Close()
	out := []ports.WatchHead{}
	for rows.Next() {
		var h ports.WatchHead
		var releaseID sql.NullString
		if err := rows.Scan(&h.TenantID, &h.ToolName, &h.Seq, &releaseID, &h.WatchVersion, &h.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan watch head: %w", err)
		}
		h.ReleaseID = releaseID.String
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) GetWatchRelease(ctx context.Context, tenantID, toolName, releaseID string) (ports.WatchRelease, error) {
	if !columns.ValidUTF8ID(tenantID) || !columns.ValidASCIIID(toolName) || !columns.ValidASCIIID(releaseID) {
		return ports.WatchRelease{}, ports.ErrWatchReleaseNotFound
	}
	var r ports.WatchRelease
	err := s.db.QueryRowContext(ctx, `
SELECT tenant_id, tool_name, release_id, state, watches_text, watch_version, base_version,
  report, report_hash, author, reason, created_at, activated_at, updated_at
FROM watch_releases WHERE tenant_id = ? AND tool_name = ? AND release_id = ?`,
		tenantID, toolName, releaseID).Scan(
		&r.TenantID, &r.ToolName, &r.ReleaseID, &r.State, &r.WatchesText, &r.WatchVersion, &r.BaseVersion,
		&r.Report, &r.ReportHash, &r.Author, &r.Reason, &r.CreatedAt, &r.ActivatedAt, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ports.WatchRelease{}, ports.ErrWatchReleaseNotFound
	}
	if err != nil {
		return ports.WatchRelease{}, fmt.Errorf("get watch release: %w", err)
	}
	return r, nil
}

func (s *Store) ListWatchHistory(ctx context.Context, tenantID, toolName string, limit int) ([]ports.WatchRelease, []ports.WatchActivation, error) {
	if !columns.ValidUTF8ID(tenantID) || !columns.ValidASCIIID(toolName) {
		return nil, nil, fmt.Errorf("%w: invalid tenant_id or tool_name", ports.ErrInvalidInput)
	}
	lim := columns.ListLimit(limit)
	relRows, err := s.db.QueryContext(ctx, `
SELECT tenant_id, tool_name, release_id, state, watch_version, base_version, report_hash, author, reason, created_at, activated_at, updated_at
FROM watch_releases WHERE tenant_id = ? AND tool_name = ?
ORDER BY created_at DESC, release_id DESC LIMIT ?`, tenantID, toolName, lim)
	if err != nil {
		return nil, nil, fmt.Errorf("list watch releases: %w", err)
	}
	defer relRows.Close()
	releases := []ports.WatchRelease{}
	for relRows.Next() {
		var r ports.WatchRelease
		if err := relRows.Scan(&r.TenantID, &r.ToolName, &r.ReleaseID, &r.State, &r.WatchVersion, &r.BaseVersion,
			&r.ReportHash, &r.Author, &r.Reason, &r.CreatedAt, &r.ActivatedAt, &r.UpdatedAt); err != nil {
			return nil, nil, fmt.Errorf("scan watch release: %w", err)
		}
		releases = append(releases, r)
	}
	if err := relRows.Err(); err != nil {
		return nil, nil, err
	}

	actRows, err := s.db.QueryContext(ctx, `
SELECT tenant_id, tool_name, seq, release_id, watch_version, activated_by, reason, activated_at
FROM watch_activations WHERE tenant_id = ? AND tool_name = ?
ORDER BY seq DESC LIMIT ?`, tenantID, toolName, lim)
	if err != nil {
		return nil, nil, fmt.Errorf("list watch activations: %w", err)
	}
	defer actRows.Close()
	acts := []ports.WatchActivation{}
	for actRows.Next() {
		var a ports.WatchActivation
		var releaseID sql.NullString
		if err := actRows.Scan(&a.TenantID, &a.ToolName, &a.Seq, &releaseID, &a.WatchVersion, &a.ActivatedBy, &a.Reason, &a.ActivatedAt); err != nil {
			return nil, nil, fmt.Errorf("scan watch activation: %w", err)
		}
		a.ReleaseID = releaseID.String
		acts = append(acts, a)
	}
	return releases, acts, actRows.Err()
}
