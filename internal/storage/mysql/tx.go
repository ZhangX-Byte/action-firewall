package mysql

import (
	"context"
	"database/sql"
	sqldriver "database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
	driver "github.com/go-sql-driver/mysql"
)

const (
	maxDeadlockRetries = 10
	maxLockWaits       = 2 // the server has already waited innodb_lock_wait_timeout each time

	// policyIdle is sessionTimeout for a policy change, in seconds. As long as its host may
	// come back nobody can decide anything about the tool.
	policyIdle = "10"
)

// errSeqTaken means that another transaction appended to the same audit chain.
// This happens only next to an action without a row to lock.
var errSeqTaken = errors.New("audit sequence number is taken")

// database hides the methods of lifecycle.DB from the users of Store.
type database struct{ *Store }

// InTx repeats a transaction that MySQL rolled back or that lost the race for an
// audit sequence number: nothing of it is stored, and its callbacks have no side
// effects. A failed COMMIT is not repeated, because its outcome is unknown.
func (d database) InTx(ctx context.Context, fn func(lifecycle.Tx) error) error {
	return d.repeat(ctx, func() error {
		return d.inTx(ctx, func(t *sql.Tx) error { return fn(tx{t}) })
	})
}

// InPolicyTx does not repeat a transaction that has waited for too long. It needs a
// connection of its own: innodb_lock_wait_timeout is a setting of the session, and MySQL
// does not accept it as a hint of one statement.
func (d database) InPolicyTx(ctx context.Context, fn func(lifecycle.Tx) error) error {
	conn, err := d.impatient(ctx)
	if err != nil {
		return fmt.Errorf("connect for a policy change: %w", err)
	}
	defer conn.Close()
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, failed := conn.ExecContext(ctx, `SET SESSION innodb_lock_wait_timeout = @af_lock_wait, SESSION wait_timeout = @af_idle`); failed != nil {
			_ = conn.Raw(func(any) error { return sqldriver.ErrBadConn }) // nobody else gets it
		}
	}()
	return d.repeat(ctx, func() error {
		err := inTx(ctx, conn, func(t *sql.Tx) error { return fn(tx{t}) })
		if mysqlError(err, 1205) {
			return fmt.Errorf("%w: %v", ports.ErrPolicyBusy, err)
		}
		return err
	})
}

// impatient returns a connection with the time limits of policy changes. Unlike the pool, a
// connection of its own does not replace itself if the server has closed it.
func (d database) impatient(ctx context.Context) (*sql.Conn, error) {
	for try := 1; ; try++ {
		conn, err := d.db.Conn(ctx)
		if err != nil {
			return nil, err
		}
		_, err = conn.ExecContext(ctx, `SET @af_lock_wait = @@SESSION.innodb_lock_wait_timeout, @af_idle = @@SESSION.wait_timeout,
SESSION innodb_lock_wait_timeout = ?, SESSION wait_timeout = CAST(LEAST(@@SESSION.wait_timeout, `+policyIdle+`) AS UNSIGNED)`, int(ports.PolicyLockWait/time.Second))
		if err == nil {
			return conn, nil
		}
		_ = conn.Raw(func(any) error { return sqldriver.ErrBadConn })
		_ = conn.Close()
		if !errors.Is(err, sqldriver.ErrBadConn) || try == 3 {
			return nil, err
		}
	}
}

func (d database) repeat(ctx context.Context, run func() error) error {
	for retries, waits := 0, 0; ; {
		err := run()
		switch {
		case !repeatable(err):
			return err
		case mysqlError(err, 1205):
			waits++
		default:
			retries++
		}
		if retries > maxDeadlockRetries || waits >= maxLockWaits {
			return err
		}
		d.repeats.Add(1)
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		// Twice as long each time. All that append to one chain without an action wake up
		// together, one of them wins, and too short a pause would let the others meet again.
		case <-time.After(rand.N(2 * time.Millisecond << min(retries, 8))):
		}
	}
}

func mysqlError(err error, numbers ...uint16) bool {
	var me *driver.MySQLError
	return errors.As(err, &me) && slices.Contains(numbers, me.Number)
}

// repeatable reports a deadlock (1213), a lock wait timeout (1205) or a lost race
// for a sequence number.
func repeatable(err error) bool { return errors.Is(err, errSeqTaken) || mysqlError(err, 1213, 1205) }

// taken reports a duplicate value in the given unique key.
func taken(err error, key string) bool {
	msg, dup := duplicateKey(err)
	return dup && strings.Contains(msg, key)
}

// tx implements lifecycle.Tx.
type tx struct{ *sql.Tx }

func (t tx) Savepoint(ctx context.Context, fn func() error) (rowErr, err error) {
	if _, err := t.ExecContext(ctx, `SAVEPOINT af_row`); err != nil {
		return nil, fmt.Errorf("set savepoint: %w", err)
	}
	rowErr = fn()
	if rowErr == nil {
		return nil, nil
	}
	// After a deadlock there is no transaction any more. Going on would commit
	// every later statement on its own.
	if repeatable(rowErr) {
		return nil, rowErr
	}
	if _, err := t.ExecContext(ctx, `ROLLBACK TO SAVEPOINT af_row`); err != nil {
		return nil, errors.Join(rowErr, fmt.Errorf("roll back to savepoint: %w", err))
	}
	return rowErr, nil
}

// one runs a statement that must change exactly one row.
func (t tx) one(ctx context.Context, what, query string, args ...any) error {
	res, err := t.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		err = fmt.Errorf("%s: %d rows changed, want 1", what, n)
	}
	return err
}

const (
	usageKeyIs = ` WHERE tenant_id = ? AND tool_name = ? AND limit_name = ? AND spec = ? AND principal = ? AND window_start = ?`

	lockUsageQuery = `SELECT reserved, settled, updated_at FROM usage_ledger` + usageKeyIs + ` FOR UPDATE`

	createUsageQuery = `INSERT INTO usage_ledger (tenant_id, tool_name, limit_name, spec, principal, window_start, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE tenant_id = tenant_id`

	updateUsageQuery = `UPDATE usage_ledger SET reserved = ?, settled = ?, updated_at = ?` + usageKeyIs
)

func (t tx) LockUsage(ctx context.Context, k ports.UsageKey) (ports.Usage, bool, error) {
	u := ports.Usage{UsageKey: k}
	if !inASCII(k.ToolName, k.LimitName, k.Spec) {
		return u, false, nil
	}
	err := t.QueryRowContext(ctx, lockUsageQuery, k.TenantID, k.ToolName, k.LimitName, k.Spec, k.Principal, k.WindowStart).Scan(&u.Reserved, &u.Settled, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return u, false, nil
	}
	if err != nil {
		return u, false, fmt.Errorf("lock usage row: %w", err)
	}
	return u, true, nil
}

func (t tx) CreateUsage(ctx context.Context, k ports.UsageKey, now time.Time) error {
	if _, err := t.ExecContext(ctx, createUsageQuery, k.TenantID, k.ToolName, k.LimitName, k.Spec, k.Principal, k.WindowStart, now); err != nil {
		return fmt.Errorf("create usage row: %w", err)
	}
	return nil
}

// UpdateUsage does not count rows: an amount of 0 may change nothing.
func (t tx) UpdateUsage(ctx context.Context, u ports.Usage) error {
	if _, err := t.ExecContext(ctx, updateUsageQuery, u.Reserved, u.Settled, u.UpdatedAt,
		u.TenantID, u.ToolName, u.LimitName, u.Spec, u.Principal, u.WindowStart); err != nil {
		return fmt.Errorf("update usage row: %w", err)
	}
	return nil
}

func (t tx) Intent(ctx context.Context, tenantID, actionID string, lock bool) (staging.Intent, error) {
	return getIntent(ctx, t, tenantID, actionID, lock)
}

// The queries of DueIntents. Each reads one index in order and stops at LIMIT, so
// it locks what it returns and no more than the rows it had to look at. FORCE
// INDEX keeps the optimizer from sorting, which would lock every match.
const (
	claimableQuery = `SELECT ` + intentColumns + ` FROM action_intents FORCE INDEX (ix_intents_next_run)
WHERE state = 'APPROVED' AND (next_run_at IS NULL OR next_run_at <= ?) AND expires_at > ?
ORDER BY next_run_at, tenant_id, action_id LIMIT ? FOR UPDATE SKIP LOCKED`

	queryableQuery = `SELECT ` + intentColumns + ` FROM action_intents FORCE INDEX (ix_intents_next_run)
WHERE state = 'UNKNOWN' AND next_run_at <= ?
ORDER BY next_run_at, tenant_id, action_id LIMIT ? FOR UPDATE SKIP LOCKED`

	leaseExpiredQuery = `SELECT ` + intentColumns + ` FROM action_intents FORCE INDEX (ix_intents_lease)
WHERE state = ? AND (lease_until <= ? OR lease_until IS NULL AND updated_at <= ?)
LIMIT ? FOR UPDATE SKIP LOCKED`

	// The tenants of a chunk follow the first one, then NOT or nothing.
	overdueQuery = `SELECT ` + intentColumns + ` FROM action_intents FORCE INDEX (ix_intents_state)
WHERE tenant_id IN (?%s) AND state IN ('APPROVED', 'PENDING_APPROVAL') AND expires_at <= ?
  AND %s COALESCE(JSON_CONTAINS_PATH(reservations, 'one', '$.limits'), FALSE)
LIMIT ? FOR UPDATE SKIP LOCKED`
)

func (t tx) DueIntents(ctx context.Context, due lifecycle.Due, limit int) ([]staging.Intent, error) {
	switch due.Kind {
	case lifecycle.Outdated:
		return t.outdatedIntents(ctx, due, limit)
	case lifecycle.Escalatable:
		return t.escalatable(ctx, due, limit)
	case lifecycle.Claimable:
		return t.lockIntents(ctx, claimableQuery, due.Now, due.Now, limit)
	case lifecycle.Queryable:
		return t.lockIntents(ctx, queryableQuery, due.Now, limit)
	case lifecycle.LeaseExpired:
		out, err := t.lockIntents(ctx, leaseExpiredQuery, string(staging.Executing), due.Now, due.LegacyExecution, limit)
		if err != nil || len(out) == limit {
			return out, err
		}
		more, err := t.lockIntents(ctx, leaseExpiredQuery, string(staging.Rechecking), due.Now, due.LegacyRecheck, limit-len(out))
		return append(out, more...), err
	}
	tenants, err := tenantIDs(ctx, t)
	if err != nil {
		return nil, err
	}
	which := "NOT"
	if due.Reserved {
		which = ""
	}
	var out []staging.Intent
	for chunk := range slices.Chunk(tenants, sweepTenantChunk) {
		args := make([]any, 0, len(chunk)+2)
		for _, id := range chunk {
			args = append(args, id)
		}
		args = append(args, due.Now, limit-len(out))
		more, err := t.lockIntents(ctx, fmt.Sprintf(overdueQuery, strings.Repeat(", ?", len(chunk)-1), which), args...)
		if err != nil {
			return nil, err
		}
		if out = append(out, more...); len(out) == limit {
			break
		}
	}
	return out, nil
}

func (t tx) lockIntents(ctx context.Context, query string, args ...any) ([]staging.Intent, error) {
	return queryIntents(ctx, t, "lock due intents", query, args...)
}

func queryIntents(ctx context.Context, q querier, what, query string, args ...any) ([]staging.Intent, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	defer rows.Close()
	var out []staging.Intent
	for rows.Next() {
		it, err := scanIntent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	return out, nil
}

func routesJSON(routes []string) (string, error) {
	b, err := json.Marshal(append([]string{}, routes...))
	return string(b), err
}

func (t tx) InsertIntent(ctx context.Context, it staging.Intent) error {
	routes, err := routesJSON(it.RequiredRoutes)
	if err != nil {
		return err
	}
	err = t.one(ctx, "insert intent", `
INSERT INTO action_intents (
  tenant_id, action_id, actor_id, subject_id, tool_name, idempotency_key, nonce_hash, action_hash, policy_version,
  state, failure_class, failure_reason, action_payload, required_routes, result_payload,
  fact_snapshot_hash, fact_source_version, fact_snapshot, approval_rules, approval_round, reservations,
  next_run_at, round_started_at, expires_at, version, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		it.TenantID, it.ActionID, it.ActorID, nullString(it.SubjectID), it.ToolName, it.IdempotencyKey, nullString(it.NonceHash), it.ActionHash, it.PolicyVersion,
		string(it.State), nullString(it.FailureClass), nullString(it.FailureReason), string(it.ActionPayload), routes, nullJSON(it.ResultPayload),
		nullString(it.FactSnapshotHash), nullString(it.FactSourceVersion), nullJSON(it.FactSnapshot), nullJSON(it.ApprovalRules), it.ApprovalRound, nullJSON(it.Reservations),
		nullTime(it.NextRunAt), nullTime(it.RoundStartedAt), it.ExpiresAt, it.Version, it.CreatedAt, it.UpdatedAt)
	switch {
	case taken(err, "uq_intents_nonce"):
		return ports.ErrReplay
	case taken(err, "PRIMARY"):
		return fmt.Errorf("%w: action_id already exists", ports.ErrConflict)
	}
	return err
}

func (t tx) UpdateIntent(ctx context.Context, it staging.Intent) error {
	routes, err := routesJSON(it.RequiredRoutes)
	if err != nil {
		return err
	}
	return t.one(ctx, "update intent to "+string(it.State), `
UPDATE action_intents SET policy_version = ?, state = ?, failure_class = ?, failure_reason = ?, required_routes = ?, result_payload = ?,
  fact_snapshot_hash = ?, fact_source_version = ?, fact_snapshot = ?, executor_id = ?, execution_attempt_id = ?,
  approved_at = ?, expires_at = ?, manual_resolved_by = ?, manual_resolved_at = ?, manual_resolve_evidence_ref = ?,
  quarantine_reviewed_by = ?, quarantine_review_reason = ?, quarantine_reviewed_at = ?, approval_rules = ?, approval_round = ?, round_started_at = ?, escalated_at = ?,
  lease_owner = ?, lease_until = ?, next_run_at = ?, claim_count = ?, reconcile_count = ?, version = ?, updated_at = ?
WHERE tenant_id = ? AND action_id = ? AND version = ?`,
		it.PolicyVersion, string(it.State), nullString(it.FailureClass), nullString(it.FailureReason), routes, nullJSON(it.ResultPayload),
		nullString(it.FactSnapshotHash), nullString(it.FactSourceVersion), nullJSON(it.FactSnapshot), nullString(it.ExecutorID), nullString(it.ExecutionAttemptID),
		nullTime(it.ApprovedAt), it.ExpiresAt, nullString(it.ManualResolvedBy), nullTime(it.ManualResolvedAt), nullString(it.ManualResolveEvidenceRef),
		nullString(it.QuarantineReviewedBy), nullString(it.QuarantineReviewReason), nullTime(it.QuarantineReviewedAt), nullJSON(it.ApprovalRules), it.ApprovalRound, nullTime(it.RoundStartedAt), nullTime(it.EscalatedAt),
		nullString(it.LeaseOwner), nullTime(it.LeaseUntil), nullTime(it.NextRunAt), it.ClaimCount, it.ReconcileCount, it.Version, it.UpdatedAt,
		it.TenantID, it.ActionID, it.Version-1)
}

func (t tx) CountIntents(ctx context.Context, specs []staging.CounterSpec, tenantID, actorID, subjectID, tool string,
	ts time.Time, excludeActionID string) (map[string]int64, error) {
	return countIntents(ctx, t, specs, tenantID, actorID, subjectID, tool, ts, excludeActionID)
}

func (t tx) Grants(ctx context.Context, tenantID, actionID string) ([]staging.ApprovalGrant, error) {
	return listGrants(ctx, t, tenantID, actionID)
}

func (t tx) InsertGrant(ctx context.Context, g staging.ApprovalGrant) error {
	err := t.one(ctx, "insert approval grant", `
INSERT INTO approval_grants (tenant_id, action_id, route_id, round, action_hash, policy_version, approved_by, on_behalf_of, delegation_id, token_id, token_hash, approved_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		g.TenantID, g.ActionID, g.RouteID, g.Round, g.ActionHash, g.PolicyVersion, g.ApprovedBy, nullString(g.OnBehalfOf), nullString(g.DelegationID), nullString(g.TokenID), nullString(g.TokenHash), g.ApprovedAt, g.ExpiresAt)
	if taken(err, "uq_grant_token") {
		return ports.ErrTokenReused
	}
	return err
}

const attemptColumns = `tenant_id, attempt_id, action_id, worker_id, created_at, sent_at, credential_expires_at, finished_at,
outcome, outcome_detail, late, query_count, last_query_at, last_query_result`

func scanAttempt(row interface{ Scan(...any) error }) (ports.Attempt, error) {
	var a ports.Attempt
	var sentAt, finishedAt, lastQueryAt sql.NullTime
	var outcome, lastResult sql.NullString
	var detail []byte
	if err := row.Scan(&a.TenantID, &a.AttemptID, &a.ActionID, &a.WorkerID, &a.CreatedAt, &sentAt, &a.CredentialExpiresAt, &finishedAt,
		&outcome, &detail, &a.Late, &a.QueryCount, &lastQueryAt, &lastResult); err != nil {
		return ports.Attempt{}, fmt.Errorf("scan execution attempt: %w", err)
	}
	a.SentAt, a.FinishedAt, a.LastQueryAt = timeOf(sentAt), timeOf(finishedAt), timeOf(lastQueryAt)
	a.Outcome, a.OutcomeDetail, a.LastQueryResult = ports.AttemptOutcome(outcome.String), detail, lastResult.String
	return a, nil
}

func (t tx) Attempt(ctx context.Context, tenantID, attemptID string) (*ports.Attempt, error) {
	if !inASCII(attemptID) {
		return nil, nil
	}
	a, err := scanAttempt(t.QueryRowContext(ctx, `SELECT `+attemptColumns+` FROM execution_attempts WHERE tenant_id = ? AND attempt_id = ?`, tenantID, attemptID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (t tx) InsertAttempt(ctx context.Context, a ports.Attempt) error {
	err := t.one(ctx, "insert execution attempt", `
INSERT INTO execution_attempts (tenant_id, attempt_id, action_id, worker_id, created_at, credential_expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		a.TenantID, a.AttemptID, a.ActionID, a.WorkerID, a.CreatedAt, a.CredentialExpiresAt)
	if taken(err, "PRIMARY") {
		return lifecycle.ErrTaken
	}
	return err
}

func (t tx) UpdateAttempt(ctx context.Context, a ports.Attempt) error {
	return t.one(ctx, "update execution attempt", `
UPDATE execution_attempts SET sent_at = ?, finished_at = ?, outcome = ?, outcome_detail = ?, late = ?, query_count = ?, last_query_at = ?, last_query_result = ?
WHERE tenant_id = ? AND attempt_id = ?`,
		nullTime(a.SentAt), nullTime(a.FinishedAt), nullString(string(a.Outcome)), nullJSON(a.OutcomeDetail), a.Late, a.QueryCount,
		nullTime(a.LastQueryAt), nullString(a.LastQueryResult), a.TenantID, a.AttemptID)
}

func (t tx) AuditHead(ctx context.Context, tenantID, actionID string) (audit.ChainHead, error) {
	head := audit.ChainHead{TenantID: tenantID, ActionID: actionID}
	err := t.QueryRowContext(ctx, `
SELECT seq, event_hash FROM audit_events WHERE tenant_id = ? AND action_id = ? ORDER BY seq DESC LIMIT 1`, tenantID, actionID).Scan(&head.Seq, &head.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		return audit.ChainHead{}, nil
	}
	if err != nil {
		return audit.ChainHead{}, fmt.Errorf("read audit head: %w", err)
	}
	return head, nil
}

func (t tx) InsertAudit(ctx context.Context, r audit.Record, ev audit.Event) error {
	err := t.one(ctx, "insert audit event", `
INSERT INTO audit_events (tenant_id, action_id, seq, event_id, event_type, occurred_at, actor_id, tool, state, decision, payload, prev_hash, event_hash, format_version)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.TenantID, r.ActionID, r.Seq, r.EventID, r.EventType, r.OccurredAt,
		nullString(columns.SearchText(ev.ActorID)), nullString(columns.SearchText(ev.Tool)), nullString(columns.SearchText(ev.State)), nullString(columns.SearchText(ev.Decision)),
		string(r.Payload), r.PrevHash, r.EventHash, r.FormatVersion)
	switch {
	case taken(err, "PRIMARY"):
		return errSeqTaken
	case taken(err, "uq_audit_event_id"):
		return fmt.Errorf("audit event %s: %w", r.EventID, lifecycle.ErrTaken)
	}
	return err
}

const messageColumns = `event_id, tenant_id, action_id, kind, payload, attempts, next_at, created_at, last_error, delivered_at, dead_at`

func scanMessage(row interface{ Scan(...any) error }) (lifecycle.Message, error) {
	var m lifecycle.Message
	var payload []byte
	var lastError sql.NullString
	var deliveredAt, deadAt sql.NullTime
	if err := row.Scan(&m.ID, &m.TenantID, &m.ActionID, &m.Kind, &payload, &m.Attempts, &m.NextAt, &m.CreatedAt, &lastError, &deliveredAt, &deadAt); err != nil {
		return lifecycle.Message{}, fmt.Errorf("scan outbox message: %w", err)
	}
	m.Payload, m.LastError, m.DeliveredAt, m.DeadAt = payload, lastError.String, timeOf(deliveredAt), timeOf(deadAt)
	return m, nil
}

func (t tx) Message(ctx context.Context, eventID string, lock bool) (lifecycle.Message, error) {
	if !inASCII(eventID) {
		return lifecycle.Message{}, fmt.Errorf("%w: outbox message %s", ports.ErrNotFound, eventID)
	}
	query := `SELECT ` + messageColumns + ` FROM outbox_events WHERE event_id = ?`
	if lock {
		query += ` FOR UPDATE`
	}
	m, err := scanMessage(t.QueryRowContext(ctx, query, eventID))
	if errors.Is(err, sql.ErrNoRows) {
		return m, fmt.Errorf("%w: outbox message %s", ports.ErrNotFound, eventID)
	}
	return m, err
}

const dueMessagesQuery = `SELECT ` + messageColumns + ` FROM outbox_events FORCE INDEX (ix_outbox_kind_due)
WHERE kind = ? AND delivered_at IS NULL AND dead_at IS NULL AND next_at <= ?
ORDER BY next_at, event_id LIMIT ? FOR UPDATE SKIP LOCKED`

func (t tx) DueMessages(ctx context.Context, kind string, now time.Time, limit int) ([]lifecycle.Message, error) {
	rows, err := t.QueryContext(ctx, dueMessagesQuery, kind, now, limit)
	if err != nil {
		return nil, fmt.Errorf("lock due messages: %w", err)
	}
	defer rows.Close()
	var out []lifecycle.Message
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (t tx) InsertMessage(ctx context.Context, m lifecycle.Message) error {
	err := t.one(ctx, "insert outbox message", `
INSERT INTO outbox_events (event_id, tenant_id, action_id, kind, payload, next_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		m.ID, m.TenantID, m.ActionID, m.Kind, string(m.Payload), m.NextAt, m.CreatedAt)
	if taken(err, "PRIMARY") {
		return fmt.Errorf("outbox message %s: %w", m.ID, lifecycle.ErrTaken)
	}
	return err
}

// UpdateMessage does not count rows: a repeated reschedule may change nothing.
func (t tx) UpdateMessage(ctx context.Context, m lifecycle.Message) error {
	if _, err := t.ExecContext(ctx, `
UPDATE outbox_events SET attempts = ?, next_at = ?, delivered_at = ?, dead_at = ?, last_error = ? WHERE event_id = ?`,
		m.Attempts, m.NextAt, nullTime(m.DeliveredAt), nullTime(m.DeadAt), nullString(m.LastError), m.ID); err != nil {
		return fmt.Errorf("update outbox message: %w", err)
	}
	return nil
}

// sweepTenantChunk bounds the number of index ranges in one statement.
const sweepTenantChunk = 500

// tenantIDs lists every tenant. ix_intents_state starts with tenant_id and no
// index starts with state, so naming the tenants is what turns a sweep into
// index ranges; the DISTINCT itself is one index dive per tenant.
func tenantIDs(ctx context.Context, q querier) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT tenant_id FROM action_intents`)
	if err != nil {
		return nil, fmt.Errorf("list tenants: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// WatchHistory reads only this locked intent's sealed match evidence. Delivery
// may still be queued, so action_alerts is not a reliable deduplication source.
func (t tx) WatchHistory(ctx context.Context, tenant, id string) (map[string]bool, error) {
	rows, err := t.QueryContext(ctx, "SELECT payload FROM audit_events WHERE tenant_id=? AND action_id=? AND event_type IN ('action.evaluated','watch.matched')", tenant, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err := lifecycle.ReadWatchIDs(raw, seen); err != nil {
			return nil, err
		}
	}
	return seen, rows.Err()
}
