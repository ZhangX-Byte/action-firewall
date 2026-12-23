package mysql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"action-firewall/internal/redact"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/columns"
)

const maxFactSnapshotBytes = 16 << 10

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.ValidString(s[:end]) {
		end--
	}
	return s[:end]
}

func sanitizeFactSnapshot(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return nil
	}
	cleaned := redact.JSON(raw)
	if len(cleaned) > maxFactSnapshotBytes {
		b, _ := json.Marshal(map[string]any{"_truncated": true, "bytes": len(cleaned)})
		return b
	}
	return cleaned
}

const intentColumns = `tenant_id, action_id, actor_id, subject_id, tool_name, idempotency_key, nonce_hash,
action_hash, policy_version, state, failure_class, failure_reason, action_payload, required_routes,
result_payload, fact_snapshot_hash, fact_source_version, fact_snapshot, executor_id, execution_attempt_id, approved_at,
expires_at, manual_resolved_by, manual_resolved_at, manual_resolve_evidence_ref, quarantine_reviewed_by, quarantine_review_reason, quarantine_reviewed_at,
version, created_at, updated_at`

func scanIntent(row interface{ Scan(...any) error }) (staging.Intent, error) {
	var (
		in                                                     staging.Intent
		subject, nonce, failureClass, failureReason            sql.NullString
		factHash, factVersion, executorID, attemptID, manualBy sql.NullString
		evidenceRef, qrBy, qrReason                            sql.NullString
		payload, routes, result, factSnap                      []byte
		approvedAt, manualAt, qrAt                             sql.NullTime
		state                                                  string
	)
	err := row.Scan(&in.TenantID, &in.ActionID, &in.ActorID, &subject, &in.ToolName, &in.IdempotencyKey, &nonce,
		&in.ActionHash, &in.PolicyVersion, &state, &failureClass, &failureReason, &payload, &routes,
		&result, &factHash, &factVersion, &factSnap, &executorID, &attemptID, &approvedAt,
		&in.ExpiresAt, &manualBy, &manualAt, &evidenceRef, &qrBy, &qrReason, &qrAt,
		&in.Version, &in.CreatedAt, &in.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return staging.Intent{}, ErrNotFound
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
	if approvedAt.Valid {
		t := approvedAt.Time
		in.ApprovedAt = &t
	}
	if manualAt.Valid {
		t := manualAt.Time
		in.ManualResolvedAt = &t
	}
	if qrAt.Valid {
		t := qrAt.Time
		in.QuarantineReviewedAt = &t
	}
	return in, nil
}

func getIntent(ctx context.Context, q querier, tenantID, actionID string, forUpdate bool) (staging.Intent, error) {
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

// CreateIntentInput carries a fully identified intent (identity, hashes,
// payload, expiry, fact snapshot) and a decision callback that is invoked
// inside the transaction after the idempotency slot is locked.
type CreateIntentInput struct {
	Intent   staging.Intent
	Counters []staging.CounterSpec
	Now      time.Time
	Decide   func(staging.DecisionContext) (staging.InitialDecision, error)
}

func validateIntentIdentity(it staging.Intent) error {
	if !validUTF8ID(it.TenantID) {
		return fmt.Errorf("%w: invalid tenant_id", ErrInvalidInput)
	}
	if !validASCIIID(it.ActionID) {
		return fmt.Errorf("%w: invalid action_id", ErrInvalidInput)
	}
	if !validUTF8ID(it.ActorID) {
		return fmt.Errorf("%w: invalid actor_id", ErrInvalidInput)
	}
	if it.SubjectID != "" && !validUTF8ID(it.SubjectID) {
		return fmt.Errorf("%w: invalid subject_id", ErrInvalidInput)
	}
	if !validASCIIID(it.ToolName) {
		return fmt.Errorf("%w: invalid tool_name", ErrInvalidInput)
	}
	if !validHex64(it.IdempotencyKey) {
		return fmt.Errorf("%w: idempotency_key must be 64 hex characters", ErrInvalidInput)
	}
	if it.NonceHash != "" && !validHex64(it.NonceHash) {
		return fmt.Errorf("%w: nonce_hash must be 64 hex characters", ErrInvalidInput)
	}
	if !validHex64(it.ActionHash) {
		return fmt.Errorf("%w: action_hash must be 64 hex characters", ErrInvalidInput)
	}
	if !validASCIIID(it.PolicyVersion) {
		return fmt.Errorf("%w: invalid policy_version", ErrInvalidInput)
	}
	if len(it.ActionPayload) == 0 || !json.Valid(it.ActionPayload) || it.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: missing action_payload or expires_at", ErrInvalidInput)
	}
	return nil
}

// CreateIntent serializes all submissions that share (tenant_id,
// idempotency_key) on the idempotency_slots row, computes the whitelisted
// counters, asks the caller for a decision and inserts the intent directly in
// its decided state. The slot is claimed in the same transaction, so two
// concurrent retries of the same business action can never both execute.
func (s *Store) CreateIntent(ctx context.Context, in CreateIntentInput) (staging.Intent, staging.DecisionContext, error) {
	it := in.Intent
	if err := validateIntentIdentity(it); err != nil {
		return staging.Intent{}, staging.DecisionContext{}, err
	}
	if in.Decide == nil {
		return staging.Intent{}, staging.DecisionContext{}, errors.New("missing decision callback")
	}
	ts := now(in.Now)
	var created staging.Intent
	var dc staging.DecisionContext
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO idempotency_slots (tenant_id, idempotency_key, current_action_id, generation, created_at, updated_at)
VALUES (?, ?, NULL, 0, ?, ?)
ON DUPLICATE KEY UPDATE tenant_id = tenant_id`, it.TenantID, it.IdempotencyKey, ts, ts); err != nil {
			return fmt.Errorf("ensure idempotency slot: %w", err)
		}
		var holderID sql.NullString
		if err := tx.QueryRowContext(ctx, `
SELECT current_action_id FROM idempotency_slots
WHERE tenant_id = ? AND idempotency_key = ? FOR UPDATE`, it.TenantID, it.IdempotencyKey).Scan(&holderID); err != nil {
			return fmt.Errorf("lock idempotency slot: %w", err)
		}
		dc = staging.DecisionContext{}
		if holderID.Valid {
			holder, err := getIntent(ctx, tx, it.TenantID, holderID.String, true)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
			if err == nil {
				holder, err = expireIfDue(ctx, tx, holder, ts)
				if err != nil {
					return err
				}
				dc.Holder = &holder
				dc.KeySeen = !staging.ReleasesIdempotencySlot(holder.State, holder.FailureClass)
			}
		}
		counters, err := countIntents(ctx, tx, in.Counters, it.TenantID, it.ActorID, it.SubjectID, it.ToolName, ts, "")
		if err != nil {
			return err
		}
		dc.Counters = counters

		decision, err := in.Decide(dc)
		if err != nil {
			return err
		}
		if decision.State != staging.Created {
			if err := staging.ValidateTransition(staging.Created, decision.State); err != nil {
				return fmt.Errorf("initial decision %s: %w", decision.State, err)
			}
		}
		if decision.ClaimSlot && dc.KeySeen {
			return errors.New("cannot claim an idempotency slot that is still held")
		}
		if decision.RequiredRoutes == nil {
			decision.RequiredRoutes = []string{}
		}
		routes, err := json.Marshal(decision.RequiredRoutes)
		if err != nil {
			return err
		}
		failureClass := ""
		if decision.State == staging.Failed {
			failureClass = staging.FailurePreExecution
		}
		_, err = tx.ExecContext(ctx, `
INSERT INTO action_intents (
  tenant_id, action_id, actor_id, subject_id, tool_name, idempotency_key, nonce_hash,
  action_hash, policy_version, state, failure_class, failure_reason, action_payload, required_routes,
  result_payload, fact_snapshot_hash, fact_source_version, fact_snapshot, executor_id, execution_attempt_id,
  expires_at, version, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
			it.TenantID, it.ActionID, it.ActorID, nullString(it.SubjectID), it.ToolName, it.IdempotencyKey, nullString(it.NonceHash),
			it.ActionHash, it.PolicyVersion, string(decision.State), nullString(failureClass), nullString(columns.FailureReason(decision.FailureReason)),
			string(it.ActionPayload), string(routes), nullJSON(redact.JSON(decision.ResultPayload)),
			nullString(it.FactSnapshotHash), nullString(it.FactSourceVersion), nullJSON(sanitizeFactSnapshot(it.FactSnapshot)),
			nullString(decision.ExecutorID), nullString(decision.AttemptID), utc(it.ExpiresAt), ts, ts)
		if msg, dup := duplicateKey(err); dup {
			if strings.Contains(msg, "uq_intents_nonce") {
				return ErrReplay
			}
			return fmt.Errorf("%w: action_id already exists", ErrConflict)
		}
		if err != nil {
			return fmt.Errorf("insert intent: %w", err)
		}
		if decision.ClaimSlot {
			if _, err := tx.ExecContext(ctx, `
UPDATE idempotency_slots SET current_action_id = ?, generation = generation + 1, updated_at = ?
WHERE tenant_id = ? AND idempotency_key = ?`, it.ActionID, ts, it.TenantID, it.IdempotencyKey); err != nil {
				return fmt.Errorf("claim idempotency slot: %w", err)
			}
		}
		created, err = getIntent(ctx, tx, it.TenantID, it.ActionID, false)
		return err
	})
	if err != nil {
		return staging.Intent{}, staging.DecisionContext{}, err
	}
	return created, dc, nil
}

// expireIfDue marks an approval-stage intent whose window has passed as
// EXPIRED using full CAS (the row must already be locked by the caller).
func expireIfDue(ctx context.Context, tx *sql.Tx, in staging.Intent, ts time.Time) (staging.Intent, error) {
	switch in.State {
	case staging.PendingApproval, staging.Approved, staging.Rechecking:
	default:
		return in, nil
	}
	if ts.Before(in.ExpiresAt) {
		return in, nil
	}
	res, err := tx.ExecContext(ctx, `
UPDATE action_intents SET state = 'EXPIRED', failure_reason = 'APPROVAL_EXPIRED', version = version + 1, updated_at = ?
WHERE tenant_id = ? AND action_id = ? AND state = ? AND version = ? AND action_hash = ? AND policy_version = ?`,
		ts, in.TenantID, in.ActionID, string(in.State), in.Version, in.ActionHash, in.PolicyVersion)
	if err != nil {
		return in, fmt.Errorf("expire intent: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return in, err
	}
	if n != 1 {
		current, getErr := getIntent(ctx, tx, in.TenantID, in.ActionID, false)
		if getErr != nil {
			return in, getErr
		}
		return current, &ConflictError{Current: current.State, CurrentVersion: current.Version}
	}
	in.State, in.FailureReason = staging.Expired, "APPROVAL_EXPIRED"
	in.Version++
	return in, nil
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

// SlotHolder returns the current holder of an idempotency slot and whether it
// blocks execution for an intent other than selfActionID.
func (s *Store) SlotHolder(ctx context.Context, tenantID, key, selfActionID string) (*staging.Intent, bool, error) {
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
	if errors.Is(err, ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	blocks := holder.ActionID != selfActionID && !staging.ReleasesIdempotencySlot(holder.State, holder.FailureClass)
	return &holder, blocks, nil
}

// TransitionInput describes one CAS state-conditioned update. Empty optional
// fields leave the column unchanged; RequiredRoutes nil leaves routes as-is.
type TransitionInput struct {
	TenantID, ActionID    string
	From, To              staging.State
	ExpectedVersion       uint64
	ActionHash            string
	PolicyVersion         string
	FailureClass          string
	FailureReason         string
	Result                json.RawMessage
	RequiredRoutes        []string
	ExecutorID, AttemptID string
	FactSnapshotHash      string
	FactSourceVersion     string
	FactSnapshot          json.RawMessage
	Now                   time.Time
}

// Transition performs UPDATE ... WHERE state = From AND version =
// ExpectedVersion AND action_hash = ? AND policy_version = ?. Exactly one
// affected row means this caller won; zero rows yields a ConflictError.
func (s *Store) Transition(ctx context.Context, in TransitionInput) (staging.Intent, error) {
	if err := staging.ValidateTransition(in.From, in.To); err != nil {
		return staging.Intent{}, err
	}
	if in.ActionHash == "" || in.PolicyVersion == "" {
		return staging.Intent{}, errors.New("transition requires action hash and policy version binding")
	}
	ts := now(in.Now)
	sets := []string{"state = ?", "version = version + 1", "updated_at = ?"}
	args := []any{string(in.To), ts}
	add := func(column string, value any) {
		sets = append(sets, column+" = ?")
		args = append(args, value)
	}
	if in.To == staging.Succeeded {
		// Clear any prior transient/quarantine failure fields on successful completion.
		// Historical quarantine context remains preserved in the append-only audit log.
		sets = append(sets, "failure_class = NULL", "failure_reason = NULL")
	} else {
		if in.FailureClass != "" {
			add("failure_class", in.FailureClass)
		}
		if in.FailureReason != "" {
			add("failure_reason", columns.FailureReason(in.FailureReason))
		}
	}
	if len(in.Result) > 0 {
		add("result_payload", string(redact.JSON(in.Result)))
	}
	if in.RequiredRoutes != nil {
		routes, err := json.Marshal(in.RequiredRoutes)
		if err != nil {
			return staging.Intent{}, err
		}
		add("required_routes", string(routes))
	}
	if in.ExecutorID != "" {
		add("executor_id", in.ExecutorID)
	}
	if in.AttemptID != "" {
		add("execution_attempt_id", in.AttemptID)
	}
	if in.FactSnapshotHash != "" {
		add("fact_snapshot_hash", in.FactSnapshotHash)
	}
	if in.FactSourceVersion != "" {
		add("fact_source_version", in.FactSourceVersion)
	}
	if len(in.FactSnapshot) > 0 {
		add("fact_snapshot", string(sanitizeFactSnapshot(in.FactSnapshot)))
	}
	args = append(args, in.TenantID, in.ActionID, string(in.From), in.ExpectedVersion, in.ActionHash, in.PolicyVersion)
	res, err := s.db.ExecContext(ctx, `UPDATE action_intents SET `+strings.Join(sets, ", ")+`
WHERE tenant_id = ? AND action_id = ? AND state = ? AND version = ? AND action_hash = ? AND policy_version = ?`, args...)
	if err != nil {
		return staging.Intent{}, fmt.Errorf("transition %s -> %s: %w", in.From, in.To, err)
	}
	return s.afterConditionalUpdate(ctx, res, in.TenantID, in.ActionID)
}

func (s *Store) afterConditionalUpdate(ctx context.Context, res sql.Result, tenantID, actionID string) (staging.Intent, error) {
	n, err := res.RowsAffected()
	if err != nil {
		return staging.Intent{}, err
	}
	current, getErr := s.GetIntent(ctx, tenantID, actionID)
	if getErr != nil {
		return staging.Intent{}, getErr
	}
	if n != 1 {
		return current, &ConflictError{Current: current.State, CurrentVersion: current.Version}
	}
	return current, nil
}

// ExpireDue locks due approval-stage candidates and transitions each row to
// EXPIRED through a full CAS update.
func (s *Store) ExpireDue(ctx context.Context, tenantID string, ts time.Time) (int64, error) {
	t := now(ts)
	type candidate struct {
		actionID      string
		state         string
		version       uint64
		actionHash    string
		policyVersion string
	}
	var expiredCount int64
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
SELECT action_id, state, version, action_hash, policy_version
FROM action_intents
WHERE tenant_id = ? AND state IN ('PENDING_APPROVAL', 'APPROVED', 'RECHECKING') AND expires_at <= ?
FOR UPDATE`, tenantID, t)
		if err != nil {
			return err
		}
		var list []candidate
		for rows.Next() {
			var c candidate
			if err := rows.Scan(&c.actionID, &c.state, &c.version, &c.actionHash, &c.policyVersion); err != nil {
				rows.Close()
				return err
			}
			list = append(list, c)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		for _, c := range list {
			res, err := tx.ExecContext(ctx, `
UPDATE action_intents SET state = 'EXPIRED', failure_reason = 'APPROVAL_EXPIRED', version = version + 1, updated_at = ?
WHERE tenant_id = ? AND action_id = ? AND state = ? AND version = ? AND action_hash = ? AND policy_version = ?`,
				t, tenantID, c.actionID, c.state, c.version, c.actionHash, c.policyVersion)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n != 1 {
				current, getErr := getIntent(ctx, tx, tenantID, c.actionID, false)
				if getErr != nil {
					return getErr
				}
				return &ConflictError{Current: current.State, CurrentVersion: current.Version}
			}
			expiredCount++
		}
		return nil
	})
	return expiredCount, err
}

// ResolveUnknownInput records an operator's reconciliation of an UNKNOWN
// execution.
type ResolveUnknownInput struct {
	TenantID, ActionID string
	To                 staging.State
	ExpectedVersion    uint64
	ActionHash         string
	PolicyVersion      string
	ResolvedBy         string
	Reason             string
	EvidenceRef        string
	Result             json.RawMessage
	Now                time.Time
}

func (s *Store) ResolveUnknown(ctx context.Context, in ResolveUnknownInput) (staging.Intent, error) {
	if err := staging.ValidateManualResolution(staging.Unknown, in.To); err != nil {
		return staging.Intent{}, err
	}
	if in.ResolvedBy == "" {
		return staging.Intent{}, errors.New("manual resolution requires an operator")
	}
	evidenceRef := redact.Text(strings.TrimSpace(in.EvidenceRef))
	if evidenceRef == "" {
		return staging.Intent{}, fmt.Errorf("%w: manual resolution requires evidence_ref", ErrInvalidInput)
	}
	if len(evidenceRef) > 256 {
		evidenceRef = truncateUTF8Bytes(evidenceRef, 256)
	}
	if in.ActionHash == "" || in.PolicyVersion == "" {
		return staging.Intent{}, errors.New("manual resolution requires action hash and policy version binding")
	}
	ts := now(in.Now)
	res, err := s.db.ExecContext(ctx, `
UPDATE action_intents SET state = ?, failure_class = 'MANUAL_RECONCILED', failure_reason = ?,
  result_payload = COALESCE(?, result_payload), manual_resolved_by = ?, manual_resolved_at = ?,
  manual_resolve_evidence_ref = ?, version = version + 1, updated_at = ?
WHERE tenant_id = ? AND action_id = ? AND state = 'UNKNOWN' AND version = ? AND action_hash = ? AND policy_version = ?`,
		string(in.To), nullString(columns.FailureReason(in.Reason)), nullJSON(redact.JSON(in.Result)), in.ResolvedBy, ts,
		evidenceRef, ts,
		in.TenantID, in.ActionID, in.ExpectedVersion, in.ActionHash, in.PolicyVersion)
	if err != nil {
		return staging.Intent{}, err
	}
	return s.afterConditionalUpdate(ctx, res, in.TenantID, in.ActionID)
}

// ReviewQuarantineInput records an operator's disposition of a QUARANTINED
// intent: either closing it as REJECTED or releasing it into RECHECKING.
type ReviewQuarantineInput struct {
	TenantID, ActionID string
	To                 staging.State // staging.Rejected or staging.Rechecking
	ExpectedVersion    uint64
	ActionHash         string
	PolicyVersion      string
	ReviewedBy         string
	Reason             string
	Now                time.Time
}

// ReviewQuarantine performs a full CAS update out of QUARANTINED. Closing as
// REJECTED records failure_class = 'MANUAL_RECONCILED'.
func (s *Store) ReviewQuarantine(ctx context.Context, in ReviewQuarantineInput) (staging.Intent, error) {
	if err := staging.ValidateQuarantineReview(staging.Quarantined, in.To); err != nil {
		return staging.Intent{}, err
	}
	if in.ReviewedBy == "" || strings.TrimSpace(in.Reason) == "" {
		return staging.Intent{}, fmt.Errorf("%w: quarantine review requires reviewer and reason", ErrInvalidInput)
	}
	if in.ActionHash == "" || in.PolicyVersion == "" {
		return staging.Intent{}, errors.New("quarantine review requires action hash and policy version binding")
	}
	reason := columns.ReviewReason(strings.TrimSpace(in.Reason))
	ts := now(in.Now)
	var failureClass string
	var failureReason string
	if in.To == staging.Rejected {
		failureClass = staging.FailureManualReconciled
		failureReason = "QUARANTINE_REJECTED"
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE action_intents
SET state = ?, failure_class = COALESCE(?, failure_class), failure_reason = COALESCE(?, failure_reason),
  quarantine_reviewed_by = ?, quarantine_review_reason = ?, quarantine_reviewed_at = ?,
  version = version + 1, updated_at = ?
WHERE tenant_id = ? AND action_id = ? AND state = 'QUARANTINED' AND version = ? AND action_hash = ? AND policy_version = ?`,
		string(in.To), nullString(failureClass), nullString(failureReason),
		in.ReviewedBy, reason, ts, ts,
		in.TenantID, in.ActionID, in.ExpectedVersion, in.ActionHash, in.PolicyVersion)
	if err != nil {
		return staging.Intent{}, fmt.Errorf("review quarantine -> %s: %w", in.To, err)
	}
	return s.afterConditionalUpdate(ctx, res, in.TenantID, in.ActionID)
}

// ListIntentsFilter filters paginated intent queries for the console API.
type ListIntentsFilter struct {
	TenantID string
	State    staging.State
	ToolName string
	ActorID  string
	Limit    int
	Offset   int
}

// ListIntents returns matching intents ordered newest-first plus total count.
func (s *Store) ListIntents(ctx context.Context, f ListIntentsFilter) ([]staging.Intent, int64, error) {
	if !validUTF8ID(f.TenantID) {
		return nil, 0, fmt.Errorf("%w: invalid tenant_id", ErrInvalidInput)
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
	clause := strings.Join(where, " AND ")
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM action_intents WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count intents: %w", err)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := max(f.Offset, 0)
	queryArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := s.db.QueryContext(ctx, `SELECT `+intentColumns+` FROM action_intents WHERE `+clause+
		` ORDER BY created_at DESC, action_id DESC LIMIT ? OFFSET ?`, queryArgs...)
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
	return out, total, nil
}

// CountByState returns the number of intents per state for a tenant.
func (s *Store) CountByState(ctx context.Context, tenantID string) (map[staging.State]int64, error) {
	if !validUTF8ID(tenantID) {
		return nil, fmt.Errorf("%w: invalid tenant_id", ErrInvalidInput)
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

func containsAll(have []string, want []string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}
