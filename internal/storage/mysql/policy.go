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

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
)

const (
	headQuery = `SELECT seq, release_id, updated_at FROM policy_heads WHERE tool_name = ?`

	// ON DUPLICATE KEY locks an existing row exclusively, see lifecycle.lockHead.
	createHeadQuery = `INSERT INTO policy_heads (tool_name, seq, updated_at) VALUES (?, 0, ?) ON DUPLICATE KEY UPDATE tool_name = tool_name`

	currentVersionQuery = `SELECT policy_version, current_since, beats FROM policy_versions WHERE tool_name = ? ORDER BY current_since DESC LIMIT 1`

	setCurrentVersionQuery = `INSERT INTO policy_versions (tool_name, policy_version, current_since, beats) VALUES (?, ?, ?, 1) AS new
ON DUPLICATE KEY UPDATE current_since = new.current_since, beats = policy_versions.beats + 1`

	addShadowQuery = `INSERT INTO policy_shadow_stats (tool_name, release_id, hour, active_decision, shadow_decision, evaluations) VALUES (?, ?, ?, ?, ?, ?) AS new
ON DUPLICATE KEY UPDATE evaluations = policy_shadow_stats.evaluations + new.evaluations`

	// One statement reads one snapshot, so a version is never shown next to the seq of
	// another activation.
	headsQuery = `SELECT h.tool_name, h.seq, h.release_id, h.updated_at, v.policy_version, v.current_since, v.beats FROM policy_heads h
LEFT JOIN policy_versions v ON v.tool_name = h.tool_name
  AND v.current_since = (SELECT MAX(l.current_since) FROM policy_versions l FORCE INDEX (uq_versions_current) WHERE l.tool_name = h.tool_name)
WHERE h.tool_name IN (?%s)`
)

func (t tx) PolicyHead(ctx context.Context, tool string, lock lifecycle.HeadLock) (release.Head, bool, error) {
	query := headQuery + ` FOR SHARE`
	if lock == lifecycle.ForChange {
		query = headQuery + ` FOR UPDATE`
	}
	h := release.Head{ToolName: tool}
	var releaseID sql.NullString
	err := t.QueryRowContext(ctx, query, tool).Scan(&h.Seq, &releaseID, &h.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return h, false, nil
	}
	if err != nil {
		return h, false, fmt.Errorf("lock policy head: %w", err)
	}
	h.ReleaseID = releaseID.String
	return h, true, nil
}

func (t tx) CreatePolicyHead(ctx context.Context, tool string, now time.Time) error {
	if _, err := t.ExecContext(ctx, createHeadQuery, tool, now); err != nil {
		return fmt.Errorf("create policy head: %w", err)
	}
	return nil
}

func (t tx) UpdatePolicyHead(ctx context.Context, h release.Head) error {
	return t.one(ctx, "update policy head", `UPDATE policy_heads SET seq = ?, release_id = ?, updated_at = ? WHERE tool_name = ?`,
		h.Seq, nullString(h.ReleaseID), h.UpdatedAt, h.ToolName)
}

// CurrentVersion finds the right row without a lock, because the head is locked. But
// RenewVersion may count it up at the same time.
func (t tx) CurrentVersion(ctx context.Context, tool string, lock bool) (c lifecycle.Current, err error) {
	query := currentVersionQuery
	if lock {
		query += ` FOR UPDATE`
	}
	err = t.QueryRowContext(ctx, query, tool).Scan(&c.Version, &c.Since, &c.Beat)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return lifecycle.Current{}, fmt.Errorf("read current policy version: %w", err)
	}
	return c, nil
}

func (t tx) RenewVersion(ctx context.Context, tool string, seen ports.SignOfLife) (bool, error) {
	res, err := t.ExecContext(ctx, `UPDATE policy_versions SET beats = beats + 1 WHERE tool_name = ? AND policy_version = ? AND beats = ?`, tool, seen.Version, seen.Beat)
	if err != nil {
		return false, fmt.Errorf("renew the current policy version: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (t tx) SetCurrentVersion(ctx context.Context, tool, version string, since time.Time) error {
	if _, err := t.ExecContext(ctx, setCurrentVersionQuery, tool, version, since); err != nil {
		return fmt.Errorf("set current policy version: %w", err)
	}
	return nil
}

const (
	releaseSummary = `tool_name, release_id, revision, state, policy_version, base, report_hash, author, reviewer, review_reason,
created_at, validated_at, shadow_since, reviewed_at, updated_at`
	releaseTexts = `, policy_text, report`
)

// scanRelease reads releaseSummary, and releaseTexts if texts is set.
func scanRelease(row interface{ Scan(...any) error }, texts bool) (release.Release, error) {
	var r release.Release
	var version, base, reportHash, reviewer, reason, report sql.NullString
	var validatedAt, shadowSince, reviewedAt sql.NullTime
	into := []any{&r.ToolName, &r.ID, &r.Revision, &r.State, &version, &base, &reportHash, &r.Author, &reviewer, &reason,
		&r.CreatedAt, &validatedAt, &shadowSince, &reviewedAt, &r.UpdatedAt}
	if texts {
		into = append(into, &r.Policy, &report)
	}
	if err := row.Scan(into...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return release.Release{}, ports.ErrReleaseNotFound
		}
		return release.Release{}, fmt.Errorf("scan policy release: %w", err)
	}
	r.PolicyVersion, r.Base, r.ReportHash, r.Report = version.String, base.String, reportHash.String, report.String
	r.Reviewer, r.ReviewReason = reviewer.String, reason.String
	r.ValidatedAt, r.ShadowSince, r.ReviewedAt = timeOf(validatedAt), timeOf(shadowSince), timeOf(reviewedAt)
	return r, nil
}

func getRelease(ctx context.Context, q querier, tool, id string) (release.Release, error) {
	if !inASCII(tool, id) {
		return release.Release{}, ports.ErrReleaseNotFound
	}
	return scanRelease(q.QueryRowContext(ctx, `SELECT `+releaseSummary+releaseTexts+` FROM policy_releases WHERE tool_name = ? AND release_id = ?`, tool, id), true)
}

func (t tx) Release(ctx context.Context, tool, id string) (release.Release, error) {
	return getRelease(ctx, t, tool, id)
}

func (t tx) InsertRelease(ctx context.Context, r release.Release) error {
	err := t.one(ctx, "insert policy release", `
INSERT INTO policy_releases (tool_name, release_id, revision, state, policy_text, author, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ToolName, r.ID, r.Revision, string(r.State), r.Policy, r.Author, r.CreatedAt, r.UpdatedAt)
	if taken(err, "PRIMARY") {
		return fmt.Errorf("%w: release %s already exists", ports.ErrConflict, r.ID)
	}
	return err
}

func (t tx) UpdateRelease(ctx context.Context, r release.Release) error {
	err := t.one(ctx, "update policy release to "+string(r.State), `
UPDATE policy_releases SET revision = ?, state = ?, policy_version = ?, base = ?, report = ?, report_hash = ?, reviewer = ?, review_reason = ?,
  validated_at = ?, shadow_since = ?, reviewed_at = ?, updated_at = ?
WHERE tool_name = ? AND release_id = ? AND revision = ?`,
		r.Revision, string(r.State), nullString(r.PolicyVersion), nullString(r.Base), nullString(r.Report), nullString(r.ReportHash), nullString(r.Reviewer), nullString(r.ReviewReason),
		nullTime(r.ValidatedAt), nullTime(r.ShadowSince), nullTime(r.ReviewedAt), r.UpdatedAt, r.ToolName, r.ID, r.Revision-1)
	if r.State == release.Shadow && taken(err, "uq_release_single_state") {
		return ports.ErrShadowTaken
	}
	return err
}

func (t tx) InsertActivation(ctx context.Context, a release.Activation) error {
	return t.one(ctx, "insert policy activation", `
INSERT INTO policy_activations (tool_name, seq, release_id, activated_by, reason, activated_at) VALUES (?, ?, ?, ?, ?, ?)`,
		a.ToolName, a.Seq, nullString(a.ReleaseID), a.By, a.Reason, a.At)
}

func (t tx) AddShadowCount(ctx context.Context, c ports.ShadowCount) error {
	if _, err := t.ExecContext(ctx, addShadowQuery, c.ToolName, c.ReleaseID, c.Hour.UTC(), c.Active, c.Shadow, c.Evaluations); err != nil {
		return fmt.Errorf("add shadow count: %w", err)
	}
	return nil
}

// PolicyHeads names a tool that no column can hold like one without a row.
func (s *Store) PolicyHeads(ctx context.Context, tools []string) ([]release.Head, error) {
	out := make([]release.Head, len(tools))
	var args []any
	for i, tool := range tools {
		if out[i].ToolName = tool; inASCII(tool) {
			args = append(args, tool)
		}
	}
	if len(args) == 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(headsQuery, strings.Repeat(", ?", len(args)-1)), args...)
	if err != nil {
		return nil, fmt.Errorf("read policy heads: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var h release.Head
		var releaseID, current sql.NullString
		var since sql.NullTime
		var beats sql.Null[uint64]
		if err := rows.Scan(&h.ToolName, &h.Seq, &releaseID, &h.UpdatedAt, &current, &since, &beats); err != nil {
			return nil, fmt.Errorf("scan policy head: %w", err)
		}
		h.ReleaseID, h.Current, h.CurrentSince, h.Beat = releaseID.String, current.String, since.Time, beats.V
		for i, tool := range tools {
			if tool == h.ToolName {
				out[i] = h
			}
		}
	}
	return out, rows.Err()
}

func (s *Store) GetRelease(ctx context.Context, tool, id string) (release.Release, error) {
	return getRelease(ctx, s.db, tool, id)
}

func (s *Store) ListReleases(ctx context.Context, f ports.ReleaseFilter) ([]release.Release, int64, error) {
	out := []release.Release{}
	if !inASCII(f.ToolName, string(f.State)) {
		return out, 0, nil
	}
	where, args := "TRUE", []any{}
	if f.TenantID != "" {
		where += " AND NOT EXISTS (SELECT 1 FROM console_catalog c WHERE c.kind='gate' AND c.item_id=policy_releases.tool_name AND c.tenant_id<>?)"
		args = append(args, f.TenantID)
	}
	for _, c := range [][2]string{{"tool_name", f.ToolName}, {"state", string(f.State)}} {
		if c[1] != "" {
			where, args = where+" AND "+c[0]+" = ?", append(args, c[1])
		}
	}
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM policy_releases WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count policy releases: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+releaseSummary+` FROM policy_releases WHERE `+where+`
ORDER BY created_at DESC, release_id DESC, tool_name DESC LIMIT ? OFFSET ?`, append(args, columns.ListLimit(f.Limit), max(f.Offset, 0))...)
	if err != nil {
		return nil, 0, fmt.Errorf("list policy releases: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanRelease(rows, false)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

func (s *Store) ListActivations(ctx context.Context, tool string, limit int) ([]release.Activation, error) {
	if err := columns.CheckPage(limit); err != nil {
		return nil, err
	}
	if !inASCII(tool) {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT tool_name, seq, release_id, activated_by, reason, activated_at FROM policy_activations
WHERE tool_name = ? ORDER BY seq DESC LIMIT ?`, tool, limit)
	if err != nil {
		return nil, fmt.Errorf("list policy activations: %w", err)
	}
	defer rows.Close()
	var out []release.Activation
	for rows.Next() {
		var a release.Activation
		var releaseID sql.NullString
		if err := rows.Scan(&a.ToolName, &a.Seq, &releaseID, &a.By, &a.Reason, &a.At); err != nil {
			return nil, fmt.Errorf("scan policy activation: %w", err)
		}
		a.ReleaseID = releaseID.String
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) ShadowCounts(ctx context.Context, tool, releaseID string) ([]ports.ShadowCount, error) {
	if !inASCII(tool, releaseID) {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT tool_name, release_id, hour, active_decision, shadow_decision, evaluations FROM policy_shadow_stats
WHERE tool_name = ? AND release_id = ? ORDER BY hour, active_decision, shadow_decision`, tool, releaseID)
	if err != nil {
		return nil, fmt.Errorf("read shadow counts: %w", err)
	}
	defer rows.Close()
	var out []ports.ShadowCount
	for rows.Next() {
		var c ports.ShadowCount
		if err := rows.Scan(&c.ToolName, &c.ReleaseID, &c.Hour, &c.Active, &c.Shadow, &c.Evaluations); err != nil {
			return nil, fmt.Errorf("scan shadow count: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// The payloads stay in the database. With 200,000 rows and a buffer pool that holds a
// tenth of them, 20,000 answers take 3 to 5 seconds.
const recentBase = `SELECT tenant_id, action_id, state, failure_reason, required_routes, quarantine_reviewed_by
FROM action_intents FORCE INDEX (ix_intents_tool_time) WHERE tool_name = ? AND created_at >= ? `
const recentOrder = `ORDER BY created_at DESC, tenant_id DESC, action_id DESC LIMIT ?`
const recentQuery = recentBase + recentOrder
const tenantRecentQuery = `SELECT tenant_id, action_id, state, failure_reason, required_routes, quarantine_reviewed_by
FROM action_intents FORCE INDEX (ix_intents_tenant_tool_time)
WHERE tenant_id = ? AND tool_name = ? AND created_at >= ?
ORDER BY created_at DESC, action_id DESC LIMIT ?`

func (s *Store) RecentDecisions(ctx context.Context, f ports.RecentFilter) ([]ports.RecentDecision, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	if !inASCII(f.ToolName) {
		return nil, nil
	}
	since := f.Since
	if since.IsZero() {
		since = time.Unix(0, 0)
	}
	query, args := recentQuery, []any{f.ToolName, utc(since)}
	if f.TenantID != "" {
		query, args = tenantRecentQuery, []any{f.TenantID, f.ToolName, utc(since)}
	}
	rows, err := s.db.QueryContext(ctx, query, append(args, f.Limit)...)
	if err != nil {
		return nil, fmt.Errorf("list recent decisions: %w", err)
	}
	defer rows.Close()
	var out []ports.RecentDecision
	for rows.Next() {
		var it staging.Intent
		var reason, reviewer sql.NullString
		var routes []byte
		if err := rows.Scan(&it.TenantID, &it.ActionID, &it.State, &reason, &routes, &reviewer); err != nil {
			return nil, fmt.Errorf("scan recent decision: %w", err)
		}
		if it.FailureReason, it.QuarantineReviewedBy = reason.String, reviewer.String; len(routes) > 0 {
			if err := json.Unmarshal(routes, &it.RequiredRoutes); err != nil {
				return nil, fmt.Errorf("decode the routes of %s: %w", it.ActionID, err)
			}
		}
		out = append(out, ports.RecentDecision{IntentID: ports.IntentID{TenantID: it.TenantID, ActionID: it.ActionID}, Decision: it.PolicyDecision()})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list recent decisions: %w", err)
	}
	return out, nil
}

func (s *Store) GetIntents(ctx context.Context, ids []ports.IntentID) ([]staging.Intent, error) {
	if len(ids) > ports.MaxBatch {
		return nil, columns.CheckPage(len(ids))
	}
	var args []any
	for _, id := range ids {
		if inASCII(id.ActionID) {
			args = append(args, id.TenantID, id.ActionID)
		}
	}
	if len(args) == 0 {
		return nil, nil
	}
	found, err := queryIntents(ctx, s.db, "read intents",
		`SELECT `+intentColumns+` FROM action_intents WHERE (tenant_id, action_id) IN ((?, ?)`+strings.Repeat(", (?, ?)", len(args)/2-1)+`)`, args...)
	if err != nil {
		return nil, err
	}
	byID := map[ports.IntentID]staging.Intent{}
	for _, it := range found {
		byID[ports.IntentID{TenantID: it.TenantID, ActionID: it.ActionID}] = it
	}
	var out []staging.Intent
	for _, id := range ids {
		if it, ok := byID[id]; ok {
			out = append(out, it)
		}
	}
	return out, nil
}

// The queries of outdated actions follow ix_intents_policy. The first one steps from
// version to version, so accepted ones cost one index entry each.
const (
	nextVersionQuery = `SELECT policy_version FROM action_intents FORCE INDEX (ix_intents_policy)
WHERE state = 'PENDING_APPROVAL' AND tool_name = ? AND policy_version > ? ORDER BY policy_version LIMIT 1`

	outdatedRetriesQuery = `SELECT ` + intentColumns + ` FROM action_intents FORCE INDEX (ix_intents_policy)
WHERE state = 'PENDING_APPROVAL' AND tool_name = ? AND policy_version = ? AND next_run_at <= ? AND expires_at > ?
ORDER BY next_run_at, created_at, tenant_id, action_id LIMIT ? FOR UPDATE SKIP LOCKED`

	outdatedUntriedQuery = `SELECT ` + intentColumns + ` FROM action_intents FORCE INDEX (ix_intents_policy)
WHERE state = 'PENDING_APPROVAL' AND tool_name = ? AND policy_version = ? AND next_run_at IS NULL AND expires_at > ?
ORDER BY created_at, tenant_id, action_id LIMIT ? FOR UPDATE SKIP LOCKED`
)

func (t tx) outdatedIntents(ctx context.Context, due lifecycle.Due, limit int) ([]staging.Intent, error) {
	var outdated []string
	for version := ""; ; {
		err := t.QueryRowContext(ctx, nextVersionQuery, due.ToolName, version).Scan(&version)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("find outdated policy versions: %w", err)
		}
		if !slices.Contains(due.Accepted, version) {
			outdated = append(outdated, version)
		}
	}
	var out []staging.Intent
	for _, q := range []struct {
		query string
		args  []any
	}{{outdatedRetriesQuery, []any{due.Now, due.Now}}, {outdatedUntriedQuery, []any{due.Now}}} {
		for _, version := range outdated {
			if len(out) == limit {
				return out, nil
			}
			args := append(append([]any{due.ToolName, version}, q.args...), limit-len(out))
			page, err := t.lockIntents(ctx, q.query, args...)
			if err != nil {
				return nil, err
			}
			out = append(out, page...)
		}
	}
	return out, nil
}

func (t tx) SetNextRun(ctx context.Context, tenantID, actionID string, at time.Time) error {
	if _, err := t.ExecContext(ctx, `UPDATE action_intents SET next_run_at = ? WHERE tenant_id = ? AND action_id = ?`, at, tenantID, actionID); err != nil {
		return fmt.Errorf("set next run: %w", err)
	}
	return nil
}
