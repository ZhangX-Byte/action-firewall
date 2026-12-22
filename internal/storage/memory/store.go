// Package memory implements a thread-safe in-memory repository matching the
// MySQL 8.4 three-table contract (idempotency_slots, action_intents,
// approval_grants). It is strictly intended for the local `action-firewall demo`
// trial mode and unit tests — production `serve` MUST use MySQL 8.4.
package memory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"action-firewall/internal/redact"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
)

var (
	asciiIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,128}$`)
	hex64Pattern   = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

func validASCIIID(v string) bool { return asciiIDPattern.MatchString(v) }
func validHex64(v string) bool   { return hex64Pattern.MatchString(v) }

func validUTF8ID(v string) bool {
	if v == "" || len(v) > 128 || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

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

func utc(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

func now(t time.Time) time.Time {
	if t.IsZero() {
		return utc(time.Now())
	}
	return utc(t)
}

func pairKey(tenantID, id string) string { return tenantID + "\x00" + id }

const maxFactSnapshotBytes = 16 << 10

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

func cloneIntent(in staging.Intent) staging.Intent {
	out := in
	if in.ActionPayload != nil {
		out.ActionPayload = append(json.RawMessage(nil), in.ActionPayload...)
	}
	if in.ResultPayload != nil {
		out.ResultPayload = append(json.RawMessage(nil), in.ResultPayload...)
	}
	if in.FactSnapshot != nil {
		out.FactSnapshot = append(json.RawMessage(nil), in.FactSnapshot...)
	}
	if in.RequiredRoutes != nil {
		out.RequiredRoutes = append([]string(nil), in.RequiredRoutes...)
	} else {
		out.RequiredRoutes = []string{}
	}
	if in.ApprovedAt != nil {
		t := *in.ApprovedAt
		out.ApprovedAt = &t
	}
	if in.ManualResolvedAt != nil {
		t := *in.ManualResolvedAt
		out.ManualResolvedAt = &t
	}
	if in.QuarantineReviewedAt != nil {
		t := *in.QuarantineReviewedAt
		out.QuarantineReviewedAt = &t
	}
	return out
}

func cloneGrant(g staging.ApprovalGrant) staging.ApprovalGrant { return g }

type slotEntry struct {
	actionID   string
	generation uint64
}

// Store is an in-memory repository implementing firewall.Store with strict
// mutex serialization, CAS versioning, idempotency slots, nonce replay
// protection, multi-route approval grants, quarantine review, UNKNOWN terminal
// reconciliation and time-window counters.
type Store struct {
	mu          sync.Mutex
	slots       map[string]slotEntry
	intents     map[string]staging.Intent
	nonces      map[string]string
	grants      map[string][]staging.ApprovalGrant
	tokenIDs    map[string]struct{}
	tokenHashes map[string]struct{}
}

// New constructs an empty in-memory Store.
func New() *Store {
	s := &Store{}
	s.Reset()
	return s
}

// Reset clears all stored slots, intents, nonces, and approval grants.
func (s *Store) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.slots = make(map[string]slotEntry)
	s.intents = make(map[string]staging.Intent)
	s.nonces = make(map[string]string)
	s.grants = make(map[string][]staging.ApprovalGrant)
	s.tokenIDs = make(map[string]struct{})
	s.tokenHashes = make(map[string]struct{})
}

func validateIntentIdentity(it staging.Intent) error {
	if !validUTF8ID(it.TenantID) {
		return fmt.Errorf("%w: invalid tenant_id", mysql.ErrInvalidInput)
	}
	if !validASCIIID(it.ActionID) {
		return fmt.Errorf("%w: invalid action_id", mysql.ErrInvalidInput)
	}
	if !validUTF8ID(it.ActorID) {
		return fmt.Errorf("%w: invalid actor_id", mysql.ErrInvalidInput)
	}
	if it.SubjectID != "" && !validUTF8ID(it.SubjectID) {
		return fmt.Errorf("%w: invalid subject_id", mysql.ErrInvalidInput)
	}
	if !validASCIIID(it.ToolName) {
		return fmt.Errorf("%w: invalid tool_name", mysql.ErrInvalidInput)
	}
	if !validHex64(it.IdempotencyKey) {
		return fmt.Errorf("%w: idempotency_key must be 64 hex characters", mysql.ErrInvalidInput)
	}
	if it.NonceHash != "" && !validHex64(it.NonceHash) {
		return fmt.Errorf("%w: nonce_hash must be 64 hex characters", mysql.ErrInvalidInput)
	}
	if !validHex64(it.ActionHash) {
		return fmt.Errorf("%w: action_hash must be 64 hex characters", mysql.ErrInvalidInput)
	}
	if !validASCIIID(it.PolicyVersion) {
		return fmt.Errorf("%w: invalid policy_version", mysql.ErrInvalidInput)
	}
	if len(it.ActionPayload) == 0 || !json.Valid(it.ActionPayload) || it.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: missing action_payload or expires_at", mysql.ErrInvalidInput)
	}
	return nil
}

func (s *Store) expireIfDueLocked(it staging.Intent, ts time.Time) staging.Intent {
	switch it.State {
	case staging.PendingApproval, staging.Approved, staging.Rechecking:
	default:
		return it
	}
	if ts.Before(it.ExpiresAt) {
		return it
	}
	it.State = staging.Expired
	it.FailureReason = "APPROVAL_EXPIRED"
	it.Version++
	it.UpdatedAt = ts
	s.intents[pairKey(it.TenantID, it.ActionID)] = cloneIntent(it)
	return it
}

func (s *Store) countIntentsLocked(specs []staging.CounterSpec, tenantID, actorID, subjectID, tool string,
	ts time.Time, excludeActionID string) (map[string]int64, error) {
	out := make(map[string]int64, len(specs))
	for _, spec := range specs {
		var principal string
		switch spec.Dimension {
		case staging.DimensionActor:
			principal = actorID
		case staging.DimensionSubject:
			principal = subjectID
		default:
			return nil, fmt.Errorf("unsupported counter dimension %q", spec.Dimension)
		}
		if principal == "" {
			out[spec.Name] = 0
			continue
		}
		cutoff := utc(ts.Add(-spec.Window))
		var n int64
		for _, it := range s.intents {
			if it.TenantID != tenantID || it.ToolName != tool || it.ActionID == excludeActionID {
				continue
			}
			if it.CreatedAt.Before(cutoff) {
				continue
			}
			switch spec.Dimension {
			case staging.DimensionActor:
				if it.ActorID == principal {
					n++
				}
			case staging.DimensionSubject:
				if it.SubjectID == principal {
					n++
				}
			}
		}
		out[spec.Name] = n
	}
	return out, nil
}

func containsAll(have, want []string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

// CreateIntent atomically checks the idempotency slot, nonce replay table,
// time-window counters, invokes in.Decide, persists the intent, and optionally
// claims the idempotency slot.
func (s *Store) CreateIntent(_ context.Context, in mysql.CreateIntentInput) (staging.Intent, staging.DecisionContext, error) {
	it := in.Intent
	if err := validateIntentIdentity(it); err != nil {
		return staging.Intent{}, staging.DecisionContext{}, err
	}
	if in.Decide == nil {
		return staging.Intent{}, staging.DecisionContext{}, errors.New("missing decision callback")
	}
	ts := now(in.Now)

	s.mu.Lock()
	defer s.mu.Unlock()

	slotKey := pairKey(it.TenantID, it.IdempotencyKey)
	slot := s.slots[slotKey]
	var dc staging.DecisionContext
	if slot.actionID != "" {
		if holder, ok := s.intents[pairKey(it.TenantID, slot.actionID)]; ok {
			holder = s.expireIfDueLocked(holder, ts)
			holderCopy := cloneIntent(holder)
			dc.Holder = &holderCopy
			dc.KeySeen = !staging.ReleasesIdempotencySlot(holder.State, holder.FailureClass)
		}
	}

	counters, err := s.countIntentsLocked(in.Counters, it.TenantID, it.ActorID, it.SubjectID, it.ToolName, ts, "")
	if err != nil {
		return staging.Intent{}, staging.DecisionContext{}, err
	}
	dc.Counters = counters

	decision, err := in.Decide(dc)
	if err != nil {
		return staging.Intent{}, staging.DecisionContext{}, err
	}
	if decision.State != staging.Created {
		if err := staging.ValidateTransition(staging.Created, decision.State); err != nil {
			return staging.Intent{}, staging.DecisionContext{}, fmt.Errorf("initial decision %s: %w", decision.State, err)
		}
	}
	if decision.ClaimSlot && dc.KeySeen {
		return staging.Intent{}, staging.DecisionContext{}, errors.New("cannot claim an idempotency slot that is still held")
	}

	if it.NonceHash != "" {
		nk := pairKey(it.TenantID, strings.ToLower(it.NonceHash))
		if _, exists := s.nonces[nk]; exists {
			return staging.Intent{}, staging.DecisionContext{}, mysql.ErrReplay
		}
	}
	ik := pairKey(it.TenantID, it.ActionID)
	if _, exists := s.intents[ik]; exists {
		return staging.Intent{}, staging.DecisionContext{}, fmt.Errorf("%w: action_id already exists", mysql.ErrConflict)
	}

	routes := []string{}
	if len(decision.RequiredRoutes) > 0 {
		routes = append([]string(nil), decision.RequiredRoutes...)
	}
	failureClass := ""
	if decision.State == staging.Failed {
		failureClass = staging.FailurePreExecution
	}

	it.State = decision.State
	it.FailureClass = failureClass
	it.FailureReason = redact.Text(decision.FailureReason)
	it.RequiredRoutes = routes
	if len(decision.ResultPayload) > 0 {
		it.ResultPayload = redact.JSON(decision.ResultPayload)
	}
	if len(it.FactSnapshot) > 0 {
		it.FactSnapshot = sanitizeFactSnapshot(it.FactSnapshot)
	}
	it.ExecutorID = decision.ExecutorID
	it.ExecutionAttemptID = decision.AttemptID
	it.ExpiresAt = utc(it.ExpiresAt)
	it.Version = 0
	it.CreatedAt = ts
	it.UpdatedAt = ts

	s.intents[ik] = cloneIntent(it)
	if it.NonceHash != "" {
		s.nonces[pairKey(it.TenantID, strings.ToLower(it.NonceHash))] = it.ActionID
	}
	if decision.ClaimSlot {
		s.slots[slotKey] = slotEntry{actionID: it.ActionID, generation: slot.generation + 1}
	} else if _, exists := s.slots[slotKey]; !exists {
		s.slots[slotKey] = slot
	}

	return cloneIntent(it), dc, nil
}

// GetIntent returns a copy of the stored intent.
func (s *Store) GetIntent(_ context.Context, tenantID, actionID string) (staging.Intent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	it, ok := s.intents[pairKey(tenantID, actionID)]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	return cloneIntent(it), nil
}

// Transition performs a strict CAS state transition matching state, version,
// action_hash, and policy_version.
func (s *Store) Transition(_ context.Context, in mysql.TransitionInput) (staging.Intent, error) {
	if err := staging.ValidateTransition(in.From, in.To); err != nil {
		return staging.Intent{}, err
	}
	if in.ActionHash == "" || in.PolicyVersion == "" {
		return staging.Intent{}, errors.New("transition requires action hash and policy version binding")
	}
	ts := now(in.Now)

	s.mu.Lock()
	defer s.mu.Unlock()

	k := pairKey(in.TenantID, in.ActionID)
	it, ok := s.intents[k]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	if it.State != in.From || it.Version != in.ExpectedVersion ||
		it.ActionHash != in.ActionHash || it.PolicyVersion != in.PolicyVersion {
		return cloneIntent(it), &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}

	it.State = in.To
	it.Version++
	it.UpdatedAt = ts
	if in.To == staging.Succeeded {
		it.FailureClass = ""
		it.FailureReason = ""
	} else {
		if in.FailureClass != "" {
			it.FailureClass = in.FailureClass
		}
		if in.FailureReason != "" {
			it.FailureReason = redact.Text(in.FailureReason)
		}
	}
	if len(in.Result) > 0 {
		it.ResultPayload = redact.JSON(in.Result)
	}
	if in.RequiredRoutes != nil {
		it.RequiredRoutes = append([]string(nil), in.RequiredRoutes...)
	}
	if in.ExecutorID != "" {
		it.ExecutorID = in.ExecutorID
	}
	if in.AttemptID != "" {
		it.ExecutionAttemptID = in.AttemptID
	}
	if in.FactSnapshotHash != "" {
		it.FactSnapshotHash = in.FactSnapshotHash
	}
	if in.FactSourceVersion != "" {
		it.FactSourceVersion = in.FactSourceVersion
	}
	if len(in.FactSnapshot) > 0 {
		it.FactSnapshot = sanitizeFactSnapshot(in.FactSnapshot)
	}

	s.intents[k] = cloneIntent(it)
	return cloneIntent(it), nil
}

// Approve records a single-use approval grant and flips the intent to APPROVED
// once all required routes hold valid grants.
func (s *Store) Approve(_ context.Context, in mysql.ApproveInput) (mysql.ApproveResult, error) {
	if in.TenantID == "" || in.ActionID == "" || in.RouteID == "" || in.ApprovedBy == "" {
		return mysql.ApproveResult{}, errors.New("missing approval identity")
	}
	if in.TokenID == "" && in.TokenHash == "" {
		return mysql.ApproveResult{}, errors.New("approval requires token_id or token_hash")
	}
	ts := now(in.Now)
	grantExp := utc(in.GrantExpires)
	if in.GrantExpires.IsZero() {
		grantExp = ts.Add(15 * time.Minute)
	}
	if !ts.Before(grantExp) {
		return mysql.ApproveResult{}, staging.ErrInvalidToken
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	k := pairKey(in.TenantID, in.ActionID)
	it, ok := s.intents[k]
	if !ok {
		return mysql.ApproveResult{}, mysql.ErrNotFound
	}
	it = s.expireIfDueLocked(it, ts)
	if it.State == staging.Expired {
		return mysql.ApproveResult{Intent: cloneIntent(it)}, mysql.ErrExpired
	}
	if it.State != staging.PendingApproval {
		return mysql.ApproveResult{Intent: cloneIntent(it)}, &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}
	if in.ActionHash != it.ActionHash || in.PolicyVersion != it.PolicyVersion {
		return mysql.ApproveResult{}, mysql.ErrGrantMismatch
	}
	if it.Version != in.ExpectedVersion {
		return mysql.ApproveResult{Intent: cloneIntent(it)}, &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}
	if !slices.Contains(it.RequiredRoutes, in.RouteID) {
		return mysql.ApproveResult{}, mysql.ErrInvalidRoute
	}

	if in.TokenID != "" {
		if _, dup := s.tokenIDs[pairKey(in.TenantID, in.TokenID)]; dup {
			return mysql.ApproveResult{}, mysql.ErrTokenReused
		}
	}
	if in.TokenHash != "" {
		if _, dup := s.tokenHashes[pairKey(in.TenantID, in.TokenHash)]; dup {
			return mysql.ApproveResult{}, mysql.ErrTokenReused
		}
	}
	for _, existing := range s.grants[k] {
		if existing.RouteID == in.RouteID {
			return mysql.ApproveResult{Intent: cloneIntent(it)}, &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
		}
	}

	grant := staging.ApprovalGrant{
		TenantID:      in.TenantID,
		ActionID:      in.ActionID,
		RouteID:       in.RouteID,
		ActionHash:    in.ActionHash,
		PolicyVersion: in.PolicyVersion,
		ApprovedBy:    in.ApprovedBy,
		TokenID:       in.TokenID,
		TokenHash:     in.TokenHash,
		ApprovedAt:    ts,
		ExpiresAt:     grantExp,
	}
	s.grants[k] = append(s.grants[k], grant)
	if in.TokenID != "" {
		s.tokenIDs[pairKey(in.TenantID, in.TokenID)] = struct{}{}
	}
	if in.TokenHash != "" {
		s.tokenHashes[pairKey(in.TenantID, in.TokenHash)] = struct{}{}
	}

	var validRoutes []string
	for _, g := range s.grants[k] {
		if g.ActionHash == it.ActionHash && g.PolicyVersion == it.PolicyVersion && ts.Before(g.ExpiresAt) {
			validRoutes = append(validRoutes, g.RouteID)
		}
	}
	fully := false
	if containsAll(validRoutes, it.RequiredRoutes) {
		it.State = staging.Approved
		t := ts
		it.ApprovedAt = &t
		fully = true
	}
	it.Version++
	it.UpdatedAt = ts
	s.intents[k] = cloneIntent(it)

	return mysql.ApproveResult{
		Intent:        cloneIntent(it),
		Grant:         cloneGrant(grant),
		FullyApproved: fully,
	}, nil
}

// Reject explicitly rejects a PENDING_APPROVAL intent under strict CAS.
func (s *Store) Reject(_ context.Context, in mysql.RejectInput) (staging.Intent, error) {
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

	s.mu.Lock()
	defer s.mu.Unlock()

	k := pairKey(in.TenantID, in.ActionID)
	it, ok := s.intents[k]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	it = s.expireIfDueLocked(it, ts)
	if it.State == staging.Expired {
		return cloneIntent(it), mysql.ErrExpired
	}
	if it.State != staging.PendingApproval {
		return cloneIntent(it), &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}
	if in.ActionHash != it.ActionHash || in.PolicyVersion != it.PolicyVersion {
		return staging.Intent{}, mysql.ErrGrantMismatch
	}
	if it.Version != in.ExpectedVersion {
		return cloneIntent(it), &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}

	it.State = staging.Rejected
	it.FailureReason = reason
	it.Version++
	it.UpdatedAt = ts
	s.intents[k] = cloneIntent(it)
	return cloneIntent(it), nil
}

// ReviewQuarantine transitions a QUARANTINED intent to REJECTED or RECHECKING
// under strict CAS.
func (s *Store) ReviewQuarantine(_ context.Context, in mysql.ReviewQuarantineInput) (staging.Intent, error) {
	if err := staging.ValidateQuarantineReview(staging.Quarantined, in.To); err != nil {
		return staging.Intent{}, err
	}
	if in.ReviewedBy == "" || strings.TrimSpace(in.Reason) == "" {
		return staging.Intent{}, fmt.Errorf("%w: quarantine review requires reviewer and reason", mysql.ErrInvalidInput)
	}
	if in.ActionHash == "" || in.PolicyVersion == "" {
		return staging.Intent{}, errors.New("quarantine review requires action hash and policy version binding")
	}
	reason := redact.Text(strings.TrimSpace(in.Reason))
	if len(reason) > 256 {
		reason = reason[:256]
	}
	ts := now(in.Now)

	s.mu.Lock()
	defer s.mu.Unlock()

	k := pairKey(in.TenantID, in.ActionID)
	it, ok := s.intents[k]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	if it.State != staging.Quarantined || it.Version != in.ExpectedVersion ||
		it.ActionHash != in.ActionHash || it.PolicyVersion != in.PolicyVersion {
		return cloneIntent(it), &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}

	it.State = in.To
	if in.To == staging.Rejected {
		it.FailureClass = staging.FailureManualReconciled
		it.FailureReason = "QUARANTINE_REJECTED"
	}
	it.QuarantineReviewedBy = in.ReviewedBy
	it.QuarantineReviewReason = reason
	t := ts
	it.QuarantineReviewedAt = &t
	it.Version++
	it.UpdatedAt = ts
	s.intents[k] = cloneIntent(it)
	return cloneIntent(it), nil
}

// ResolveUnknown manually reconciles an UNKNOWN intent into SUCCEEDED or
// FAILED. Transitioning UNKNOWN back to EXECUTING is forbidden.
func (s *Store) ResolveUnknown(_ context.Context, in mysql.ResolveUnknownInput) (staging.Intent, error) {
	if err := staging.ValidateManualResolution(staging.Unknown, in.To); err != nil {
		return staging.Intent{}, err
	}
	if in.ResolvedBy == "" {
		return staging.Intent{}, errors.New("manual resolution requires an operator")
	}
	evidenceRef := redact.Text(strings.TrimSpace(in.EvidenceRef))
	if evidenceRef == "" {
		return staging.Intent{}, fmt.Errorf("%w: manual resolution requires evidence_ref", mysql.ErrInvalidInput)
	}
	if len(evidenceRef) > 256 {
		evidenceRef = truncateUTF8Bytes(evidenceRef, 256)
	}
	if in.ActionHash == "" || in.PolicyVersion == "" {
		return staging.Intent{}, errors.New("manual resolution requires action hash and policy version binding")
	}
	ts := now(in.Now)

	s.mu.Lock()
	defer s.mu.Unlock()

	k := pairKey(in.TenantID, in.ActionID)
	it, ok := s.intents[k]
	if !ok {
		return staging.Intent{}, mysql.ErrNotFound
	}
	if it.State != staging.Unknown || it.Version != in.ExpectedVersion ||
		it.ActionHash != in.ActionHash || it.PolicyVersion != in.PolicyVersion {
		return cloneIntent(it), &mysql.ConflictError{Current: it.State, CurrentVersion: it.Version}
	}

	it.State = in.To
	it.FailureClass = staging.FailureManualReconciled
	if in.Reason != "" {
		it.FailureReason = redact.Text(in.Reason)
	}
	if len(in.Result) > 0 {
		it.ResultPayload = redact.JSON(in.Result)
	}
	it.ManualResolvedBy = in.ResolvedBy
	t := ts
	it.ManualResolvedAt = &t
	it.ManualResolveEvidenceRef = evidenceRef
	it.Version++
	it.UpdatedAt = ts
	s.intents[k] = cloneIntent(it)
	return cloneIntent(it), nil
}

// ListGrants returns every recorded approval grant for an intent ordered by route_id.
func (s *Store) ListGrants(_ context.Context, tenantID, actionID string) ([]staging.ApprovalGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.grants[pairKey(tenantID, actionID)]
	out := make([]staging.ApprovalGrant, len(list))
	for i, g := range list {
		out[i] = cloneGrant(g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RouteID < out[j].RouteID })
	return out, nil
}

// ListIntents returns matching intents ordered newest-first plus total count.
func (s *Store) ListIntents(_ context.Context, f mysql.ListIntentsFilter) ([]staging.Intent, int64, error) {
	if !validUTF8ID(f.TenantID) {
		return nil, 0, fmt.Errorf("%w: invalid tenant_id", mysql.ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var matched []staging.Intent
	for _, it := range s.intents {
		if it.TenantID != f.TenantID {
			continue
		}
		if f.State != "" && it.State != f.State {
			continue
		}
		if f.ToolName != "" && it.ToolName != f.ToolName {
			continue
		}
		if f.ActorID != "" && it.ActorID != f.ActorID {
			continue
		}
		matched = append(matched, cloneIntent(it))
	}
	sort.Slice(matched, func(i, j int) bool {
		if !matched[i].CreatedAt.Equal(matched[j].CreatedAt) {
			return matched[i].CreatedAt.After(matched[j].CreatedAt)
		}
		return matched[i].ActionID > matched[j].ActionID
	})
	total := int64(len(matched))
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := max(f.Offset, 0)
	if offset >= len(matched) {
		return []staging.Intent{}, total, nil
	}
	end := min(offset+limit, len(matched))
	return matched[offset:end], total, nil
}

// CountByState returns the number of intents per state for a tenant.
func (s *Store) CountByState(_ context.Context, tenantID string) (map[staging.State]int64, error) {
	if !validUTF8ID(tenantID) {
		return nil, fmt.Errorf("%w: invalid tenant_id", mysql.ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[staging.State]int64)
	for _, it := range s.intents {
		if it.TenantID == tenantID {
			out[it.State]++
		}
	}
	return out, nil
}

// CountIntents evaluates predefined time-window counters excluding excludeActionID.
func (s *Store) CountIntents(_ context.Context, specs []staging.CounterSpec, tenantID, actorID, subjectID, tool string,
	ts time.Time, excludeActionID string) (map[string]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.countIntentsLocked(specs, tenantID, actorID, subjectID, tool, now(ts), excludeActionID)
}

// SlotHolder returns the current holder of an idempotency slot and whether it
// blocks execution for an intent other than selfActionID.
func (s *Store) SlotHolder(_ context.Context, tenantID, key, selfActionID string) (*staging.Intent, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	slot := s.slots[pairKey(tenantID, key)]
	if slot.actionID == "" {
		return nil, false, nil
	}
	holder, ok := s.intents[pairKey(tenantID, slot.actionID)]
	if !ok {
		return nil, false, nil
	}
	blocks := holder.ActionID != selfActionID && !staging.ReleasesIdempotencySlot(holder.State, holder.FailureClass)
	cp := cloneIntent(holder)
	return &cp, blocks, nil
}
