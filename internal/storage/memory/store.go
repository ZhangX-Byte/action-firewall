// Package memory implements ports.Store in memory. Like MySQL it takes its rules
// from internal/storage/lifecycle, and storetest runs against both. It serves the
// demo and unit tests; production `serve` MUST use MySQL 8.4.
package memory

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
)

func utc(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

func now(t time.Time) time.Time {
	if t.IsZero() {
		return utc(time.Now())
	}
	return utc(t)
}

func pairKey(tenantID, id string) string { return tenantID + "\x00" + id }

func cloneIntent(it staging.Intent) staging.Intent {
	for _, raw := range []*json.RawMessage{&it.ActionPayload, &it.ResultPayload, &it.FactSnapshot, &it.ApprovalRules, &it.Reservations} {
		*raw = slices.Clone(*raw)
	}
	for _, at := range []**time.Time{&it.ApprovedAt, &it.ManualResolvedAt, &it.QuarantineReviewedAt, &it.LeaseUntil, &it.NextRunAt, &it.RoundStartedAt, &it.EscalatedAt} {
		*at = cloneTime(*at)
	}
	it.RequiredRoutes = append([]string{}, it.RequiredRoutes...)
	return it
}

func cloneGrant(g staging.ApprovalGrant) staging.ApprovalGrant { return g }

type slotEntry struct {
	actionID   string
	generation uint64
	keyID      string
	updatedAt  time.Time
}

// Store keeps everything behind one mutex.
type Store struct {
	catalog     map[string]ports.CatalogEntry
	mu          sync.Mutex
	slots       map[string]slotEntry
	intents     map[string]staging.Intent
	nonces      map[string]string
	grants      map[string][]staging.ApprovalGrant
	tokenIDs    map[string]struct{}
	tokenHashes map[string]struct{}
	attempts    map[string]ports.Attempt // by tenant and attempt id
	chains      map[string][]auditRow
	eventIDs    map[string]struct{}
	messages    map[string]lifecycle.Message
	usage       map[string]ports.Usage
	policies    policies
	operations  operations
	watches     watchesState

	lifecycle.Actions
}

// New constructs an empty in-memory Store.
func New() *Store {
	s := &Store{}
	s.Actions.DB = database{s}
	s.Reset()
	return s
}

// Reset clears everything.
func (s *Store) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.catalog = make(map[string]ports.CatalogEntry)
	s.slots = make(map[string]slotEntry)
	s.intents = make(map[string]staging.Intent)
	s.nonces = make(map[string]string)
	s.grants = make(map[string][]staging.ApprovalGrant)
	s.tokenIDs = make(map[string]struct{})
	s.tokenHashes = make(map[string]struct{})
	s.attempts = make(map[string]ports.Attempt)
	s.chains = make(map[string][]auditRow)
	s.eventIDs = make(map[string]struct{})
	s.messages = make(map[string]lifecycle.Message)
	s.usage = make(map[string]ports.Usage)
	s.policies = newPolicies()
	s.operations = newOperations()
	s.watches = newWatchesState()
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

// GetIntent returns a copy of the stored intent.
func (s *Store) GetIntent(_ context.Context, tenantID, actionID string) (staging.Intent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	it, ok := s.intents[pairKey(tenantID, actionID)]
	if !ok {
		return staging.Intent{}, ports.ErrNotFound
	}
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
	slices.SortFunc(out, func(a, b staging.ApprovalGrant) int {
		return cmp.Or(cmp.Compare(a.RouteID, b.RouteID), cmp.Compare(a.Round, b.Round))
	})
	return out, nil
}

// ListIntents returns matching intents ordered newest-first plus total count.
func (s *Store) ListIntents(_ context.Context, f ports.ListIntentsFilter) ([]staging.Intent, int64, error) {
	if !columns.ValidUTF8ID(f.TenantID) {
		return nil, 0, fmt.Errorf("%w: invalid tenant_id", ports.ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var since time.Time
	if f.Since != nil {
		since = f.Since.UTC().Truncate(time.Microsecond)
	}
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
		if !since.IsZero() && it.CreatedAt.UTC().Before(since) {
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
	offset := max(f.Offset, 0)
	if offset >= len(matched) {
		return []staging.Intent{}, total, nil
	}
	end := min(offset+columns.ListLimit(f.Limit), len(matched))
	return matched[offset:end], total, nil
}

// CountByState returns the number of intents per state for a tenant.
func (s *Store) CountByState(_ context.Context, tenantID string) (map[staging.State]int64, error) {
	if !columns.ValidUTF8ID(tenantID) {
		return nil, fmt.Errorf("%w: invalid tenant_id", ports.ErrInvalidInput)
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

func (s *Store) ListUsage(_ context.Context, f ports.UsageFilter) ([]ports.Usage, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ports.Usage
	for _, u := range s.usage {
		if u.TenantID == f.TenantID && (f.ToolName == "" || u.ToolName == f.ToolName) && (f.Principal == "" || u.Principal == f.Principal) &&
			(u.LimitName == f.LimitName || f.LimitName == "" && u.LimitName != ports.SubmissionsLimit) {
			out = append(out, u)
		}
	}
	slices.SortFunc(out, func(a, b ports.Usage) int {
		return cmp.Or(b.WindowStart.Compare(a.WindowStart), a.UsageKey.Compare(b.UsageKey))
	})
	return out[:min(f.Limit, len(out))], nil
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
