package memory

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
)

// operations are the tables of migration 008.
type operations struct {
	reassignments map[string][]staging.Reassignment // by tenant and action
	delegations   map[string]staging.Delegation     // by tenant and id
	anchors       map[string]ports.Anchor           // by hour
	anchored      map[string][]ports.AnchoredChain  // by hour, sorted, without Stored
	anchoredSeq   map[string]uint64                 // the last anchored seq by tenant and action
	jobs          map[string]lifecycle.Job
}

func newOperations() operations {
	return operations{reassignments: map[string][]staging.Reassignment{}, delegations: map[string]staging.Delegation{}, anchors: map[string]ports.Anchor{},
		anchored: map[string][]ports.AnchoredChain{}, anchoredSeq: map[string]uint64{}, jobs: map[string]lifecycle.Job{}}
}

// drop deletes an entry like put changes one.
func drop[V any](t *tx, m map[string]V, key string) {
	if old, had := m[key]; had {
		t.undo = append(t.undo, func() { m[key] = old })
		delete(m, key)
	}
}

func hourKey(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func (s *Store) ListReassignments(_ context.Context, tenantID, actionID string) ([]staging.Reassignment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reassignmentsOf(tenantID, actionID), nil
}

func (s *Store) reassignmentsOf(tenantID, actionID string) []staging.Reassignment {
	out := slices.Clone(s.operations.reassignments[pairKey(tenantID, actionID)])
	slices.SortFunc(out, func(a, b staging.Reassignment) int {
		return cmp.Or(cmp.Compare(a.RouteID, b.RouteID), cmp.Compare(a.Round, b.Round))
	})
	return out
}

func (t *tx) Reassignments(_ context.Context, tenantID, actionID string) ([]staging.Reassignment, error) {
	return t.reassignmentsOf(tenantID, actionID), nil
}

func (t *tx) PutReassignment(_ context.Context, r staging.Reassignment) error {
	k := pairKey(r.TenantID, r.ActionID)
	others := slices.DeleteFunc(slices.Clone(t.operations.reassignments[k]), func(o staging.Reassignment) bool { return o.RouteID == r.RouteID && o.Round == r.Round })
	put(t, t.operations.reassignments, k, append(others, r))
	return nil
}

func cloneDelegation(d staging.Delegation) staging.Delegation {
	d.EndedAt = cloneTime(d.EndedAt)
	return d
}

func (t *tx) Delegation(_ context.Context, tenantID, id string, _ lifecycle.RowLock) (staging.Delegation, error) {
	d, ok := t.operations.delegations[pairKey(tenantID, id)]
	if !ok {
		return d, ports.ErrDelegationInvalid
	}
	return cloneDelegation(d), nil
}

func (t *tx) InsertDelegation(ctx context.Context, d staging.Delegation) error {
	if _, used := t.operations.delegations[pairKey(d.TenantID, d.ID)]; used {
		return fmt.Errorf("%w: the delegation id already exists", ports.ErrConflict)
	}
	return t.EndDelegation(ctx, d)
}

func (t *tx) EndDelegation(_ context.Context, d staging.Delegation) error {
	put(t, t.operations.delegations, pairKey(d.TenantID, d.ID), cloneDelegation(d))
	return nil
}

func (s *Store) ListDelegations(_ context.Context, f ports.DelegationFilter) ([]staging.Delegation, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	is := func(want, got string) bool { return want == "" || want == got }
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []staging.Delegation
	for _, d := range s.operations.delegations {
		if d.TenantID == f.TenantID && is(f.DelegationID, d.ID) && is(f.RouteID, d.RouteID) && is(f.Delegator, d.Delegator) && is(f.Delegate, d.Delegate) &&
			(f.ActiveAt.IsZero() || d.ActiveAt(utc(f.ActiveAt))) {
			out = append(out, cloneDelegation(d))
		}
	}
	slices.SortFunc(out, func(a, b staging.Delegation) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.ID, a.ID))
	})
	return out[:min(f.Limit, len(out))], nil
}

func (t *tx) SetEscalated(_ context.Context, tenantID, actionID string, at time.Time) error {
	k := pairKey(tenantID, actionID)
	it := cloneIntent(t.intents[k])
	it.EscalatedAt = &at
	put(t, t.intents, k, it)
	return nil
}

func (t *tx) CreateJob(_ context.Context, name string) error {
	if _, exists := t.operations.jobs[name]; !exists {
		put(t, t.operations.jobs, name, lifecycle.Job{Name: name})
	}
	return nil
}

func (t *tx) LockJob(_ context.Context, name string, _ bool) (lifecycle.Job, bool, error) {
	j := t.operations.jobs[name]
	j.LeaseUntil, j.FinishedAt = cloneTime(j.LeaseUntil), cloneTime(j.FinishedAt)
	return j, true, nil
}

func (t *tx) UpdateJob(_ context.Context, j lifecycle.Job) error {
	j.LeaseUntil, j.FinishedAt = cloneTime(j.LeaseUntil), cloneTime(j.FinishedAt)
	put(t, t.operations.jobs, j.Name, j)
	return nil
}

func (s *Store) LastVerification(context.Context) (ports.Verification, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return lifecycle.VerificationOf(s.operations.jobs[lifecycle.VerificationJob])
}

func (s *Store) anchorsAfter(after time.Time) []ports.Anchor {
	var out []ports.Anchor
	for _, a := range s.operations.anchors {
		if a.Hour.After(after) {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b ports.Anchor) int { return a.Hour.Compare(b.Hour) })
	return out
}

func (s *Store) latestAnchorLocked() (ports.Anchor, bool, error) {
	all := s.anchorsAfter(time.Time{})
	if len(all) == 0 {
		return ports.Anchor{}, false, nil
	}
	return all[len(all)-1], true, nil
}

func (s *Store) LatestAnchor(context.Context) (ports.Anchor, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.latestAnchorLocked()
}

func (t *tx) LatestAnchor(context.Context) (ports.Anchor, bool, error) { return t.latestAnchorLocked() }

func (t *tx) InsertAnchor(_ context.Context, a ports.Anchor) error {
	put(t, t.operations.anchors, hourKey(a.Hour), a)
	return nil
}

func (s *Store) ListAnchors(_ context.Context, after time.Time, limit int) ([]ports.Anchor, error) {
	if err := columns.CheckPage(limit); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.anchorsAfter(after)
	return out[:min(limit, len(out))], nil
}

func compareChains(a, b audit.ChainHead) int {
	return cmp.Or(cmp.Compare(a.TenantID, b.TenantID), cmp.Compare(a.ActionID, b.ActionID))
}

func (s *Store) AnchoredChains(_ context.Context, hour time.Time, after audit.ChainHead, limit int) ([]ports.AnchoredChain, error) {
	if err := columns.CheckPage(limit); err != nil {
		return nil, err
	}
	if !columns.ValidASCII(after.ActionID, len(after.ActionID)) {
		return nil, fmt.Errorf("%w: malformed action id", ports.ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ports.AnchoredChain
	for _, c := range s.operations.anchored[hourKey(hour)] {
		if compareChains(c.ChainHead, after) > 0 && len(out) < limit {
			for _, row := range s.chains[pairKey(c.TenantID, c.ActionID)] {
				if row.Seq == c.Seq {
					c.Stored = row.EventHash
				}
			}
			out = append(out, c)
		}
	}
	return out, nil
}

func (t *tx) AnchorChains(_ context.Context, hour, from, to time.Time, each func(ports.AnchoredChain)) error {
	var lines []ports.AnchoredChain
	for key, chain := range t.chains {
		for _, row := range slices.Backward(chain) {
			if row.OccurredAt.Before(from) || !row.OccurredAt.Before(to) {
				continue
			}
			if known := t.operations.anchoredSeq[key]; row.Seq > known {
				lines = append(lines, ports.AnchoredChain{ChainHead: row.Head(), Hour: hour, Events: row.Seq - known})
				put(t, t.operations.anchoredSeq, key, row.Seq)
			}
			break
		}
	}
	slices.SortFunc(lines, func(a, b ports.AnchoredChain) int { return compareChains(a.ChainHead, b.ChainHead) })
	put(t, t.operations.anchored, hourKey(hour), lines)
	for _, c := range lines {
		each(c)
	}
	return nil
}

func (t *tx) PurgeMessages(_ context.Context, before time.Time, limit int) (int, error) {
	var old []lifecycle.Message
	for _, m := range t.messages {
		if m.DeliveredAt != nil && m.DeliveredAt.Before(before) {
			old = append(old, m)
		}
	}
	slices.SortFunc(old, func(a, b lifecycle.Message) int { return a.DeliveredAt.Compare(*b.DeliveredAt) })
	old = old[:min(limit, len(old))]
	for _, m := range old {
		drop(t, t.messages, m.ID)
	}
	return len(old), nil
}

func (t *tx) PurgeUsage(_ context.Context, before time.Time, limit int) (int, error) {
	var old []ports.Usage
	for _, u := range t.usage {
		if u.WindowStart.Before(before) && u.Reserved == 0 && u.LimitName != ports.SubmissionsLimit {
			old = append(old, u)
		}
	}
	slices.SortFunc(old, func(a, b ports.Usage) int { return a.WindowStart.Compare(b.WindowStart) })
	old = old[:min(limit, len(old))]
	for _, u := range old {
		drop(t, t.usage, usageKey(u.UsageKey))
	}
	return len(old), nil
}
