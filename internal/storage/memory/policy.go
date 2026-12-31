package memory

import (
	"cmp"
	"context"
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

// policies are the tables of migration 007.
type policies struct {
	heads       map[string]release.Head                 // without the current version
	versions    map[string]map[string]lifecycle.Current // by tool and version
	releases    map[string]release.Release              // by tool and release id
	activations map[string][]release.Activation         // by tool, oldest first
	shadow      map[string]ports.ShadowCount
}

func newPolicies() policies {
	return policies{heads: map[string]release.Head{}, versions: map[string]map[string]lifecycle.Current{}, releases: map[string]release.Release{},
		activations: map[string][]release.Activation{}, shadow: map[string]ports.ShadowCount{}}
}

func (p policies) current(tool string) (latest lifecycle.Current) {
	for _, v := range p.versions[tool] {
		if v.Since.After(latest.Since) {
			latest = v
		}
	}
	return latest
}

func cloneRelease(r release.Release) release.Release {
	r.ValidatedAt, r.ShadowSince, r.ReviewedAt = cloneTime(r.ValidatedAt), cloneTime(r.ShadowSince), cloneTime(r.ReviewedAt)
	return r
}

func (t *tx) PolicyHead(_ context.Context, tool string, _ lifecycle.HeadLock) (release.Head, bool, error) {
	h, found := t.policies.heads[tool]
	h.ToolName = tool
	return h, found, nil
}

func (t *tx) CreatePolicyHead(ctx context.Context, tool string, now time.Time) error {
	if _, exists := t.policies.heads[tool]; exists {
		return nil
	}
	return t.UpdatePolicyHead(ctx, release.Head{ToolName: tool, UpdatedAt: now})
}

func (t *tx) UpdatePolicyHead(_ context.Context, h release.Head) error {
	h.Current, h.CurrentSince, h.Beat = "", time.Time{}, 0
	put(t, t.policies.heads, h.ToolName, h)
	return nil
}

func (t *tx) CurrentVersion(_ context.Context, tool string, _ bool) (lifecycle.Current, error) {
	return t.policies.current(tool), nil
}

func (t *tx) SetCurrentVersion(_ context.Context, tool, version string, since time.Time) error {
	if t.policies.versions[tool] == nil {
		put(t, t.policies.versions, tool, map[string]lifecycle.Current{})
	}
	beat := t.policies.versions[tool][version].Beat + 1
	put(t, t.policies.versions[tool], version, lifecycle.Current{SignOfLife: ports.SignOfLife{Version: version, Beat: beat}, Since: since})
	return nil
}

func (t *tx) RenewVersion(_ context.Context, tool string, seen ports.SignOfLife) (bool, error) {
	v, exists := t.policies.versions[tool][seen.Version]
	if !exists || v.Beat != seen.Beat {
		return false, nil
	}
	v.Beat++
	put(t, t.policies.versions[tool], seen.Version, v)
	return true, nil
}

func (t *tx) Release(_ context.Context, tool, id string) (release.Release, error) {
	r, ok := t.policies.releases[pairKey(tool, id)]
	if !ok {
		return release.Release{}, ports.ErrReleaseNotFound
	}
	return cloneRelease(r), nil
}

func (t *tx) InsertRelease(_ context.Context, r release.Release) error {
	k := pairKey(r.ToolName, r.ID)
	if _, exists := t.policies.releases[k]; exists {
		return fmt.Errorf("%w: release %s already exists", ports.ErrConflict, r.ID)
	}
	put(t, t.policies.releases, k, cloneRelease(r))
	return nil
}

func (t *tx) UpdateRelease(_ context.Context, r release.Release) error {
	if r.State == release.Shadow || r.State == release.Active {
		for _, other := range t.policies.releases {
			if other.ToolName == r.ToolName && other.ID != r.ID && other.State == r.State {
				if r.State == release.Shadow {
					return ports.ErrShadowTaken
				}
				return fmt.Errorf("release %s of %s is active, too", other.ID, r.ToolName)
			}
		}
	}
	put(t, t.policies.releases, pairKey(r.ToolName, r.ID), cloneRelease(r))
	return nil
}

func (t *tx) InsertActivation(_ context.Context, a release.Activation) error {
	put(t, t.policies.activations, a.ToolName, append(slices.Clip(t.policies.activations[a.ToolName]), a))
	return nil
}

func (t *tx) AddShadowCount(_ context.Context, c ports.ShadowCount) error {
	c.Hour = c.Hour.UTC()
	k := fmt.Sprintf("%s\x00%s\x00%d\x00%s\x00%s", c.ToolName, c.ReleaseID, c.Hour.Unix(), c.Active, c.Shadow)
	c.Evaluations += t.policies.shadow[k].Evaluations
	put(t, t.policies.shadow, k, c)
	return nil
}

func (s *Store) PolicyHeads(_ context.Context, tools []string) ([]release.Head, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]release.Head, len(tools))
	for i, tool := range tools {
		out[i] = s.policies.heads[tool]
		out[i].ToolName = tool
		current := s.policies.current(tool)
		out[i].Current, out[i].CurrentSince, out[i].Beat = current.Version, current.Since, current.Beat
	}
	return out, nil
}

func (s *Store) GetRelease(ctx context.Context, tool, id string) (release.Release, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return (&tx{Store: s}).Release(ctx, tool, id)
}

func (s *Store) ListReleases(_ context.Context, f ports.ReleaseFilter) ([]release.Release, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []release.Release{}
	for _, r := range s.policies.releases {
		if g, ok := s.catalog["gate:"+r.ToolName]; ok && f.TenantID != "" && g.Tenant != f.TenantID {
			continue
		}
		if (f.ToolName == "" || r.ToolName == f.ToolName) && (f.State == "" || r.State == f.State) {
			r = cloneRelease(r)
			r.Policy, r.Report = "", ""
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b release.Release) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.ID, a.ID), cmp.Compare(b.ToolName, a.ToolName))
	})
	total := len(out)
	out = out[min(max(f.Offset, 0), total):]
	return out[:min(columns.ListLimit(f.Limit), len(out))], int64(total), nil
}

func (s *Store) ListActivations(_ context.Context, tool string, limit int) ([]release.Activation, error) {
	if err := columns.CheckPage(limit); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.policies.activations[tool])
	slices.Reverse(out)
	return out[:min(limit, len(out))], nil
}

func (s *Store) ShadowCounts(_ context.Context, tool, releaseID string) ([]ports.ShadowCount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ports.ShadowCount
	for _, c := range s.policies.shadow {
		if c.ToolName == tool && c.ReleaseID == releaseID {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, ports.ShadowCount.Compare)
	return out, nil
}

func (s *Store) RecentDecisions(_ context.Context, f ports.RecentFilter) ([]ports.RecentDecision, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var found []staging.Intent
	for _, it := range s.intents {
		if it.ToolName == f.ToolName && (f.TenantID == "" || it.TenantID == f.TenantID) && !it.CreatedAt.Before(utc(f.Since)) {
			found = append(found, it)
		}
	}
	slices.SortFunc(found, func(a, b staging.Intent) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.TenantID, a.TenantID), cmp.Compare(b.ActionID, a.ActionID))
	})
	var out []ports.RecentDecision
	for _, it := range found[:min(f.Limit, len(found))] {
		out = append(out, ports.RecentDecision{IntentID: ports.IntentID{TenantID: it.TenantID, ActionID: it.ActionID}, Decision: it.PolicyDecision()})
	}
	return out, nil
}

func (s *Store) GetIntents(_ context.Context, ids []ports.IntentID) ([]staging.Intent, error) {
	if len(ids) > ports.MaxBatch {
		return nil, columns.CheckPage(len(ids))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []staging.Intent
	for _, id := range ids {
		if it, ok := s.intents[pairKey(id.TenantID, id.ActionID)]; ok {
			out = append(out, cloneIntent(it))
		}
	}
	return out, nil
}

func (s *Store) SlotKeyIDs(context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, slot := range s.slots {
		if slot.keyID != "" {
			out = append(out, slot.keyID)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func (s *Store) ListSlots(_ context.Context, f ports.SlotFilter) ([]ports.Slot, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	oldestFirst := func(a, b ports.Slot) int {
		return cmp.Or(a.UpdatedAt.Compare(b.UpdatedAt), cmp.Compare(a.TenantID, b.TenantID), cmp.Compare(a.Key, b.Key))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ports.Slot
	for k, entry := range s.slots {
		tenantID, key, _ := strings.Cut(k, "\x00")
		slot := ports.Slot{TenantID: tenantID, Key: key, KeyID: entry.keyID, ActionID: entry.actionID, UpdatedAt: entry.updatedAt}
		if slot.ActionID != "" && slot.KeyID == f.KeyID && (f.After == nil || oldestFirst(*f.After, slot) < 0) {
			out = append(out, slot)
		}
	}
	slices.SortFunc(out, oldestFirst)
	if f.Newest {
		slices.Reverse(out)
	}
	out = out[:min(f.Limit, len(out))]
	for i, slot := range out {
		if holder, ok := s.intents[pairKey(slot.TenantID, slot.ActionID)]; ok {
			holder = cloneIntent(holder)
			out[i].Holder = &holder
		}
	}
	return out, nil
}
