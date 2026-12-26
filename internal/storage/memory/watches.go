package memory

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

type watchesState struct {
	alerts      map[string]ports.ActionAlert       // pairKey(tenantID, alertID)
	alertUnique map[string]string                  // tenant\x00action\x00watch\x00stage -> alertID
	deliveries  map[string]ports.AlertDelivery     // tenant\x00alertID\x00channelID
	reads       map[string]time.Time               // tenant\x00approverID\x00alertID
	heads       map[string]ports.WatchHead         // pairKey(tenantID, toolName)
	releases    map[string]ports.WatchRelease      // tenant\x00toolName\x00releaseID
	activations map[string][]ports.WatchActivation // pairKey(tenantID, toolName)
}

func newWatchesState() watchesState {
	return watchesState{
		alerts:      make(map[string]ports.ActionAlert),
		alertUnique: make(map[string]string),
		deliveries:  make(map[string]ports.AlertDelivery),
		reads:       make(map[string]time.Time),
		heads:       make(map[string]ports.WatchHead),
		releases:    make(map[string]ports.WatchRelease),
		activations: make(map[string][]ports.WatchActivation),
	}
}

func tripleKey(a, b, c string) string  { return a + "\x00" + b + "\x00" + c }
func quadKey(a, b, c, d string) string { return a + "\x00" + b + "\x00" + c + "\x00" + d }

func cloneAlert(a ports.ActionAlert) ports.ActionAlert {
	a.MatchedFields = append([]string{}, a.MatchedFields...)
	a.NotifiedAt = cloneTime(a.NotifiedAt)
	a.ReadAt = cloneTime(a.ReadAt)
	if a.Deliveries != nil {
		cp := make([]ports.AlertDelivery, len(a.Deliveries))
		for i, d := range a.Deliveries {
			cp[i] = cloneAlertDelivery(d)
		}
		a.Deliveries = cp
	}
	return a
}

func cloneAlertDelivery(d ports.AlertDelivery) ports.AlertDelivery {
	d.DeliveredAt = cloneTime(d.DeliveredAt)
	d.DeadAt = cloneTime(d.DeadAt)
	return d
}

func (t *tx) InsertAlertIfAbsent(_ context.Context, a ports.ActionAlert) (string, bool, error) {
	uq := quadKey(a.TenantID, a.ActionID, a.WatchID, a.Stage)
	if existingID, ok := t.watches.alertUnique[uq]; ok {
		return existingID, false, nil
	}
	pk := pairKey(a.TenantID, a.AlertID)
	if _, exists := t.watches.alerts[pk]; exists {
		return "", false, fmt.Errorf("%w: alert %s already exists", ports.ErrConflict, a.AlertID)
	}
	stored := cloneAlert(a)
	stored.Deliveries = nil
	stored.Read = false
	stored.ReadAt = nil
	stored.CurrentState = ""
	stored.CurrentFailureReason = ""
	put(t, t.watches.alerts, pk, stored)
	put(t, t.watches.alertUnique, uq, a.AlertID)
	return a.AlertID, true, nil
}

func (t *tx) LockAlert(_ context.Context, tenantID, alertID string) (ports.ActionAlert, error) {
	a, ok := t.watches.alerts[pairKey(tenantID, alertID)]
	if !ok {
		return ports.ActionAlert{}, ports.ErrNotFound
	}
	return cloneAlert(a), nil
}

func (t *tx) UpdateAlertStatus(_ context.Context, tenantID, alertID string, status ports.AlertNotifyStatus, notifiedAt *time.Time, updatedAt time.Time) error {
	pk := pairKey(tenantID, alertID)
	a, ok := t.watches.alerts[pk]
	if !ok {
		return ports.ErrNotFound
	}
	cp := cloneAlert(a)
	cp.NotifyStatus = status
	cp.NotifiedAt = cloneTime(notifiedAt)
	cp.UpdatedAt = updatedAt
	put(t, t.watches.alerts, pk, cp)
	return nil
}

func (t *tx) InsertAlertDeliveryIfAbsent(_ context.Context, d ports.AlertDelivery) error {
	dk := tripleKey(d.TenantID, d.AlertID, d.ChannelID)
	if _, exists := t.watches.deliveries[dk]; exists {
		return nil
	}
	if _, ok := t.watches.alerts[pairKey(d.TenantID, d.AlertID)]; !ok {
		return ports.ErrNotFound
	}
	put(t, t.watches.deliveries, dk, cloneAlertDelivery(d))
	return nil
}

func (t *tx) AlertDeliveriesByOutbox(_ context.Context, outboxEventID string) ([]ports.AlertDelivery, error) {
	if outboxEventID == "" {
		return nil, nil
	}
	var out []ports.AlertDelivery
	for _, d := range t.watches.deliveries {
		if d.OutboxEventID == outboxEventID {
			out = append(out, cloneAlertDelivery(d))
		}
	}
	slices.SortFunc(out, func(a, b ports.AlertDelivery) int {
		return cmp.Or(cmp.Compare(a.TenantID, b.TenantID), cmp.Compare(a.AlertID, b.AlertID), cmp.Compare(a.ChannelID, b.ChannelID))
	})
	return out, nil
}

func (t *tx) AlertDeliveriesByAlert(_ context.Context, tenantID, alertID string) ([]ports.AlertDelivery, error) {
	return t.Store.deliveriesForAlertLocked(tenantID, alertID), nil
}

func (t *tx) UpdateAlertDelivery(_ context.Context, d ports.AlertDelivery) error {
	dk := tripleKey(d.TenantID, d.AlertID, d.ChannelID)
	if _, ok := t.watches.deliveries[dk]; !ok {
		return ports.ErrNotFound
	}
	put(t, t.watches.deliveries, dk, cloneAlertDelivery(d))
	return nil
}

func (t *tx) WatchHead(_ context.Context, tenantID, toolName string, _ bool) (ports.WatchHead, bool, error) {
	h, ok := t.watches.heads[pairKey(tenantID, toolName)]
	if !ok {
		return ports.WatchHead{TenantID: tenantID, ToolName: toolName}, false, nil
	}
	return h, true, nil
}

func (t *tx) UpsertWatchHead(_ context.Context, h ports.WatchHead) error {
	put(t, t.watches.heads, pairKey(h.TenantID, h.ToolName), h)
	return nil
}

func (t *tx) RetireActiveWatchRelease(_ context.Context, tenantID, toolName string, updatedAt time.Time) error {
	for k, r := range t.watches.releases {
		if r.TenantID == tenantID && r.ToolName == toolName && r.State == "ACTIVE" {
			r.State = "RETIRED"
			r.UpdatedAt = updatedAt
			put(t, t.watches.releases, k, r)
		}
	}
	return nil
}

func (t *tx) InsertWatchRelease(_ context.Context, r ports.WatchRelease) error {
	rk := tripleKey(r.TenantID, r.ToolName, r.ReleaseID)
	if _, exists := t.watches.releases[rk]; exists {
		return fmt.Errorf("%w: watch release %s already exists", ports.ErrConflict, r.ReleaseID)
	}
	if r.State == "ACTIVE" {
		for _, other := range t.watches.releases {
			if other.TenantID == r.TenantID && other.ToolName == r.ToolName && other.State == "ACTIVE" {
				return fmt.Errorf("%w: active watch release already exists", ports.ErrConflict)
			}
		}
	}
	put(t, t.watches.releases, rk, r)
	return nil
}

func (t *tx) InsertWatchActivation(_ context.Context, a ports.WatchActivation) error {
	k := pairKey(a.TenantID, a.ToolName)
	put(t, t.watches.activations, k, append(slices.Clip(t.watches.activations[k]), a))
	return nil
}

func (s *Store) deliveriesForAlertLocked(tenantID, alertID string) []ports.AlertDelivery {
	out := []ports.AlertDelivery{}
	for _, d := range s.watches.deliveries {
		if d.TenantID == tenantID && d.AlertID == alertID {
			out = append(out, cloneAlertDelivery(d))
		}
	}
	slices.SortFunc(out, func(a, b ports.AlertDelivery) int {
		return cmp.Compare(a.ChannelID, b.ChannelID)
	})
	return out
}

func (s *Store) enrichAlertLocked(a ports.ActionAlert, viewerID string) ports.ActionAlert {
	cp := cloneAlert(a)
	if it, ok := s.intents[pairKey(a.TenantID, a.ActionID)]; ok {
		cp.CurrentState = it.State
		cp.CurrentFailureReason = it.FailureReason
	}
	if viewerID != "" {
		if ts, ok := s.watches.reads[tripleKey(a.TenantID, viewerID, a.AlertID)]; ok {
			cp.Read = true
			t := ts
			cp.ReadAt = &t
		}
	}
	cp.Deliveries = s.deliveriesForAlertLocked(a.TenantID, a.AlertID)
	return cp
}

func (s *Store) alertCountsLocked(tenantID, viewerID string) ports.AlertCounts {
	counts := ports.NewAlertCounts()
	for _, a := range s.watches.alerts {
		if a.TenantID != tenantID {
			continue
		}
		counts.Total++
		counts.BySeverity[a.Severity]++
		_, read := false, false
		if viewerID != "" {
			_, read = s.watches.reads[tripleKey(tenantID, viewerID, a.AlertID)]
		}
		if !read {
			counts.UnreadTotal++
			counts.UnreadBySeverity[a.Severity]++
			if a.Severity == "critical" || a.Severity == "high" {
				counts.UnreadHighCritical++
			}
		}
	}
	return counts
}

func alertMatchesSearch(a ports.ActionAlert, needle string) bool {
	if needle == "" {
		return true
	}
	q := strings.ToLower(needle)
	for _, v := range []string{a.AlertID, a.ActionID, a.ToolName, a.ActorID, a.TargetType, a.TargetID, a.WatchID, a.WatchName} {
		if strings.Contains(strings.ToLower(v), q) {
			return true
		}
	}
	return false
}

func (s *Store) ListAlerts(_ context.Context, q ports.AlertQuery) (ports.AlertPage, error) {
	if !columns.ValidUTF8ID(q.TenantID) {
		return ports.AlertPage{}, fmt.Errorf("%w: invalid tenant_id", ports.ErrInvalidInput)
	}
	if q.ViewerID != "" && !columns.ValidPerson(q.ViewerID) {
		return ports.AlertPage{}, fmt.Errorf("%w: invalid viewer_id", ports.ErrInvalidInput)
	}
	search := strings.TrimSpace(q.Search)

	s.mu.Lock()
	defer s.mu.Unlock()
	counts := s.alertCountsLocked(q.TenantID, q.ViewerID)
	var matched []ports.ActionAlert
	for _, a := range s.watches.alerts {
		if a.TenantID != q.TenantID {
			continue
		}
		if q.Severity != "" && a.Severity != q.Severity {
			continue
		}
		if q.NotifyStatus != "" && a.NotifyStatus != q.NotifyStatus {
			continue
		}
		if q.ToolName != "" && a.ToolName != q.ToolName {
			continue
		}
		if q.ActionID != "" && a.ActionID != q.ActionID {
			continue
		}
		if q.Since != nil && a.CreatedAt.Before(utc(*q.Since)) {
			continue
		}
		if q.UnreadOnly && q.ViewerID != "" {
			if _, read := s.watches.reads[tripleKey(q.TenantID, q.ViewerID, a.AlertID)]; read {
				continue
			}
		}
		if !alertMatchesSearch(a, search) {
			continue
		}
		matched = append(matched, a)
	}
	slices.SortFunc(matched, func(a, b ports.ActionAlert) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.AlertID, a.AlertID))
	})
	total := len(matched)
	offset := min(max(q.Offset, 0), total)
	end := min(offset+columns.ListLimit(q.Limit), total)
	items := make([]ports.ActionAlert, 0, end-offset)
	for _, a := range matched[offset:end] {
		items = append(items, s.enrichAlertLocked(a, q.ViewerID))
	}
	return ports.AlertPage{Total: total, Counts: counts, Items: items}, nil
}

func (s *Store) AlertCounts(_ context.Context, tenantID, viewerID string) (ports.AlertCounts, error) {
	if !columns.ValidUTF8ID(tenantID) {
		return ports.AlertCounts{}, fmt.Errorf("%w: invalid tenant_id", ports.ErrInvalidInput)
	}
	if viewerID != "" && !columns.ValidPerson(viewerID) {
		return ports.AlertCounts{}, fmt.Errorf("%w: invalid viewer_id", ports.ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.alertCountsLocked(tenantID, viewerID), nil
}

func severityRank(sev string) int {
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

func (s *Store) AlertsForAction(_ context.Context, tenantID, actionID, viewerID string) ([]ports.ActionAlert, error) {
	if !columns.ValidUTF8ID(tenantID) || !columns.ValidASCIIID(actionID) {
		return nil, fmt.Errorf("%w: invalid tenant_id or action_id", ports.ErrInvalidInput)
	}
	if viewerID != "" && !columns.ValidPerson(viewerID) {
		return nil, fmt.Errorf("%w: invalid viewer_id", ports.ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []ports.ActionAlert{}
	for _, a := range s.watches.alerts {
		if a.TenantID == tenantID && a.ActionID == actionID {
			out = append(out, s.enrichAlertLocked(a, viewerID))
		}
	}
	slices.SortFunc(out, func(a, b ports.ActionAlert) int {
		return cmp.Or(cmp.Compare(severityRank(b.Severity), severityRank(a.Severity)), a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.AlertID, b.AlertID))
	})
	return out, nil
}

func (s *Store) MarkAlertsRead(_ context.Context, in ports.MarkAlertsReadInput) (int, error) {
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
	s.mu.Lock()
	defer s.mu.Unlock()
	marked := 0
	if !in.AllFiltered {
		for _, id := range in.AlertIDs {
			a, ok := s.watches.alerts[pairKey(in.TenantID, id)]
			if !ok {
				continue
			}
			rk := tripleKey(in.TenantID, in.ApproverID, a.AlertID)
			if _, already := s.watches.reads[rk]; !already {
				s.watches.reads[rk] = ts
				marked++
			}
		}
		return marked, nil
	}
	for _, a := range s.watches.alerts {
		if a.TenantID != in.TenantID {
			continue
		}
		if in.Severity != "" && a.Severity != in.Severity {
			continue
		}
		if in.ToolName != "" && a.ToolName != in.ToolName {
			continue
		}
		if in.Before != nil && a.CreatedAt.After(utc(*in.Before)) {
			continue
		}
		rk := tripleKey(in.TenantID, in.ApproverID, a.AlertID)
		if _, already := s.watches.reads[rk]; !already {
			s.watches.reads[rk] = ts
			marked++
		}
	}
	return marked, nil
}

func (s *Store) WatchHead(_ context.Context, tenantID, toolName string) (ports.WatchHead, bool, error) {
	if !columns.ValidUTF8ID(tenantID) || !columns.ValidASCIIID(toolName) {
		return ports.WatchHead{}, false, fmt.Errorf("%w: invalid tenant_id or tool_name", ports.ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.watches.heads[pairKey(tenantID, toolName)]
	if !ok {
		return ports.WatchHead{TenantID: tenantID, ToolName: toolName}, false, nil
	}
	return h, true, nil
}

func (s *Store) ListWatchHeads(_ context.Context) ([]ports.WatchHead, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ports.WatchHead, 0, len(s.watches.heads))
	for _, h := range s.watches.heads {
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b ports.WatchHead) int {
		return cmp.Or(cmp.Compare(a.TenantID, b.TenantID), cmp.Compare(a.ToolName, b.ToolName))
	})
	return out, nil
}

func (s *Store) GetWatchRelease(_ context.Context, tenantID, toolName, releaseID string) (ports.WatchRelease, error) {
	if !columns.ValidUTF8ID(tenantID) || !columns.ValidASCIIID(toolName) || !columns.ValidASCIIID(releaseID) {
		return ports.WatchRelease{}, ports.ErrWatchReleaseNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.watches.releases[tripleKey(tenantID, toolName, releaseID)]
	if !ok {
		return ports.WatchRelease{}, ports.ErrWatchReleaseNotFound
	}
	return r, nil
}

func (s *Store) ListWatchHistory(_ context.Context, tenantID, toolName string, limit int) ([]ports.WatchRelease, []ports.WatchActivation, error) {
	if !columns.ValidUTF8ID(tenantID) || !columns.ValidASCIIID(toolName) {
		return nil, nil, fmt.Errorf("%w: invalid tenant_id or tool_name", ports.ErrInvalidInput)
	}
	lim := columns.ListLimit(limit)
	s.mu.Lock()
	defer s.mu.Unlock()
	releases := []ports.WatchRelease{}
	for _, r := range s.watches.releases {
		if r.TenantID == tenantID && r.ToolName == toolName {
			cp := r
			cp.WatchesText = ""
			cp.Report = ""
			releases = append(releases, cp)
		}
	}
	slices.SortFunc(releases, func(a, b ports.WatchRelease) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.ReleaseID, a.ReleaseID))
	})
	releases = releases[:min(lim, len(releases))]

	acts := slices.Clone(s.watches.activations[pairKey(tenantID, toolName)])
	slices.Reverse(acts)
	if acts == nil {
		acts = []ports.WatchActivation{}
	}
	acts = acts[:min(lim, len(acts))]
	return releases, acts, nil
}
