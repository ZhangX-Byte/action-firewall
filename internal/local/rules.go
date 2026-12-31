//go:build !js

package local

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

type pendingNotification struct {
	alertID string
	title   string
	body    string
}

var reminderBindingID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)

// ValidateRule checks that a reminder rule uses only supported real fields and
// safe bounded path matching patterns.
func ValidateRule(r *ReminderRule) error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || len(r.Name) > 120 {
		return fmt.Errorf("%w: rule name must be 1..120 characters", ErrInvalidInput)
	}
	r.ProjectID = strings.TrimSpace(r.ProjectID)
	if r.MCPBindingID != "" {
		r.MCPBindingID = strings.TrimSpace(r.MCPBindingID)
		if !reminderBindingID.MatchString(r.MCPBindingID) {
			return fmt.Errorf("%w: invalid mcp_binding_id", ErrInvalidInput)
		}
	}
	r.PathPattern = strings.TrimSpace(strings.ReplaceAll(r.PathPattern, "\\", "/"))
	r.PathPattern = strings.TrimPrefix(r.PathPattern, "./")
	if strings.HasPrefix(r.PathPattern, "/") || strings.Contains(r.PathPattern, "..") {
		return fmt.Errorf("%w: path_pattern must be a relative path within the project", ErrInvalidInput)
	}
	if len(r.PathPattern) > 256 {
		return fmt.Errorf("%w: path_pattern too long", ErrInvalidInput)
	}
	if r.PathPattern != "" {
		if r.PathMatch == "" {
			r.PathMatch = "exact"
		}
		switch r.PathMatch {
		case "exact", "prefix", "glob":
		default:
			return fmt.Errorf("%w: path_match must be exact, prefix, or glob", ErrInvalidInput)
		}
		if r.PathMatch == "glob" {
			if strings.Count(r.PathPattern, "*") > 8 {
				return fmt.Errorf("%w: glob pattern has too many wildcards", ErrInvalidInput)
			}
			for _, seg := range strings.Split(r.PathPattern, "/") {
				if seg == "**" {
					continue
				}
				if _, err := path.Match(seg, "sample"); err != nil {
					return fmt.Errorf("%w: invalid glob syntax", ErrInvalidInput)
				}
			}
		}
	} else {
		r.PathMatch = ""
	}
	if r.CooldownSeconds < 0 || r.CooldownSeconds > 86400 {
		return fmt.Errorf("%w: cooldown_seconds must be 0..86400", ErrInvalidInput)
	}
	for i, src := range r.Sources {
		n := normalizeRuleSource(src)
		if n == "" {
			return fmt.Errorf("%w: unsupported source %q", ErrInvalidInput, src)
		}
		r.Sources[i] = n
	}
	for i, at := range r.ActionTypes {
		at = strings.ToLower(strings.TrimSpace(at))
		switch at {
		case "file_edit", "file_read", "terminal", "mcp", "tool_call":
			r.ActionTypes[i] = at
		default:
			return fmt.Errorf("%w: unsupported action_type %q", ErrInvalidInput, at)
		}
	}
	for i, oc := range r.Outcomes {
		oc = strings.ToLower(strings.TrimSpace(oc))
		switch oc {
		case "reported_ok", "reported_failed", "started", "unknown", "denied", "pending_approval":
			r.Outcomes[i] = oc
		default:
			return fmt.Errorf("%w: unsupported outcome %q", ErrInvalidInput, oc)
		}
	}
	cleanTools := make([]string, 0, len(r.Tools))
	for _, tool := range r.Tools {
		t := strings.TrimSpace(tool)
		if t != "" {
			cleanTools = append(cleanTools, truncateString(t, 96))
		}
	}
	r.Tools = cleanTools
	return nil
}

// MatchRule reports whether an activity event satisfies a reminder rule's criteria.
// When Outcomes is empty, rules match completed/finalized outcomes by default
// (excluding tentative PreToolUse "started" events) so reminders reflect known
// outcomes consistently across live ingestion and preview.
func MatchRule(r ReminderRule, ev ActivityEvent) bool {
	matched, _ := MatchRuleDetail(r, ev)
	return matched
}

// eventCandidatePaths returns the event's deduplicated project-relative paths
// while preserving the original order recorded on the event.
func eventCandidatePaths(ev ActivityEvent) []string {
	var paths []string
	if len(ev.RelativePaths) > 0 {
		for _, p := range ev.RelativePaths {
			if p != "" && !slices.Contains(paths, p) {
				paths = append(paths, p)
			}
		}
		if ev.RelativePath != "" && !slices.Contains(paths, ev.RelativePath) {
			paths = append([]string{ev.RelativePath}, paths...)
		}
		return paths
	}
	if ev.RelativePath != "" {
		return []string{ev.RelativePath}
	}
	return nil
}

// MatchRuleDetail evaluates whether an activity event matches a reminder rule
// and returns the exact project-relative paths that satisfied the rule's path
// filter (preserving event order).
func MatchRuleDetail(r ReminderRule, ev ActivityEvent) (bool, []string) {
	if r.MCPBindingID != "" && r.MCPBindingID != ev.MCPBindingID {
		return false, nil
	}
	if r.ProjectID != "" && r.ProjectID != ev.ProjectID {
		return false, nil
	}
	if len(r.Sources) > 0 && !slices.Contains(r.Sources, ev.Source) {
		return false, nil
	}
	if len(r.ActionTypes) > 0 && !slices.Contains(r.ActionTypes, ev.ActionType) {
		return false, nil
	}
	if len(r.Outcomes) > 0 {
		if !slices.Contains(r.Outcomes, ev.Outcome) {
			return false, nil
		}
	} else if ev.Outcome == "started" {
		return false, nil
	}
	if len(r.Tools) > 0 {
		matchedTool := false
		for _, t := range r.Tools {
			// Tool names in a specific MCP contract are case-sensitive.
			if r.MCPBindingID != "" {
				if t == ev.MCPTool {
					matchedTool = true
					break
				}
				continue
			}
			if strings.EqualFold(t, ev.ToolName) || (ev.MCPTool != "" && strings.EqualFold(t, ev.MCPTool)) {
				matchedTool = true
				break
			}
		}
		if !matchedTool {
			return false, nil
		}
	}
	candidates := eventCandidatePaths(ev)
	if r.PathPattern != "" {
		var matched []string
		for _, p := range candidates {
			if matchRelativePath(r.PathMatch, r.PathPattern, p) {
				matched = append(matched, p)
			}
		}
		if len(matched) == 0 {
			return false, nil
		}
		return true, matched
	}
	return true, candidates
}

func alertCooldownKey(relativePath string, matchedPaths []string) string {
	if len(matchedPaths) > 1 {
		sorted := slices.Clone(matchedPaths)
		slices.Sort(sorted)
		return strings.Join(sorted, "\x00")
	}
	if len(matchedPaths) == 1 {
		return matchedPaths[0]
	}
	return relativePath
}

func formatAlertNotificationBody(ev ActivityEvent, matchedPaths []string) string {
	var detail string
	switch len(matchedPaths) {
	case 0:
		detail = ev.Summary
	case 1:
		detail = fmt.Sprintf("%s %s", ev.ToolName, matchedPaths[0])
	default:
		detail = fmt.Sprintf("%s %s (+%d matched)", ev.ToolName, matchedPaths[0], len(matchedPaths)-1)
	}
	if ev.ProjectName != "" {
		return ev.ProjectName + ": " + detail
	}
	return detail
}

func matchRelativePath(mode, pattern, target string) bool {
	target = strings.TrimPrefix(strings.ReplaceAll(target, "\\", "/"), "./")
	switch mode {
	case "", "exact":
		return target == pattern
	case "prefix":
		if target == pattern {
			return true
		}
		p := strings.TrimSuffix(pattern, "/")
		return strings.HasPrefix(target, p+"/")
	case "glob":
		return matchGlobSegments(strings.Split(pattern, "/"), strings.Split(target, "/"))
	default:
		return false
	}
}

func matchGlobSegments(pat, segs []string) bool {
	if len(pat) == 0 {
		return len(segs) == 0
	}
	if pat[0] == "**" {
		for len(pat) > 1 && pat[1] == "**" {
			pat = pat[1:]
		}
		if len(pat) == 1 {
			return true
		}
		for i := 0; i <= len(segs); i++ {
			if matchGlobSegments(pat[1:], segs[i:]) {
				return true
			}
		}
		return false
	}
	if len(segs) == 0 {
		return false
	}
	ok, err := path.Match(pat[0], segs[0])
	if err != nil || !ok {
		return false
	}
	return matchGlobSegments(pat[1:], segs[1:])
}

func (s *Store) evaluateRulesLocked(st *persistedState, ev ActivityEvent) (int, []pendingNotification) {
	now := s.now()
	added := 0
	var pending []pendingNotification

	for _, r := range st.Rules {
		if !r.Enabled {
			continue
		}
		if r.MutedUntil != nil && r.MutedUntil.After(now) {
			continue
		}

		// If an alert was already recorded for (rule, dedup_key) (e.g. from an explicit
		// "started" rule), update its outcome/path in place on completion/failure without
		// creating a duplicate alert or resending a desktop notification.
		existingIdx := -1
		for i := range st.Alerts {
			if st.Alerts[i].RuleID == r.ID && st.Alerts[i].DedupKey == ev.DedupKey {
				existingIdx = i
				break
			}
		}
		if existingIdx >= 0 {
			if outcomeRank(ev.Outcome) > outcomeRank(st.Alerts[existingIdx].Outcome) {
				st.Alerts[existingIdx].Outcome = ev.Outcome
			}
			if _, matchedPaths := MatchRuleDetail(r, ev); len(matchedPaths) > 0 {
				if st.Alerts[existingIdx].RelativePath == "" {
					st.Alerts[existingIdx].RelativePath = matchedPaths[0]
				}
				if len(matchedPaths) > 1 && len(st.Alerts[existingIdx].MatchedPaths) == 0 {
					st.Alerts[existingIdx].MatchedPaths = matchedPaths
				}
			}
			continue
		}

		matched, matchedPaths := MatchRuleDetail(r, ev)
		if !matched || (r.MCPBindingID != "" && !mcpReminderScope(st, ev)) {
			continue
		}

		alertPath := ""
		var alertMatchedPaths []string
		if len(matchedPaths) > 0 {
			alertPath = matchedPaths[0]
			if len(matchedPaths) > 1 {
				alertMatchedPaths = slices.Clone(matchedPaths)
			}
		}
		curCooldownKey := alertCooldownKey(alertPath, alertMatchedPaths)

		// A connection rule spans both proxy and Hook-enriched project IDs.
		throttled := false
		if r.CooldownSeconds > 0 {
			cutoff := now.Add(-time.Duration(r.CooldownSeconds) * time.Second)
			for i := len(st.Alerts) - 1; i >= 0; i-- {
				prev := st.Alerts[i]
				if prev.RuleID == r.ID && (r.MCPBindingID != "" || prev.ProjectID == ev.ProjectID) && alertCooldownKey(prev.RelativePath, prev.MatchedPaths) == curCooldownKey {
					if prev.MatchedAt.After(cutoff) {
						throttled = true
					}
					break
				}
			}
		}
		if throttled {
			continue
		}

		alertID := randomID("lal")
		desktopStatus := DesktopDisabled
		if r.DesktopNotify && st.Settings.DesktopNotifyEnabled {
			title := "Action Firewall · " + r.Name
			body := formatAlertNotificationBody(ev, matchedPaths)
			pending = append(pending, pendingNotification{
				alertID: alertID,
				title:   title,
				body:    body,
			})
		}

		st.Alerts = append(st.Alerts, LocalAlert{
			ID:                 alertID,
			RuleID:             r.ID,
			RuleName:           r.Name,
			EventID:            ev.ID,
			DedupKey:           ev.DedupKey,
			ProjectID:          ev.ProjectID,
			ProjectName:        ev.ProjectName,
			Source:             ev.Source,
			ToolName:           ev.ToolName,
			ActionType:         ev.ActionType,
			RelativePath:       alertPath,
			MatchedPaths:       alertMatchedPaths,
			Outcome:            ev.Outcome,
			EvidenceTier:       EvidenceClient,
			VerificationStatus: VerifyUnverified,
			MatchedAt:          now,
			DesktopStatus:      desktopStatus,
		})
		added++
	}
	return added, pending
}

func (s *Store) dispatchDesktopNotificationsLocked(st *persistedState, notes []pendingNotification) {
	updated := false
	for _, n := range notes {
		status, errMsg := s.notifier.Send(n.title, n.body)
		for i := range st.Alerts {
			if st.Alerts[i].ID == n.alertID {
				st.Alerts[i].DesktopStatus = status
				st.Alerts[i].DesktopError = errMsg
				updated = true
				break
			}
		}
	}
	if updated {
		_ = s.commitTransactionLocked(*st, nil, false, true, nil, pendingHealth{})
	}
}

func (s *Store) ListRules() ([]ReminderRule, error) {
	var out []ReminderRule
	err := s.withLock(func() error {
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		out = slices.Clone(st.Rules)
		return nil
	})
	return out, err
}

func (s *Store) CreateRule(r ReminderRule) (ReminderRule, error) {
	if err := ValidateRule(&r); err != nil {
		return ReminderRule{}, err
	}
	var out ReminderRule
	err := s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		if len(st.Rules) >= MaxRules {
			return fmt.Errorf("%w: reminder rule limit reached", ErrInvalidInput)
		}
		now := s.now()
		r.ID = randomID("lrule")
		r.CreatedAt = now
		r.UpdatedAt = now
		st.Rules = append(st.Rules, r)
		out = r
		return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
	})
	return out, err
}

func (s *Store) UpdateRule(id string, r ReminderRule) (ReminderRule, error) {
	if err := ValidateRule(&r); err != nil {
		return ReminderRule{}, err
	}
	var out ReminderRule
	err := s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		for i := range st.Rules {
			if st.Rules[i].ID == id {
				r.ID = id
				r.CreatedAt = st.Rules[i].CreatedAt
				r.UpdatedAt = s.now()
				st.Rules[i] = r
				out = r
				return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
			}
		}
		return ErrNotFound
	})
	return out, err
}

func (s *Store) DeleteRule(id string) error {
	return s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		for i := range st.Rules {
			if st.Rules[i].ID == id {
				st.Rules = append(st.Rules[:i], st.Rules[i+1:]...)
				return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
			}
		}
		return ErrNotFound
	})
}

type RulePreview struct {
	From           *time.Time      `json:"from,omitempty"`
	To             *time.Time      `json:"to,omitempty"`
	Skipped        map[string]int  `json:"skipped,omitempty"`
	Throttled      int             `json:"throttled"`
	TotalEvaluated int             `json:"total_evaluated"`
	MatchedCount   int             `json:"matched_count"`
	Samples        []ActivityEvent `json:"samples"`
}

// PreviewRule evaluates a candidate rule purely in memory with ZERO persistence
// side effects: it never consumes spool files, never mutates state/events, and
// never triggers desktop notifications.
func (s *Store) PreviewRule(r ReminderRule) (RulePreview, error) {
	if err := ValidateRule(&r); err != nil {
		return RulePreview{}, err
	}
	out := RulePreview{Skipped: make(map[string]int)}
	err := s.withLock(func() error {
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		events, err := s.loadEventsLocked()
		if err != nil {
			return err
		}
		// Non-destructively include eligible pending spool items in an in-memory view.
		cutoff := s.now().Add(-time.Duration(st.Settings.RetentionDays) * 24 * time.Hour)
		view := make([]ActivityEvent, 0, len(events))
		byDedup := make(map[string]int, len(events))
		for _, ev := range events {
			if ev.UpdatedAt.Before(cutoff) && ev.ObservedAt.Before(cutoff) {
				continue
			}
			byDedup[ev.DedupKey] = len(view)
			view = append(view, ev)
		}
		for _, item := range s.readSpoolLocked() {
			if item.malformed {
				continue
			}
			ev := item.event
			ev.MCPBindingID, ev.ProxyDedupKey = "", ""
			if s.checkIngestAuthorizedLocked(&st, ev) != "" {
				continue
			}
			if idx, ok := byDedup[ev.DedupKey]; ok {
				cur := view[idx]
				if outcomeRank(ev.Outcome) > outcomeRank(cur.Outcome) {
					cur.Outcome = ev.Outcome
				}
				if cur.RelativePath == "" && ev.RelativePath != "" {
					cur.RelativePath = ev.RelativePath
				}
				for _, p := range ev.RelativePaths {
					if p != "" && !slices.Contains(cur.RelativePaths, p) && len(cur.RelativePaths) < 32 {
						cur.RelativePaths = append(cur.RelativePaths, p)
					}
				}
				view[idx] = cur
				continue
			}
			byDedup[ev.DedupKey] = len(view)
			view = append(view, ev)
		}

		// Replay in observation order. Model cooldown with event timestamps,
		// never the wall clock or the user's existing delivery history.
		slices.SortStableFunc(view, func(a, b ActivityEvent) int { return a.ObservedAt.Compare(b.ObservedAt) })
		last := make(map[[2]string]time.Time)
		out.Samples = []ActivityEvent{}
		for i, ev := range view {
			if r.ProjectID != "" && r.ProjectID != ev.ProjectID || r.MCPBindingID != "" && r.MCPBindingID != ev.MCPBindingID {
				continue
			}
			if ev.MCPBindingID != "" {
				if !mcpReminderScope(&st, ev) {
					out.Skipped["scope"]++
					continue
				}
			} else if s.checkIngestAuthorizedLocked(&st, ev) != "" {
				out.Skipped["scope"]++
				continue
			}
			if r.PathPattern != "" && len(eventCandidatePaths(ev)) == 0 && (ev.ActionType == "file_edit" || ev.ActionType == "file_read") {
				out.Skipped["path"]++
				continue
			}
			if out.From == nil {
				out.From = &view[i].ObservedAt
			}
			out.To = &view[i].ObservedAt
			out.TotalEvaluated++
			if ok, matchedPaths := MatchRuleDetail(r, view[i]); ok {
				out.MatchedCount++
				scope := ev.ProjectID
				if r.MCPBindingID != "" {
					scope = r.MCPBindingID
				}
				key := [2]string{scope, alertCooldownKey("", matchedPaths)}
				if at, ok := last[key]; ok && ev.ObservedAt.Sub(at) < time.Duration(r.CooldownSeconds)*time.Second {
					out.Throttled++
				} else {
					last[key] = ev.ObservedAt
				}
				if len(out.Samples) == 10 {
					out.Samples = out.Samples[1:]
				}
				sample := view[i]
				if len(matchedPaths) > 0 {
					sample.RelativePath = matchedPaths[0]
					if len(matchedPaths) > 1 {
						sample.RelativePaths = matchedPaths
					} else {
						sample.RelativePaths = nil
					}
					sample.Summary = buildSafeSummary(sample.ToolName, sample.ActionType, sample.RelativePath, sample.RelativePaths, sample.MCPServer, sample.MCPTool, sample.Outcome)
				}
				out.Samples = append(out.Samples, sample)
			}
		}
		slices.Reverse(out.Samples)
		return nil
	})
	return out, err
}

type AlertPage struct {
	Items  []LocalAlert `json:"items"`
	Total  int          `json:"total"`
	Unread int          `json:"unread"`
}

func (s *Store) ListAlerts(unreadOnly bool, ruleID string, limit, offset int) (AlertPage, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	var out AlertPage
	err := s.withLock(func() error {
		var st persistedState
		var events []ActivityEvent
		var err error
		if s.hasPendingHookJournalLocked() {
			st, err = s.loadStateRawLocked()
			if err != nil {
				return err
			}
		} else {
			st, err = s.loadStateLocked()
			if err != nil {
				return err
			}
			events, err = s.loadEventsLocked()
			if err != nil {
				return err
			}
			if _, err := s.commitPendingLocked(&st, &events); err != nil {
				return err
			}
		}
		filtered := make([]LocalAlert, 0, len(st.Alerts))
		for i := len(st.Alerts) - 1; i >= 0; i-- {
			al := st.Alerts[i]
			if al.ReadAt == nil {
				out.Unread++
			}
			if unreadOnly && al.ReadAt != nil {
				continue
			}
			if ruleID != "" && al.RuleID != ruleID {
				continue
			}
			filtered = append(filtered, al)
		}
		out.Total = len(filtered)
		if offset >= len(filtered) {
			out.Items = []LocalAlert{}
			return nil
		}
		end := min(offset+limit, len(filtered))
		out.Items = filtered[offset:end]
		return nil
	})
	return out, err
}

func (s *Store) MarkAlertRead(id string) error {
	return s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		now := s.now()
		for i := range st.Alerts {
			if st.Alerts[i].ID == id {
				if st.Alerts[i].ReadAt == nil {
					st.Alerts[i].ReadAt = &now
					return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
				}
				return nil
			}
		}
		return ErrNotFound
	})
}

func (s *Store) MarkAllAlertsRead() (int, error) {
	var updated int
	err := s.withLock(func() error {
		if err := s.ensureNoPendingHookJournalLocked(); err != nil {
			return err
		}
		st, err := s.loadStateLocked()
		if err != nil {
			return err
		}
		now := s.now()
		for i := range st.Alerts {
			if st.Alerts[i].ReadAt == nil {
				st.Alerts[i].ReadAt = &now
				updated++
			}
		}
		if updated > 0 {
			return s.commitTransactionLocked(st, nil, false, true, nil, pendingHealth{})
		}
		return nil
	})
	return updated, err
}
