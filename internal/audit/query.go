package audit

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"action-firewall/internal/redact"
)

// Query filters append-only JSONL audit events for read-only console search.
type Query struct {
	TenantID  string
	ActionID  string
	EventType string
	ActorID   string
	Tool      string
	State     string
	Decision  string
	Limit     int
	Offset    int
}

// ReadFileEvents reads and filters audit events from a JSONL file (newest-first).
func ReadFileEvents(path string, q Query) ([]Event, int, error) {
	if path == "" {
		return []Event{}, 0, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []Event{}, 0, nil
		}
		return nil, 0, err
	}
	defer f.Close()
	return ReadEvents(f, q)
}

// ReadEvents reads and filters audit events from r, returning newest-first slice
// plus total match count.
func ReadEvents(r io.Reader, q Query) ([]Event, int, error) {
	var matched []Event
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 2<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if !matches(ev, q) {
			continue
		}
		matched = append(matched, ev)
	}
	if err := scanner.Err(); err != nil {
		return nil, 0, err
	}
	// Reverse to newest-first.
	for i, j := 0, len(matched)-1; i < j; i, j = i+1, j-1 {
		matched[i], matched[j] = matched[j], matched[i]
	}
	total := len(matched)
	offset := max(q.Offset, 0)
	if offset >= total {
		return []Event{}, total, nil
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	end := min(offset+limit, total)
	return matched[offset:end], total, nil
}

func matches(ev Event, q Query) bool {
	if q.TenantID != "" && ev.TenantID != q.TenantID {
		return false
	}
	if q.ActionID != "" && ev.ActionID != q.ActionID {
		return false
	}
	if q.EventType != "" && ev.EventType != q.EventType {
		return false
	}
	if q.ActorID != "" && ev.ActorID != q.ActorID {
		return false
	}
	if q.Tool != "" && ev.Tool != q.Tool {
		return false
	}
	if q.State != "" && ev.State != q.State {
		return false
	}
	if q.Decision != "" && ev.Decision != q.Decision {
		return false
	}
	return true
}

func sanitizeEventForExport(ev Event) Event {
	ev.Reason = redact.Text(ev.Reason)
	ev.ActorID = redact.Text(ev.ActorID)
	ev.SubjectID = redact.Text(ev.SubjectID)
	ev.AgentID = redact.Text(ev.AgentID)
	ev.TraceID = redact.Text(ev.TraceID)
	if ev.Details != nil {
		if m, ok := redact.Value(ev.Details).(map[string]any); ok {
			ev.Details = m
		}
	}
	return ev
}

// WriteJSONL writes redacted events as newline-delimited JSON.
func WriteJSONL(w io.Writer, events []Event) error {
	enc := json.NewEncoder(w)
	for _, ev := range events {
		if err := enc.Encode(sanitizeEventForExport(ev)); err != nil {
			return err
		}
	}
	return nil
}

// WriteCSV writes redacted events as CSV suitable for audit workpapers.
func WriteCSV(w io.Writer, events []Event) error {
	cw := csv.NewWriter(w)
	header := []string{
		"occurred_at", "event_type", "tenant_id", "action_id", "actor_id", "subject_id",
		"agent_id", "trace_id", "tool", "state", "decision", "reason_code",
		"matched_rules", "token_id", "token_hash", "policy_version", "action_hash",
		"fact_snapshot_hash", "event_hash",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, ev := range events {
		ev = sanitizeEventForExport(ev)
		row := []string{
			ev.OccurredAt.UTC().Format("2006-01-02T15:04:05.999999Z07:00"),
			ev.EventType, ev.TenantID, ev.ActionID, ev.ActorID, ev.SubjectID,
			ev.AgentID, ev.TraceID, ev.Tool, ev.State, ev.Decision, ev.Reason,
			strings.Join(ev.MatchedRules, ","), ev.TokenID, ev.TokenHash,
			ev.PolicyVersion, ev.ActionHash, ev.FactHash, ev.EventHash,
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
