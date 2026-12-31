package audit

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

// Query selects the audit events of a search or an export.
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
	// Search only: start at this inclusive lower bound, oldest first. The
	// default search and all exports retain their existing newest-first order.
	OldestSince time.Time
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

// Exporter writes redacted events one by one, so an export never has to fit into
// memory.
type Exporter struct {
	write func(Event) error
	flush func() error
}

func (e *Exporter) Write(ev Event) error { return e.write(sanitizeEventForExport(ev)) }

// Flush has to be called at the end.
func (e *Exporter) Flush() error { return e.flush() }

// NewJSONLExporter writes newline-delimited JSON.
func NewJSONLExporter(w io.Writer) *Exporter {
	out := bufio.NewWriter(w)
	enc := json.NewEncoder(out)
	return &Exporter{write: func(ev Event) error { return enc.Encode(ev) }, flush: out.Flush}
}

// plainCell keeps a spreadsheet from running a value as a formula: a caller chooses
// some of them, such as the name of a target or an actor. The apostrophe is the usual
// mark for text. JSONL exports have the values unchanged.
func plainCell(value string) string {
	if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
		return "'" + value
	}
	return value
}

// NewCSVExporter writes CSV suitable for audit workpapers, starting with a header.
func NewCSVExporter(w io.Writer) *Exporter {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{ // the writer keeps the error
		"occurred_at", "event_type", "tenant_id", "action_id", "actor_id", "subject_id",
		"agent_id", "trace_id", "tool", "state", "decision", "reason_code",
		"matched_rules", "token_id", "token_hash", "policy_version", "action_hash",
		"fact_snapshot_hash", "event_hash",
	})
	return &Exporter{
		write: func(ev Event) error {
			cells := []string{
				ev.OccurredAt.UTC().Format("2006-01-02T15:04:05.999999Z07:00"),
				ev.EventType, ev.TenantID, ev.ActionID, ev.ActorID, ev.SubjectID,
				ev.AgentID, ev.TraceID, ev.Tool, ev.State, ev.Decision, ev.Reason,
				strings.Join(ev.MatchedRules, ","), ev.TokenID, ev.TokenHash,
				ev.PolicyVersion, ev.ActionHash, ev.FactHash, ev.EventHash,
			}
			for i, cell := range cells {
				cells[i] = plainCell(cell)
			}
			return cw.Write(cells)
		},
		flush: func() error { cw.Flush(); return cw.Error() },
	}
}
