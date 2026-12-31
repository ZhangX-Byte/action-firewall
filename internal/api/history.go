package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

const (
	timelinePage  = 1000
	timelinePages = 5 // far more than any action has
	// exportStall is how long a client may take for exportBatch events.
	exportBatch = 256
	exportStall = time.Minute
)

type chainView struct {
	Verified bool   `json:"verified"`
	Error    string `json:"error"`
}

// handleTimeline returns everything that is on record about one action, oldest
// first, and whether the hash chain of these events is intact.
func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	actionID := r.PathValue("action_id")
	events, problem, err := s.readChain(r.Context(), approver.TenantID, actionID)
	if err == nil && problem == "" && len(events) == 0 {
		_, err = s.opts.Service.Store().GetIntent(r.Context(), approver.TenantID, actionID)
		problem = "no events are stored for this action; those from before v0.4 are only in the audit file"
	}
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": sanitizeEvents(events), "chain": chainView{Verified: problem == "", Error: problem}})
}

// readChain says in problem why the chain cannot be called intact. It returns the
// events nevertheless: they are what a person has to look at then.
func (s *Server) readChain(ctx context.Context, tenantID, actionID string) (events []audit.Event, problem string, err error) {
	store := s.opts.Service.Store()
	var head audit.ChainHead
	for range timelinePages {
		records, err := store.AuditChain(ctx, tenantID, actionID, head.Seq, timelinePage)
		if err == nil {
			head, err = audit.VerifyChain(head, records)
		}
		if errors.Is(err, audit.ErrBrokenChain) {
			// The search fails too if a payload is beyond reading.
			if found, _, searchErr := store.SearchAudit(ctx, audit.Query{TenantID: tenantID, ActionID: actionID, Limit: timelinePage}); searchErr == nil {
				slices.Reverse(found)
				events = found
			}
			return events, err.Error(), nil
		}
		if err != nil {
			return nil, "", err
		}
		for _, record := range records {
			ev, err := record.Event()
			if err != nil {
				return nil, "", err // VerifyChain has decoded it already
			}
			events = append(events, ev)
		}
		if len(records) < timelinePage {
			return events, "", nil
		}
	}
	return events, "too many events to show; use action-firewall audit verify", nil
}

func sanitizeEvents(events []audit.Event) []audit.Event {
	out := make([]audit.Event, 0, len(events))
	for _, ev := range events {
		ev.Reason = redact.Text(ev.Reason)
		if ev.Details != nil {
			if m, ok := redact.Value(ev.Details).(map[string]any); ok {
				ev.Details = m
			}
		}
		out = append(out, ev)
	}
	return out
}

func (s *Server) handleAuditSearch(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	tenant := auditTenant(w, r, approver)
	if tenant == "" {
		return
	}
	q := auditQueryFromRequest(r, tenant)
	if values, ok := r.URL.Query()["oldest_since"]; ok {
		since, err := time.Parse(time.RFC3339Nano, values[0])
		if len(values) != 1 || err != nil || since.IsZero() || since.UTC().Year() < 1000 || since.UTC().Year() > 9999 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_oldest_since"})
			return
		}
		q.OldestSince = since.UTC()
	}
	events, total, err := s.opts.Service.Store().SearchAudit(r.Context(), q)
	if err != nil {
		writeStoreError(w, r, err)
		return
	}
	out := map[string]any{"total": total, "events": sanitizeEvents(events)}
	if !q.OldestSince.IsZero() {
		out["order"] = "asc" // clients must not treat an older server's default page as the first hit
	}
	writeJSON(w, http.StatusOK, out)
}

// handleAuditExport streams every match, so the file is as large as the log. An
// error after the first byte breaks the connection: a file that is cut off must
// not look complete.
func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request, approver identity.ApproverIdentity) {
	tenant := auditTenant(w, r, approver)
	if tenant == "" {
		return
	}
	var newExporter func(http.ResponseWriter) *audit.Exporter
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	contentType := "application/x-ndjson; charset=utf-8"
	switch format {
	case "", "jsonl":
		format = "jsonl"
		newExporter = func(w http.ResponseWriter) *audit.Exporter { return audit.NewJSONLExporter(w) }
	case "csv":
		contentType = "text/csv; charset=utf-8"
		newExporter = func(w http.ResponseWriter) *audit.Exporter { return audit.NewCSVExporter(w) }
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "format must be jsonl or csv"})
		return
	}
	var out *audit.Exporter
	begin := func() {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", `attachment; filename="action-firewall-audit.`+format+`"`)
		out = newExporter(w)
	}
	// The write timeout of the server is made for short answers.
	extend := func() { _ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(exportStall)) }

	q := auditQueryFromRequest(r, tenant)
	q.Limit, q.Offset = 0, 0
	n := 0
	err := s.opts.Service.Store().ExportAudit(r.Context(), q, func(ev audit.Event) error {
		if n == 0 {
			begin()
		}
		if n%exportBatch == 0 {
			extend()
		}
		n++
		return out.Write(ev)
	})
	if err != nil && n == 0 {
		writeStoreError(w, r, err)
		return
	}
	if n == 0 {
		begin()
	}
	if err == nil {
		err = out.Flush()
	}
	if err != nil {
		if r.Context().Err() == nil {
			firewall.LogInternalError(r.Method+" "+r.URL.Path, firewall.NewTraceID(), err)
		}
		panic(http.ErrAbortHandler)
	}
}
