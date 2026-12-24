package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
)

var errLeak = errors.New(rawLeak)

type detail struct {
	Intent   map[string]any   `json:"intent"`
	Grants   []map[string]any `json:"approval_grants"`
	Attempts []map[string]any `json:"attempts"`
	Actions  []string         `json:"manual_actions"`
}

func (r *errorRig) detail(t *testing.T, id, token string) (out detail) {
	t.Helper()
	rec := r.do("GET", "/api/v1/intents/"+id, token, "")
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK || out.Attempts == nil || out.Actions == nil {
		t.Fatalf("detail = %d %s", rec.Code, rec.Body)
	}
	return out
}

func TestIntentDetailTellsAboutTheExecution(t *testing.T) {
	now := time.Date(2026, 5, 4, 10, 0, 0, 0, time.UTC)
	r := newErrorRig(t, &askable{}, queued, func(cfg *firewall.Config, _ *firewall.ActionRegistration) {
		cfg.Now, cfg.SyncWait = func() time.Time { return now }, -1
	})
	r.facts.at = func() time.Time { return now }
	out := r.submit(t, "a1", "10", http.StatusAccepted)
	d := r.detail(t, out.ActionID, errReviewer)
	if d.Intent["approval_round"] != 1.0 || d.Intent["claim_count"] != 0.0 || d.Intent["reconcile_count"] != 0.0 || len(d.Attempts) != 0 || len(d.Actions) != 0 {
		t.Fatalf("waiting = %+v", d)
	}
	claimed, err := r.svc.Claim(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if d := r.detail(t, out.ActionID, errReviewer); d.Intent["claim_count"] != 1.0 || d.Intent["lease_until"] != "2026-05-04T10:00:30Z" {
		t.Fatalf("claimed = %+v", d.Intent)
	}
	if _, err := r.svc.Process(t.Context(), claimed[0]); err != nil {
		t.Fatal(err)
	}
	d = r.detail(t, out.ActionID, errReviewer)
	if d.Intent["state"] != "UNKNOWN" || d.Intent["next_run_at"] == nil || d.Intent["lease_until"] != nil || len(d.Attempts) != 1 {
		t.Fatalf("unknown = %+v", d)
	}
	a := d.Attempts[0]
	if a["attempt_id"] != d.Intent["execution_attempt_id"] || a["worker_id"] == "" || a["created_at"] != "2026-05-04T10:00:00Z" || a["sent_at"] != "2026-05-04T10:00:00Z" ||
		a["credential_expires_at"] != "2026-05-04T10:01:00Z" || a["finished_at"] == nil || a["outcome"] != "UNKNOWN" || a["late"] != false || a["query_count"] != 0.0 {
		t.Fatalf("attempt = %+v", a)
	}

	now = now.Add(time.Minute)
	due, err := r.svc.ClaimReconciliations(t.Context(), 1)
	if err != nil || len(due) != 1 {
		t.Fatalf("due = %v, %v", due, err)
	}
	if err := r.svc.Reconcile(t.Context(), due[0]); err != nil {
		t.Fatal(err)
	}
	d = r.detail(t, out.ActionID, errReviewer)
	if a := d.Attempts[0]; d.Intent["reconcile_count"] != 1.0 || a["query_count"] != 1.0 || a["last_query_at"] != "2026-05-04T10:01:00Z" || a["last_query_result"] != "IN_PROGRESS" {
		t.Fatalf("after a query = %+v", d)
	}
}

// askable loses every answer and says IN_PROGRESS when asked.
type askable struct{}

func (askable) Execute(context.Context, executor.Request) (json.RawMessage, error) {
	return nil, executor.ErrUnknownResult
}
func (askable) Query(context.Context, executor.QueryRequest) (executor.QueryResult, error) {
	return executor.QueryResult{Status: executor.QueryInProgress}, nil
}

func TestManualActions(t *testing.T) {
	now := time.Now()
	r := newErrorRig(t, executorFunc(func(context.Context, executor.Request) (json.RawMessage, error) {
		return nil, executor.ErrUnknownResult
	}), func(cfg *firewall.Config, _ *firewall.ActionRegistration) { cfg.Now = func() time.Time { return now } })
	r.facts.at = func() time.Time { return now }
	expect := func(id, token string, want ...string) {
		t.Helper()
		if got := r.detail(t, id, token).Actions; !slices.Equal(got, want) {
			t.Errorf("%s may do %q, want %q", token, got, want)
		}
	}
	both := r.submit(t, "a1", "9000", http.StatusAccepted).ActionID
	expect(both, errFinance, "approve", "reject")
	expect(both, errReviewer, "approve", "reject")
	if rec := r.do("POST", "/api/v1/intents/"+both+"/approve", errReviewer, `{"route_id":"finance"}`); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	expect(both, errFinance, "reject")
	expect(both, errReviewer, "approve", "reject")
	if g := r.detail(t, both, errReviewer).Grants; len(g) != 1 || g[0]["round"] != 1.0 {
		t.Errorf("grants = %v", g)
	}

	unknown := r.submit(t, "a2", "10", http.StatusOK).ActionID
	expect(unknown, errFinance)
	expect(unknown, errRequester)
	expect(unknown, errReviewer, "resolve_unknown")
	now = now.Add(2 * time.Minute)
	expect(unknown, errReviewer, "resolve_unknown", "resolve_not_applied")

	r.facts.risk = true
	held := r.submit(t, "a3", "10", http.StatusOK).ActionID
	expect(held, errFinance)
	expect(held, errRequester, "close_quarantine")
	expect(held, errReviewer, "release_quarantine", "close_quarantine")
}

type timeline struct {
	Events []map[string]any `json:"events"`
	Chain  struct {
		Verified *bool   `json:"verified"`
		Error    *string `json:"error"`
	} `json:"chain"`
}

func (r *errorRig) timeline(t *testing.T, id string) (out timeline, types []string) {
	t.Helper()
	rec := r.do("GET", "/api/v1/intents/"+id+"/timeline", errReviewer, "")
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK || out.Events == nil || out.Chain.Verified == nil || out.Chain.Error == nil {
		t.Fatalf("timeline = %d %s", rec.Code, rec.Body)
	}
	for _, ev := range out.Events {
		types = append(types, ev["event_type"].(string))
	}
	return out, types
}

func TestTimeline(t *testing.T) {
	r := newErrorRig(t, nil)
	id := r.submit(t, "a1", "10", http.StatusOK).ActionID
	want := []string{"action.evaluated", "action.claimed", "recheck.allowed", "action.executed"}
	out, types := r.timeline(t, id)
	if !*out.Chain.Verified || *out.Chain.Error != "" || !slices.Equal(types, want) || out.Events[0]["event_hash"] == nil {
		t.Fatalf("timeline = %v %+v", types, out.Chain)
	}

	intact, err := r.store.AuditChain(t.Context(), "t1", id, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	edited := slices.Clone(intact)
	edited[2].Payload = []byte(strings.Replace(string(edited[2].Payload), "SMALL", "OTHER", 1) + " ")
	mismatch := &audit.BreakError{TenantID: "t1", ActionID: id, Seq: 3, Kind: audit.BreakEdited, Detail: "search columns do not match the payload"}
	for name, chain := range map[string]func(uint64) ([]audit.Record, error){
		"edited":           func(uint64) ([]audit.Record, error) { return edited, nil },
		"columns differ":   func(uint64) ([]audit.Record, error) { return nil, mismatch },
		"differ on page 2": func(after uint64) ([]audit.Record, error) { return nil, mismatch },
	} {
		r.store.chain = chain
		// The events are evidence too, so they stay visible.
		if out, types := r.timeline(t, id); *out.Chain.Verified || !strings.Contains(*out.Chain.Error, "seq 3") || !slices.Equal(types, want) {
			t.Errorf("%s: %v %+v", name, types, *out.Chain.Error)
		}
	}
	r.store.chain = func(uint64) ([]audit.Record, error) { return nil, nil }
	if out, _ := r.timeline(t, id); *out.Chain.Verified || *out.Chain.Error == "" || len(out.Events) != 0 {
		t.Errorf("an action without events: %+v", out)
	}
	if rec := r.do("GET", "/api/v1/intents/act_none/timeline", errReviewer, ""); rec.Code != http.StatusNotFound {
		t.Errorf("no such action: %d %s", rec.Code, rec.Body)
	}
	r.store.chain = nil
	logs := captureLogs(t)
	r.store.chain = func(uint64) ([]audit.Record, error) { return nil, errLeak }
	assertUnavailable(t, r.do("GET", "/api/v1/intents/"+id+"/timeline", errReviewer, ""), logs)
}

// A refused submission has events but no action.
func TestTimelineOfARefusedSubmission(t *testing.T) {
	r := newErrorRig(t, nil)
	r.do("POST", "/v1/actions/submit", errCaller, submitBody("a1", "0"))
	events, _, err := r.store.SearchAudit(t.Context(), audit.Query{TenantID: "t1"})
	if err != nil || len(events) != 1 {
		t.Fatalf("events = %v, %v", events, err)
	}
	if out, types := r.timeline(t, events[0].ActionID); !*out.Chain.Verified || !slices.Equal(types, []string{"action.invalid"}) {
		t.Fatalf("timeline = %v %+v", types, out)
	}
}

func TestExportHasNoLimit(t *testing.T) {
	r := newErrorRig(t, nil)
	const n = 1203
	for i := range n {
		if err := r.store.AppendAudit(t.Context(), audit.Event{EventType: "test", OccurredAt: time.Now(), TenantID: "t1", ActionID: fmt.Sprintf("act_%d", i),
			ActorID: "bob@example.com", Details: map[string]any{"n": i}}); err != nil {
			t.Fatal(err)
		}
	}
	jsonl := r.do("GET", "/api/v1/audit/export", errReviewer, "")
	if lines := strings.Count(jsonl.Body.String(), "\n"); jsonl.Code != http.StatusOK || lines != n || jsonl.Header().Get("Content-Type") != "application/x-ndjson; charset=utf-8" {
		t.Fatalf("jsonl: %d, %d lines, %v", jsonl.Code, lines, jsonl.Header())
	}
	rows, err := csv.NewReader(r.do("GET", "/api/v1/audit/export?format=csv", errReviewer, "").Body).ReadAll()
	if err != nil || len(rows) != n+1 || rows[0][0] != "occurred_at" {
		t.Fatalf("csv: %d rows, %v", len(rows), err)
	}
	if none := r.do("GET", "/api/v1/audit/export?format=csv&action_id=act_none", errReviewer, ""); none.Code != http.StatusOK || strings.Count(none.Body.String(), "\n") != 1 {
		t.Fatalf("no matches: %d %q", none.Code, none.Body)
	}
	if rec := r.do("GET", "/api/v1/audit/export?format=pdf", errReviewer, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("pdf: %d", rec.Code)
	}
}

// A cut-off export must not look complete.
func TestAnExportThatFailsHalfWayIsAborted(t *testing.T) {
	captureLogs(t)
	r := newErrorRig(t, nil)
	r.submit(t, "a1", "10", http.StatusOK)
	r.store.search, r.store.exported = errLeak, 2
	srv := httptest.NewServer(r.handler)
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/audit/export", nil)
	req.Header.Set("Authorization", "Bearer "+errReviewer)
	resp, err := srv.Client().Do(req)
	if err == nil {
		defer resp.Body.Close()
		_, err = io.ReadAll(resp.Body)
	}
	if err == nil {
		t.Fatal("the export ends like a complete one")
	}
}

func TestProbes(t *testing.T) {
	r := newErrorRig(t, nil)
	var down error
	probes, err := NewProbes(Options{Service: r.svc, Readiness: func(ctx context.Context) error {
		if _, bounded := ctx.Deadline(); !bounded {
			t.Error("a hanging database would hang the probe")
		}
		return down
	}})
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) int {
		rec := httptest.NewRecorder()
		probes.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec.Code
	}
	if get("/healthz") != 200 || get("/readyz") != 200 || get("/v1/actions/submit") != 404 || get("/api/v1/meta") != 404 || get("/mcp") != 404 || get("/") != 404 {
		t.Fatal("a process without an API must serve its probes and nothing else")
	}
	down = errLeak
	if get("/healthz") != 200 || get("/readyz") != 503 {
		t.Fatal("ready without a database")
	}
}
