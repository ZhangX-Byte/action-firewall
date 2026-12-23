package audit

import (
	"bytes"
	"encoding/csv"
	"reflect"
	"strings"
	"testing"
	"time"
)

// A caller chooses some values of an event. None of them may become a formula when an
// auditor opens the export (ADR 0001 section 7).
func TestCSVCellsAreNoFormulas(t *testing.T) {
	const at = "2026-03-01T10:00:00Z"
	ev := Event{
		OccurredAt: time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC), EventType: "action.evaluated", TenantID: "acme",
		ActionID: "-2+3", ActorID: `=HYPERLINK("http://x","y")`, SubjectID: "+1", AgentID: "@SUM(A1)", TraceID: "\t=1",
		Tool: "\r=1", State: "a=b", Decision: "deny", Reason: "'quoted", MatchedRules: []string{"=1", "-2"},
	}
	var out, raw bytes.Buffer
	for _, e := range []*Exporter{NewCSVExporter(&out), NewJSONLExporter(&raw)} {
		if err := e.Write(ev); err != nil {
			t.Fatal(err)
		}
		if err := e.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := csv.NewReader(&out).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	want := []string{at, "action.evaluated", "acme", "'-2+3", `'=HYPERLINK("http://x","y")`, "'+1", "'@SUM(A1)", "'\t=1",
		"'\r=1", "a=b", "deny", "'quoted", "'=1,-2", "", "", "", "", "", ""}
	if !reflect.DeepEqual(rows[1], want) {
		t.Errorf("row = %q\nwant  %q", rows[1], want)
	}
	if strings.Contains(raw.String(), "'-2") || !strings.Contains(raw.String(), `"-2+3"`) {
		t.Errorf("the JSONL export was changed: %s", &raw)
	}
}
