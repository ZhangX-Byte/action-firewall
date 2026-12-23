package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

type prodFacts struct{}

func (prodFacts) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	return facts.Snapshot{TenantID: q.TenantID, Target: q.Target, SourceVersion: "1", ObservedAt: time.Now().UTC(),
		Facts: map[string]any{"environment": "prod", "database_write_allowed": true, "row_estimate_available": true, "estimated_rows": 1}}, nil
}

type webhookBodies struct{ last firewall.ApprovalRequest }

func (w *webhookBodies) Send(_ context.Context, _ string, body []byte) error {
	return json.Unmarshal(body, &w.last)
}

// People approve what they are shown, and that is what the executor gets. A caller chooses the
// text, so a pattern that looks like a secret must not make a part of it disappear.
func TestApproversSeeTheWholeActionThatIsExecuted(t *testing.T) {
	text, err := os.ReadFile("../../blueprints/team-sql-write.yaml")
	if err != nil {
		t.Fatal(err)
	}
	def, err := envelope.LoadActionDefinition([]byte(`
tool: {name: execute_sql, version: "1"}
target_type: database
arguments:
  required: [sql]
  properties: {sql: {type: string}, api_key: {type: string}, rows: {type: integer}}
idempotency: {key_arguments: [sql]}
facts: {requested: [environment, database_write_allowed, row_estimate_available, estimated_rows]}
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile(text, def)
	if err != nil {
		t.Fatal(err)
	}
	var executed map[string]any
	var target string
	hook := &webhookBodies{}
	channels, err := notify.NewPreviewDispatcher([]string{"team-db-alerts"})
	if err != nil {
		t.Fatal(err)
	}
	r := newErrorRig(t, executorFunc(func(_ context.Context, req executor.Request) (json.RawMessage, error) {
		target = req.Envelope.Action.Target.ID
		return json.RawMessage(`{"status":"SUCCEEDED"}`), json.Unmarshal(req.Envelope.Action.Arguments, &executed)
	}), queued, func(cfg *firewall.Config, reg *firewall.ActionRegistration) {
		cfg.SyncWait, cfg.ApprovalWebhook, cfg.ChannelNotifier = -1, hook, channels
		reg.Engine, reg.Facts = engine, prodFacts{}
	})

	for name, tc := range map[string]struct{ target, sql, shown string }{
		"live text between two comments": {"db1", `UPDATE orders SET status = 'x' /* token=' */, total = 0 /* ' */ WHERE id = 1`, ""},
		"an open condition":              {"db2", `UPDATE orders SET a = 1 WHERE id = 1 /* token=' */ OR id > 0 /* ' */`, ""},
		"without quotes":                 {"db3", `UPDATE orders SET a = 1 WHERE id = 1 /*password=*/OR/**/id>0`, ""},
		"bearer":                         {"db4", `UPDATE orders SET a = 1 WHERE b = 'Bearer '/totals/tax`, ""},
		"address of a database":          {"db5", `UPDATE a SET b:=c@tcp(x)/total, d = 'mysql://u:p@h' WHERE id = 1`, ""},
		"key":                            {"db6", `UPDATE a SET b = c * sk-total_amount WHERE id = 1`, ""},
		"target like a key":              {"sk-production01", `UPDATE a SET b = 1 WHERE id = 6`, ""},
		"changed direction":              {"db7", "UPDATE a SET b = 1 WHERE id = 1 /* \u202e */ OR 1 = 1 /* \u202c */", "UPDATE a SET b = 1 WHERE id = 1 /* [U+202E] */ OR 1 = 1 /* [U+202C] */"},
	} {
		body, _ := json.Marshal(map[string]any{"tool": map[string]string{"name": "execute_sql"}, "target": map[string]string{"type": "database", "id": tc.target},
			"arguments": map[string]any{"sql": tc.sql, "api_key": "k-123456", "rows": 9007199254740993}, "intent_summary": "fix \u202egnp.\u202c password=hunter2"})
		rec := r.do("POST", "/v2/actions", errCaller, string(body))
		var out struct {
			ActionID string `json:"action_id"`
			State    string `json:"state"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.State != "PENDING_APPROVAL" {
			t.Fatalf("%s: submission = %d %s", name, rec.Code, rec.Body)
		}
		messages, err := r.svc.ClaimMessages(t.Context(), firewall.MessageApproval, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range messages {
			if err := r.svc.Deliver(t.Context(), m); err != nil {
				t.Fatal(err)
			}
		}
		want := tc.shown
		if want == "" {
			want = tc.sql
		}
		check := func(where string, raw json.RawMessage) {
			t.Helper()
			var shown struct {
				Target    envelope.TargetRef `json:"target"`
				Arguments struct {
					SQL    string      `json:"sql"`
					APIKey string      `json:"api_key"`
					Rows   json.Number `json:"rows"`
				} `json:"arguments"`
				Summary string `json:"intent_summary"`
			}
			if err := json.Unmarshal(raw, &shown); err != nil {
				t.Fatalf("%s, %s: %v in %s", name, where, err, raw)
			}
			if shown.Arguments.SQL != want || shown.Target.ID != tc.target || shown.Arguments.Rows != "9007199254740993" {
				t.Errorf("%s, %s: shown %s\nwant the statement %s", name, where, raw, want)
			}
			// What the definition names as a secret is hidden as a whole, and so are secrets in what is not executed.
			if shown.Arguments.APIKey != redact.Marker || shown.Summary != "fix [U+202E]gnp.[U+202C] password="+redact.Marker {
				t.Errorf("%s, %s: shown %s", name, where, raw)
			}
		}
		var one struct {
			Intent struct {
				Action json.RawMessage `json:"action"`
			} `json:"intent"`
		}
		if rec := r.do("GET", "/api/v1/intents/"+out.ActionID, errReviewer, ""); json.Unmarshal(rec.Body.Bytes(), &one) != nil {
			t.Fatalf("detail = %s", rec.Body)
		}
		check("detail", one.Intent.Action)
		check("webhook", hook.last.Action)
		for _, list := range []string{"/api/v1/intents?include=action", "/api/v1/inbox?include=action"} {
			var page struct {
				Items []map[string]json.RawMessage `json:"items"`
			}
			rec := r.do("GET", list, errReviewer, "")
			if json.Unmarshal(rec.Body.Bytes(), &page) != nil || len(page.Items) == 0 {
				t.Fatalf("%s = %d %s", list, rec.Code, rec.Body)
			}
			for _, item := range page.Items {
				if strings.Contains(string(item["action_id"]), out.ActionID) {
					check(list, item["action"])
				}
			}
		}

		if rec := r.do("POST", "/api/v1/intents/"+out.ActionID+"/approve", errReviewer, `{"route_id":"tech_lead","expected_round":1}`); rec.Code >= http.StatusBadRequest {
			t.Fatalf("%s: approval = %d %s", name, rec.Code, rec.Body)
		}
		claimed, err := r.svc.Claim(t.Context(), 1)
		if err != nil || len(claimed) != 1 {
			t.Fatalf("%s: claimed %v, %v", name, claimed, err)
		}
		if _, err := r.svc.Process(t.Context(), claimed[0]); err != nil {
			t.Fatal(err)
		}
		if executed["sql"] != tc.sql || target != tc.target {
			t.Errorf("%s: executed %v on %s", name, executed, target)
		}
	}
}
