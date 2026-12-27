package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestScenarioQueueOverview(t *testing.T) {
	onBothStores(t, func(t *testing.T, r *opsRig) {
		const base = "/api/v1/intents?view="
		const overview = base + "attention&overview=1&include=action"
		r.waiting("old_review", "900")
		r.as("bob", "GET", overview, "", 200, "old_review")
		r.facts.risk = true
		r.now = r.now.Add(time.Second)
		r.submit(t, "old_hold", "10", 200)
		r.facts.risk = false

		// A second, unconfigured gate produces more than a page of terminal
		// records. Neither pending counts nor filters can depend on that page.
		var gate struct{ Tool string }
		body := r.as("ann", "POST", "/api/v1/actions", `{"name":"Build","key":"build","target_type":"build","fields":[{"name":"num","type":"string","required":true,"key":true}]}`, 201, "tool")
		if err := json.Unmarshal([]byte(body), &gate); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 41; i++ {
			r.now = r.now.Add(time.Second)
			req := fmt.Sprintf(`{"tool":{"name":%q},"target":{"type":"build","id":"build_%d"},"arguments":{"num":"%d"}}`, gate.Tool, i, i)
			res := r.do("POST", "/v1/actions/submit", errCaller, req)
			if res.Code != 200 || !strings.Contains(res.Body.String(), "REJECTED") {
				t.Fatal(res.Code, res.Body.String())
			}
		}
		var snapshot struct {
			Total         int
			Items, Recent []intentSummary
			Open          map[string]int `json:"open_by_tool"`
			States        map[string]int `json:"by_state"`
		}
		body = r.as("bob", "GET", overview+"&limit=1", "", 200, "build_40")
		if err := json.Unmarshal([]byte(body), &snapshot); err != nil {
			t.Fatal(err)
		}
		if snapshot.Total != 2 || len(snapshot.Items) != 1 || len(snapshot.Recent) != 8 || snapshot.Open["update_limit"] != 2 || snapshot.States["REJECTED"] != 41 {
			t.Fatal(body)
		}
		r.as("bob", "GET", base+"exceptions", "", 200, `"total":1`)
		r.as("bob", "GET", base+"attention&tool_name=update_limit", "", 200, `"total":2`)
		r.as("bob", "GET", overview+"&limit=1&offset=1", "", 200, "old_review")
		r.as("other", "GET", overview, "", 200, `"open_by_tool":{}`)
		r.as("absent", "GET", overview, "", 401, "")
		create := func(tools string) string {
			body := r.as("ann", "POST", "/api/v1/scenarios", `{"name":"QA","tools":`+tools+`}`, 201, "revision")
			var sc scenario
			if err := json.Unmarshal([]byte(body), &sc); err != nil {
				t.Fatal(err)
			}
			return sc.ID
		}
		empty := create("[]")
		sc := create(`["update_limit"]`)
		r.as("bob", "GET", base+"all&scenario_id="+empty, "", 200, `"total":0`)
		r.as("bob", "GET", base+"all&scenario_id="+sc+"&include=action&limit=1&offset=1", "", 200, "old_")
		r.as("bob", "GET", base+"all&scenario_id="+sc+"&q=review", "", 200, `"total":1`)
		r.as("bob", "GET", base+"actionable_by_me&scenario_id="+sc, "", 200, `"total":1`)
		r.as("erin", "GET", base+"waiting_others&scenario_id="+sc, "", 200, `"total":1`)
		r.as("bob", "GET", base+"all&scenario_id=__unassigned__&offset=40", "", 200, `"total":41`)
		r.as("bob", "GET", base+"all&scenario_id="+sc+"&tool_name="+gate.Tool, "", 200, `"total":0`)
		r.as("other", "GET", base+"all&scenario_id="+sc, "", 404, "not_found")
		r.as("bob", "GET", "/api/v1/intents/counts?scenario_id="+sc, "", 200, `"all":2`)
	})
}

func TestPersonalQueue(t *testing.T) {
	onBothStores(t, func(t *testing.T, r *opsRig) {
		first := r.waiting("lookup_01", "9000")
		r.now = r.now.Add(time.Second)
		r.waiting("lookup_02", "9000")
		counts := func(user string, mine, others int) {
			r.as(user, "GET", "/api/v1/intents/counts", "", 200, fmt.Sprintf(`"actionable_by_me":%d,"all":%d,"quarantined":0,"unknown":0,"waiting_others":%d`, mine, mine+others, others))
		}
		counts("bob", 2, 0)
		counts("erin", 0, 2)
		counts("other", 0, 0)
		r.as("bob", "GET", "/api/v1/intents?view=actionable_by_me&limit=1&offset=1&include=action", "", 200, "lookup_01")
		r.as("bob", "GET", "/api/v1/intents?view=all&q=LOOKUP_02", "", 200, `"total":1`)
		r.as("bob", "GET", "/api/v1/intents?view=all&q=alice", "", 200, `"total":2`)
		r.as("bob", "GET", "/api/v1/intents?view=all&q=%25", "", 200, `"total":0`)
		r.as("bob", "GET", "/api/v1/intents?view=bad", "", 400, "invalid_queue_filter")
		r.lend("bob", "finance", "erin", time.Hour)
		counts("erin", 2, 0)
		r.as("erin", "GET", "/api/v1/intents?view=actionable_by_me", "", 200, `"delegator":"bob"`)
		r.as("bob", "POST", first+"/reassign", `{"route_id":"finance","assign_to":"carol"}`, 200, `"verified":true`)
		counts("erin", 1, 1)
		counts("bob", 1, 1)
		r.as("carol", "GET", "/api/v1/intents?view=all", "", 200, `"assigned_to":"carol"`)
		r.as("bob", "GET", "/api/v1/intents?view=waiting_others&limit=1&include=action", "", 200, "lookup_01")
		r.as("carol", "POST", first+"/approve", `{"route_id":"finance"}`, 200, "PENDING_APPROVAL")
		counts("bob", 1, 1)
		r.now = r.now.Add(2 * time.Hour)
		counts("erin", 0, 2)
	})
}

func TestActionDirectory(t *testing.T) {
	r := newOpsRig(t)
	for _, path := range []string{"/api/v1/actions", "/api/v1/actions/update_limit", "/api/v1/intents/counts"} {
		r.as("absent", "GET", path, "", 401, "")
	}
	r.as("bob", "GET", "/api/v1/actions", "", 200, `"origin":"file"`)
	body := r.as("bob", "GET", "/api/v1/actions/update_limit", "", 200, `"properties"`)
	for _, want := range []string{`"origin":"file"`, `"policy_source":"file"`, `"approval_routes":["finance","security"]`, `"executor_status"`, `"facts_status"`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in %s", want, body)
		}
	}
	for _, field := range []string{"endpoint", "token", "policy_path", "yaml", "dsn", "condition", "credential"} {
		if strings.Contains(strings.ToLower(body), field) {
			t.Errorf("unexpected %s", field)
		}
	}
	r.as("bob", "GET", "/api/v1/actions/unknown", "", 404, "not_found")
}

func TestActionCatalogVisibility(t *testing.T) {
	r := newBundleRig(t)
	const path = "/api/v1/actions"
	for _, url := range []string{path, path + "/change_order"} {
		owned := r.do("GET", url, errReviewer, "")
		if owned.Code != 200 || !strings.Contains(owned.Body.String(), "change_order") {
			t.Fatalf("missing bundle: %d", owned.Code)
		}
		if !strings.Contains(owned.Body.String(), `"origin":"bundle"`) {
			t.Errorf("expected origin=bundle in %s", owned.Body.String())
		}
		for _, s := range []string{"secret", "SECRET_FACT_TOKEN", "https://", "alice", "policy_path", "yaml", "condition"} {
			if strings.Contains(owned.Body.String(), s) {
				t.Errorf("unexpected %s in catalog", s)
			}
		}
		other := r.do("GET", url, otherReviewer, "")
		if strings.Contains(other.Body.String(), "change_order") || url != path && other.Code != 404 {
			t.Errorf("other tenant: %d %s", other.Code, other.Body.String())
		}
		if rec := r.do("POST", url, errReviewer, "{}"); (url == path && rec.Code != 403) || (url != path && rec.Code != 405 && rec.Code != 404) {
			t.Errorf("unexpected write route %d", rec.Code)
		}
	}
}
