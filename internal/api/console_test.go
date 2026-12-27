package api

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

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
