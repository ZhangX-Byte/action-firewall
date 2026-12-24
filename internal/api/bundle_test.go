package api

import (
	"encoding/json"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

type fakeInspector struct{}

func (fakeInspector) Config() inspect.Config {
	return inspect.Config{Kind: inspect.KindMySQL, Argument: "sql", AllowStatements: []string{"UPDATE", "SELECT", "UPDATE"}}
}

func (fakeInspector) Inspect(string) (inspect.Report, error) {
	return inspect.Report{Statement: "UPDATE", HasWhere: true, Tables: []string{"orders"}}, nil
}

const (
	otherCaller   = "caller-other-token-01234567"
	otherReviewer = "approver-other-tok-01234567"
)

// newBundleRig has the tool update_limit for everybody, as in v0.4, and the bundle
// change_order for alice in the tenant t1.
func newBundleRig(t *testing.T) *errorRig {
	t.Helper()
	r := newErrorRig(t, nil, queued)
	def, err := envelope.LoadActionDefinition([]byte(`
tool: {name: change_order, version: "1"}
target_type: acct
arguments:
  required: [limit, sql]
  properties: {limit: {type: integer, minimum: 1, maximum: 1000}, sql: {type: string}}
idempotency: {key_arguments: [limit]}
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.CompileWith([]byte(`
tool: {name: change_order, version: "1"}
policies:
  - {id: day, condition: 'usage["day_amount"] + action.arguments["limit"] > 100', decision: deny, reason_code: DAY_LIMIT}
  - {id: rest, condition: '"orders" in inspect.tables', decision: allow, reason_code: OK}
`), def, policy.Options{Inspector: fakeInspector{}, Limits: []staging.Limit{
		{Name: "day_amount", Dimension: staging.DimensionActor, Window: staging.WindowDay, Sum: "arguments.limit"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.svc.RegisterBundle(bundle.Bundle{
		Engine: engine, PolicyYAML: []byte("the policy"),
		Access: bundle.Access{Tenants: []string{"t1", "t9-secret-tenant"}, Callers: []string{"alice"}},
		Facts:  &bundle.Facts{Protocol: facts.ProtocolV2, Endpoint: "https://facts.secret.internal/x", TokenEnv: "SECRET_FACT_TOKEN", MaxAge: time.Minute},
		Executor: bundle.Executor{Protocol: executor.ProtocolV2, Endpoint: "https://exec.secret.internal/x",
			QueryEndpoint: "https://exec.secret.internal/q", VerifiesCredential: true},
		Approval: bundle.Approval{DistinctApprovers: true},
	}, r.facts, r.exec, nil); err != nil {
		t.Fatal(err)
	}
	callers, err := identity.NewStaticAPIKeys(map[string]identity.Binding{
		errCaller:   {TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		errStranger: {TenantID: "t1", Actor: envelope.Principal{Type: "user", ID: "mallory"}},
		otherCaller: {TenantID: "t2", Actor: envelope.Principal{Type: "user", ID: "alice"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approvers, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		errReviewer:   {ApproverID: "sec_1", TenantID: "t1", AllowedRoutes: []string{"*"}, CanManage: true},
		otherReviewer: {ApproverID: "sec_2", TenantID: "t2", AllowedRoutes: []string{"*"}, CanManage: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{Service: r.svc, CallerAuth: callers, ApproverAuth: approvers})
	if err != nil {
		t.Fatal(err)
	}
	r.handler = srv.Handler()
	return r
}

func orderBody(tool, target, limit string) string {
	return `{"tool":{"name":"` + tool + `"},"target":{"type":"acct","id":"` + target + `"},"arguments":{"limit":` + limit + `,"sql":"x"}}`
}

func TestAForbiddenToolIsAnsweredLikeAnUnknownOne(t *testing.T) {
	r := newBundleRig(t)
	for _, path := range []string{"/v1/actions/submit", "/v2/actions"} {
		for _, token := range []string{errStranger, otherCaller} {
			for name, edit := range map[string]func(string) string{
				"valid":           func(s string) string { return s },
				"another version": func(s string) string { return strings.Replace(s, `"},"target"`, `","version":"9"},"target"`, 1) },
				"wrong arguments": func(s string) string { return strings.Replace(s, `"limit":5`, `"limit":"x"`, 1) },
				"wrong target":    func(s string) string { return strings.Replace(s, `"acct"`, `"db"`, 1) },
			} {
				forbidden := r.do("POST", path, token, edit(orderBody("change_order", "o1", "5")))
				unknown := r.do("POST", path, token, edit(orderBody("no_such_tool", "o1", "5")))
				if forbidden.Code != http.StatusNotFound || forbidden.Code != unknown.Code || forbidden.Body.String() != unknown.Body.String() {
					t.Errorf("%s, %s: forbidden = %d %s, unknown = %d %s", path, name, forbidden.Code, forbidden.Body, unknown.Code, unknown.Body)
				}
				if !reflect.DeepEqual(headerNames(forbidden.Header()), headerNames(unknown.Header())) {
					t.Errorf("%s, %s: headers %v and %v", path, name, forbidden.Header(), unknown.Header())
				}
			}
		}
	}
	if rec := r.do("POST", "/v2/actions", errCaller, orderBody("change_order", "o1", "5")); rec.Code != http.StatusAccepted {
		t.Errorf("alice: %d %s", rec.Code, rec.Body)
	}
	if rec := r.do("POST", "/v2/actions", errStranger, submitBody("a1", "5")); rec.Code != http.StatusAccepted {
		t.Errorf("the tool for everybody: %d %s", rec.Code, rec.Body)
	}
	// The own audit log tells what happened.
	rec := r.do("GET", "/api/v1/audit?event_type=action.access_denied", errReviewer, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mallory"`) || !strings.Contains(rec.Body.String(), "change_order") {
		t.Errorf("search = %d %s", rec.Code, rec.Body)
	}
}

func headerNames(h http.Header) []string {
	return slices.Sorted(maps.Keys(h))
}

func (r *errorRig) policies(t *testing.T, path, token string) map[string]map[string]any {
	t.Helper()
	rec := r.do("GET", path, token, "")
	var body struct {
		Policies []map[string]any `json:"policies"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("%s = %d %s", path, rec.Code, rec.Body)
	}
	for _, secret := range []string{"secret", "SECRET", "http"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Errorf("%s tells about %q: %s", path, secret, rec.Body)
		}
	}
	out := map[string]map[string]any{}
	for _, p := range body.Policies {
		out[p["tool"].(string)] = p
	}
	return out
}

func TestActivePoliciesDescribeTheirBundles(t *testing.T) {
	r := newBundleRig(t)
	active := r.policies(t, "/api/v1/policies/active", errReviewer)
	got := active["change_order"]
	want := map[string]any{
		"limits":  []any{map[string]any{"name": "day_amount", "dimension": "actor", "window": "day", "sum": "arguments.limit", "timezone": "UTC"}},
		"inspect": map[string]any{"kind": "sql/mysql", "argument": "sql", "allow_statements": []any{"SELECT", "UPDATE"}},
		// The bundle is shared with another tenant, whose callers are nobody's business.
		"access":   map[string]any{"tenants": []any{"t1"}, "caller_count": 1.0},
		"approval": map[string]any{"distinct_approvers": true, "allow_self_approval": false}, "executor_protocol": executor.ProtocolV2, "facts_protocol": "facts/v2",
	}
	for field, value := range want {
		if !reflect.DeepEqual(got[field], value) {
			t.Errorf("%s = %v, want %v", field, got[field], value)
		}
		if _, has := active["update_limit"][field]; has {
			t.Errorf("a tool without a bundle has %s", field)
		}
	}

	for name, tc := range map[string]struct {
		access bundle.Access
		want   map[string]any
	}{
		"only this tenant": {bundle.Access{Tenants: []string{"t1"}, Callers: []string{"alice", "bob"}}, map[string]any{"tenants": []string{"t1"}, "callers": []string{"alice", "bob"}}},
		"every caller":     {bundle.Access{Tenants: []string{"t1", "t2"}, Callers: []string{"*"}}, map[string]any{"tenants": []string{"t1"}, "callers": []string{"*"}}},
		"every tenant":     {bundle.Access{Tenants: []string{"*"}, Callers: []string{"alice", "bob"}}, map[string]any{"tenants": []string{"*"}, "caller_count": 2}},
	} {
		if got := accessView(tc.access, "t1"); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v", name, got)
		}
	}

	// Another tenant does not learn that the bundle exists.
	for _, path := range []string{"/api/v1/policies/active", "/api/v1/meta"} {
		if n := len(r.policies(t, path, errReviewer)); n != 2 {
			t.Errorf("%s has %d policies", path, n)
		}
		if other := r.policies(t, path, otherReviewer); len(other) != 1 || other["update_limit"] == nil {
			t.Errorf("%s of another tenant = %v", path, other)
		}
	}
	for _, path := range []string{"/api/v1/policies/validate", "/api/v1/policies/replay"} {
		bodies := map[string]string{}
		for _, tool := range []string{"change_order", "no_such_tool"} {
			rec := r.do("POST", path, otherReviewer, `{"tool":"`+tool+`","`+map[bool]string{true: "yaml", false: "draft_yaml"}[strings.HasSuffix(path, "validate")]+`":"x"}`)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s = %d %s", path, tool, rec.Code, rec.Body)
			}
			bodies[tool] = rec.Body.String()
		}
		if bodies["change_order"] != bodies["no_such_tool"] {
			t.Errorf("%s: %v", path, bodies)
		}
	}
}

func TestIntentDetailShowsLimitsAndInspection(t *testing.T) {
	r := newBundleRig(t)
	submit := func(tool, target, limit string) string {
		t.Helper()
		rec := r.do("POST", "/v2/actions", errCaller, orderBody(tool, target, limit))
		var out actionView
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.ActionID == "" {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return out.ActionID
	}
	detail := func(id string) (out struct {
		Limits     []firewall.LimitUse `json:"limits"`
		Inspection *inspect.Report     `json:"inspection"`
	}, fields map[string]any) {
		t.Helper()
		rec := r.do("GET", "/api/v1/intents/"+id, errReviewer, "")
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &fields)
		return out, fields
	}
	first := submit("change_order", "o1", "70")
	second := submit("change_order", "o2", "31") // over the limit
	for _, tc := range []struct {
		id             string
		amount, before int64
		state          staging.ReservationStatus
	}{{first, 70, 0, staging.ReservationHeld}, {second, 31, 70, staging.ReservationReleased}} {
		d, fields := detail(tc.id)
		if len(d.Limits) != 1 || d.Inspection == nil || d.Inspection.Statement != "UPDATE" {
			t.Fatalf("detail = %+v", d)
		}
		l := d.Limits[0]
		if l.Name != "day_amount" || l.Dimension != "actor" || l.Window != "day" || l.Principal != "user/alice" || l.WindowStart.IsZero() ||
			l.Amount != tc.amount || l.Before != tc.before || l.State != tc.state {
			t.Errorf("limit = %+v", l)
		}
		got := slices.Sorted(maps.Keys(fields["limits"].([]any)[0].(map[string]any)))
		if want := []string{"amount", "before", "dimension", "name", "principal", "state", "window", "window_start"}; !slices.Equal(got, want) {
			t.Errorf("fields = %v", got)
		}
	}
	r.work(t)
	if d, _ := detail(first); d.Limits[0].State != staging.ReservationSettled {
		t.Errorf("after the execution: %+v", d.Limits)
	}

	// The details of a tool without a bundle are those of v0.4 and what v1.0 says about approvals.
	rec := r.do("POST", "/v2/actions", errCaller, submitBody("a1", "5"))
	var plain actionView
	_ = json.Unmarshal(rec.Body.Bytes(), &plain)
	_, fields := detail(plain.ActionID)
	if got := slices.Sorted(maps.Keys(fields)); !slices.Equal(got, []string{"approval_grants", "attempts", "intent", "manual_actions", "reassignments", "routes"}) {
		t.Errorf("fields = %v", got)
	}

	r.store.chain = func(uint64) ([]audit.Record, error) { return nil, errLeak }
	logs := captureLogs(t)
	assertUnavailable(t, r.do("GET", "/api/v1/intents/"+first, errReviewer, ""), logs)
}
