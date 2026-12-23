package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/api"
	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysql"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
)

const (
	discCaller    = "caller-disconnect-0123456"
	discReviewer  = "reviewer-disconnect-0123"
	discRequester = "requester-disconnect-012"
)

// slowExec blocks until it is released and reports what happened to its context.
type slowExec struct {
	started, release chan struct{}
	ctxErr           chan error
}

func (e *slowExec) Execute(ctx context.Context, _ executor.Request) (json.RawMessage, error) {
	e.started <- struct{}{}
	<-e.release
	e.ctxErr <- ctx.Err()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return json.RawMessage(`{"status":"SUCCEEDED","receipt":"r_1"}`), nil
}

// forEachStore runs a test against the memory store and, when a DSN is set,
// against MySQL.
func forEachStore(t *testing.T, run func(t *testing.T, store firewall.Store, tenantID string)) {
	t.Run("memory", func(t *testing.T) { run(t, memory.New(), "t1") })
	t.Run("mysql", func(t *testing.T) {
		db, err := mysql.Open(context.Background(), mysqltest.Database(t, "../../migrations"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		run(t, mysql.New(db), "t1")
	})
}

func disconnectServer(t *testing.T, store firewall.Store, tenantID string, exec executor.Executor) (*httptest.Server, *firewall.Service) {
	t.Helper()
	def, err := envelope.LoadActionDefinition([]byte(`
tool: {name: run_change, version: "1"}
target_type: database
arguments: {required: [amount], properties: {amount: {type: integer, minimum: 1}}}
idempotency: {key_arguments: [amount]}
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Compile([]byte(`
tool: {name: run_change, version: "1"}
policies:
  - {id: large, condition: 'action.arguments["amount"] > 100', decision: approve, reason_code: LARGE, approval_route: secret_ops, disallow_self_approval: true}
  - {id: small, condition: 'action.arguments["amount"] <= 100', decision: allow, reason_code: SMALL}
`), def)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := firewall.New(firewall.Config{
		Store: store, Audit: &audit.Memory{}, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{Engine: engine, Executor: exec}); err != nil {
		t.Fatal(err)
	}
	callers, err := identity.NewStaticAPIKeys(map[string]identity.Binding{
		discCaller: {TenantID: tenantID, Actor: envelope.Principal{Type: "user", ID: "alice"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approvers, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		discReviewer:  {ApproverID: "bob", TenantID: tenantID, AllowedRoutes: []string{"*"}, CanManage: true},
		discRequester: {ApproverID: "Alice", TenantID: tenantID, AllowedRoutes: []string{"*"}, CanManage: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	server, err := api.New(api.Options{Service: svc, CallerAuth: callers, ApproverAuth: approvers})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	return ts, svc
}

func discPost(ctx context.Context, t *testing.T, url, token, body string) (int, string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return res.StatusCode, string(b), err
}

// A client that hangs up while the downstream is working must neither cancel
// the action nor lose its result, whichever endpoint it used.
func TestClientDisconnectKeepsTheResult(t *testing.T) {
	small := `{"tool":{"name":"run_change"},"target":{"type":"database","id":"db1"},"arguments":{"amount":10}}`
	large := strings.Replace(small, `:10}`, `:500}`, 1)
	mcpCall := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_change","arguments":{"target_id":"db1","arguments":{"amount":10}}}}`

	forEachStore(t, func(t *testing.T, store firewall.Store, tenantID string) {
		for i, tc := range []struct {
			name string
			call func(ctx context.Context, t *testing.T, url string) error
		}{
			{"rest submit", func(ctx context.Context, t *testing.T, url string) error {
				_, _, err := discPost(ctx, t, url+"/v1/actions/submit", discCaller, small)
				return err
			}},
			{"mcp tool call", func(ctx context.Context, t *testing.T, url string) error {
				_, _, err := discPost(ctx, t, url+"/mcp", discCaller, mcpCall)
				return err
			}},
			{"console approval", func(ctx context.Context, t *testing.T, url string) error {
				_, body, err := discPost(context.Background(), t, url+"/v1/actions/submit", discCaller, large)
				var sub struct {
					ActionID string `json:"action_id"`
				}
				if json.Unmarshal([]byte(body), &sub); err != nil || sub.ActionID == "" {
					t.Errorf("submit: %s %v", body, err)
				}
				_, _, err = discPost(ctx, t, url+"/api/v1/intents/"+sub.ActionID+"/approve", discReviewer, `{"route_id":"secret_ops"}`)
				return err
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tenant := tenantID + "_" + string(rune('a'+i))
				exec := &slowExec{started: make(chan struct{}), release: make(chan struct{}), ctxErr: make(chan error, 1)}
				ts, svc := disconnectServer(t, store, tenant, exec)
				ctx, hangUp := context.WithCancel(context.Background())
				defer hangUp()
				callErr := make(chan error, 1)
				go func() { callErr <- tc.call(ctx, t, ts.URL) }()
				select {
				case <-exec.started:
				case err := <-callErr:
					t.Fatalf("the call ended before it reached the executor: %v", err)
				}
				hangUp()
				if err := <-callErr; err == nil {
					t.Fatal("the client did not disconnect")
				}
				// Give the server time to notice; it cancels the request context.
				time.Sleep(200 * time.Millisecond)
				close(exec.release)
				if err := <-exec.ctxErr; err != nil {
					t.Errorf("the downstream call was canceled with the request: %v", err)
				}
				drainCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				if err := svc.Drain(drainCtx); err != nil {
					t.Fatal(err)
				}
				items, _, err := store.ListIntents(context.Background(), ports.ListIntentsFilter{TenantID: tenant, Limit: 10})
				if err != nil || len(items) != 1 {
					t.Fatalf("intents = %d, err = %v", len(items), err)
				}
				got, err := store.GetIntent(context.Background(), tenant, items[0].ActionID)
				if err != nil || got.State != staging.Succeeded || !strings.Contains(string(got.ResultPayload), "r_1") {
					t.Fatalf("state = %s, result = %s, err = %v", got.State, got.ResultPayload, err)
				}
			})
		}
	})
}

// The route name makes the store redact the restriction it belongs to.
func TestSelfApprovalForbiddenOnRedactedRoute(t *testing.T) {
	forEachStore(t, func(t *testing.T, store firewall.Store, tenantID string) {
		ts, _ := disconnectServer(t, store, tenantID, &mysqlFourEyesExec{})
		status, body, err := discPost(t.Context(), t, ts.URL+"/v1/actions/submit", discCaller,
			`{"tool":{"name":"run_change"},"target":{"type":"database","id":"db9"},"arguments":{"amount":500}}`)
		var sub struct {
			ActionID string `json:"action_id"`
		}
		if json.Unmarshal([]byte(body), &sub); err != nil || status != http.StatusAccepted {
			t.Fatalf("submit: %d %s %v", status, body, err)
		}
		approve := ts.URL + "/api/v1/intents/" + sub.ActionID + "/approve"
		if status, body, _ = discPost(t.Context(), t, approve, discRequester, `{"route_id":"secret_ops"}`); status != http.StatusForbidden || !strings.Contains(body, "SELF_APPROVAL_FORBIDDEN") {
			t.Fatalf("requester approved their own action: %d %s", status, body)
		}
		if status, body, _ = discPost(t.Context(), t, approve, discReviewer, `{"route_id":"secret_ops"}`); status != http.StatusOK || !strings.Contains(body, `"SUCCEEDED"`) {
			t.Fatalf("reviewer could not approve: %d %s", status, body)
		}
	})
}
