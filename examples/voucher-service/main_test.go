package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/api"
	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/mysqltest"
	"github.com/ZhangX-Byte/action-firewall/internal/worker"
	"github.com/ZhangX-Byte/action-firewall/sdk"
)

const (
	secret    = "voucher-credential-0123456789-0123456789"
	factToken = "voucher-facts-0123456789"
)

// newMySQL needs ACTION_FIREWALL_MYSQL_DSN and is skipped without it.
func newMySQL(t *testing.T) *mysqlStore {
	t.Helper()
	s, err := openMySQL(t.Context(), mysqltest.Empty(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.db.Close() })
	for id, problems := range map[string]string{"cust_1": `["late_delivery"]`, "cust_2": `["damaged","late_delivery"]`} {
		if _, err := s.db.ExecContext(t.Context(), `INSERT INTO customers (tenant_id, id, version, active, problems) VALUES ('shop', ?, 1, TRUE, ?)`, id, problems); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func (s *mysqlStore) count(t *testing.T) (n int) {
	t.Helper()
	if err := s.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM vouchers`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The whole way: the client of the SDK, the real API and worker of the gateway, the bundle of
// this directory and this service.
func TestVouchersThroughTheGateway(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		s := newMemoryStore()
		throughTheGateway(t, s, func() int { return s.sent })
	})
	t.Run("mysql", func(t *testing.T) {
		s := newMySQL(t)
		throughTheGateway(t, s, func() int { return s.count(t) })
	})
}

func throughTheGateway(t *testing.T, s store, sent func() int) {
	k, err := sdk.NewKeys(secret, "")
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newHandler(s, k, factToken)
	if err != nil {
		t.Fatal(err)
	}
	service := httptest.NewServer(handler)
	defer service.Close()
	client := gateway(t, service.URL)

	submit := func(customer, reason string, amount int) sdk.ActionStatus {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		status, err := client.Submit(ctx, sdk.Action{Tool: sdk.Tool{Name: "send_voucher"}, Target: sdk.Target{Type: "customer", ID: customer},
			Arguments: map[string]any{"amount": amount, "reason": reason}})
		if err == nil && !status.Terminal && status.State != sdk.StatePendingApproval {
			replayed := status.Replayed
			status, err = client.Wait(ctx, status.ActionID)
			status.Replayed = replayed
		}
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	first := submit("cust_1", "late_delivery", 80)
	if first.State != sdk.StateSucceeded || !strings.Contains(string(first.Result), `"V-1"`) || sent() != 1 {
		t.Fatalf("first = %+v %s, %d sent", first, first.Result, sent())
	}
	if again := submit("cust_1", "late_delivery", 80); !again.Replayed || again.ActionID != first.ActionID || sent() != 1 {
		t.Errorf("again = %+v, %d sent", again, sent())
	}
	if wrong := submit("cust_1", "damaged", 80); wrong.State != sdk.StateRejected || wrong.Reason != "NO_REASON_FOR_VOUCHER" || !wrong.Terminal {
		t.Errorf("wrong reason = %+v", wrong)
	}
	if large := submit("cust_2", "damaged", 300); large.State != sdk.StatePendingApproval || len(large.ApprovalRoutes) != 2 || large.ExpiresAt == nil {
		t.Errorf("large = %+v", large)
	}
	var refused *sdk.Error
	if _, err := client.Submit(t.Context(), sdk.Action{Tool: sdk.Tool{Name: "something_else"}, Target: sdk.Target{Type: "customer", ID: "cust_1"}, Arguments: struct{}{}}); !errors.As(err, &refused) || refused.HTTPStatus != http.StatusNotFound {
		t.Errorf("unknown tool: %v", err)
	}
	if _, err := client.Status(t.Context(), "act_nobody"); !errors.As(err, &refused) || refused.Code != "not_found" {
		t.Errorf("unknown action: %v", err)
	}
	if n := sent(); n != 1 {
		t.Errorf("%d vouchers", n)
	}
}

// gateway runs API and worker with the bundle of this directory for a service at url.
func gateway(t *testing.T, url string) *sdk.Client {
	t.Helper()
	bundles, err := bundle.Load("actions", bundle.Options{CheckSecret: func(string) error { return nil }})
	if err != nil || len(bundles) != 1 {
		t.Fatal(len(bundles), err)
	}
	b := bundles[0]
	here := func(endpoint string) string {
		path, ok := strings.CutPrefix(endpoint, "http://127.0.0.1:9100")
		if !ok {
			t.Fatalf("%s is not this service", endpoint)
		}
		return url + path
	}
	ring, err := keys.NewRing([]byte(secret), nil)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := firewall.New(firewall.Config{Store: memory.New(), IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"), Queued: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterBundle(b,
		facts.HTTPProvider{Endpoint: here(b.Facts.Endpoint), Token: factToken, Protocol: b.Facts.Protocol, SendArguments: b.Facts.SendArguments,
			Rules: facts.Rules{MaxAge: b.Facts.MaxAge, MaxSkew: 5 * time.Second, RequireAll: true}},
		executor.HTTPQueryExecutor{HTTPExecutor: executor.HTTPExecutor{Endpoint: here(b.Executor.Endpoint)}, QueryEndpoint: here(b.Executor.QueryEndpoint), VerifiesCredential: true},
		ring); err != nil {
		t.Fatal(err)
	}
	callers, err := identity.NewStaticAPIKeys(map[string]identity.Binding{"caller-token-0123456789": {TenantID: "shop",
		Actor: envelope.Principal{Type: "user", ID: "mia"}, Agent: &envelope.Principal{Type: "agent", ID: "support-agent"}}})
	if err != nil {
		t.Fatal(err)
	}
	approvers, err := identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{
		"approver-token-0123456789": {ApproverID: "lead", TenantID: "shop", AllowedRoutes: []string{"support_lead"}},
		"finance-token-0123456789":  {ApproverID: "finance", TenantID: "shop", AllowedRoutes: []string{"finance"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	server, err := api.New(api.Options{Service: svc, CallerAuth: callers, ApproverAuth: approvers})
	if err != nil {
		t.Fatal(err)
	}
	w, err := worker.New(worker.Config{Engine: svc})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	running.Go(func() { w.Run(ctx) })
	srv := httptest.NewServer(server.Handler())
	t.Cleanup(func() { srv.Close(); cancel(); running.Wait() })
	client, err := sdk.NewClient(srv.URL, "caller-token-0123456789", nil)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func record(attempt string, expires time.Time) sdk.Record {
	return sdk.Record{TenantID: "shop", IdempotencyKey: "key_1", AttemptID: attempt, ActionID: "act_1", ActionHash: "hash_1", ExpiresAt: expires, State: sdk.InProgress}
}

// The rules of sdk.Ledger, for the one of the SDK and that of this service.
func TestLedgers(t *testing.T) {
	t.Run("memory", func(t *testing.T) { testLedger(t, newMemoryStore()) })
	t.Run("mysql", func(t *testing.T) { testLedger(t, newMySQL(t)) })
}

func testLedger(t *testing.T, l sdk.Ledger) {
	ctx, soon := t.Context(), time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond)
	find := func() sdk.Record {
		t.Helper()
		r, found, err := l.Find(ctx, "shop", "key_1")
		if err != nil || !found {
			t.Fatal(found, err)
		}
		return r
	}
	if _, found, err := l.Find(ctx, "shop", "key_1"); found || err != nil {
		t.Fatal(found, err)
	}
	var begun atomic.Int32
	var all sync.WaitGroup
	for range 8 {
		all.Go(func() {
			r, first, err := l.Begin(ctx, record("att_1", soon))
			if err != nil || r.AttemptID != "att_1" || r.State != sdk.InProgress {
				t.Errorf("begin = %+v, %v", r, err)
			}
			if first {
				begun.Add(1)
			}
		})
	}
	all.Wait()
	if begun.Load() != 1 {
		t.Errorf("%d have begun", begun.Load())
	}
	if r, first, err := l.Begin(ctx, record("att_2", soon)); first || err != nil || r.AttemptID != "att_1" {
		t.Errorf("another attempt while one runs = %+v, %v, %v", r, first, err)
	}
	end := func(attempt string, state sdk.RecordState, reason, detail string) {
		t.Helper()
		r := record(attempt, soon)
		r.State, r.Reason, r.Detail = state, reason, json.RawMessage(detail)
		if err := l.Finish(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	end("att_2", sdk.Applied, "", `{}`)
	if r := find(); r.State != sdk.InProgress || !r.ExpiresAt.Equal(soon) || r.ActionID != "act_1" || r.ActionHash != "hash_1" {
		t.Errorf("another attempt has ended this one: %+v", r)
	}
	end("att_1", sdk.Refused, "blocked", "")
	if r, first, err := l.Begin(ctx, record("att_1", soon)); first || err != nil || r.State != sdk.Refused || r.Reason != "blocked" {
		t.Errorf("the refused attempt again = %+v, %v, %v", r, first, err)
	}
	if r, first, err := l.Begin(ctx, record("att_0", soon.Add(-time.Second))); first || err != nil || r.AttemptID != "att_1" {
		t.Errorf("a late copy of a former attempt = %+v, %v, %v", r, first, err)
	}
	if _, first, err := l.Begin(ctx, record("att_2", soon.Add(time.Second))); !first || err != nil {
		t.Errorf("a new attempt after a refusal: %v, %v", first, err)
	}
	if r := find(); r.AttemptID != "att_2" || r.State != sdk.InProgress || r.Reason != "" {
		t.Errorf("record = %+v", r)
	}
	end("att_2", sdk.Applied, "", `{"voucher":"V-1"}`)
	end("att_2", sdk.Refused, "late", "")
	var detail map[string]string
	if r := find(); r.State != sdk.Applied || json.Unmarshal(r.Detail, &detail) != nil || detail["voucher"] != "V-1" {
		t.Errorf("record = %+v %s", r, r.Detail)
	}
	if r, first, err := l.Begin(ctx, record("att_3", soon)); first || err != nil || r.State != sdk.Applied {
		t.Errorf("a new attempt after a success = %+v, %v, %v", r, first, err)
	}
}

// A crash between Begin and send leaves a record that nobody ends. It is closed after the
// expiry, and an execution that comes back to life then sends nothing.
func TestAnAbandonedExecution(t *testing.T) {
	s := newMySQL(t)
	ctx := t.Context()
	e := sdk.Execution{TenantID: "shop", IdempotencyKey: "key_1", AttemptID: "att_1", ActionID: "act_1", FactVersion: "1", Target: sdk.Target{Type: "customer", ID: "cust_1"}}
	if _, first, err := s.Begin(ctx, record("att_1", time.Now().Add(-2*time.Minute))); !first || err != nil {
		t.Fatal(first, err)
	}
	if r, _, err := s.Find(ctx, "shop", "key_1"); err != nil || r.State != sdk.Refused {
		t.Errorf("record = %+v, %v", r, err)
	}
	if _, err := s.send(ctx, e, 80, "late_delivery"); err == nil || s.count(t) != 0 {
		t.Errorf("sent after all: %v, %d", err, s.count(t))
	}
	if _, first, err := s.Begin(ctx, record("att_2", time.Now().Add(time.Minute))); !first || err != nil {
		t.Fatal(first, err)
	}
	e.AttemptID, e.FactVersion = "att_2", "9"
	if _, err := s.send(ctx, e, 80, "late_delivery"); !errors.Is(err, sdk.ErrVersionConflict) {
		t.Errorf("another version: %v", err)
	}
	e.FactVersion = "1"
	if _, err := s.send(ctx, e, 80, "late_delivery"); err != nil || s.count(t) != 1 {
		t.Errorf("send: %v, %d", err, s.count(t))
	}
	if r, _, err := s.Find(ctx, "shop", "key_1"); err != nil || r.State != sdk.Applied || !strings.Contains(string(r.Detail), "V-") {
		t.Errorf("record = %+v, %v", r, err)
	}
}
