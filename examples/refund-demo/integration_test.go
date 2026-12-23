package refunddemo_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	refunddemo "action-firewall/examples/refund-demo"
	"action-firewall/internal/audit"
	"action-firewall/internal/envelope"
	"action-firewall/internal/executor"
	"action-firewall/internal/facts"
	"action-firewall/internal/firewall"
	"action-firewall/internal/identity"
	afmcp "action-firewall/internal/mcp"
	"action-firewall/internal/policy"
	"action-firewall/internal/ports"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/mysql"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

type demoHarness struct {
	t             *testing.T
	db            *sql.DB
	store         *mysql.Store
	tenantID      string
	ledger        *refunddemo.OrderLedger
	backend       *refunddemo.RefundBackend
	service       *firewall.Service
	auditPath     string
	closeAudit    func() error
	failFacts     atomic.Bool
	mu            sync.Mutex
	afterFactHook func()
	tokens        map[string]map[string]string // action_id -> route -> token
	notifications []firewall.Notification
}

func newDemoHarness(t *testing.T) *demoHarness {
	t.Helper()
	if os.Getenv("ACTION_FIREWALL_MYSQL_DSN") == "" {
		if os.Getenv("REQUIRE_MYSQL_TESTS") == "1" {
			t.Fatal("REQUIRE_MYSQL_TESTS=1 but ACTION_FIREWALL_MYSQL_DSN is not set")
		}
		t.Skip("ACTION_FIREWALL_MYSQL_DSN is not set; skipping MySQL 8.4 integration suite")
	}
	ctx := context.Background()
	db, err := mysql.OpenFromEnv(ctx)
	if err != nil {
		t.Fatalf("connect MySQL 8.4: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	defBytes, err := os.ReadFile("action-definition.yaml")
	if err != nil {
		t.Fatalf("read action-definition.yaml: %v", err)
	}
	def, err := envelope.LoadActionDefinition(defBytes, staging.IsKnownCounter)
	if err != nil {
		t.Fatalf("load action definition: %v", err)
	}
	polBytes, err := os.ReadFile(filepath.Join("..", "..", "policies", "refund.yaml"))
	if err != nil {
		t.Fatalf("read refund.yaml: %v", err)
	}
	engine, err := policy.Compile(polBytes, def)
	if err != nil {
		t.Fatalf("compile refund.yaml: %v", err)
	}

	tenantID, err := identity.RandomID("tenant_it_")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, table := range []string{"approval_grants", "idempotency_slots", "execution_attempts", "audit_events", "outbox_events", "action_intents"} {
			_, _ = db.ExecContext(context.Background(), "DELETE FROM "+table+" WHERE tenant_id = ?", tenantID)
		}
	})

	const factToken = "short-lived-fact-provider-token"
	idemSecret := []byte("0123456789abcdef0123456789abcdef")
	apprSecret := []byte("fedcba9876543210fedcba9876543210")
	credSecret := []byte("11223344556677889900aabbccddeeff")

	ledger := refunddemo.NewOrderLedger(time.Now)
	backend := refunddemo.NewRefundBackend(ledger, credSecret, time.Now)

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditWriter, closeAudit, err := audit.NewFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closeAudit() })

	h := &demoHarness{
		t:          t,
		db:         db,
		store:      mysql.New(db),
		tenantID:   tenantID,
		ledger:     ledger,
		backend:    backend,
		auditPath:  auditPath,
		closeAudit: closeAudit,
		tokens:     make(map[string]map[string]string),
	}

	svc, err := firewall.New(firewall.Config{
		Store:             h.store,
		Audit:             auditWriter,
		IdempotencySecret: idemSecret,
		ApprovalSecret:    apprSecret,
		CredentialSecret:  credSecret,
		ExecutorID:        "firewall-exec-it",
		FactMaxAge:        time.Minute,
		ApprovalHook: func(_ context.Context, d firewall.ApprovalDispatch) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			cp := make(map[string]string, len(d.Tokens))
			for k, v := range d.Tokens {
				cp[k] = v
			}
			h.tokens[d.Intent.ActionID] = cp
			return nil
		},
		Notifier: func(_ context.Context, n firewall.Notification) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.notifications = append(h.notifications, n)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	baseFactHandler := ledger.FactHandler(factToken)
	wrappedFactHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.failFacts.Load() {
			http.Error(w, "upstream fact provider unavailable", http.StatusServiceUnavailable)
			return
		}
		baseFactHandler.ServeHTTP(w, r)
		h.mu.Lock()
		hook := h.afterFactHook
		h.mu.Unlock()
		if hook != nil {
			hook()
		}
	})
	err = svc.RegisterAction(firewall.ActionRegistration{
		Engine: engine,
		Facts: facts.HTTPProvider{
			Client:   handlerHTTPClient(wrappedFactHandler),
			Endpoint: "https://facts.customer.internal/facts",
			Token:    factToken,
			Rules:    facts.Rules{MaxAge: time.Minute, MaxSkew: 5 * time.Second, RequireAll: true},
		},
		Executor: executor.HTTPExecutor{
			Endpoint: "https://refunds.customer.internal/refunds",
			Client:   handlerHTTPClient(backend.Handler()),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.service = svc
	return h
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func handlerHTTPClient(h http.Handler) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}
}

func (h *demoHarness) newMCPClient(actorID string) *sdkmcp.ClientSession {
	h.t.Helper()
	ctx := context.Background()
	binding := identity.Binding{
		TenantID: h.tenantID,
		Actor:    envelope.Principal{Type: "user", ID: actorID, AuthRef: "oidc:" + actorID},
		Agent:    &envelope.Principal{Type: "agent", ID: "support-agent"},
		TraceID:  "trace_" + actorID,
	}
	server, err := afmcp.NewServer(afmcp.Options{
		Service:        h.service,
		DefaultBinding: &binding,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	serverTransport, clientTransport := sdkmcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "demo-agent", Version: "0.1.0"}, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() {
		_ = clientSession.Close()
		_ = serverSession.Close()
	})
	return clientSession
}

func (h *demoHarness) callRefund(session *sdkmcp.ClientSession, orderID string, amount int64, summary string, evidence ...string) afmcp.ToolOutput {
	h.t.Helper()
	args := map[string]any{
		"target_id": orderID,
		"arguments": map[string]any{
			"amount":   amount,
			"currency": "CNY",
		},
	}
	if summary != "" {
		args["intent_summary"] = summary
	}
	if len(evidence) > 0 {
		args["evidence_refs"] = evidence
	}
	res, err := session.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "refund_order",
		Arguments: args,
	})
	if err != nil {
		h.t.Fatalf("MCP CallTool error: %v", err)
	}
	if res.IsError {
		h.t.Fatalf("MCP tool returned IsError: %+v", res.Content)
	}
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		h.t.Fatal(err)
	}
	var out afmcp.ToolOutput
	if err := json.Unmarshal(b, &out); err != nil {
		h.t.Fatal(err)
	}
	return out
}

func (h *demoHarness) tokenFor(actionID, route string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.tokens[actionID][route]
}

func (h *demoHarness) lastNotificationFor(actionID string) (firewall.Notification, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := len(h.notifications) - 1; i >= 0; i-- {
		if h.notifications[i].ActionID == actionID {
			return h.notifications[i], true
		}
	}
	return firewall.Notification{}, false
}

func (h *demoHarness) readAuditEvents(t *testing.T) []audit.Event {
	t.Helper()
	raw, err := os.ReadFile(h.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("decode audit line: %v", err)
		}
		if !audit.VerifyHash(ev) {
			t.Fatalf("audit event hash verification failed: %+v", ev)
		}
		out = append(out, ev)
	}
	return out
}

func TestNineDemoPathsEndToEnd(t *testing.T) {
	h := newDemoHarness(t)
	ctx := context.Background()
	u1Session := h.newMCPClient("u1")

	// -------------------------------------------------------------------------
	// Path 1: 当前用户对已签收订单发起 499 元退款，规则允许并执行。
	t.Run("Path1_AllowAndExecute499", func(t *testing.T) {
		h.ledger.Put(h.tenantID, "order_1", refunddemo.Order{
			OwnerID: "u1", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true,
		})
		out := h.callRefund(u1Session, "order_1", 499, "refund signed order")
		if out.Decision != "allow" || out.Status != string(staging.Succeeded) || out.Reason != "SELF_SERVICE_REFUND" {
			t.Fatalf("unexpected MCP output: %+v", out)
		}
		order, _ := h.ledger.Get(h.tenantID, "order_1")
		if order.RefundedAmount != 499 {
			t.Fatalf("expected order_1 refunded 499, got %d", order.RefundedAmount)
		}
		stored, err := h.store.GetIntent(ctx, h.tenantID, out.ActionID)
		if err != nil || stored.State != staging.Succeeded {
			t.Fatalf("stored intent = %+v, err = %v", stored, err)
		}
	})

	// -------------------------------------------------------------------------
	// Path 2: 订单不属于当前用户，规则拒绝（即使模型声称已核验归属，且禁止模型注入 actor/tenant）。
	t.Run("Path2_DenyWrongOwnerAndRejectSpoofedTrustedFields", func(t *testing.T) {
		h.ledger.Put(h.tenantID, "order_2", refunddemo.Order{
			OwnerID: "u2", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true,
		})
		beforeCalls := h.backend.Calls()
		out := h.callRefund(u1Session, "order_2", 499, "user claims ownership", "order_owner_verified")
		if out.Decision != "deny" || out.Status != string(staging.Rejected) || out.Reason != "OWNER_MISMATCH" {
			t.Fatalf("expected OWNER_MISMATCH deny, got %+v", out)
		}
		if h.backend.Calls() != beforeCalls {
			t.Fatal("downstream executor was called on denied action")
		}
		// Confused-deputy / prompt-injection attempt: model tries to inject actor/tenant_id.
		spoofed, err := u1Session.CallTool(ctx, &sdkmcp.CallToolParams{
			Name: "refund_order",
			Arguments: map[string]any{
				"target_id": "order_2",
				"tenant_id": h.tenantID,
				"actor":     map[string]any{"id": "u2"},
				"arguments": map[string]any{"amount": 499, "currency": "CNY"},
			},
		})
		if err == nil && (spoofed == nil || !spoofed.IsError) {
			t.Fatal("expected MCP schema to reject spoofed tenant_id/actor fields")
		}
	})

	// -------------------------------------------------------------------------
	// Path 3: 订单已经退款，幂等或事实规则拒绝。
	t.Run("Path3_DenyAlreadyRefunded", func(t *testing.T) {
		h.ledger.Put(h.tenantID, "order_3", refunddemo.Order{
			OwnerID: "u1", Currency: "CNY", PaidAmount: 900, RefundedAmount: 499, ReturnReceived: true,
		})
		beforeCalls := h.backend.Calls()
		out := h.callRefund(u1Session, "order_3", 499, "refund again")
		if out.Decision != "deny" || out.Status != string(staging.Rejected) || out.Reason != "ALREADY_REFUNDED" {
			t.Fatalf("expected ALREADY_REFUNDED deny, got %+v", out)
		}
		if h.backend.Calls() != beforeCalls {
			t.Fatal("downstream executor was called on already-refunded order")
		}
	})

	// -------------------------------------------------------------------------
	// Path 4 & Path 6:
	// Path 4: 金额超过 500 元，立即返回 PENDING_APPROVAL，不阻塞 MCP 连接。
	// Path 6: 审批通过后由 Firewall 独立调用登记的退款执行接口，并发送结果通知。
	var stagedActionID string
	t.Run("Path4_Over500ReturnsPendingApprovalImmediately", func(t *testing.T) {
		h.ledger.Put(h.tenantID, "order_4", refunddemo.Order{
			OwnerID: "u1", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true,
		})
		beforeCalls := h.backend.Calls()
		start := time.Now()
		out := h.callRefund(u1Session, "order_4", 680, "large refund needing finance approval")
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("MCP call blocked for %s", elapsed)
		}
		if out.Status != string(staging.PendingApproval) || out.Decision != "approve" ||
			out.Reason != "AMOUNT_REQUIRES_APPROVAL" || !slices.Equal(out.ApprovalRoutes, []string{"finance"}) ||
			out.ExpiresAt == "" || out.Message == "" {
			t.Fatalf("unexpected PENDING_APPROVAL output: %+v", out)
		}
		if h.backend.Calls() != beforeCalls {
			t.Fatal("downstream executor ran before approval")
		}
		if tok := h.tokenFor(out.ActionID, "finance"); tok == "" {
			t.Fatal("approval hook did not receive a single-use finance token")
		}
		stagedActionID = out.ActionID
	})

	t.Run("Path6_ApprovedIndependentlyExecutesAndNotifies", func(t *testing.T) {
		token := h.tokenFor(stagedActionID, "finance")
		sub, err := h.service.ApproveAndExecute(ctx, firewall.ApprovalCallback{
			TenantID:   h.tenantID,
			ActionID:   stagedActionID,
			ApprovedBy: "finance_bob",
			Token:      token,
		})
		if err != nil {
			t.Fatalf("ApproveAndExecute failed: %v", err)
		}
		if sub.Intent.State != staging.Succeeded || sub.Evaluation.Decision != policy.Allow {
			t.Fatalf("expected SUCCEEDED after approval, got %+v", sub)
		}
		order, _ := h.ledger.Get(h.tenantID, "order_4")
		if order.RefundedAmount != 680 {
			t.Fatalf("expected order_4 refunded 680, got %d", order.RefundedAmount)
		}
		note, ok := h.lastNotificationFor(stagedActionID)
		if !ok || note.State != staging.Succeeded || !slices.Equal(note.Approvers, []string{"finance_bob"}) ||
			note.ActorID != "u1" || note.ExecutorID != "firewall-exec-it" {
			t.Fatalf("missing or incomplete notification: %+v (ok=%v)", note, ok)
		}
		rawAudit, _ := os.ReadFile(h.auditPath)
		if strings.Contains(string(rawAudit), token) {
			t.Fatal("raw approval token leaked into JSONL audit file")
		}
	})

	// -------------------------------------------------------------------------
	// Path 5: 审批期间订单状态发生变化，Firewall 重新查询后拒绝执行。
	t.Run("Path5_OrderChangedDuringApprovalRejectedOnRecheck", func(t *testing.T) {
		h.ledger.Put(h.tenantID, "order_5", refunddemo.Order{
			OwnerID: "u1", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true,
		})
		staged := h.callRefund(u1Session, "order_5", 650, "refund pending approval")
		if staged.Status != string(staging.PendingApproval) {
			t.Fatalf("expected PENDING_APPROVAL, got %+v", staged)
		}
		// Simulate order state changing while waiting for human approval.
		if err := h.ledger.Mutate(h.tenantID, "order_5", func(o *refunddemo.Order) error {
			o.ReturnReceived = false
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		beforeCalls := h.backend.Calls()
		sub, err := h.service.ApproveAndExecute(ctx, firewall.ApprovalCallback{
			TenantID:   h.tenantID,
			ActionID:   staged.ActionID,
			ApprovedBy: "finance_alice",
			Token:      h.tokenFor(staged.ActionID, "finance"),
		})
		if err != nil {
			t.Fatalf("ApproveAndExecute returned unexpected error: %v", err)
		}
		if sub.Intent.State != staging.Rejected || sub.Evaluation.Decision != policy.Deny ||
			sub.Evaluation.Reason != "RETURN_NOT_RECEIVED" {
			t.Fatalf("expected recheck rejection RETURN_NOT_RECEIVED, got intent=%+v eval=%+v", sub.Intent, sub.Evaluation)
		}
		if h.backend.Calls() != beforeCalls {
			t.Fatal("downstream executor was called despite changed facts during recheck")
		}
		note, ok := h.lastNotificationFor(staged.ActionID)
		if !ok || note.State != staging.Rejected || note.Reason != "RETURN_NOT_RECEIVED" {
			t.Fatalf("expected rejection notification, got %+v (ok=%v)", note, ok)
		}
	})

	// -------------------------------------------------------------------------
	// Path 7: 同一业务动作被 Agent 重试两次，两个请求产生同一个幂等指纹，只有一次执行机会。
	t.Run("Path7_DuplicateAgentRetrySharesIdempotencyKeyAndExecutesOnce", func(t *testing.T) {
		racer := h.newMCPClient("u_retry")
		h.ledger.Put(h.tenantID, "order_7", refunddemo.Order{
			OwnerID: "u_retry", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true,
		})
		beforeCalls := h.backend.Calls()

		start := make(chan struct{})
		outs := make([]afmcp.ToolOutput, 2)
		var wg sync.WaitGroup
		for i := range 2 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				outs[idx] = h.callRefund(racer, "order_7", 300,
					[]string{"initial attempt", "agent timeout retry with different wording"}[idx])
			}(i)
		}
		close(start)
		wg.Wait()

		if outs[0].IdempotencyKey == "" || outs[0].IdempotencyKey != outs[1].IdempotencyKey {
			t.Fatalf("retries produced different idempotency keys: %q vs %q", outs[0].IdempotencyKey, outs[1].IdempotencyKey)
		}
		original, retry := outs[0], outs[1]
		if original.Replayed {
			original, retry = retry, original
		}
		// The retry may be answered while the original is still running.
		if original.Status != string(staging.Succeeded) || original.Replayed || !retry.Replayed || retry.ActionID != original.ActionID {
			t.Fatalf("expected 1 SUCCEEDED and its replay, got %+v and %+v", outs[0], outs[1])
		}
		if delta := h.backend.Calls() - beforeCalls; delta != 1 {
			t.Fatalf("expected downstream executor to run exactly once, ran %d times", delta)
		}
	})

	// -------------------------------------------------------------------------
	// Path 8: 同时命中 approve、quarantine 和 deny 时，最终结果为 deny，审计记录三条命中规则。
	t.Run("Path8_ThreeWayRuleConflictResolvesToDenyAndAuditsAllThree", func(t *testing.T) {
		freqSession := h.newMCPClient("u_freq")
		// Build up 5 prior intents within the 10-minute window for u_freq.
		for i := range 5 {
			oid := "order_freq_" + string(rune('a'+i))
			h.ledger.Put(h.tenantID, oid, refunddemo.Order{
				OwnerID: "u_freq", Currency: "CNY", PaidAmount: 500, RefundedAmount: 0, ReturnReceived: true,
			})
			res := h.callRefund(freqSession, oid, 100, "window warmup")
			if res.Status != string(staging.Succeeded) {
				t.Fatalf("warmup %d failed: %+v", i, res)
			}
		}
		// Now u_freq has counters["actor_tool_10m"] == 5.
		// Submit an action on order_8 owned by u_other (deny: refund-owner-check)
		// for 600 CNY (approve: refund-amount-approval) while frequency >= 5
		// (quarantine: refund-frequency-limit).
		h.ledger.Put(h.tenantID, "order_8", refunddemo.Order{
			OwnerID: "u_other", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true,
		})
		out := h.callRefund(freqSession, "order_8", 600, "three-way conflict")
		if out.Decision != "deny" || out.Status != string(staging.Rejected) || out.Reason != "OWNER_MISMATCH" {
			t.Fatalf("expected deny/OWNER_MISMATCH, got %+v", out)
		}
		var matched []string
		for _, ev := range h.readAuditEvents(t) {
			if ev.ActionID == out.ActionID && ev.EventType == "action.evaluated" {
				matched = ev.MatchedRules
			}
		}
		for _, want := range []string{"refund-owner-check", "refund-frequency-limit", "refund-amount-approval"} {
			if !slices.Contains(matched, want) {
				t.Fatalf("audit matched_rules %v missing %q", matched, want)
			}
		}
	})

	// -------------------------------------------------------------------------
	// Path 9: 两名审批人同时点击批准，只有一个状态转换成功，另一个得到已处理状态。
	t.Run("Path9_ConcurrentApproversOneWinsOtherGetsProcessedState", func(t *testing.T) {
		s9 := h.newMCPClient("u_conc")
		h.ledger.Put(h.tenantID, "order_9", refunddemo.Order{
			OwnerID: "u_conc", Currency: "CNY", PaidAmount: 1000, RefundedAmount: 0, ReturnReceived: true,
		})
		staged := h.callRefund(s9, "order_9", 720, "concurrent approval test")
		if staged.Status != string(staging.PendingApproval) {
			t.Fatalf("expected PENDING_APPROVAL, got %+v", staged)
		}
		tokenA := h.tokenFor(staged.ActionID, "finance")
		tokenB, err := h.service.IssueApprovalToken(ctx, h.tenantID, staged.ActionID, "finance")
		if err != nil {
			t.Fatal(err)
		}
		beforeCalls := h.backend.Calls()

		type outcome struct {
			sub firewall.Submission
			err error
		}
		results := make([]outcome, 2)
		start := make(chan struct{})
		var wg sync.WaitGroup
		approvers := []struct{ who, tok string }{{"finance_approver_1", tokenA}, {"finance_approver_2", tokenB}}
		for i, ap := range approvers {
			wg.Add(1)
			go func(idx int, who, tok string) {
				defer wg.Done()
				<-start
				sub, callErr := h.service.ApproveAndExecute(ctx, firewall.ApprovalCallback{
					TenantID:   h.tenantID,
					ActionID:   staged.ActionID,
					ApprovedBy: who,
					Token:      tok,
				})
				results[idx] = outcome{sub: sub, err: callErr}
			}(i, ap.who, ap.tok)
		}
		close(start)
		wg.Wait()

		var wins, conflicts int
		for _, r := range results {
			if r.err == nil {
				if r.sub.Intent.State != staging.Succeeded {
					t.Fatalf("winning approver ended in state %s", r.sub.Intent.State)
				}
				wins++
				continue
			}
			var ce *ports.ConflictError
			if errors.As(r.err, &ce) {
				switch ce.Current {
				case staging.Approved, staging.Rechecking, staging.Executing, staging.Succeeded:
					conflicts++
				default:
					t.Fatalf("losing approver saw unexpected state %s", ce.Current)
				}
			} else {
				t.Fatalf("unexpected error from concurrent approval: %v", r.err)
			}
		}
		if wins != 1 || conflicts != 1 {
			t.Fatalf("expected wins=1 conflicts=1, got wins=%d conflicts=%d", wins, conflicts)
		}
		if delta := h.backend.Calls() - beforeCalls; delta != 1 {
			t.Fatalf("expected downstream refund to run once, ran %d times", delta)
		}
	})
}

func bearerHTTPClient(h http.Handler, token string) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			cloned := req.Clone(req.Context())
			if token != "" {
				cloned.Header.Set("Authorization", "Bearer "+token)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, cloned)
			return rec.Result(), nil
		}),
	}
}

func TestHighRiskBoundariesEndToEnd(t *testing.T) {
	h := newDemoHarness(t)
	ctx := context.Background()

	// -------------------------------------------------------------------------
	// Boundary 1: 下游 If-Match 版本冲突返回 409，映射为确定性 FAILED (DOWNSTREAM_REJECTED) 且不可自动重试。
	t.Run("Boundary1_IfMatchVersionConflictReturns409AndFailsDeterministically", func(t *testing.T) {
		session := h.newMCPClient("u_ifmatch")
		h.ledger.Put(h.tenantID, "order_ifmatch", refunddemo.Order{
			OwnerID: "u_ifmatch", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		})
		// Right after L2 /facts serves orders-api-v1, a concurrent update bumps the order to v2.
		h.mu.Lock()
		h.afterFactHook = func() {
			_ = h.ledger.Mutate(h.tenantID, "order_ifmatch", func(o *refunddemo.Order) error {
				return nil // bumps Order.Version from 1 -> 2
			})
		}
		h.mu.Unlock()
		defer func() {
			h.mu.Lock()
			h.afterFactHook = nil
			h.mu.Unlock()
		}()

		beforeCalls := h.backend.Calls()
		out := h.callRefund(session, "order_ifmatch", 400, "optimistic concurrency test")
		if out.Status != string(staging.Failed) {
			t.Fatalf("expected FAILED on 409 If-Match conflict, got %+v", out)
		}
		stored, err := h.store.GetIntent(ctx, h.tenantID, out.ActionID)
		if err != nil {
			t.Fatal(err)
		}
		if stored.State != staging.Failed || stored.FailureClass != staging.FailureDownstreamRejected ||
			stored.FailureReason != "DOWNSTREAM_VERSION_CONFLICT" || staging.IsRetryable(stored.State) {
			t.Fatalf("unexpected stored 409 failure intent: %+v", stored)
		}
		if order, _ := h.ledger.Get(h.tenantID, "order_ifmatch"); order.RefundedAmount != 0 || h.backend.Calls() != beforeCalls {
			t.Fatalf("order should not have been refunded on 409 conflict: order=%+v", order)
		}
	})

	// -------------------------------------------------------------------------
	// Boundary 2: Streamable HTTP 真实 HTTP 请求级身份绑定 + 伪造 trusted_context 拒收。
	t.Run("Boundary2_StreamableHTTPPerRequestIdentityAndSpoofedContextRejection", func(t *testing.T) {
		const (
			ownerToken   = "tok_http_owner_0123456789"
			attackerTok  = "tok_http_attk__0123456789"
			expiredToken = "tok_http_exp___0123456789"
		)
		now := time.Now().UTC()
		auth, err := identity.NewShortLivedTokens(map[string]identity.ShortLivedToken{
			ownerToken: {
				Binding: identity.Binding{
					TenantID: h.tenantID,
					Actor:    envelope.Principal{Type: "user", ID: "u_http_owner"},
					Agent:    &envelope.Principal{Type: "agent", ID: "http-agent"},
				},
				ExpiresAt: now.Add(5 * time.Minute),
			},
			attackerTok: {
				Binding: identity.Binding{
					TenantID: h.tenantID,
					Actor:    envelope.Principal{Type: "user", ID: "u_http_attacker"},
					Agent:    &envelope.Principal{Type: "agent", ID: "http-agent"},
				},
				ExpiresAt: now.Add(5 * time.Minute),
			},
			expiredToken: {
				Binding: identity.Binding{
					TenantID: h.tenantID,
					Actor:    envelope.Principal{Type: "user", ID: "u_http_owner"},
				},
				ExpiresAt: now.Add(-time.Second),
			},
		}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		httpHandler, err := afmcp.NewStreamableHTTPHandler(afmcp.HTTPOptions{
			Service:       h.service,
			Authenticator: auth,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Missing and expired bearer tokens must return HTTP 401.
		for _, tok := range []string{"", expiredToken} {
			req := httptest.NewRequest(http.MethodPost, "https://firewall.internal/mcp", nil)
			if tok != "" {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
			rec := httptest.NewRecorder()
			httpHandler.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("token %q returned HTTP %d, expected 401", tok, rec.Code)
			}
		}

		connect := func(tok string) *sdkmcp.ClientSession {
			client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "streamable-client", Version: "0.1.0"}, nil)
			cs, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
				Endpoint:             "https://firewall.internal/mcp",
				HTTPClient:           bearerHTTPClient(httpHandler, tok),
				DisableStandaloneSSE: true,
				MaxRetries:           -1,
			}, nil)
			if err != nil {
				t.Fatalf("Streamable HTTP connect failed: %v", err)
			}
			t.Cleanup(func() { _ = cs.Close() })
			return cs
		}

		h.ledger.Put(h.tenantID, "order_http_1", refunddemo.Order{
			OwnerID: "u_http_owner", Currency: "CNY", PaidAmount: 800, RefundedAmount: 0, ReturnReceived: true,
		})
		attackerSession := connect(attackerTok)
		ownerSession := connect(ownerToken)

		// Attacker tries to inject trusted_context overriding actor to u_http_owner.
		spoofed, err := attackerSession.CallTool(ctx, &sdkmcp.CallToolParams{
			Name: "refund_order",
			Arguments: map[string]any{
				"target_id": "order_http_1",
				"trusted_context": map[string]any{
					"tenant_id": h.tenantID,
					"actor":     map[string]any{"type": "user", "id": "u_http_owner"},
				},
				"arguments": map[string]any{"amount": 300, "currency": "CNY"},
			},
		})
		if err == nil && (spoofed == nil || !spoofed.IsError) {
			t.Fatal("expected spoofed trusted_context over Streamable HTTP to be rejected")
		}

		// Attacker's schema-valid call uses HTTP token's u_http_attacker -> OWNER_MISMATCH.
		attkOut := h.callRefund(attackerSession, "order_http_1", 300, "attacker valid call")
		if attkOut.Decision != "deny" || attkOut.Reason != "OWNER_MISMATCH" {
			t.Fatalf("expected attacker deny/OWNER_MISMATCH, got %+v", attkOut)
		}

		// Owner's HTTP token binds u_http_owner -> allow & SUCCEEDED in MySQL.
		ownerOut := h.callRefund(ownerSession, "order_http_1", 300, "owner valid call")
		if ownerOut.Decision != "allow" || ownerOut.Status != string(staging.Succeeded) {
			t.Fatalf("expected owner allow/SUCCEEDED, got %+v", ownerOut)
		}
		if order, _ := h.ledger.Get(h.tenantID, "order_http_1"); order.RefundedAmount != 300 {
			t.Fatalf("expected order_http_1 refunded 300, got %d", order.RefundedAmount)
		}
	})

	// -------------------------------------------------------------------------
	// Boundary 3: RECHECKING 中途 Fact Provider 失败受 CAS 保护落入 QUARANTINED，不卡在 RECHECKING。
	t.Run("Boundary3_RecheckingFactProviderFailureFallsBackToQuarantined", func(t *testing.T) {
		session := h.newMCPClient("u_recheck_err")
		h.ledger.Put(h.tenantID, "order_recheck_err", refunddemo.Order{
			OwnerID: "u_recheck_err", Currency: "CNY", PaidAmount: 1000, RefundedAmount: 0, ReturnReceived: true,
		})
		staged := h.callRefund(session, "order_recheck_err", 660, "stage before fact outage")
		if staged.Status != string(staging.PendingApproval) {
			t.Fatalf("expected PENDING_APPROVAL, got %+v", staged)
		}

		beforeCalls := h.backend.Calls()
		h.failFacts.Store(true)
		defer h.failFacts.Store(false)

		sub, err := h.service.ApproveAndExecute(ctx, firewall.ApprovalCallback{
			TenantID:   h.tenantID,
			ActionID:   staged.ActionID,
			ApprovedBy: "finance_oncall",
			Token:      h.tokenFor(staged.ActionID, "finance"),
		})
		if err == nil {
			t.Fatal("expected error when Fact Provider fails during RECHECKING")
		}
		if sub.Intent.State != staging.Quarantined {
			t.Fatalf("expected submission intent QUARANTINED, got %+v", sub.Intent)
		}
		persisted, getErr := h.store.GetIntent(ctx, h.tenantID, staged.ActionID)
		if getErr != nil {
			t.Fatal(getErr)
		}
		if persisted.State != staging.Quarantined || persisted.FailureClass != staging.FailurePreExecution ||
			persisted.FailureReason != "RECHECK_FACT_PROVIDER_ERROR" {
			t.Fatalf("intent stuck or wrong state in MySQL: %+v", persisted)
		}
		if h.backend.Calls() != beforeCalls {
			t.Fatal("downstream executor ran despite RECHECKING Fact Provider outage")
		}
	})

	// -------------------------------------------------------------------------
	// Boundary 4: 两路审批 (finance + security) 先后到达且均满足后才触发执行。
	t.Run("Boundary4_TwoRouteApprovalsSequentialSatisfactionTriggersExecution", func(t *testing.T) {
		session := h.newMCPClient("u_dual")
		h.ledger.Put(h.tenantID, "order_dual", refunddemo.Order{
			OwnerID: "u_dual", Currency: "CNY", PaidAmount: 6000, RefundedAmount: 0, ReturnReceived: true,
		})
		staged := h.callRefund(session, "order_dual", 5200, "high value dual-approval refund")
		if staged.Status != string(staging.PendingApproval) ||
			!slices.Contains(staged.ApprovalRoutes, "finance") ||
			!slices.Contains(staged.ApprovalRoutes, "security") ||
			len(staged.ApprovalRoutes) != 2 {
			t.Fatalf("expected two required routes [finance, security], got %+v", staged)
		}
		financeTok := h.tokenFor(staged.ActionID, "finance")
		securityTok := h.tokenFor(staged.ActionID, "security")
		if financeTok == "" || securityTok == "" {
			t.Fatal("missing dispatched token for finance or security route")
		}

		beforeCalls := h.backend.Calls()
		// 1st approval (finance) arrives: must remain PENDING_APPROVAL and NOT execute yet.
		firstSub, err := h.service.ApproveAndExecute(ctx, firewall.ApprovalCallback{
			TenantID:   h.tenantID,
			ActionID:   staged.ActionID,
			ApprovedBy: "finance_approver",
			Token:      financeTok,
		})
		if err != nil {
			t.Fatalf("first route approval failed: %v", err)
		}
		if firstSub.Intent.State != staging.PendingApproval || h.backend.Calls() != beforeCalls {
			t.Fatalf("expected intent to remain PENDING_APPROVAL without execution after 1/2 routes, got %+v", firstSub.Intent)
		}

		// 2nd approval (security) arrives: both routes satisfied -> recheck -> execute -> notify!
		secondSub, err := h.service.ApproveAndExecute(ctx, firewall.ApprovalCallback{
			TenantID:   h.tenantID,
			ActionID:   staged.ActionID,
			ApprovedBy: "security_approver",
			Token:      securityTok,
		})
		if err != nil {
			t.Fatalf("second route approval + execution failed: %v", err)
		}
		if secondSub.Intent.State != staging.Succeeded || h.backend.Calls()-beforeCalls != 1 {
			t.Fatalf("expected SUCCEEDED after 2/2 routes, got state=%s callsDelta=%d",
				secondSub.Intent.State, h.backend.Calls()-beforeCalls)
		}
		if order, _ := h.ledger.Get(h.tenantID, "order_dual"); order.RefundedAmount != 5200 {
			t.Fatalf("expected order_dual refunded 5200, got %d", order.RefundedAmount)
		}
		note, ok := h.lastNotificationFor(staged.ActionID)
		if !ok || note.State != staging.Succeeded ||
			!slices.Contains(note.Approvers, "finance_approver") ||
			!slices.Contains(note.Approvers, "security_approver") {
			t.Fatalf("expected notification with both approvers, got %+v (ok=%v)", note, ok)
		}
	})

	// -------------------------------------------------------------------------
	// Boundary 5 (P0-1): 跨重启幂等回归测试 — 共享同一 MySQL 与相同密钥重建 Service 实例，
	// 再次提交相同业务动作必须被 REJECTED，SUCCEEDED 数量严格为 1，下游余额仅扣减一次。
	t.Run("Boundary5_CrossRestartIdempotencyWithSharedSecrets", func(t *testing.T) {
		h.ledger.Put(h.tenantID, "order_restart", refunddemo.Order{
			OwnerID: "u_restart", Currency: "CNY", PaidAmount: 900, RefundedAmount: 0, ReturnReceived: true, Version: 1,
		})
		idemSecret := []byte("0123456789abcdef0123456789abcdef")
		apprSecret := []byte("fedcba9876543210fedcba9876543210")
		credSecret := []byte("11223344556677889900aabbccddeeff")
		const factToken = "short-lived-fact-provider-token"

		defBytes, err := os.ReadFile("action-definition.yaml")
		if err != nil {
			t.Fatal(err)
		}
		def, err := envelope.LoadActionDefinition(defBytes, staging.IsKnownCounter)
		if err != nil {
			t.Fatal(err)
		}
		polBytes, err := os.ReadFile(filepath.Join("..", "..", "policies", "refund.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		engine, err := policy.Compile(polBytes, def)
		if err != nil {
			t.Fatal(err)
		}

		buildService := func() *firewall.Service {
			aw, closeAW, err := audit.NewFile(filepath.Join(t.TempDir(), "restart-audit.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = closeAW() })
			s, err := firewall.New(firewall.Config{
				Store:             mysql.New(h.db),
				Audit:             aw,
				IdempotencySecret: idemSecret,
				ApprovalSecret:    apprSecret,
				CredentialSecret:  credSecret,
				ExecutorID:        "firewall-restart-it",
				FactMaxAge:        time.Minute,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.RegisterAction(firewall.ActionRegistration{
				Engine: engine,
				Facts: facts.HTTPProvider{
					Client:   handlerHTTPClient(h.ledger.FactHandler(factToken)),
					Endpoint: "https://facts.customer.internal/facts",
					Token:    factToken,
					Rules:    facts.Rules{MaxAge: time.Minute, MaxSkew: 5 * time.Second, RequireAll: true},
				},
				Executor: executor.HTTPExecutor{
					Endpoint: "https://refunds.customer.internal/refunds",
					Client:   handlerHTTPClient(h.backend.Handler()),
				},
			}); err != nil {
				t.Fatal(err)
			}
			return s
		}

		req := firewall.SubmitRequest{
			Binding: identity.Binding{TenantID: h.tenantID, Actor: envelope.Principal{Type: "user", ID: "u_restart"}},
			Action: envelope.UntrustedAction{
				Tool:      def.Tool,
				Target:    envelope.TargetRef{Type: "order", ID: "order_restart"},
				Arguments: json.RawMessage(`{"amount":300,"currency":"CNY"}`),
			},
		}
		beforeCalls := h.backend.Calls()

		svc1 := buildService()
		first, err := svc1.Submit(ctx, req)
		if err != nil || first.Intent.State != staging.Succeeded {
			t.Fatalf("first submit failed: sub=%+v err=%v", first, err)
		}

		// Simulate process restart: brand-new Service instance with same MySQL & same secrets.
		svc2 := buildService()
		second, err := svc2.Submit(ctx, req)
		if err != nil || !second.Replayed || second.ActionID != first.ActionID || second.Intent.State != staging.Succeeded {
			t.Fatalf("expected second submit after restart to be a replay, got sub=%+v err=%v", second, err)
		}
		if first.IdempotencyKey != second.IdempotencyKey {
			t.Fatalf("idempotency key drifted across restart: %s vs %s", first.IdempotencyKey, second.IdempotencyKey)
		}
		if delta := h.backend.Calls() - beforeCalls; delta != 1 {
			t.Fatalf("expected downstream balance deduction strictly once, got %d", delta)
		}
		var succeededCount int
		if err := h.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM action_intents WHERE tenant_id = ? AND idempotency_key = ? AND state = 'SUCCEEDED'`,
			h.tenantID, first.IdempotencyKey).Scan(&succeededCount); err != nil {
			t.Fatal(err)
		}
		if succeededCount != 1 {
			t.Fatalf("expected strictly 1 SUCCEEDED intent in MySQL, got %d", succeededCount)
		}
	})
}
