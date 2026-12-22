package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVersionSubcommand(t *testing.T) {
	var buf bytes.Buffer
	if err := run([]string{"version"}, nil, &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "action-firewall ") || !strings.Contains(buf.String(), "commit:") {
		t.Fatalf("unexpected version output: %q", buf.String())
	}
}

func TestDemoRejectsNonLoopbackByDefault(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:8080", true},
		{"localhost:8080", true},
		{"[::1]:8080", true},
		{"0.0.0.0:8080", false},
		{":8080", false},
		{"192.168.1.5:8080", false},
	} {
		if got := isLoopbackAddr(tc.addr); got != tc.want {
			t.Fatalf("isLoopbackAddr(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
	if err := runDemo([]string{"--addr", "0.0.0.0:18090"}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected demo mode to refuse binding to non-loopback address without --allow-remote")
	}
}

func demoDoJSON(h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	var rdr *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func fetchOrderRefundedAmount(t *testing.T, backendURL, factToken string) int64 {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"tenant_id":       "tenant_commerce",
		"target":          map[string]any{"type": "order", "id": "order_ok"},
		"requested_facts": []string{"refunded_amount"},
		"action_id":       "check_order_ok",
	})
	req, err := http.NewRequest(http.MethodPost, backendURL+"/facts", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+factToken)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("query demo backend facts: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("demo backend /facts returned HTTP %d", res.StatusCode)
	}
	var snap struct {
		Facts map[string]float64 `json:"facts"`
	}
	if err := json.NewDecoder(res.Body).Decode(&snap); err != nil {
		t.Fatal(err)
	}
	return int64(snap.Facts["refunded_amount"])
}

func TestDemoConcurrentTriggerAndResetConsistency(t *testing.T) {
	rt, err := buildDemoRuntime("")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()

	sessRec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/session", "", map[string]any{"role": "platform_admin"})
	if sessRec.Code != http.StatusOK {
		t.Fatalf("demo session = %d %s", sessRec.Code, sessRec.Body.String())
	}
	var sess struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(sessRec.Body.Bytes(), &sess); err != nil || sess.Token == "" {
		t.Fatalf("decode session token: %v body=%s", err, sessRec.Body.String())
	}
	tok := sess.Token

	// 1. Run 32 concurrent rounds of (allow_refund trigger || demo reset).
	// Each round must complete without deadlock, race, or split state.
	const rounds = 32
	for round := range rounds {
		// Ensure clean start for the round.
		if rec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/reset", tok, nil); rec.Code != http.StatusOK {
			t.Fatalf("round %d pre-reset = %d %s", round, rec.Code, rec.Body.String())
		}

		done := make(chan struct{})
		var trigCode, resetCode int
		go func() {
			defer close(done)
			var wg sync.WaitGroup
			start := make(chan struct{})
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				rec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/trigger", tok, map[string]any{"scenario_id": "allow_refund"})
				trigCode = rec.Code
			}()
			go func() {
				defer wg.Done()
				<-start
				rec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/reset", tok, nil)
				resetCode = rec.Code
			}()
			close(start)
			wg.Wait()
		}()

		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("round %d deadlocked during concurrent trigger + reset", round)
		}
		if trigCode != http.StatusOK || resetCode != http.StatusOK {
			t.Fatalf("round %d unexpected status: trigger=%d reset=%d", round, trigCode, resetCode)
		}

		// Inspect all 4 planes: intents, audit, stats, and downstream refunded_amount.
		var intentsResp struct {
			Total int64 `json:"total"`
		}
		if rec := demoDoJSON(rt.handler, http.MethodGet, "/api/v1/intents", tok, nil); rec.Code != http.StatusOK {
			t.Fatalf("round %d list intents = %d", round, rec.Code)
		} else {
			_ = json.Unmarshal(rec.Body.Bytes(), &intentsResp)
		}
		var auditResp struct {
			Total int `json:"total"`
		}
		if rec := demoDoJSON(rt.handler, http.MethodGet, "/api/v1/audit", tok, nil); rec.Code != http.StatusOK {
			t.Fatalf("round %d audit = %d", round, rec.Code)
		} else {
			_ = json.Unmarshal(rec.Body.Bytes(), &auditResp)
		}
		var statsResp struct {
			Total int64 `json:"total"`
			Eval  struct {
				TotalEvaluations int64   `json:"total_evaluations"`
				P50US            float64 `json:"p50_us"`
				P95US            float64 `json:"p95_us"`
				P99US            float64 `json:"p99_us"`
			} `json:"eval"`
		}
		if rec := demoDoJSON(rt.handler, http.MethodGet, "/api/v1/stats", tok, nil); rec.Code != http.StatusOK {
			t.Fatalf("round %d stats = %d", round, rec.Code)
		} else {
			_ = json.Unmarshal(rec.Body.Bytes(), &statsResp)
		}
		refunded := fetchOrderRefundedAmount(t, rt.backendURL, rt.factToken)

		if intentsResp.Total == 0 {
			// Reset happened AFTER trigger: downstream, audit, and eval stats MUST all be zero.
			if refunded != 0 || auditResp.Total != 0 || statsResp.Eval.TotalEvaluations != 0 ||
				statsResp.Eval.P50US != 0 || statsResp.Eval.P95US != 0 || statsResp.Eval.P99US != 0 {
				t.Fatalf("round %d split state after reset: intents=0 but refunded=%d audit=%d eval=%+v",
					round, refunded, auditResp.Total, statsResp.Eval)
			}
		} else {
			// Trigger happened AFTER reset: downstream must be refunded and audit/stats populated.
			if refunded != 499 || auditResp.Total == 0 || statsResp.Eval.TotalEvaluations == 0 {
				t.Fatalf("round %d inconsistent post-trigger state: intents=%d refunded=%d audit=%d eval=%+v",
					round, intentsResp.Total, refunded, auditResp.Total, statsResp.Eval)
			}
		}
	}

	// 2. Explicit P2-3 check: trigger populates eval stats, reset zeros counts & latencies.
	if rec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/reset", tok, nil); rec.Code != http.StatusOK {
		t.Fatalf("reset = %d", rec.Code)
	}
	if rec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/trigger", tok, map[string]any{"scenario_id": "allow_refund"}); rec.Code != http.StatusOK {
		t.Fatalf("trigger = %d", rec.Code)
	}
	var before struct {
		Eval struct {
			TotalEvaluations int64 `json:"total_evaluations"`
		} `json:"eval"`
	}
	_ = json.Unmarshal(demoDoJSON(rt.handler, http.MethodGet, "/api/v1/stats", tok, nil).Body.Bytes(), &before)
	if before.Eval.TotalEvaluations == 0 {
		t.Fatal("expected eval.total_evaluations > 0 after allow_refund")
	}
	if rec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/reset", tok, nil); rec.Code != http.StatusOK {
		t.Fatalf("post-trigger reset = %d", rec.Code)
	}
	var after struct {
		Total int64 `json:"total"`
		Eval  struct {
			TotalEvaluations int64            `json:"total_evaluations"`
			ByDecision       map[string]int64 `json:"by_decision"`
			P50US            float64          `json:"p50_us"`
			P95US            float64          `json:"p95_us"`
			P99US            float64          `json:"p99_us"`
		} `json:"eval"`
	}
	_ = json.Unmarshal(demoDoJSON(rt.handler, http.MethodGet, "/api/v1/stats", tok, nil).Body.Bytes(), &after)
	if after.Total != 0 || after.Eval.TotalEvaluations != 0 || len(after.Eval.ByDecision) != 0 ||
		after.Eval.P50US != 0 || after.Eval.P95US != 0 || after.Eval.P99US != 0 {
		t.Fatalf("expected stats fully cleared after demo reset, got %+v", after)
	}
}

func TestDemoIgnoresProductionTokenEnvVars(t *testing.T) {
	// 1. Malformed JSON in ACTION_FIREWALL_*_TOKENS must NOT prevent demo startup.
	t.Run("malformed_env_tokens_ignored", func(t *testing.T) {
		t.Setenv("ACTION_FIREWALL_CALLER_TOKENS", "{not-valid-json")
		t.Setenv("ACTION_FIREWALL_APPROVER_TOKENS", "{also-invalid")
		rt, err := buildDemoRuntime("")
		if err != nil {
			t.Fatalf("demo mode should ignore malformed production token env vars: %v", err)
		}
		defer rt.close()

		sessRec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/session", "", map[string]any{"role": "platform_admin"})
		if sessRec.Code != http.StatusOK {
			t.Fatalf("demo session failed: %d %s", sessRec.Code, sessRec.Body.String())
		}
	})

	// 2. Valid external tokens in ACTION_FIREWALL_*_TOKENS must be rejected (401)
	//    while built-in demo session and Playground work normally.
	t.Run("valid_env_tokens_rejected_in_demo", func(t *testing.T) {
		const (
			extCaller   = "prod-env-caller-token-0123456789"
			extApprover = "prod-env-approver-tok-0123456789"
		)
		t.Setenv("ACTION_FIREWALL_CALLER_TOKENS", `{"`+extCaller+`":{"tenant_id":"demo","actor":{"type":"user","id":"user_alice"}}}`)
		t.Setenv("ACTION_FIREWALL_APPROVER_TOKENS", `{"`+extApprover+`":{"approver_id":"prod_admin","tenant_id":"demo","allowed_routes":["*"],"can_manage":true}}`)

		rt, err := buildDemoRuntime("")
		if err != nil {
			t.Fatalf("demo mode startup failed with env tokens set: %v", err)
		}
		defer rt.close()

		if rec := demoDoJSON(rt.handler, http.MethodGet, "/api/v1/meta", extApprover, nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("external env approver token must be rejected with 401 in demo mode, got %d %s", rec.Code, rec.Body.String())
		}
		if rec := demoDoJSON(rt.handler, http.MethodPost, "/v1/actions/submit", extCaller, map[string]any{
			"tool":      map[string]any{"name": "refund_order", "version": "1"},
			"target":    map[string]any{"type": "order", "id": "order_ok"},
			"arguments": map[string]any{"amount": 100, "currency": "CNY"},
		}); rec.Code != http.StatusUnauthorized {
			t.Fatalf("external env caller token must be rejected with 401 in demo mode, got %d %s", rec.Code, rec.Body.String())
		}

		// Built-in demo session and Playground trigger still work 100%.
		sessRec := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/session", "", map[string]any{"role": "platform_admin"})
		if sessRec.Code != http.StatusOK {
			t.Fatalf("demo session failed: %d %s", sessRec.Code, sessRec.Body.String())
		}
		var sess struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(sessRec.Body.Bytes(), &sess)
		if rec := demoDoJSON(rt.handler, http.MethodGet, "/api/v1/meta", sess.Token, nil); rec.Code != http.StatusOK {
			t.Fatalf("demo meta failed: %d %s", rec.Code, rec.Body.String())
		}
		trig := demoDoJSON(rt.handler, http.MethodPost, "/api/v1/demo/trigger", sess.Token, map[string]any{"scenario_id": "allow_refund"})
		if trig.Code != http.StatusOK || !strings.Contains(trig.Body.String(), `"SUCCEEDED"`) {
			t.Fatalf("demo trigger failed: %d %s", trig.Code, trig.Body.String())
		}
	})
}
