package firewall_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/firewall"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect"
	"github.com/ZhangX-Byte/action-firewall/internal/inspect/mysqlsql"
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
	"github.com/ZhangX-Byte/action-firewall/internal/webhook"
)

// TestA05FivePlatformsRealHTTPPayloadsAndSummaryPrivacy verifies A05 end-to-end
// through real Service.Submit -> Outbox -> Worker Deliver -> notify.Dispatcher
// -> local HTTP mock receiver across all 5 notification platforms (Feishu,
// WeCom, DingTalk, Slack, Generic Webhook) and all 7 summary/privacy scenarios.
func TestA05FivePlatformsRealHTTPPayloadsAndSummaryPrivacy(t *testing.T) {
	def, pol := mustDefAndPolicy(t)
	platforms := []string{"feishu", "wecom", "dingtalk", "slack", "generic"}
	const (
		rawSummary    = "Customer dispute urgent summary"
		synToken      = "approval_token=af_syn_secret_987654"
		synBearer     = "Bearer syn_bearer_tok_123456"
		synDSN        = "root:superpass123@tcp(10.0.0.5:3306)/prod"
		fullDirtyText = rawSummary + " " + synToken + " " + synBearer + " " + synDSN
	)

	var mu sync.Mutex
	captured := map[string][][]byte{}
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		captured[r.URL.Path] = append(captured[r.URL.Path], body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	yes, no := true, false
	cfg := map[string]notify.ChannelConfig{}
	for _, p := range platforms {
		// 1. allow_summary=false
		cfg[p+"-deny-sum"] = notify.ChannelConfig{Type: p, URL: receiver.URL + "/" + p + "-deny-sum", Tenants: []string{"tenant_a"}, AllowSummary: &no}
		// 2. allow_summary=true + watch include_summary=false
		cfg[p+"-watch-no"] = notify.ChannelConfig{Type: p, URL: receiver.URL + "/" + p + "-watch-no", Tenants: []string{"tenant_a"}, AllowSummary: &yes}
		// 3. allow_summary=true + watch include_summary=true (allowed & redacted)
		cfg[p+"-allow-sum"] = notify.ChannelConfig{Type: p, URL: receiver.URL + "/" + p + "-allow-sum", Tenants: []string{"tenant_a"}, AllowSummary: &yes}
		// 4. coalesced conflict on same channel (one watch true + one watch false -> MUST omit summary)
		cfg[p+"-conflict"] = notify.ChannelConfig{Type: p, URL: receiver.URL + "/" + p + "-conflict", Tenants: []string{"tenant_a"}, AllowSummary: &yes}
	}
	// 5. tightened before worker send (starts allow_summary=true at submit, flipped to false before send)
	cfg["tighten-before-send"] = notify.ChannelConfig{Type: "generic", URL: receiver.URL + "/tighten-before-send", Tenants: []string{"tenant_a"}, AllowSummary: &yes}

	reg1, err := notify.NewRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	disp1 := notify.NewDispatcher(notify.DispatcherConfig{Registry: reg1})
	defer disp1.Close(context.Background())

	// 0. Fail-closed admission check: requesting include_summary=true on a channel with allow_summary=false is rejected!
	denySummaryWatch, err := watch.Compile([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: w-illegal-summary
    name: Illegal summary request
    severity: high
    fields: [action.arguments.sql]
    keywords: [update]
    notify:
      - { channel: generic-deny-sum, include_summary: true }
`), def)
	if err != nil {
		t.Fatal(err)
	}
	probeSvc, err := firewall.New(firewall.Config{
		Store:             memory.New(),
		ChannelNotifier:   disp1,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := probeSvc.RegisterAction(firewall.ActionRegistration{
		Engine: pol, Watches: denySummaryWatch, Facts: watchTestFacts{env: "staging"}, Executor: &okExecutor{},
	}); err == nil || !strings.Contains(err.Error(), "allow_summary") {
		t.Fatalf("expected fail-closed allow_summary admission error, got %v", err)
	}

	var sb strings.Builder
	sb.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: { name: execute_sql, version: \"1\" }\nwatches:\n")
	for _, p := range platforms {
		fmt.Fprintf(&sb, `  - id: w-%s-1
    name: Platform %s primary
    severity: high
    fields: [action.arguments.sql]
    keywords: [update]
    notify:
      - { channel: %s-deny-sum, include_summary: false }
      - { channel: %s-watch-no, include_summary: false }
      - { channel: %s-allow-sum, include_summary: true }
      - { channel: %s-conflict, include_summary: true }
  - id: w-%s-2
    name: Platform %s veto
    severity: warning
    fields: [action.arguments.sql]
    keywords: [update]
    notify:
      - { channel: %s-conflict, include_summary: false }
`, p, p, p, p, p, p, p, p, p)
	}
	sb.WriteString(`  - id: w-tighten
    name: Tighten test watch
    severity: high
    fields: [action.arguments.sql]
    keywords: [update]
    notify:
      - { channel: tighten-before-send, include_summary: true }
`)
	wEng, err := watch.Compile([]byte(sb.String()), def)
	if err != nil {
		t.Fatal(err)
	}

	store := memory.New()
	svc1, err := firewall.New(firewall.Config{
		Store:             store,
		ChannelNotifier:   disp1,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		Queued:            true,
		SyncWait:          -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc1.RegisterAction(firewall.ActionRegistration{
		Engine: pol, Watches: wEng, Facts: watchTestFacts{env: "staging"}, Executor: &okExecutor{},
	}); err != nil {
		t.Fatal(err)
	}

	sub, err := svc1.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool:          def.Tool,
			Target:        envelope.TargetRef{Type: "database", ID: "stg_db"},
			Arguments:     json.RawMessage(`{"sql":"UPDATE orders SET status = 'ok' WHERE id = 505"}`),
			IntentSummary: fullDirtyText,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Materialize into outbox watch_channel messages.
	seeds, err := svc1.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 10)
	if err != nil || len(seeds) != 1 {
		t.Fatalf("expected 1 seed, got %d (%v)", len(seeds), err)
	}
	if err := svc1.Deliver(t.Context(), seeds[0]); err != nil {
		t.Fatal(err)
	}

	// Tighten "tighten-before-send" allow_summary=true -> false BEFORE Worker delivers watch_channel.
	cfg2 := make(map[string]notify.ChannelConfig, len(cfg))
	for k, v := range cfg {
		cfg2[k] = v
	}
	cfg2["tighten-before-send"] = notify.ChannelConfig{Type: "generic", URL: receiver.URL + "/tighten-before-send", Tenants: []string{"tenant_a"}, AllowSummary: &no}
	reg2, err := notify.NewRegistry(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	disp2 := notify.NewDispatcher(notify.DispatcherConfig{Registry: reg2})
	defer disp2.Close(context.Background())
	svc2, err := firewall.New(firewall.Config{
		Store:             store,
		ChannelNotifier:   disp2,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		Queued:            true,
		SyncWait:          -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = svc2.RegisterAction(firewall.ActionRegistration{
		Engine: pol, Watches: wEng, Facts: watchTestFacts{env: "staging"}, Executor: &okExecutor{},
	})

	cards, err := svc2.ClaimMessages(t.Context(), firewall.MessageWatchChannel, 100)
	if err != nil || len(cards) != len(platforms)*4+1 {
		t.Fatalf("claimed watch_channel cards = %d, want %d (err=%v)", len(cards), len(platforms)*4+1, err)
	}
	// Check Outbox payload before delivery for denied/watch-no/conflict channels.
	for _, card := range cards {
		var meta struct {
			ChannelID      string `json:"channel_id"`
			IncludeSummary bool   `json:"include_summary"`
		}
		_ = json.Unmarshal(card.Payload, &meta)
		if strings.HasSuffix(meta.ChannelID, "-deny-sum") || strings.HasSuffix(meta.ChannelID, "-watch-no") || strings.HasSuffix(meta.ChannelID, "-conflict") {
			if meta.IncludeSummary || bytes.Contains(card.Payload, []byte(rawSummary)) {
				t.Fatalf("outbox payload for %s leaked summary: %s", meta.ChannelID, string(card.Payload))
			}
		}
		if err := svc2.Deliver(t.Context(), card); err != nil {
			t.Fatalf("deliver %s: %v", meta.ChannelID, err)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	for _, p := range platforms {
		// Denied / watch-no / coalesced conflict: MUST receive HTTP request with ZERO summary text.
		for _, suffix := range []string{"-deny-sum", "-watch-no", "-conflict"} {
			path := "/" + p + suffix
			bodies := captured[path]
			if len(bodies) != 1 {
				t.Fatalf("%s received %d HTTP requests, want 1", path, len(bodies))
			}
			for _, forbidden := range []string{rawSummary, synToken, synBearer, synDSN, "af_syn_secret", "superpass123"} {
				if bytes.Contains(bodies[0], []byte(forbidden)) {
					t.Fatalf("%s HTTP body leaked %q:\n%s", path, forbidden, string(bodies[0]))
				}
			}
		}
		// Allowed channel: MUST include redacted summary AND ZERO plaintext secrets.
		allowPath := "/" + p + "-allow-sum"
		bodies := captured[allowPath]
		if len(bodies) != 1 {
			t.Fatalf("%s received %d HTTP requests, want 1", allowPath, len(bodies))
		}
		if !bytes.Contains(bodies[0], []byte(rawSummary)) {
			t.Fatalf("%s HTTP body missing allowed summary:\n%s", allowPath, string(bodies[0]))
		}
		for _, secret := range []string{"af_syn_secret_987654", "syn_bearer_tok_123456", "superpass123"} {
			if bytes.Contains(bodies[0], []byte(secret)) {
				t.Fatalf("%s HTTP body leaked raw secret %q:\n%s", allowPath, secret, string(bodies[0]))
			}
		}
	}

	// Tightened channel: summary MUST be stripped at send time AND alert_deliveries.include_summary updated to false!
	tightBodies := captured["/tighten-before-send"]
	if len(tightBodies) != 1 {
		t.Fatalf("/tighten-before-send hits = %d, want 1", len(tightBodies))
	}
	if bytes.Contains(tightBodies[0], []byte(rawSummary)) {
		t.Fatalf("/tighten-before-send leaked summary after allow_summary tightened:\n%s", string(tightBodies[0]))
	}

	// Verify alert_deliveries.include_summary and audit events!
	alerts, err := store.AlertsForAction(t.Context(), "tenant_a", sub.ActionID, "bob")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range alerts {
		for _, d := range a.Deliveries {
			wantInc := strings.HasSuffix(d.ChannelID, "-allow-sum")
			if d.IncludeSummary != wantInc {
				t.Fatalf("alert %s channel %s include_summary=%v, want %v", a.WatchID, d.ChannelID, d.IncludeSummary, wantInc)
			}
		}
	}
	// Verify notify.BuildPreviews also obeys strictest-wins privacy (per-channel summary ceiling).
	byCh := map[string][]ports.ActionAlert{}
	byChInc := map[string]bool{}
	for _, a := range alerts {
		for _, d := range a.Deliveries {
			byCh[d.ChannelID] = append(byCh[d.ChannelID], a)
			if _, seen := byChInc[d.ChannelID]; !seen {
				byChInc[d.ChannelID] = d.IncludeSummary
			} else {
				byChInc[d.ChannelID] = byChInc[d.ChannelID] && d.IncludeSummary
			}
		}
	}
	for chID, chAlerts := range byCh {
		summaryForPrev := ""
		if byChInc[chID] {
			summaryForPrev = sub.Envelope.Action.IntentSummary
		}
		hits := make([]notify.WatchRuleHit, 0, len(chAlerts))
		for _, a := range chAlerts {
			hits = append(hits, notify.WatchRuleHit{ID: a.WatchID, Name: a.WatchName, Severity: a.Severity, MatchedFields: a.MatchedFields})
		}
		previews := notify.BuildPreviews(notify.Message{
			TenantID: "tenant_a", ActionID: sub.ActionID, ChannelID: chID, Tool: def.Tool.Name,
			TargetType: "database", TargetID: "stg_db", ActorID: "alice",
			Decision: "allow", State: string(staging.Approved),
			Summary: summaryForPrev,
			Watch:   &notify.WatchNotice{Stage: "submitted", Severity: "high", Rules: hits},
		}, "")
		rawPrev, _ := json.Marshal(previews)
		if strings.HasSuffix(chID, "-allow-sum") {
			if !bytes.Contains(rawPrev, []byte(rawSummary)) {
				t.Fatalf("preview for %s missing summary", chID)
			}
		} else if bytes.Contains(rawPrev, []byte(rawSummary)) {
			t.Fatalf("preview for %s leaked summary", chID)
		}
		for _, secret := range []string{"af_syn_secret_987654", "syn_bearer_tok_123456", "superpass123"} {
			if bytes.Contains(rawPrev, []byte(secret)) {
				t.Fatalf("preview for %s leaked raw secret %q", chID, secret)
			}
		}
	}
	// Audit events must never contain raw secrets.
	evts, _, err := store.SearchAudit(t.Context(), audit.Query{TenantID: "tenant_a", ActionID: sub.ActionID})
	if err != nil {
		t.Fatal(err)
	}
	rawEvts, _ := json.Marshal(evts)
	for _, secret := range []string{"af_syn_secret_987654", "syn_bearer_tok_123456", "superpass123"} {
		if bytes.Contains(rawEvts, []byte(secret)) {
			t.Fatalf("audit events leaked raw secret %q", secret)
		}
	}
}

// TestA08WorkerCrashRestartReplayAndLogicalDedup verifies A08:
// idempotent replay, multi-route approval recheck, quarantine release recheck,
// worker crash after claiming watch_materialize, restart after materialization,
// watch_channel crash/retry keeping deterministic X-ActionFirewall-Event-Id,
// and ReconcileWatchAlerts after PurgeOutbox never re-enqueueing delivered alerts.
func TestA08WorkerCrashRestartReplayAndLogicalDedup(t *testing.T) {
	def, err := envelope.LoadActionDefinition([]byte(`
tool: { name: execute_sql, version: "1" }
target_type: database
arguments:
  required: [sql]
  properties:
    sql: { type: string, max_length: 4096 }
idempotency: { key_arguments: [sql] }
facts: { requested: [environment, mode] }
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Compile([]byte(`
tool: { name: execute_sql, version: "1" }
policies:
  - id: quar-hold
    condition: 'facts["mode"] == "hold"'
    decision: quarantine
    reason_code: HOLD_REVIEW
  - id: dual-fin
    condition: 'facts["environment"] == "prod"'
    decision: approve
    approval_route: finance
    reason_code: PROD_FIN
  - id: dual-sec
    condition: 'facts["environment"] == "prod"'
    decision: approve
    approval_route: security
    reason_code: PROD_SEC
  - id: allow-stg
    condition: 'facts["environment"] == "staging"'
    decision: allow
    reason_code: STG_OK
`), def)
	if err != nil {
		t.Fatal(err)
	}
	wEng, err := watch.Compile([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: w-dedup
    name: Dedup Watch
    severity: high
    fields: [action.arguments.sql]
    keywords: [update]
    notify:
      - { channel: ops-ch, include_summary: false }
`), def)
	if err != nil {
		t.Fatal(err)
	}

	var failFirstDelivery atomic.Bool
	failFirstDelivery.Store(true)
	var eventIDsMu sync.Mutex
	var receivedEventIDs []string
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		eventIDsMu.Lock()
		receivedEventIDs = append(receivedEventIDs, r.Header.Get(webhook.HeaderEventID))
		eventIDsMu.Unlock()
		if failFirstDelivery.CompareAndSwap(true, false) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	reg, err := notify.NewRegistry(map[string]notify.ChannelConfig{
		"ops-ch": {Type: "generic", URL: receiver.URL + "/ops", Tenants: []string{"tenant_a"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	disp := notify.NewDispatcher(notify.DispatcherConfig{Registry: reg})
	defer disp.Close(context.Background())

	curNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	factMode := "normal"
	factEnv := "prod"
	dynFacts := funcFacts(func(_ context.Context, q facts.Query) (facts.Snapshot, error) {
		return facts.Snapshot{
			TenantID: q.TenantID, Target: q.Target,
			Facts: map[string]any{"environment": factEnv, "mode": factMode}, SourceVersion: "v1", ObservedAt: curNow,
		}, nil
	})
	exec := &okExecutor{}
	store := memory.New()

	newSvc := func() *firewall.Service {
		s, err := firewall.New(firewall.Config{
			Store:             store,
			ChannelNotifier:   disp,
			IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
			ApprovalSecret:    []byte("abcdef0123456789abcdef0123456789"),
			CredentialSecret:  []byte("fedcba9876543210fedcba9876543210"),
			Now:               func() time.Time { return curNow },
			Queued:            true,
			SyncWait:          -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.RegisterAction(firewall.ActionRegistration{
			Engine: pol, Watches: wEng, Facts: dynFacts, Executor: exec,
		}); err != nil {
			t.Fatal(err)
		}
		return s
	}

	svc1 := newSvc()
	req := firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool:      def.Tool,
			Target:    envelope.TargetRef{Type: "database", ID: "prod_db"},
			Arguments: json.RawMessage(`{"sql":"UPDATE ledger SET v = 1 WHERE id = 88"}`),
		},
	}

	// 1. Submit dual-route action + idempotent replay -> MUST stay 1 seed, 0 extra alerts.
	sub1, err := svc1.Submit(t.Context(), req)
	if err != nil || sub1.Intent.State != staging.PendingApproval {
		t.Fatalf("submit1 = %+v, %v", sub1, err)
	}
	subReplay, err := svc1.Submit(t.Context(), req)
	if err != nil || !subReplay.Replayed || subReplay.ActionID != sub1.ActionID {
		t.Fatalf("replay = %+v, %v", subReplay, err)
	}

	// 2. Worker #1 claims watch_materialize and crashes before delivering!
	seeds1, err := svc1.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 10)
	if err != nil || len(seeds1) != 1 {
		t.Fatalf("worker1 claimed %d seeds, want 1", len(seeds1))
	}
	// Advance clock past claim lease -> restarted Worker #2 reclaims and materializes!
	curNow = curNow.Add(2 * time.Minute)
	svc2 := newSvc()
	seeds2, err := svc2.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 10)
	if err != nil || len(seeds2) != 1 {
		t.Fatalf("worker2 reclaimed %d seeds after crash, want 1", len(seeds2))
	}
	if err := svc2.Deliver(t.Context(), seeds2[0]); err != nil {
		t.Fatalf("worker2 materialize: %v", err)
	}

	// 3. watch_channel first attempt fails (503) -> retries after backoff with SAME X-ActionFirewall-Event-Id -> succeeds.
	cards1, err := svc2.ClaimMessages(t.Context(), firewall.MessageWatchChannel, 10)
	if err != nil || len(cards1) != 1 {
		t.Fatalf("claimed %d watch_channel cards, want 1", len(cards1))
	}
	_ = svc2.Deliver(t.Context(), cards1[0]) // returns nil after rescheduling retry on 503
	curNow = curNow.Add(2 * time.Minute)
	svc3 := newSvc() // simulate restart between retry attempts
	cards2, err := svc3.ClaimMessages(t.Context(), firewall.MessageWatchChannel, 10)
	if err != nil || len(cards2) != 1 || cards2[0].ID != cards1[0].ID {
		t.Fatalf("retry card mismatch: got %+v, want %s", cards2, cards1[0].ID)
	}
	if err := svc3.Deliver(t.Context(), cards2[0]); err != nil {
		t.Fatalf("retry deliver: %v", err)
	}
	eventIDsMu.Lock()
	if len(receivedEventIDs) != 2 || receivedEventIDs[0] == "" || receivedEventIDs[0] != receivedEventIDs[1] {
		t.Fatalf("expected 2 at-least-once HTTP deliveries with identical deterministic X-ActionFirewall-Event-Id, got %v", receivedEventIDs)
	}
	eventIDsMu.Unlock()

	// 4. Complete dual-route approval (finance + security) + Worker Recheck + Execution -> 0 extra alerts & 1 execution!
	curNow = curNow.Add(time.Second)
	for _, ap := range []struct{ who, route string }{{"fin_user", "finance"}, {"sec_user", "security"}} {
		tok, err := svc3.IssueApprovalToken(t.Context(), "tenant_a", sub1.ActionID, ap.route)
		if err != nil {
			t.Fatalf("issue token %s: %v", ap.route, err)
		}
		if _, err := svc3.Approve(t.Context(), firewall.ApprovalCallback{
			TenantID: "tenant_a", ActionID: sub1.ActionID, ApprovedBy: ap.who, Token: tok,
		}); err != nil {
			t.Fatalf("approve %s: %v", ap.route, err)
		}
	}
	claimed, err := svc3.Claim(t.Context(), 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim approved action = %d, %v", len(claimed), err)
	}
	if _, err := svc3.Process(t.Context(), claimed[0]); err != nil {
		t.Fatalf("process approved action: %v", err)
	}
	finalIntent, _ := store.GetIntent(t.Context(), "tenant_a", sub1.ActionID)
	if finalIntent.State != staging.Succeeded || exec.calls.Load() != 1 {
		t.Fatalf("finalIntent=%s execCalls=%d, want SUCCEEDED/1", finalIntent.State, exec.calls.Load())
	}

	// 5. Quarantine release recheck on a second action also produces exactly 1 alert (never duplicates on release!).
	factMode = "hold"
	qSub, err := svc3.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool:      def.Tool,
			Target:    envelope.TargetRef{Type: "database", ID: "stg_db"},
			Arguments: json.RawMessage(`{"sql":"UPDATE ledger SET v = 2 WHERE id = 89"}`),
		},
	})
	if err != nil || qSub.Intent.State != staging.Quarantined {
		t.Fatalf("quarantine submit = %+v, %v", qSub, err)
	}
	qSeeds, _ := svc3.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 10)
	for _, s := range qSeeds {
		_ = svc3.Deliver(t.Context(), s)
	}
	factMode, factEnv = "normal", "staging"
	if _, err := svc3.ReleaseQuarantine(t.Context(), firewall.QuarantineReview{
		TenantID: "tenant_a", ActionID: qSub.ActionID, ReviewedBy: "ops_admin",
		Mode: "recheck", Reason: "verified safe",
	}); err != nil {
		t.Fatalf("release quarantine: %v", err)
	}

	// Verify strictly 1 logical alert and 1 logical delivery per (action_id, watch_id, stage).
	for _, aid := range []string{sub1.ActionID, qSub.ActionID} {
		alerts, err := store.AlertsForAction(t.Context(), "tenant_a", aid, "bob")
		if err != nil || len(alerts) != 1 || len(alerts[0].Deliveries) != 1 {
			t.Fatalf("action %s alerts = %+v (err=%v), want 1 alert + 1 delivery", aid, alerts, err)
		}
	}

	// 6. PurgeOutbox cleans delivered outbox rows, then ReconcileWatchAlerts MUST NOT re-enqueue delivered notifications!
	if _, err := store.PurgeOutbox(t.Context(), ports.PurgeOutboxInput{DeliveredBefore: curNow.Add(time.Hour), Limit: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc3.ReconcileWatchAlerts(t.Context(), "tenant_a", 50); err != nil {
		t.Fatal(err)
	}
	// Deliver any remaining un-sent qSub card first; sub1's already-NOTIFIED channel MUST NOT be re-enqueued!
	requeued, _ := svc3.ClaimMessages(t.Context(), firewall.MessageWatchChannel, 20)
	for _, m := range requeued {
		if m.ActionID == sub1.ActionID {
			t.Fatalf("ReconcileWatchAlerts re-enqueued already-delivered watch_channel for %s after PurgeOutbox!", sub1.ActionID)
		}
	}
}

// TestA09DownstreamSucceededFailed409AndUnknownTruthfulAlerts verifies A09:
// Watch submitted-stage alerts record decision_at_alert=allow, state_at_alert=APPROVED,
// executed=false (never SUCCEEDED), while Alerts console current_state faithfully
// reflects SUCCEEDED (HTTP 200), FAILED (HTTP 409 Conflict), and UNKNOWN (HTTP 504).
func TestA09DownstreamSucceededFailed409AndUnknownTruthfulAlerts(t *testing.T) {
	def, pol := mustDefAndPolicy(t)
	wEng, err := watch.Compile([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: w-truth
    name: Downstream outcome truth watch
    severity: high
    fields: [action.arguments.sql]
    keywords: [update]
    notify:
      - { channel: ops-ch, include_summary: false }
`), def)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var notifyBodies [][]byte
	notifySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		notifyBodies = append(notifyBodies, b)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer notifySrv.Close()

	downstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		switch {
		case bytes.Contains(raw, []byte("case_200")):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"SUCCEEDED","rows_updated":1}`))
		case bytes.Contains(raw, []byte("case_409")):
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"status":"FAILED","error":"version_conflict"}`))
		default:
			w.WriteHeader(http.StatusGatewayTimeout)
			_, _ = w.Write([]byte(`{"error":"gateway_timeout"}`))
		}
	}))
	defer downstreamSrv.Close()

	reg, err := notify.NewRegistry(map[string]notify.ChannelConfig{
		"ops-ch": {Type: "generic", URL: notifySrv.URL + "/watch", Tenants: []string{"tenant_a"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	disp := notify.NewDispatcher(notify.DispatcherConfig{Registry: reg})
	defer disp.Close(context.Background())

	store := memory.New()
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		ChannelNotifier:   disp,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		CredentialSecret:  []byte("fedcba9876543210fedcba9876543210"),
		Queued:            false, // inline execution + watch delivery
	})
	if err != nil {
		t.Fatal(err)
	}
	httpExec := &executor.HTTPExecutor{Endpoint: downstreamSrv.URL, Client: &http.Client{Timeout: 5 * time.Second}}
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine: pol, Watches: wEng, Facts: watchTestFacts{env: "staging"}, Executor: httpExec,
	}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		tag       string
		wantState staging.State
	}{
		{"case_200", staging.Succeeded},
		{"case_409", staging.Failed},
		{"case_504", staging.Unknown},
	}

	for _, tc := range cases {
		sub, err := svc.Submit(t.Context(), firewall.SubmitRequest{
			Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
			Action: envelope.UntrustedAction{
				Tool:      def.Tool,
				Target:    envelope.TargetRef{Type: "database", ID: "stg_db"},
				Arguments: json.RawMessage(fmt.Sprintf(`{"sql":"UPDATE orders SET note = '%s' WHERE id = 1"}`, tc.tag)),
			},
		})
		if err != nil {
			t.Fatalf("%s submit err: %v", tc.tag, err)
		}
		if sub.Intent.State != tc.wantState {
			t.Fatalf("%s intent state = %s, want %s", tc.tag, sub.Intent.State, tc.wantState)
		}

		alerts, err := store.AlertsForAction(t.Context(), "tenant_a", sub.ActionID, "bob")
		if err != nil || len(alerts) != 1 {
			t.Fatalf("%s alerts = %+v, %v", tc.tag, alerts, err)
		}
		al := alerts[0]
		if !strings.EqualFold(al.DecisionAtAlert, "allow") || al.StateAtAlert != string(staging.Approved) {
			t.Fatalf("%s alert snapshot = (%s, %s), want (allow, APPROVED)", tc.tag, al.DecisionAtAlert, al.StateAtAlert)
		}
		if al.CurrentState != tc.wantState {
			t.Fatalf("%s alert current_state = %s, want %s", tc.tag, al.CurrentState, tc.wantState)
		}
	}

	// Every submitted-stage Watch webhook payload MUST carry executed=false and state_at_alert=APPROVED (never claiming SUCCEEDED).
	mu.Lock()
	defer mu.Unlock()
	if len(notifyBodies) != 3 {
		t.Fatalf("expected 3 watch webhook deliveries, got %d", len(notifyBodies))
	}
	for i, body := range notifyBodies {
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("body[%d] invalid JSON: %v", i, err)
		}
		if payload["executed"] != false {
			t.Fatalf("body[%d] executed=%v, want false: %s", i, payload["executed"], string(body))
		}
		if bytes.Contains(body, []byte("SUCCEEDED")) {
			t.Fatalf("body[%d] falsely claimed SUCCEEDED at submitted stage: %s", i, string(body))
		}
	}
}

// TestA12DemoPreviewShadowSuppressedProdNotified verifies A12:
// the exact same Watch rule yields PREVIEW (0 HTTP) in Demo mode,
// SUPPRESSED (0 HTTP) in Production Shadow mode, and NOTIFIED (1 HTTP) in Production mode.
func TestA12DemoPreviewShadowSuppressedProdNotified(t *testing.T) {
	def, pol := mustDefAndPolicy(t)
	wEng, err := watch.Compile([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: w-mode-check
    name: Delivery Mode Check
    severity: high
    fields: [action.arguments.sql]
    keywords: [update]
    notify:
      - { channel: ops-ch, include_summary: false }
`), def)
	if err != nil {
		t.Fatal(err)
	}

	modes := []struct {
		name           string
		demoMode       bool
		shadowMode     bool
		wantStatus     ports.AlertNotifyStatus
		wantDelivState ports.AlertDeliveryStatus
		wantHTTP       int32
	}{
		{"demo", true, false, ports.AlertNotifyPreview, ports.DeliveryPreview, 0},
		{"shadow", false, true, ports.AlertNotifySuppressed, ports.DeliverySuppressed, 0},
		{"production", false, false, ports.AlertNotifyNotified, ports.DeliveryNotified, 1},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			reg, err := notify.NewRegistry(map[string]notify.ChannelConfig{
				"ops-ch": {Type: "generic", URL: srv.URL + "/watch", Tenants: []string{"tenant_a"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			disp := notify.NewDispatcher(notify.DispatcherConfig{Registry: reg})
			defer disp.Close(context.Background())

			store := memory.New()
			svc, err := firewall.New(firewall.Config{
				Store:             store,
				ChannelNotifier:   disp,
				DemoMode:          tc.demoMode,
				ShadowMode:        tc.shadowMode,
				IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
				Queued:            true,
				SyncWait:          -1,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.RegisterAction(firewall.ActionRegistration{
				Engine: pol, Watches: wEng, Facts: watchTestFacts{env: "staging"}, Executor: &okExecutor{},
			}); err != nil {
				t.Fatal(err)
			}

			sub, err := svc.Submit(t.Context(), firewall.SubmitRequest{
				Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
				Action: envelope.UntrustedAction{
					Tool:      def.Tool,
					Target:    envelope.TargetRef{Type: "database", ID: "stg_db"},
					Arguments: json.RawMessage(`{"sql":"UPDATE orders SET status = 'a12' WHERE id = 1"}`),
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			seeds, _ := svc.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 10)
			for _, seed := range seeds {
				if err := svc.Deliver(t.Context(), seed); err != nil {
					t.Fatal(err)
				}
			}
			cards, _ := svc.ClaimMessages(t.Context(), firewall.MessageWatchChannel, 10)
			for _, card := range cards {
				if err := svc.Deliver(t.Context(), card); err != nil {
					t.Fatal(err)
				}
			}

			if hits.Load() != tc.wantHTTP {
				t.Fatalf("%s HTTP hits = %d, want %d", tc.name, hits.Load(), tc.wantHTTP)
			}
			alerts, err := store.AlertsForAction(t.Context(), "tenant_a", sub.ActionID, "bob")
			if err != nil || len(alerts) != 1 || alerts[0].NotifyStatus != tc.wantStatus || alerts[0].Deliveries[0].Status != tc.wantDelivState {
				t.Fatalf("%s alert = %+v (err=%v), want %s/%s", tc.name, alerts, err, tc.wantStatus, tc.wantDelivState)
			}
		})
	}
}

// TestA13SQLInspectorPreRejectionZeroFactCallsAndSafeWatch verifies A13:
// when a SQL bundle's MySQL AST Inspector refuses dangerous SQL, Fact Provider
// receives 0 calls, business decision stays DENY, local keyword Watch still hits,
// and Facts- or Inspector-dependent Watches do not false-match.
func TestA13SQLInspectorPreRejectionZeroFactCallsAndSafeWatch(t *testing.T) {
	def, err := envelope.LoadActionDefinition([]byte(`
tool: { name: run_sql, version: "1" }
target_type: database
arguments:
  required: [sql]
  properties:
    sql: { type: string, max_length: 4096 }
idempotency: { key_arguments: [sql] }
facts: { requested: [environment] }
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	insp := mysqlsql.New(inspect.Config{
		Kind:            "sql/mysql",
		Argument:        "sql",
		AllowStatements: []string{"UPDATE"},
		AllowTables:     []string{"orders"},
	})
	pol, err := policy.CompileWith([]byte(`
tool: { name: run_sql, version: "1" }
policies:
  - id: allow-orders
    condition: 'facts["environment"] == "staging" && inspect.has_where == true'
    decision: allow
    reason_code: OK
`), def, policy.Options{Inspector: insp})
	if err != nil {
		t.Fatal(err)
	}
	wEng, err := watch.CompileWith([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: run_sql, version: "1" }
watches:
  - id: local-drop-keyword
    name: Dangerous DROP keyword
    severity: critical
    mandatory: true
    fields: [action.arguments.sql]
    keywords: [drop]
  - id: needs-facts
    name: Staging fact watch
    severity: warning
    condition: 'facts["environment"] == "staging"'
  - id: needs-inspect
    name: Inspector statement watch
    severity: warning
    condition: 'inspect.statement == "UPDATE"'
`), def, watch.Options{Inspector: insp, AllowMandatory: true})
	if err != nil {
		t.Fatal(err)
	}

	var factCalls atomic.Int32
	countingFacts := funcFacts(func(_ context.Context, q facts.Query) (facts.Snapshot, error) {
		factCalls.Add(1)
		return facts.Snapshot{
			TenantID: q.TenantID, Target: q.Target,
			Facts: map[string]any{"environment": "staging"}, SourceVersion: "v1", ObservedAt: time.Now().UTC(),
		}, nil
	})
	store := memory.New()
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		Queued:            false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine: pol, Watches: wEng, Facts: countingFacts, Executor: &okExecutor{},
	}); err != nil {
		t.Fatal(err)
	}

	sub, err := svc.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool:      def.Tool,
			Target:    envelope.TargetRef{Type: "database", ID: "prod_db"},
			Arguments: json.RawMessage(`{"sql":"DROP TABLE users; UPDATE orders SET x = 1 WHERE id = 1"}`),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if factCalls.Load() != 0 {
		t.Fatalf("Fact Provider called %d times on Inspector-refused SQL, want 0", factCalls.Load())
	}
	if sub.Evaluation.Decision != policy.Deny || sub.Intent.State != staging.Rejected {
		t.Fatalf("expected DENY/REJECTED, got %s/%s", sub.Evaluation.Decision, sub.Intent.State)
	}

	alerts, err := store.AlertsForAction(t.Context(), "tenant_a", sub.ActionID, "bob")
	if err != nil {
		t.Fatal(err)
	}
	var hitIDs []string
	for _, a := range alerts {
		hitIDs = append(hitIDs, a.WatchID)
	}
	if !slices.Equal(hitIDs, []string{"local-drop-keyword"}) {
		t.Fatalf("expected ONLY local-drop-keyword alert (no false match on unavailable facts/inspect), got %v", hitIDs)
	}
}

type funcFacts func(context.Context, facts.Query) (facts.Snapshot, error)

func (f funcFacts) Fetch(ctx context.Context, q facts.Query) (facts.Snapshot, error) {
	return f(ctx, q)
}
