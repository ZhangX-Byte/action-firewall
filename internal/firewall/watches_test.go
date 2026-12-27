package firewall_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"github.com/ZhangX-Byte/action-firewall/internal/notify"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/memory"
	"github.com/ZhangX-Byte/action-firewall/internal/watch"
)

const testWatchDefYAML = `tool:
  name: execute_sql
  version: "1"
target_type: database
arguments:
  required: [sql]
  properties:
    sql: { type: string, max_length: 32768 }
    note: { type: string, max_length: 4096 }
idempotency:
  key_arguments: [sql]
  scope: target
facts:
  requested: [environment]
`

const testWatchPolicyYAML = `tool:
  name: execute_sql
  version: "1"
policies:
  - id: deny-drop
    condition: 'sql_op(action.arguments["sql"]) == "DROP"'
    decision: deny
    reason_code: DROP_FORBIDDEN
  - id: quarantine-unknown
    condition: 'sql_op(action.arguments["sql"]) == "UNKNOWN"'
    decision: quarantine
    reason_code: SQL_AMBIGUOUS
  - id: approve-prod
    condition: 'facts["environment"] == "prod"'
    decision: approve
    reason_code: PROD_REVIEW
    approval_route: tech_lead
  - id: allow-staging
    condition: 'facts["environment"] == "staging"'
    decision: allow
    reason_code: STAGING_OK
`

type watchTestFacts struct {
	env string
	err error
	now func() time.Time
}

func (p watchTestFacts) Fetch(_ context.Context, q facts.Query) (facts.Snapshot, error) {
	if p.err != nil {
		return facts.Snapshot{}, p.err
	}
	ts := time.Now().UTC()
	if p.now != nil {
		ts = p.now().UTC()
	}
	return facts.Snapshot{
		TenantID:      q.TenantID,
		Target:        q.Target,
		Facts:         map[string]any{"environment": p.env},
		SourceVersion: "v1",
		ObservedAt:    ts,
	}, nil
}

type okExecutor struct{ calls atomic.Int32 }

func (e *okExecutor) Execute(_ context.Context, _ executor.Request) (json.RawMessage, error) {
	e.calls.Add(1)
	return json.RawMessage(`{"status":"SUCCEEDED"}`), nil
}

// failingAlertStore simulates a prolonged outage on action_alerts while core
// StageIntent tables (action_intents, audit_events, outbox_events) stay healthy.
type failingAlertStore struct {
	ports.Store
	failMaterialize atomic.Bool
}

func (s *failingAlertStore) MaterializeWatchAlerts(ctx context.Context, in ports.MaterializeWatchInput) error {
	if s.failMaterialize.Load() {
		return errors.New("simulated action_alerts table unavailable")
	}
	return s.Store.MaterializeWatchAlerts(ctx, in)
}

func mustDefAndPolicy(t *testing.T) (envelope.ActionDefinition, *policy.Engine) {
	t.Helper()
	def, err := envelope.LoadActionDefinition([]byte(testWatchDefYAML), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Compile([]byte(testWatchPolicyYAML), def)
	if err != nil {
		t.Fatal(err)
	}
	return def, pol
}

// TestA19CoalescedWatchStrictestSummaryPrivacy verifies Decision 1 (coalesced card)
// and Rule 一 (strictest-wins summary privacy + omitted from watch_materialize when all false).
func TestA19CoalescedWatchStrictestSummaryPrivacy(t *testing.T) {
	def, pol := mustDefAndPolicy(t)

	var mu sync.Mutex
	received := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received[r.URL.Path] = body
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	allowTrue := true
	reg, err := notify.NewRegistry(map[string]notify.ChannelConfig{
		"chan-mixed":   {Type: "generic", URL: srv.URL + "/mixed", Tenants: []string{"*"}, AllowSummary: &allowTrue},
		"chan-allowed": {Type: "generic", URL: srv.URL + "/allowed", Tenants: []string{"*"}, AllowSummary: &allowTrue},
	})
	if err != nil {
		t.Fatal(err)
	}
	disp := notify.NewDispatcher(notify.DispatcherConfig{Registry: reg})
	defer disp.Close(context.Background())

	// Watch 1 has include_summary: true on BOTH chan-mixed and chan-allowed.
	// Watch 2 has include_summary: false on chan-mixed only.
	// Therefore:
	// - chan-mixed coalesces Watch 1 + Watch 2 -> strictest privacy wins -> NO summary!
	// - chan-allowed only has Watch 1 (true) + server allow_summary=true -> gets summary!
	const watchesYAML = `apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: w-high
    name: High SQL Watch
    severity: high
    fields: [action.arguments.sql]
    keywords: [update]
    notify:
      - { channel: chan-mixed, include_summary: true }
      - { channel: chan-allowed, include_summary: true }
  - id: w-crit
    name: Critical SQL Watch
    severity: critical
    fields: [action.arguments.sql]
    keywords: [orders]
    notify:
      - { channel: chan-mixed, include_summary: false }
`
	wEng, err := watch.Compile([]byte(watchesYAML), def)
	if err != nil {
		t.Fatal(err)
	}

	store := memory.New()
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		ChannelNotifier:   disp,
		Queued:            true,
		SyncWait:          -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine:   pol,
		Watches:  wEng,
		Facts:    watchTestFacts{env: "staging"},
		Executor: &okExecutor{},
	}); err != nil {
		t.Fatal(err)
	}

	const secretSummary = "SENSITIVE_SUMMARY_MARKER_9912"
	sub, err := svc.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool:          def.Tool,
			Target:        envelope.TargetRef{Type: "database", ID: "stg_db"},
			Arguments:     json.RawMessage(`{"sql":"UPDATE orders SET a = 1 WHERE id = 2"}`),
			IntentSummary: secretSummary,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Claim and run watch_materialize.
	seeds, err := svc.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 10)
	if err != nil || len(seeds) != 1 {
		t.Fatalf("watch_materialize seeds = %d, %v", len(seeds), err)
	}
	if err := svc.Deliver(t.Context(), seeds[0]); err != nil {
		t.Fatal(err)
	}

	// Claim watch_channel tasks: must be 2 coalesced cards (1 for chan-mixed, 1 for chan-allowed).
	cards, err := svc.ClaimMessages(t.Context(), firewall.MessageWatchChannel, 10)
	if err != nil || len(cards) != 2 {
		t.Fatalf("watch_channel cards = %d, want 2 (%v)", len(cards), err)
	}
	for _, card := range cards {
		if bytes.Contains(card.Payload, []byte(`"chan-mixed"`)) && bytes.Contains(card.Payload, []byte(secretSummary)) {
			t.Fatalf("chan-mixed outbox payload leaked summary despite Watch 2 having include_summary=false: %s", string(card.Payload))
		}
		if err := svc.Deliver(t.Context(), card); err != nil {
			t.Fatal(err)
		}
	}

	mu.Lock()
	mixedBody := received["/mixed"]
	allowedBody := received["/allowed"]
	mu.Unlock()

	if len(mixedBody) == 0 || len(allowedBody) == 0 {
		t.Fatalf("missing webhook bodies: mixed=%d allowed=%d", len(mixedBody), len(allowedBody))
	}
	if bytes.Contains(mixedBody, []byte(secretSummary)) {
		t.Fatalf("chan-mixed outbound HTTP leaked summary: %s", string(mixedBody))
	}
	// chan-mixed must carry highest severity (critical), both watch rules, and truthful APPROVED state (never SUCCEEDED).
	if !bytes.Contains(mixedBody, []byte(`"severity":"critical"`)) || !bytes.Contains(mixedBody, []byte("w-high")) || !bytes.Contains(mixedBody, []byte("w-crit")) {
		t.Fatalf("chan-mixed missing coalesced rules or critical severity: %s", string(mixedBody))
	}
	if bytes.Contains(mixedBody, []byte("SUCCEEDED")) || !bytes.Contains(mixedBody, []byte(`"executed":false`)) {
		t.Fatalf("chan-mixed falsely claimed SUCCEEDED at submitted stage: %s", string(mixedBody))
	}
	if !bytes.Contains(allowedBody, []byte(secretSummary)) {
		t.Fatalf("chan-allowed should receive summary when all coalesced watches and server allow it: %s", string(allowedBody))
	}

	// Also verify: when NO channel permits summary, watch_materialize seed itself does NOT store summary!
	const noSumWatches = `apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: w-nosum
    name: No Summary Watch
    severity: high
    fields: [action.arguments.sql]
    keywords: [delete]
    notify:
      - { channel: chan-allowed, include_summary: false }
`
	wNoSum, err := watch.Compile([]byte(noSumWatches), def)
	if err != nil {
		t.Fatal(err)
	}
	store2 := memory.New()
	svc2, _ := firewall.New(firewall.Config{
		Store:             store2,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		ChannelNotifier:   disp,
		Queued:            true,
		SyncWait:          -1,
	})
	_ = svc2.RegisterAction(firewall.ActionRegistration{
		Engine: pol, Watches: wNoSum, Facts: watchTestFacts{env: "staging"}, Executor: &okExecutor{},
	})
	_, err = svc2.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool: def.Tool, Target: envelope.TargetRef{Type: "database", ID: "stg_db"},
			Arguments: json.RawMessage(`{"sql":"DELETE FROM orders WHERE id = 9"}`), IntentSummary: "NEVER_STORE_IN_SEED_777",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	seeds2, _ := svc2.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 10)
	if len(seeds2) != 1 || bytes.Contains(seeds2[0].Payload, []byte("NEVER_STORE_IN_SEED_777")) {
		t.Fatalf("watch_materialize seed persisted summary when all channels disallowed it: %s", string(seeds2[0].Payload))
	}
	_ = sub
}

// TestA20WorstCase64SimultaneousHitsCapacity verifies that 64 max-length rules
// matching simultaneously serialize compactly without dropping a single hit or failing StageIntent.
func TestA20WorstCase64SimultaneousHitsCapacity(t *testing.T) {
	def, pol := mustDefAndPolicy(t)

	allowTrue := true
	chCfgs := map[string]notify.ChannelConfig{}
	var chNames []string
	for c := range 8 {
		id := fmt.Sprintf("sec-alert-ch-%02d", c)
		chCfgs[id] = notify.ChannelConfig{Type: "generic", URL: "https://preview.invalid/" + id, Tenants: []string{"*"}, AllowSummary: &allowTrue}
		chNames = append(chNames, id)
	}
	disp, err := notify.NewPreviewDispatcherWithConfig(chCfgs)
	if err != nil {
		t.Fatal(err)
	}

	var b strings.Builder
	b.WriteString("apiVersion: actionfirewall/v1\nkind: WatchSet\ntool: { name: execute_sql, version: \"1\" }\nwatches:\n")
	// 64 rules × 8 keywords = 512 total keywords (the exact MaxRules & MaxTotalKeywords limits!).
	for i := range watch.MaxRules {
		id := fmt.Sprintf("watch-max-rule-%02d-0123456789abcdef", i)
		name := fmt.Sprintf("Max Capacity Security Watch Rule #%02d %s", i, strings.Repeat("X", 96))
		b.WriteString(fmt.Sprintf("  - id: %s\n    name: %q\n    severity: critical\n", id, name))
		b.WriteString("    fields: [action.arguments.sql, action.intent_summary, action.target.id, action.arguments.note]\n")
		b.WriteString("    keywords: [")
		for k := range 8 {
			if k > 0 {
				b.WriteString(", ")
			}
			b.WriteString(fmt.Sprintf("kw_%02d_%02d", i, k))
		}
		b.WriteString("]\n    notify:\n")
		for _, ch := range chNames {
			b.WriteString(fmt.Sprintf("      - { channel: %s, include_summary: true }\n", ch))
		}
	}
	yamlBytes := []byte(b.String())
	if len(yamlBytes) > watch.MaxWatchBytes {
		t.Fatalf("constructed YAML %d exceeds MaxWatchBytes %d", len(yamlBytes), watch.MaxWatchBytes)
	}
	wEng, err := watch.Compile(yamlBytes, def)
	if err != nil {
		t.Fatalf("Compile 64×8 watch set (%d bytes): %v", len(yamlBytes), err)
	}

	store := memory.New()
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		ChannelNotifier:   disp,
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

	// Build SQL containing kw_XX_00 for every one of the 64 rules so all 64 match simultaneously!
	var sqlTokens []string
	for i := range watch.MaxRules {
		sqlTokens = append(sqlTokens, fmt.Sprintf("kw_%02d_00", i))
	}
	sqlText := "UPDATE orders SET note = '" + strings.Join(sqlTokens, " ") + "' WHERE id = 1"
	argsRaw, _ := json.Marshal(map[string]string{"sql": sqlText, "note": strings.Join(sqlTokens, " ")})

	sub, err := svc.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool:          def.Tool,
			Target:        envelope.TargetRef{Type: "database", ID: "kw_00_00_db"},
			Arguments:     argsRaw,
			IntentSummary: strings.Repeat("S", 400) + " kw_00_00",
		},
	})
	if err != nil {
		t.Fatalf("Submit with 64 simultaneous hits failed: %v", err)
	}

	seeds, err := svc.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 10)
	if err != nil || len(seeds) != 1 {
		t.Fatalf("expected 1 watch_materialize seed, got %d (%v)", len(seeds), err)
	}
	t.Logf("Worst-case 64-rule simultaneous hit watch_materialize payload size = %d bytes", len(seeds[0].Payload))
	if len(seeds[0].Payload) > 48<<10 {
		t.Fatalf("watch_materialize payload size %d exceeded 48 KiB compact budget", len(seeds[0].Payload))
	}
	if err := svc.Deliver(t.Context(), seeds[0]); err != nil {
		t.Fatalf("Deliver 64-hit watch_materialize seed: %v", err)
	}

	alerts, err := store.AlertsForAction(t.Context(), "tenant_a", sub.ActionID, "bob")
	if err != nil || len(alerts) != watch.MaxRules {
		t.Fatalf("materialized %d alerts, want all %d (err=%v)", len(alerts), watch.MaxRules, err)
	}
}

// TestA21ProlongedAlertOutageUnlimitedRecoveryAndAuditReconcile verifies Rule 三:
// watch_materialize survives >12 failed attempts (never calls MarkDead) while business
// execution succeeds, recovers automatically when storage heals, AND ReconcileWatchAlerts
// idempotently backfills from audit_events.
func TestA21ProlongedAlertOutageUnlimitedRecoveryAndAuditReconcile(t *testing.T) {
	def, pol := mustDefAndPolicy(t)
	wEng, err := watch.Compile([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: w-outage
    name: Outage Resilience Watch
    severity: critical
    fields: [action.arguments.sql]
    keywords: [update]
`), def)
	if err != nil {
		t.Fatal(err)
	}

	mem := memory.New()
	store := &failingAlertStore{Store: mem}
	store.failMaterialize.Store(true)

	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curNow := now
	advance := func(d time.Duration) time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		curNow = curNow.Add(d)
		return curNow
	}

	exec := &okExecutor{}
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		Queued:            true,
		SyncWait:          -1,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine: pol, Watches: wEng, Facts: watchTestFacts{env: "staging", now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}}, Executor: exec,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Submit while action_alerts is DOWN -> Submit MUST succeed!
	sub, err := svc.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool: def.Tool, Target: envelope.TargetRef{Type: "database", ID: "stg_db"},
			Arguments: json.RawMessage(`{"sql":"UPDATE orders SET a = 1 WHERE id = 5"}`),
		},
	})
	if err != nil {
		t.Fatalf("Submit failed during action_alerts outage: %v", err)
	}
	// Business execution also proceeds to SUCCEEDED while action_alerts is still DOWN!
	claimed, err := svc.Claim(t.Context(), 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("Claim = %v, %v", claimed, err)
	}
	doneSub, err := svc.Process(t.Context(), claimed[0])
	if err != nil || doneSub.Intent.State != staging.Succeeded || exec.calls.Load() != 1 {
		t.Fatalf("Process during alert outage = %+v, %v", doneSub, err)
	}

	// 2. Fail watch_materialize 16 times (> maxDeliveryAttempts=12!). It must NEVER MarkDead!
	for attempt := 1; attempt <= 16; attempt++ {
		advance(2 * time.Minute)
		seeds, err := svc.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 10)
		if err != nil || len(seeds) != 1 {
			t.Fatalf("attempt %d: seed was lost or marked dead! len=%d err=%v", attempt, len(seeds), err)
		}
		if err := svc.Deliver(t.Context(), seeds[0]); err != nil {
			t.Fatalf("attempt %d Deliver returned unexpected error: %v", attempt, err)
		}
	}

	// 3. Restore action_alerts storage -> attempt 17 succeeds and materializes the alert!
	store.failMaterialize.Store(false)
	advance(2 * time.Minute)
	seeds, err := svc.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 10)
	if err != nil || len(seeds) != 1 || seeds[0].Attempts != 17 {
		t.Fatalf("recovery claim = %+v, %v", seeds, err)
	}
	if err := svc.Deliver(t.Context(), seeds[0]); err != nil {
		t.Fatalf("recovery Deliver: %v", err)
	}
	alerts, err := mem.AlertsForAction(t.Context(), "tenant_a", sub.ActionID, "bob")
	if err != nil || len(alerts) != 1 || alerts[0].WatchID != "w-outage" || alerts[0].CurrentState != staging.Succeeded {
		t.Fatalf("recovered alerts = %+v, %v", alerts, err)
	}

	// 4. Verify explicit ReconcileWatchAlerts compensation is 100% idempotent (0 duplicates).
	n, err := svc.ReconcileWatchAlerts(t.Context(), "tenant_a", 50)
	if err != nil || n != 1 {
		t.Fatalf("ReconcileWatchAlerts = %d, %v", n, err)
	}
	alertsAfter, _ := mem.AlertsForAction(t.Context(), "tenant_a", sub.ActionID, "bob")
	if len(alertsAfter) != 1 {
		t.Fatalf("ReconcileWatchAlerts duplicated alerts: %d", len(alertsAfter))
	}
}

// TestA23SecondStageOutboundReAuthorization verifies Rule 五:
// revoking tenant channel permission, turning allow_summary off, or changing the
// receiver webhook URL while watch_channel messages sit in the outbox queue.
func TestA23SecondStageOutboundReAuthorization(t *testing.T) {
	def, pol := mustDefAndPolicy(t)

	var oldHits, newHits atomic.Int32
	var lastOldBody atomic.Value
	oldSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		lastOldBody.Store(b)
		oldHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer oldSrv.Close()
	newSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		newHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer newSrv.Close()

	tTrue, tFalse := true, false
	reg1, err := notify.NewRegistry(map[string]notify.ChannelConfig{
		"ch-revoked": {Type: "generic", URL: oldSrv.URL + "/revoked", Tenants: []string{"tenant_a"}, AllowSummary: &tTrue},
		"ch-nosum":   {Type: "generic", URL: oldSrv.URL + "/nosum", Tenants: []string{"tenant_a"}, AllowSummary: &tTrue},
		"ch-repoint": {Type: "generic", URL: oldSrv.URL + "/repoint", Tenants: []string{"tenant_a"}, AllowSummary: &tTrue},
	})
	if err != nil {
		t.Fatal(err)
	}
	disp1 := notify.NewDispatcher(notify.DispatcherConfig{Registry: reg1})
	defer disp1.Close(context.Background())

	wEng, err := watch.Compile([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: w-reauth
    name: Queued Reauth Watch
    severity: high
    fields: [action.arguments.sql]
    keywords: [update]
    notify:
      - { channel: ch-revoked, include_summary: true }
      - { channel: ch-nosum, include_summary: true }
      - { channel: ch-repoint, include_summary: true }
`), def)
	if err != nil {
		t.Fatal(err)
	}

	store := memory.New()
	svc1, err := firewall.New(firewall.Config{
		Store: store, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		ChannelNotifier: disp1, Queued: true, SyncWait: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = svc1.RegisterAction(firewall.ActionRegistration{
		Engine: pol, Watches: wEng, Facts: watchTestFacts{env: "staging"}, Executor: &okExecutor{},
	})

	sub, err := svc1.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool: def.Tool, Target: envelope.TargetRef{Type: "database", ID: "stg_db"},
			Arguments: json.RawMessage(`{"sql":"UPDATE orders SET a = 1 WHERE id = 7"}`), IntentSummary: "QUEUED_SUMMARY_SECRET_888",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Materialize into 3 PENDING watch_channel outbox messages under disp1.
	seeds, _ := svc1.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 10)
	if err := svc1.Deliver(t.Context(), seeds[0]); err != nil {
		t.Fatal(err)
	}

	// Now simulate administrator reconfiguring channels before the worker delivers watch_channel:
	// - ch-revoked: tenant_a removed (only tenant_b allowed)
	// - ch-nosum: allow_summary flipped from true -> false (same URL)
	// - ch-repoint: URL changed from oldSrv to newSrv!
	reg2, err := notify.NewRegistry(map[string]notify.ChannelConfig{
		"ch-revoked": {Type: "generic", URL: oldSrv.URL + "/revoked", Tenants: []string{"tenant_b"}, AllowSummary: &tTrue},
		"ch-nosum":   {Type: "generic", URL: oldSrv.URL + "/nosum", Tenants: []string{"tenant_a"}, AllowSummary: &tFalse},
		"ch-repoint": {Type: "generic", URL: newSrv.URL + "/repoint", Tenants: []string{"tenant_a"}, AllowSummary: &tTrue},
	})
	if err != nil {
		t.Fatal(err)
	}
	disp2 := notify.NewDispatcher(notify.DispatcherConfig{Registry: reg2})
	defer disp2.Close(context.Background())

	svc2, err := firewall.New(firewall.Config{
		Store: store, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		ChannelNotifier: disp2, Queued: true, SyncWait: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	cards, err := svc2.ClaimMessages(t.Context(), firewall.MessageWatchChannel, 10)
	if err != nil || len(cards) != 3 {
		t.Fatalf("claimed %d watch_channel cards, want 3", len(cards))
	}
	for _, c := range cards {
		if err := svc2.Deliver(t.Context(), c); err != nil {
			t.Fatal(err)
		}
	}

	// Verify:
	// 1. newSrv received ZERO requests (target URL change blocked!).
	if newHits.Load() != 0 {
		t.Fatalf("repointed webhook URL received %d packets, want 0", newHits.Load())
	}
	// 2. oldSrv received ONLY 1 request (ch-nosum), with QUEUED_SUMMARY_SECRET_888 stripped!
	if oldHits.Load() != 1 {
		t.Fatalf("oldSrv received %d packets, want 1 (only ch-nosum)", oldHits.Load())
	}
	sentBody, _ := lastOldBody.Load().([]byte)
	if bytes.Contains(sentBody, []byte("QUEUED_SUMMARY_SECRET_888")) {
		t.Fatalf("ch-nosum failed to strip summary after allow_summary was turned off: %s", string(sentBody))
	}

	// 3. Parent alert status is PARTIAL (1 NOTIFIED with IncludeSummary=false, 2 FAILED with reasons).
	alerts, err := store.AlertsForAction(t.Context(), "tenant_a", sub.ActionID, "bob")
	if err != nil || len(alerts) != 1 || alerts[0].NotifyStatus != ports.AlertNotifyPartial {
		t.Fatalf("alert after second-stage reauth = %+v, %v", alerts, err)
	}
	byChan := map[string]ports.AlertDelivery{}
	for _, d := range alerts[0].Deliveries {
		byChan[d.ChannelID] = d
	}
	if byChan["ch-nosum"].Status != ports.DeliveryNotified || byChan["ch-nosum"].IncludeSummary != false {
		t.Fatalf("ch-nosum delivery = %+v, want NOTIFIED with IncludeSummary=false", byChan["ch-nosum"])
	}
	if byChan["ch-revoked"].Status != ports.DeliveryFailed || byChan["ch-revoked"].LastError != "channel_unauthorized" {
		t.Fatalf("ch-revoked delivery = %+v, want FAILED/channel_unauthorized", byChan["ch-revoked"])
	}
	if byChan["ch-repoint"].Status != ports.DeliveryFailed || byChan["ch-repoint"].LastError != "channel_target_changed" {
		t.Fatalf("ch-repoint delivery = %+v, want FAILED/channel_target_changed", byChan["ch-repoint"])
	}
}

// TestA26DemoModeHardPreviewLockEvenWithRealDispatcher verifies Rule 八 / A26:
// Even when a real notify.Dispatcher pointing to a live HTTP server is wired into
// firewall.Service with DemoMode=true, Watch alerts strictly stay PREVIEW and send 0 HTTP packets.
func TestA26DemoModeHardPreviewLockEvenWithRealDispatcher(t *testing.T) {
	def, pol := mustDefAndPolicy(t)
	var outboundHits atomic.Int32
	trapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outboundHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer trapSrv.Close()

	tTrue := true
	reg, err := notify.NewRegistry(map[string]notify.ChannelConfig{
		"real-trap": {Type: "generic", URL: trapSrv.URL + "/hook", Tenants: []string{"*"}, AllowSummary: &tTrue},
	})
	if err != nil {
		t.Fatal(err)
	}
	realDisp := notify.NewDispatcher(notify.DispatcherConfig{Registry: reg})
	defer realDisp.Close(context.Background())
	if realDisp.PreviewOnly() {
		t.Fatal("expected non-preview real dispatcher")
	}

	wEng, err := watch.Compile([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: w-demo-lock
    name: Demo Lock Watch
    severity: critical
    fields: [action.arguments.sql]
    keywords: [update]
    notify:
      - { channel: real-trap, include_summary: true }
`), def)
	if err != nil {
		t.Fatal(err)
	}

	store := memory.New()
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		ChannelNotifier:   realDisp,
		DemoMode:          true, // Hard Demo lock!
		Queued:            true,
		SyncWait:          -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = svc.RegisterAction(firewall.ActionRegistration{
		Engine: pol, Watches: wEng, Facts: watchTestFacts{env: "staging"}, Executor: &okExecutor{},
	})

	sub, err := svc.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action: envelope.UntrustedAction{
			Tool: def.Tool, Target: envelope.TargetRef{Type: "database", ID: "stg_db"},
			Arguments: json.RawMessage(`{"sql":"UPDATE orders SET a = 1 WHERE id = 11"}`), IntentSummary: "Demo summary",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	seeds, _ := svc.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 10)
	if len(seeds) != 1 {
		t.Fatalf("expected 1 seed, got %d", len(seeds))
	}
	if err := svc.Deliver(t.Context(), seeds[0]); err != nil {
		t.Fatal(err)
	}

	// Zero watch_channel outbox messages may be created in DemoMode!
	cards, err := svc.ClaimMessages(t.Context(), firewall.MessageWatchChannel, 10)
	if err != nil || len(cards) != 0 {
		t.Fatalf("DemoMode created %d watch_channel outbox tasks, want 0", len(cards))
	}
	if outboundHits.Load() != 0 {
		t.Fatalf("trap HTTP server received %d requests in DemoMode, want 0", outboundHits.Load())
	}
	alerts, _ := store.AlertsForAction(t.Context(), "tenant_a", sub.ActionID, "bob")
	if len(alerts) != 1 || alerts[0].NotifyStatus != ports.AlertNotifyPreview || alerts[0].Deliveries[0].Status != ports.DeliveryPreview {
		t.Fatalf("DemoMode alert = %+v, want PREVIEW", alerts)
	}
}

// The gateway, materializer and sender can be different replicas. A channel
// enabled or repointed after submission must not acquire the original request.
func TestWatchSubmissionBoundary(t *testing.T) {
	def, pol := mustDefAndPolicy(t)
	engine, err := watch.Compile([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: {name: execute_sql, version: "1"}
watches:
  - id: update
    name: Change
    severity: high
    fields: [action.arguments.sql]
    keywords: [update]
    notify:
      - {channel: trusted, include_summary: true}
      - {channel: repointed, include_summary: true}
      - {channel: added, include_summary: true}
`), def)
	if err != nil {
		t.Fatal(err)
	}

	for _, mode := range []string{"worker", "reconcile", "demo", "shadow", "preview_at_send"} {
		t.Run(mode, func(t *testing.T) {
			store := memory.New()
			var sent atomic.Int32
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sent.Add(1)
				if r.URL.Path != "/trusted" {
					t.Errorf("unexpected notification to %s", r.URL.Path)
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer receiver.Close()
			service := func(original, demo bool) *firewall.Service {
				yes := true
				path, tenant := "/new", "tenant_a"
				if original {
					path, tenant = "/old", "tenant_b"
				}
				reg, err := notify.NewRegistry(map[string]notify.ChannelConfig{
					"trusted":   {Type: "generic", URL: receiver.URL + "/trusted", AllowSummary: &yes},
					"repointed": {Type: "generic", URL: receiver.URL + path, AllowSummary: &yes},
					"added":     {Type: "generic", URL: receiver.URL + "/added", AllowSummary: &yes, Tenants: []string{tenant}},
				})
				if err != nil {
					t.Fatal(err)
				}
				d := notify.NewDispatcher(notify.DispatcherConfig{Registry: reg, ShadowNotify: !original})
				t.Cleanup(func() { d.Close(context.Background()) })
				s, err := firewall.New(firewall.Config{Store: store, ChannelNotifier: d, DemoMode: demo, ShadowMode: original && mode == "shadow", Queued: true, SyncWait: -1, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef")})
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			gateway := service(true, mode == "demo")
			if err := gateway.RegisterAction(firewall.ActionRegistration{Engine: pol, Watches: engine, Facts: watchTestFacts{env: "staging"}, Executor: &okExecutor{}}); err != nil {
				t.Fatal(err)
			}
			sub, err := gateway.Submit(t.Context(), firewall.SubmitRequest{
				Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
				Action: envelope.UntrustedAction{Tool: def.Tool, Target: envelope.TargetRef{Type: "database", ID: "db"},
					Arguments: json.RawMessage(`{"sql":"UPDATE orders SET a = 1 WHERE id = 9"}`), IntentSummary: "synthetic submitted summary"},
			})
			if err != nil {
				t.Fatal(err)
			}
			worker := service(false, false)
			if mode == "reconcile" {
				if n, err := worker.ReconcileWatchAlerts(t.Context(), "tenant_a", 10); err != nil || n != 1 {
					t.Fatalf("reconcile: %d %v", n, err)
				}
			} else {
				seeds, err := worker.ClaimMessages(t.Context(), firewall.MessageWatchMaterialize, 1)
				if err != nil || len(seeds) != 1 {
					t.Fatalf("claim seed: %d %v", len(seeds), err)
				}
				if err := worker.Deliver(t.Context(), seeds[0]); err != nil {
					t.Fatal(err)
				}
			}
			cards, err := worker.ClaimMessages(t.Context(), firewall.MessageWatchChannel, 10)
			if err != nil {
				t.Fatal(err)
			}
			wantCards, wantSent, status := 1, int32(1), ports.AlertNotifyPartial
			switch mode {
			case "demo":
				wantCards, wantSent, status = 0, 0, ports.AlertNotifyPreview
			case "shadow":
				wantCards, wantSent, status = 0, 0, ports.AlertNotifySuppressed
			case "preview_at_send":
				worker = service(false, true)
				wantSent = 0
				status = ports.AlertNotifyFailed
			}
			if len(cards) != wantCards {
				t.Fatalf("claimed %d channels, want %d", len(cards), wantCards)
			}
			for _, card := range cards {
				if !bytes.Contains(card.Payload, []byte("synthetic submitted summary")) {
					t.Fatal("authorized channel lost its summary")
				}
				if err := worker.Deliver(t.Context(), card); err != nil {
					t.Fatal(err)
				}
			}
			alerts, err := store.AlertsForAction(t.Context(), "tenant_a", sub.ActionID, "bob")
			if err != nil || len(alerts) != 1 || alerts[0].NotifyStatus != status || sent.Load() != wantSent {
				t.Fatalf("alerts=%+v sent=%d err=%v", alerts, sent.Load(), err)
			}
			if mode == "preview_at_send" {
				for _, d := range alerts[0].Deliveries {
					if d.ChannelID == "trusted" && (d.Status != ports.DeliveryPreview || d.DeliveredAt != nil) {
						t.Fatal("preview counted as a real notification")
					}
				}
			}
		})
	}
}

func TestWatchBoundPublishAcrossReplicas(t *testing.T) {
	def, pol := mustDefAndPolicy(t)
	const file = `tool: {name: execute_sql, version: "1"}
watches:
  - id: operator
    name: Operator
    mandatory: true
    severity: high
    fields: [action.arguments.sql]
    keywords: [update]
    notify: [file-only]
`
	const draft = `tool: {name: execute_sql, version: "1"}
watches: []
`
	engine, err := watch.Compile([]byte(file), def)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := notify.NewRegistry(map[string]notify.ChannelConfig{
		"file-only": {Type: "generic", URL: "https://preview.invalid/file"},
	})
	if err != nil {
		t.Fatal(err)
	}
	disp := notify.NewDispatcher(notify.DispatcherConfig{Registry: reg})
	defer disp.Close(context.Background())
	store := memory.New()
	now := time.Now().UTC()
	replica := func() *firewall.Service {
		s, err := firewall.New(firewall.Config{
			Store: store, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
			ChannelNotifier: disp, Queued: true, SyncWait: -1, Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.RegisterAction(firewall.ActionRegistration{Engine: pol, Watches: engine, WatchesYAML: []byte(file), Facts: watchTestFacts{env: "staging", now: func() time.Time { return now }}, Executor: &okExecutor{}}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	a, b := replica(), replica()
	ctx := t.Context()
	const tenant = "tenant_a"
	replay := func() firewall.PublishTenantWatchInput {
		r, err := a.ReplayTenantWatch(ctx, firewall.WatchReplayRequest{TenantID: tenant, Tool: def.Tool.Name, DraftYAML: draft})
		if err != nil {
			t.Fatal(err)
		}
		return firewall.PublishTenantWatchInput{TenantID: tenant, Tool: def.Tool.Name, Author: "bob", Reason: "review", WatchesYAML: draft, ExpectedSeq: r.BaseSeq, AcknowledgedReportHash: r.ReportHash, AcknowledgedFindings: r.Findings, Report: &r.ReplayReport, ReportSignature: r.ReportSignature}
	}
	reject := func(s *firewall.Service, in firewall.PublishTenantWatchInput) {
		t.Helper()
		if _, _, err := s.PublishTenantWatch(ctx, in); !errors.Is(err, firewall.ErrWatchReportMismatch) {
			t.Fatalf("want report mismatch, got %v", err)
		}
	}
	in := replay()
	for _, s := range []*firewall.Service{a, b} {
		bad := in
		bad.ReportSignature = "invalid"
		reject(s, bad)
		modified := *in.Report
		modified.ReplayedSamples++
		bad = in
		bad.Report = &modified
		reject(s, bad)
	}
	now = now.Add(31 * time.Minute)
	reject(a, in)
	reject(b, in)
	in = replay()
	_, head, err := b.PublishTenantWatch(ctx, in)
	if err != nil || head.Seq != 1 {
		t.Fatalf("publish across replicas: %v %v", head, err)
	}
	a.RefreshWatches(ctx)
	_, err = a.Submit(ctx, firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: tenant, Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action:  envelope.UntrustedAction{Tool: def.Tool, Target: envelope.TargetRef{Type: "database", ID: "db"}, Arguments: json.RawMessage(`{"sql":"UPDATE orders SET x = 1 WHERE id = 5"}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	seeds, err := b.ClaimMessages(ctx, firewall.MessageWatchMaterialize, 1)
	if err != nil || len(seeds) != 1 {
		t.Fatalf("claim %d seeds: %v", len(seeds), err)
	}
	if err := b.Deliver(ctx, seeds[0]); err != nil {
		t.Fatal(err)
	}
	cards, err := b.ClaimMessages(ctx, firewall.MessageWatchChannel, 2)
	if err != nil || len(cards) != 1 || !bytes.Contains(cards[0].Payload, []byte("file-only")) {
		t.Fatalf("lost inherited file-only notification: %d %v", len(cards), err)
	}
	back, err := b.RevertTenantWatchToFile(ctx, tenant, def.Tool.Name, "bob", "reset", head.Seq)
	if err != nil {
		t.Fatal(err)
	}
	in.ExpectedSeq = back.Seq // Same file content, different activation.
	reject(a, in)
}

// TestP1WatchBudgetIsolationAndNonInterferenceContract verifies P1-1 at the
// full Firewall Service boundary: identical submissions under (a) no Watches,
// (b) healthy Watches, and (c) over-cost/erroring/timed-out Watches produce
// identical business decisions, hashes, idempotency keys, routes, grants, and
// usage reservations, while recording explicit watch_errors in audit events.
func TestP1WatchBudgetIsolationAndNonInterferenceContract(t *testing.T) {
	def, err := envelope.LoadActionDefinition([]byte(`
tool: { name: execute_sql, version: "1" }
target_type: database
arguments:
  required: [sql, rows]
  properties:
    sql: { type: string, max_length: 32768 }
    rows: { type: integer, minimum: 1, maximum: 10000 }
idempotency: { key_arguments: [sql, rows] }
facts: { requested: [environment] }
`), staging.IsKnownCounter)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Compile([]byte(`
tool: { name: execute_sql, version: "1" }
policies:
  - id: approve-prod-finance
    condition: 'facts["environment"] == "prod"'
    decision: approve
    approval_route: tech_lead
    disallow_self_approval: true
    reason_code: PROD_APPROVAL
    notify: [ops-channel]
`), def)
	if err != nil {
		t.Fatal(err)
	}
	healthyWatch, err := watch.Compile([]byte(`
apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: normal-prod
    name: Normal Prod Watch
    severity: high
    condition: 'facts["environment"] == "prod"'
`), def)
	if err != nil {
		t.Fatal(err)
	}
	faultyWatch, err := watch.Compile([]byte(`
apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: err-cost
    name: Over cost rule
    severity: warning
    condition: 'action.arguments["sql"] == action.arguments["sql"]'
  - id: err-type
    name: Runtime error rule
    severity: warning
    condition: 'action.arguments["sql"] > 100'
  - id: mand-prod
    name: Mandatory Prod Watch
    severity: critical
    mandatory: true
    condition: 'facts["environment"] == "prod"'
`), def)
	if err != nil {
		t.Fatal(err)
	}

	longSQL := "UPDATE orders SET note = '" + strings.Repeat("z", 1500) + "' WHERE id = 1"
	runWith := func(w *watch.Engine) (firewall.Submission, []audit.Event) {
		store := memory.New()
		reg, err := notify.NewRegistry(map[string]notify.ChannelConfig{
			"ops-channel": {Type: "generic", URL: "https://hooks.example.test/ops"},
		})
		if err != nil {
			t.Fatal(err)
		}
		disp := notify.NewDispatcher(notify.DispatcherConfig{Registry: reg})
		defer disp.Close(context.Background())
		svc, err := firewall.New(firewall.Config{
			Store:             store,
			ChannelNotifier:   disp,
			IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
			ApprovalSecret:    []byte("abcdef0123456789abcdef0123456789"),
			CredentialSecret:  []byte("fedcba9876543210fedcba9876543210"),
			Queued:            true,
			SyncWait:          -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterAction(firewall.ActionRegistration{
			Engine:   pol,
			Watches:  w,
			Facts:    watchTestFacts{env: "prod"},
			Executor: &okExecutor{},
		}); err != nil {
			t.Fatal(err)
		}
		sub, err := svc.Submit(t.Context(), firewall.SubmitRequest{
			Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
			Action: envelope.UntrustedAction{
				Tool:          def.Tool,
				Target:        envelope.TargetRef{Type: "database", ID: "prod_db"},
				Arguments:     json.RawMessage(fmt.Sprintf(`{"sql":%q,"rows":42}`, longSQL)),
				IntentSummary: "prod migration",
			},
		})
		if err != nil {
			t.Fatalf("submit failed: %v", err)
		}
		evts, _, err := store.SearchAudit(t.Context(), audit.Query{TenantID: "tenant_a", ActionID: sub.ActionID})
		if err != nil {
			t.Fatal(err)
		}
		return sub, evts
	}

	baseSub, _ := runWith(nil)
	okSub, _ := runWith(healthyWatch)
	errSub, errEvts := runWith(faultyWatch)

	for name, got := range map[string]firewall.Submission{"healthy": okSub, "faulty": errSub} {
		if got.Evaluation.Decision != baseSub.Evaluation.Decision ||
			got.Evaluation.Reason != baseSub.Evaluation.Reason ||
			got.Evaluation.PolicyVersion != baseSub.Evaluation.PolicyVersion ||
			got.Intent.ActionHash != baseSub.Intent.ActionHash ||
			got.IdempotencyKey != baseSub.IdempotencyKey ||
			!slices.Equal(got.Evaluation.ApprovalRoutes, baseSub.Evaluation.ApprovalRoutes) ||
			!slices.Equal(got.Evaluation.NotifyChannels, baseSub.Evaluation.NotifyChannels) ||
			got.Intent.ApprovalRound != baseSub.Intent.ApprovalRound ||
			got.Evaluation.SelfApprovalDisallowed["tech_lead"] != baseSub.Evaluation.SelfApprovalDisallowed["tech_lead"] {
			t.Fatalf("%s watch altered business contract:\nbase=%+v\ngot=%+v", name, baseSub, got)
		}
	}
	// Verify faulty watch audited both watch_errors AND still recorded mandatory watch_hits!
	foundErrs, foundMandHit := false, false
	for _, ev := range errEvts {
		if ev.EventType != "action.evaluated" {
			continue
		}
		raw, _ := json.Marshal(ev.Details)
		if bytes.Contains(raw, []byte("WATCH_RULE_COST_EXCEEDED")) && bytes.Contains(raw, []byte("WATCH_EVALUATION_ERROR")) {
			foundErrs = true
		}
		if bytes.Contains(raw, []byte("mand-prod")) {
			foundMandHit = true
		}
	}
	if !foundErrs || !foundMandHit {
		t.Fatalf("expected audited watch_errors and mandatory hit; foundErrs=%v foundMandHit=%v evts=%+v", foundErrs, foundMandHit, errEvts)
	}
}

// TestP2WatchReplayLast7DaysWindowAndNoFallback verifies P2-2: history replay
// strictly samples created_at >= now - 7*24h in UTC, excludes >7d / other-tenant /
// other-tool rows, and reports 0 sampled actions (NOTHING_REPLAYED) without
// silently substituting built-in fixtures.
func TestP2WatchReplayLast7DaysWindowAndNoFallback(t *testing.T) {
	def, pol := mustDefAndPolicy(t)
	store := memory.New()

	baseNow := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	curNow := baseNow
	svc, err := firewall.New(firewall.Config{
		Store:             store,
		IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:               func() time.Time { return curNow },
		Queued:            true,
		SyncWait:          -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{
		Engine:   pol,
		Facts:    watchTestFacts{env: "staging", now: func() time.Time { return curNow }},
		Executor: &okExecutor{},
	}); err != nil {
		t.Fatal(err)
	}

	submitAt := func(at time.Time, tenant, sqlText string) {
		t.Helper()
		curNow = at
		_, err := svc.Submit(t.Context(), firewall.SubmitRequest{
			Binding: identity.Binding{TenantID: tenant, Actor: envelope.Principal{Type: "user", ID: "alice"}},
			Action: envelope.UntrustedAction{
				Tool:          def.Tool,
				Target:        envelope.TargetRef{Type: "database", ID: "stg_db"},
				Arguments:     json.RawMessage(fmt.Sprintf(`{"sql":%q}`, sqlText)),
				IntentSummary: "replay window fixture",
			},
		})
		if err != nil {
			t.Fatalf("submit at %s: %v", at, err)
		}
	}

	// 1. Seed 4 records around the 7-day boundary relative to baseNow:
	// - 6d23h ago (included)
	// - exact 7d0h ago (included, >=)
	// - 7d0h0m1s ago (excluded, > 7d)
	// - 1h ago in tenant_b (excluded, cross-tenant)
	submitAt(baseNow.Add(-(6*24+23)*time.Hour), "tenant_a", "UPDATE orders SET a = 1 WHERE id = 1")
	submitAt(baseNow.Add(-7*24*time.Hour), "tenant_a", "UPDATE orders SET a = 1 WHERE id = 2")
	submitAt(baseNow.Add(-7*24*time.Hour-time.Second), "tenant_a", "UPDATE orders SET a = 1 WHERE id = 3")
	submitAt(baseNow.Add(-time.Hour), "tenant_b", "UPDATE orders SET a = 1 WHERE id = 4")

	curNow = baseNow
	draftYAML := `apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: execute_sql, version: "1" }
watches:
  - id: w-upd
    name: Update watch
    severity: warning
    fields: [action.arguments.sql]
    keywords: [update]
`
	rep, err := svc.ReplayTenantWatch(t.Context(), firewall.WatchReplayRequest{
		TenantID:  "tenant_a",
		Tool:      "execute_sql",
		DraftYAML: draftYAML,
		Source:    "history",
		// Even if builtin fixtures callback is provided, history mode MUST NOT fall back to it!
		Fixtures: func(string) ([]byte, error) {
			t.Fatal("history replay must never fall back to builtin fixtures")
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("ReplayTenantWatch(history): %v", err)
	}
	if rep.SampleSource != "history" || rep.WindowDays != 7 || rep.SampledCount != 2 || rep.TotalSamples != 2 || rep.ReplayedSamples != 2 {
		t.Fatalf("unexpected 7-day history report: source=%s days=%d sampled=%d total=%d replayed=%d",
			rep.SampleSource, rep.WindowDays, rep.SampledCount, rep.TotalSamples, rep.ReplayedSamples)
	}

	// 2. Advance clock 10 days so zero records exist in the last 7 days -> must report 0 sampled + NOTHING_REPLAYED, NO builtin fallback.
	curNow = baseNow.Add(10 * 24 * time.Hour)
	emptyRep, err := svc.ReplayTenantWatch(t.Context(), firewall.WatchReplayRequest{
		TenantID:  "tenant_a",
		Tool:      "execute_sql",
		DraftYAML: draftYAML,
		Source:    "history",
		Fixtures: func(string) ([]byte, error) {
			t.Fatal("empty history replay must never substitute builtin fixtures")
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("ReplayTenantWatch(empty 7d): %v", err)
	}
	if emptyRep.SampledCount != 0 || emptyRep.TotalSamples != 0 || !slices.Contains(emptyRep.Findings, watch.FindingNothingReplayed) {
		t.Fatalf("expected 0 samples + NOTHING_REPLAYED, got sampled=%d total=%d findings=%v",
			emptyRep.SampledCount, emptyRep.TotalSamples, emptyRep.Findings)
	}
}

func TestWatchNewMatchesAfterSubmission(t *testing.T) {
	testLaterMatches(t, memory.New())
}
func testLaterMatches(t *testing.T, store ports.Store) {
	def, pol := mustDefAndPolicy(t)
	engine, err := watch.Compile([]byte(`apiVersion: actionfirewall/v1
kind: WatchSet
tool: {name: execute_sql, version: "1"}
watches:
  - id: submitted
    name: SQL
    severity: warning
    notify: [ops]
    fields: [action.arguments.sql]
    keywords: [update]
  - id: rerun
    name: Recheck
    severity: warning
    notify: [ops]
    condition: 'event.stage == "recheck"'
  - id: complete
    name: Completion
    severity: high
    notify: [ops]
    condition: 'event.state == "SUCCEEDED"'
`), def)
	if err != nil {
		t.Fatal(err)
	}

	var deliveries atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var card struct {
			Watch   notify.WatchNotice `json:"watch"`
			Summary string             `json:"summary"`
		}
		if err := json.Unmarshal(raw, &card); err != nil || len(card.Watch.Rules) != 1 || card.Summary != "" || card.Watch.Executed != (card.Watch.Stage == "execution") {
			t.Errorf("unexpected notification stage=%q executed=%v count=%d err=%v", card.Watch.Stage, card.Watch.Executed, len(card.Watch.Rules), err)
		}
		deliveries.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	channels, err := notify.NewRegistry(map[string]notify.ChannelConfig{"ops": {Type: "generic", URL: receiver.URL, Tenants: []string{"tenant_a"}}})
	if err != nil {
		t.Fatal(err)
	}
	dispatcher := notify.NewDispatcher(notify.DispatcherConfig{Registry: channels})
	defer dispatcher.Close(context.Background())
	svc, err := firewall.New(firewall.Config{Store: store, ChannelNotifier: dispatcher, IdempotencySecret: []byte("0123456789abcdef0123456789abcdef"), ApprovalSecret: []byte("abcdef0123456789abcdef0123456789"), CredentialSecret: []byte("fedcba9876543210fedcba9876543210")})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterAction(firewall.ActionRegistration{Engine: pol, Watches: engine, Facts: watchTestFacts{env: "staging"}, Executor: &okExecutor{}}); err != nil {
		t.Fatal(err)
	}
	sub, err := svc.Submit(t.Context(), firewall.SubmitRequest{
		Binding: identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}},
		Action:  envelope.UntrustedAction{IntentSummary: "synthetic private note", Tool: def.Tool, Target: envelope.TargetRef{Type: "database", ID: "stage_db"}, Arguments: json.RawMessage(`{"sql":"UPDATE orders SET total=2 WHERE id=1"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 2; round++ {
		alerts, err := store.AlertsForAction(t.Context(), "tenant_a", sub.ActionID, "bob")
		if err != nil || len(alerts) != 3 {
			t.Fatalf("sub=%+v alerts=%+v err=%v", sub, alerts, err)
		}
		want := map[string]string{"submitted": "submitted", "rerun": "recheck", "complete": "execution"}
		for _, alert := range alerts {
			if want[alert.WatchID] != alert.Stage {
				t.Fatalf("unexpected stage %+v", alert)
			}
			delete(want, alert.WatchID)
		}
		if _, err := svc.ReconcileWatchAlerts(t.Context(), "tenant_a", 10); err != nil {
			t.Fatal(err)
		}
	}
	report, err := svc.ReplayTenantWatch(t.Context(), firewall.WatchReplayRequest{
		TenantID: "tenant_a", Tool: "execute_sql", Source: "history", DraftYAML: `apiVersion: actionfirewall/v1
kind: WatchSet
tool: {name: execute_sql, version: "1"}
watches:
  - id: newly-observed
    name: Observed execution
    severity: warning
    condition: 'event.stage == "execution" && event.state == "SUCCEEDED"'
`})
	if err != nil || report.ReplayedSamples != 1 || report.AlertsAdded != 1 || report.AlertsRemoved != 3 {
		t.Fatalf("history replay added=%d removed=%d samples=%d err=%v", report.AlertsAdded, report.AlertsRemoved, report.ReplayedSamples, err)
	}
	if got := deliveries.Load(); got != 3 {
		t.Fatalf("expected exactly three local deliveries after replay, got %d", got)
	}
}
