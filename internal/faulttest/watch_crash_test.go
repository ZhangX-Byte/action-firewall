package faulttest

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/webhook"
)

type watchReceiver struct {
	url string

	mu        sync.Mutex
	eventIDs  []string
	bodies    [][]byte
	firstHit  chan struct{}
	firstOnce sync.Once
}

func newWatchReceiver(t *testing.T) *watchReceiver {
	t.Helper()
	wr := &watchReceiver{firstHit: make(chan struct{})}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		evID := r.Header.Get(webhook.HeaderEventID)
		wr.mu.Lock()
		wr.eventIDs = append(wr.eventIDs, evID)
		wr.bodies = append(wr.bodies, body)
		wr.mu.Unlock()
		wr.firstOnce.Do(func() { close(wr.firstHit) })
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	wr.url = srv.URL + "/watch-hook"
	return wr
}

func (wr *watchReceiver) snapshot() []string {
	wr.mu.Lock()
	defer wr.mu.Unlock()
	out := make([]string, len(wr.eventIDs))
	copy(out, wr.eventIDs)
	return out
}

func newWatchInstall(t *testing.T) (*install, *watchReceiver, string) {
	t.Helper()
	wr := newWatchReceiver(t)
	in := newInstall(t, rules{}, "ACTION_FIREWALL_SYNC_WAIT=0s")
	watchYAML := `apiVersion: actionfirewall/v1
kind: WatchSet
tool: { name: refund_order, version: "1" }
watches:
  - id: w-crash-refund
    name: Crash recovery watch
    severity: high
    condition: 'action.arguments["amount"] >= 100'
    notify:
      - channel: ops-watch
        include_summary: false
`
	if err := os.WriteFile(filepath.Join(in.config[1], "refund", "watches.yaml"), []byte(watchYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	channelsJSON := toJSON(map[string]any{
		"ops-watch": map[string]any{
			"type":          "generic",
			"url":           wr.url,
			"tenants":       []string{tenant},
			"allow_summary": false,
		},
	})
	filtered := make([]string, 0, len(in.env)+1)
	for _, kv := range in.env {
		if strings.HasPrefix(kv, "ACTION_FIREWALL_NOTIFY_CHANNELS=") {
			continue
		}
		filtered = append(filtered, kv)
	}
	in.env = append(filtered, "ACTION_FIREWALL_NOTIFY_CHANNELS="+channelsJSON)
	return in, wr, channelsJSON
}

func watchDBSummary(t *testing.T, db *sql.DB, actionID string) (alerts, deliveries int, delStatus string, matUndelivered, chTotal, chUndelivered int, chEventID string) {
	t.Helper()
	if err := db.QueryRow(`SELECT COUNT(*) FROM action_alerts WHERE action_id = ?`, actionID).Scan(&alerts); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*), COALESCE(MIN(status), '') FROM alert_deliveries d JOIN action_alerts a ON a.alert_id = d.alert_id WHERE a.action_id = ?`, actionID).Scan(&deliveries, &delStatus); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM outbox_events WHERE action_id = ? AND kind = 'watch_materialize' AND delivered_at IS NULL`, actionID).Scan(&matUndelivered); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN delivered_at IS NULL THEN 1 ELSE 0 END), 0), COALESCE(MIN(event_id), '') FROM outbox_events WHERE action_id = ? AND kind = 'watch_channel'`, actionID).Scan(&chTotal, &chUndelivered, &chEventID); err != nil {
		t.Fatal(err)
	}
	return
}

// waitActionExecuted waits until the unblocked action-execution goroutine inside
// worker1 has deterministically completed downstream execution (SUCCEEDED, 1 attempt,
// 1 downstream journal apply) while the watch-outbox connection remains frozen at
// its fault barrier. Without this synchronization, SIGKILLing worker1 on a watch
// barrier could catch the concurrent execution goroutine in the ~2ms window after
// transitioning to EXECUTING and before POST /execute reaches the downstream, which
// ADR 0001 §4 intentionally reconciles to FAILED (DOWNSTREAM_NOT_APPLIED, bizExec=0)
// rather than auto-retrying an ambiguous write.
func waitActionExecuted(t *testing.T, in *install, actionID string) {
	t.Helper()
	eventually(t, 15*time.Second, "action reached SUCCEEDED before watch crash SIGKILL", func() error {
		it := in.intent(actionID)
		if it.State != staging.Succeeded {
			return fmt.Errorf("intent %s state=%s, want SUCCEEDED", actionID, it.State)
		}
		if n := len(in.attempts(actionID)); n != 1 {
			return fmt.Errorf("intent %s execution_attempts=%d, want 1", actionID, n)
		}
		if applied := len(in.backend.Journal().Applied); applied != 1 {
			return fmt.Errorf("intent %s downstream applied=%d, want 1", actionID, applied)
		}
		return nil
	})
}

func assertActionSucceededOnce(t *testing.T, in *install, actionID, label string) (staging.State, int, int, int) {
	t.Helper()
	finalIntent := in.intent(actionID)
	attempts := in.attempts(actionID)
	journal := in.backend.Journal()
	if finalIntent.State != staging.Succeeded {
		t.Fatalf("%s final intent state=%s (failure_class=%q reason=%q), want SUCCEEDED",
			label, finalIntent.State, finalIntent.FailureClass, finalIntent.FailureReason)
	}
	if len(attempts) != 1 {
		t.Fatalf("%s execution_attempts=%d, want 1 (attempts=%+v)", label, len(attempts), attempts)
	}
	if len(journal.Received) != 1 || len(journal.Applied) != 1 {
		t.Fatalf("%s downstream journal received=%d applied=%d, want 1/1", label, len(journal.Received), len(journal.Applied))
	}
	return finalIntent.State, len(attempts), len(journal.Received), len(journal.Applied)
}

// TestA08RealWorkerProcessCrashRecovery verifies A08 against a real MySQL 8.4
// database with real separated action-firewall API & Worker OS processes,
// MySQL wire-protocol fault injection, real 60s outbox lease expiry recovery,
// local HTTP mock receiver, PurgeOutbox, and real CLI `watch reconcile`.
func TestA08RealWorkerProcessCrashRecovery(t *testing.T) {
	t.Parallel()
	// Production deliveryLease is 60s; allow comfortable margin for real lease expiry + worker poll.
	const watchRecoveryWait = 95 * time.Second

	t.Run("scenario1_crash_after_materialize_claim_before_commit", func(t *testing.T) {
		t.Parallel()
		in, wr, _ := newWatchInstall(t)
		api := in.serve("api", nil)
		id := in.order("order_a08_s1", 200, 0).mustSubmit(t, api, 0, 202).id()

		// Confirm watch_materialize seed is queued and no alert exists yet.
		alerts0, del0, _, matUndel0, chTot0, _, _ := watchDBSummary(t, in.db, id)
		if alerts0 != 0 || del0 != 0 || matUndel0 != 1 || chTot0 != 0 {
			t.Fatalf("pre-worker state unexpected: alerts=%d del=%d matUndel=%d chTot=%d", alerts0, del0, matUndel0, chTot0)
		}

		// Fault point: freeze Worker #1 right BEFORE MySQL executes INSERT INTO action_alerts
		// (Worker #1 has already claimed watch_materialize in MySQL!).
		link := newProxy(t, in.dsn)
		caught := link.add(fault{
			sent:   []string{"INSERT INTO action_alerts"},
			at:     "INSERT INTO action_alerts",
			freeze: true,
		})
		worker1 := in.serve("worker", link)
		happens(t, "worker1 reached INSERT INTO action_alerts after claiming watch_materialize", caught.hit)
		waitActionExecuted(t, in, id)

		// Verify pre-crash MySQL state: watch_materialize claimed (attempts >= 1, lease active) & undelivered, 0 alerts, 0 HTTP hits.
		var attempts int
		var nextAt time.Time
		var deliveredAt sql.NullTime
		if err := in.db.QueryRow(`SELECT attempts, next_at, delivered_at FROM outbox_events WHERE action_id = ? AND kind = 'watch_materialize'`, id).Scan(&attempts, &nextAt, &deliveredAt); err != nil {
			t.Fatal(err)
		}
		aPre, dPre, _, mPre, chPre, _, _ := watchDBSummary(t, in.db, id)
		if attempts < 1 || !nextAt.After(time.Now().UTC().Add(10*time.Second)) || deliveredAt.Valid || aPre != 0 || dPre != 0 || mPre != 1 {
			t.Fatalf("pre-crash MySQL state unexpected: attempts=%d next_at=%s delivered=%v alerts=%d del=%d matUndel=%d", attempts, nextAt.Format(time.RFC3339), deliveredAt.Valid, aPre, dPre, mPre)
		}
		t.Logf("S1 pre-crash: worker1=SIGKILL(pid=%d) mat_attempts=%d lease_until=%s alerts=%d deliveries=%d mat_undelivered=%d watch_channel=%d http_hits=%d",
			worker1.cmd.Process.Pid, attempts, nextAt.Format(time.RFC3339), aPre, dPre, mPre, chPre, len(wr.snapshot()))

		// SIGKILL Worker #1 mid-materialization!
		worker1.kill()

		// Start fresh Worker #2 and wait for real 60s outbox lease expiry + full recovery.
		_ = in.serve("worker", nil)
		in.settle(watchRecoveryWait)

		aPost, dPost, stPost, mPost, chPost, chUndelPost, chEvID := watchDBSummary(t, in.db, id)
		httpIDs := wr.snapshot()
		intentState, execAttempts, bizRecv, bizExec := assertActionSucceededOnce(t, in, id, "S1")
		t.Logf("S1 post-recovery: intent_state=%s exec_attempts=%d biz_recv=%d biz_exec=%d alerts=%d deliveries=%d(%s) mat_undel=%d watch_channel=%d(undel=%d, event_id=%s) http_hits=%d(%v)",
			intentState, execAttempts, bizRecv, bizExec, aPost, dPost, stPost, mPost, chPost, chUndelPost, chEvID, len(httpIDs), httpIDs)

		if aPost != 1 || dPost != 1 || stPost != "NOTIFIED" || mPost != 0 || chPost != 1 || chUndelPost != 0 {
			t.Fatalf("S1 recovery DB mismatch: alerts=%d del=%d(%s) matUndel=%d chTot=%d chUndel=%d", aPost, dPost, stPost, mPost, chPost, chUndelPost)
		}
		if len(httpIDs) != 1 || httpIDs[0] != chEvID {
			t.Fatalf("S1 delivery mismatch: httpIDs=%v chEvID=%s", httpIDs, chEvID)
		}
		in.verify()
	})

	t.Run("scenario2_crash_after_materialize_before_notify", func(t *testing.T) {
		t.Parallel()
		in, wr, _ := newWatchInstall(t)
		api := in.serve("api", nil)
		// Submit an action requiring finance approval (amount=600) so business execution
		// does not race with the post-materialization pre-notify SIGKILL; after Worker #2
		// recovers the Watch notification, we approve it and verify strictly 1 execution.
		id := in.order("order_a08_s2", 600, 0).mustSubmit(t, api, 0, 202).id()

		// Fault point: allow materialization tx (action_alerts + alert_deliveries + watch_channel)
		// to COMMIT in MySQL, then freeze Worker #1 immediately on COMMIT reply before it can
		// send any HTTP notification.
		link := newProxy(t, in.dsn)
		caught := link.add(fault{
			sent:   []string{"INSERT INTO action_alerts", "INSERT INTO alert_deliveries"},
			at:     "COMMIT",
			after:  true,
			freeze: true,
		})
		worker1 := in.serve("worker", link, "ACTION_FIREWALL_WORKER_POLL=500ms")
		happens(t, "worker1 committed materialization tx", caught.hit)

		// Verify pre-crash MySQL state: alert materialized, delivery PENDING, watch_channel undelivered, 0 HTTP hits.
		aPre, dPre, stPre, mPre, chPre, chUndelPre, chEvIDPre := watchDBSummary(t, in.db, id)
		httpPre := wr.snapshot()
		if aPre != 1 || dPre != 1 || stPre != "PENDING" || mPre != 0 || chPre != 1 || chUndelPre != 1 || len(httpPre) != 0 {
			t.Fatalf("S2 pre-crash mismatch: alerts=%d del=%d(%s) matUndel=%d ch=%d(undel=%d) http=%d",
				aPre, dPre, stPre, mPre, chPre, chUndelPre, len(httpPre))
		}
		t.Logf("S2 pre-crash: worker1=SIGKILL(pid=%d) alerts=%d deliveries=%d(%s) watch_channel=%d(undel=%d, event_id=%s) http_hits=%d",
			worker1.cmd.Process.Pid, aPre, dPre, stPre, chPre, chUndelPre, chEvIDPre, len(httpPre))

		// SIGKILL Worker #1 before notification send!
		worker1.kill()

		// Start fresh Worker #2 -> recovers watch_channel without duplicating action_alerts.
		_ = in.serve("worker", nil)
		eventually(t, watchRecoveryWait, "S2 watch notification recovered by worker2", func() error {
			a, d, st, _, _, undel, _ := watchDBSummary(t, in.db, id)
			if a != 1 || d != 1 || st != "NOTIFIED" || undel != 0 {
				return fmt.Errorf("alerts=%d del=%d(%s) undel=%d", a, d, st, undel)
			}
			return nil
		})

		// Approve the action and verify Worker #2 executes it strictly once to SUCCEEDED.
		if ans, err := approve(t.Context(), api, id, "fin_1", "finance"); err != nil || ans.status != 200 {
			t.Fatalf("S2 approve finance = %+v (%v)", ans, err)
		}
		in.settle(watchRecoveryWait)

		aPost, dPost, stPost, mPost, chPost, chUndelPost, chEvID := watchDBSummary(t, in.db, id)
		httpIDs := wr.snapshot()
		intentState, execAttempts, bizRecv, bizExec := assertActionSucceededOnce(t, in, id, "S2")
		t.Logf("S2 post-recovery: intent_state=%s exec_attempts=%d biz_recv=%d biz_exec=%d alerts=%d deliveries=%d(%s) mat_undel=%d watch_channel=%d(undel=%d, event_id=%s) http_hits=%d(%v)",
			intentState, execAttempts, bizRecv, bizExec, aPost, dPost, stPost, mPost, chPost, chUndelPost, chEvID, len(httpIDs), httpIDs)

		if aPost != 1 || dPost != 1 || stPost != "NOTIFIED" || mPost != 0 || chPost != 1 || chUndelPost != 0 || chEvID != chEvIDPre {
			t.Fatalf("S2 recovery DB mismatch: alerts=%d del=%d(%s) matUndel=%d chTot=%d chUndel=%d", aPost, dPost, stPost, mPost, chPost, chUndelPost)
		}
		if len(httpIDs) != 1 || httpIDs[0] != chEvID {
			t.Fatalf("S2 delivery mismatch: httpIDs=%v chEvID=%s", httpIDs, chEvID)
		}
		in.verify()
	})

	t.Run("scenario3_crash_after_http_received_before_delivered_ack", func(t *testing.T) {
		t.Parallel()
		in, wr, _ := newWatchInstall(t)
		api := in.serve("api", nil)
		id := in.order("order_a08_s3", 200, 0).mustSubmit(t, api, 0, 202).id()

		// Fault point: let HTTP POST succeed at mock receiver, then freeze Worker #1 right BEFORE
		// MySQL executes UPDATE alert_deliveries (which precedes MarkDelivered on outbox_events).
		link := newProxy(t, in.dsn)
		caught := link.add(fault{
			sent:   []string{"UPDATE alert_deliveries"},
			at:     "UPDATE alert_deliveries",
			freeze: true,
		})
		worker1 := in.serve("worker", link)
		happens(t, "mock receiver received first HTTP watch notification", wr.firstHit)
		happens(t, "worker1 froze before acknowledging delivery in MySQL", caught.hit)
		waitActionExecuted(t, in, id)

		// Verify pre-crash state: HTTP received once, but MySQL still has PENDING delivery & undelivered watch_channel!
		aPre, dPre, stPre, _, chPre, chUndelPre, chEvIDPre := watchDBSummary(t, in.db, id)
		httpPre := wr.snapshot()
		if aPre != 1 || dPre != 1 || stPre != "PENDING" || chPre != 1 || chUndelPre != 1 || len(httpPre) != 1 || httpPre[0] != chEvIDPre {
			t.Fatalf("S3 pre-crash mismatch: alerts=%d del=%d(%s) ch=%d(undel=%d, ev=%s) http=%v",
				aPre, dPre, stPre, chPre, chUndelPre, chEvIDPre, httpPre)
		}
		t.Logf("S3 pre-crash: worker1=SIGKILL(pid=%d) alerts=%d deliveries=%d(%s) watch_channel=%d(undel=%d, event_id=%s) http_hits=%d(%v)",
			worker1.cmd.Process.Pid, aPre, dPre, stPre, chPre, chUndelPre, chEvIDPre, len(httpPre), httpPre)

		// SIGKILL Worker #1 before it updates delivered_at!
		worker1.kill()

		// Start fresh Worker #2 -> waits for real 60s lease expiry, legitimately retries HTTP with SAME deterministic Event ID!
		_ = in.serve("worker", nil)
		in.settle(watchRecoveryWait)

		aPost, dPost, stPost, _, chPost, chUndelPost, chEvID := watchDBSummary(t, in.db, id)
		httpIDs := wr.snapshot()
		intentState, execAttempts, bizRecv, bizExec := assertActionSucceededOnce(t, in, id, "S3")
		t.Logf("S3 post-recovery: intent_state=%s exec_attempts=%d biz_recv=%d biz_exec=%d alerts=%d deliveries=%d(%s) watch_channel=%d(undel=%d, event_id=%s) http_hits=%d(%v)",
			intentState, execAttempts, bizRecv, bizExec, aPost, dPost, stPost, chPost, chUndelPost, chEvID, len(httpIDs), httpIDs)

		if aPost != 1 || dPost != 1 || stPost != "NOTIFIED" || chPost != 1 || chUndelPost != 0 || chEvID != chEvIDPre {
			t.Fatalf("S3 recovery DB mismatch: alerts=%d del=%d(%s) ch=%d(undel=%d)", aPost, dPost, stPost, chPost, chUndelPost)
		}
		// Honest at-least-once HTTP semantics: 2 HTTP requests, BOTH carrying the exact same deterministic X-AF-Event-Id.
		if len(httpIDs) != 2 || httpIDs[0] != chEvID || httpIDs[1] != chEvID {
			t.Fatalf("S3 expected 2 at-least-once HTTP deliveries with identical event_id %s, got httpIDs=%v",
				chEvID, httpIDs)
		}
		in.verify()
	})

	t.Run("scenario4_purge_outbox_then_cli_watch_reconcile_zero_resend", func(t *testing.T) {
		t.Parallel()
		in, wr, _ := newWatchInstall(t)
		api := in.serve("api", nil)
		_ = in.serve("worker", nil)
		id := in.order("order_a08_s4", 200, 0).mustSubmit(t, api, 0, 202).id()
		in.settle(watchRecoveryWait)

		aPre, dPre, stPre, _, chPre, chUndelPre, chEvIDPre := watchDBSummary(t, in.db, id)
		httpPre := wr.snapshot()
		if aPre != 1 || dPre != 1 || stPre != "NOTIFIED" || chPre != 1 || chUndelPre != 0 || len(httpPre) != 1 {
			t.Fatalf("S4 pre-purge mismatch: alerts=%d del=%d(%s) ch=%d(undel=%d) http=%v",
				aPre, dPre, stPre, chPre, chUndelPre, httpPre)
		}

		// Verify full invariants BEFORE PurgeOutbox deletes delivered outbox_events rows,
		// and re-verify effects, ledger, slots, chain, and `audit verify` AFTER PurgeOutbox + reconcile!
		in.verify()

		// Real Retention / PurgeOutbox path removes delivered outbox rows!
		purged, err := in.store.PurgeOutbox(t.Context(), ports.PurgeOutboxInput{
			DeliveredBefore: time.Now().UTC().Add(time.Hour),
			Limit:           100,
		})
		if err != nil || purged < 2 {
			t.Fatalf("PurgeOutbox = %d, %v (expected >= 2 delivered rows purged)", purged, err)
		}
		if rem := in.number(`SELECT COUNT(*) FROM outbox_events WHERE action_id = ?`, id); rem != 0 {
			t.Fatalf("expected 0 outbox_events after PurgeOutbox, got %d", rem)
		}

		// Execute REAL CLI `action-firewall watch reconcile -tenant <tenant>` with production channel config.
		cmd := exec.Command(program(t), "watch", "reconcile", "-tenant", tenant)
		cmd.Env = append(in.env[:len(in.env):len(in.env)], "ACTION_FIREWALL_MYSQL_DSN="+in.dsn)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("watch reconcile CLI failed: %v\n%s", err, out)
		}
		t.Logf("S4 CLI watch reconcile output: %s", strings.TrimSpace(string(out)))

		// Confirm zero watch_channel re-enqueued and zero extra HTTP send while worker is live!
		time.Sleep(500 * time.Millisecond)
		in.settle(15 * time.Second)
		aPost, dPost, stPost, _, chPost, chUndelPost, _ := watchDBSummary(t, in.db, id)
		httpPost := wr.snapshot()
		intentState, execAttempts, bizRecv, bizExec := assertActionSucceededOnce(t, in, id, "S4")
		var rec struct {
			Enqueued int `json:"enqueued"`
		}
		_ = json.Unmarshal(out, &rec)
		t.Logf("S4 post-reconcile: intent_state=%s exec_attempts=%d biz_recv=%d biz_exec=%d purged=%d alerts=%d deliveries=%d(%s) watch_channel_after=%d event_id=%s http_hits=%d(%v)",
			intentState, execAttempts, bizRecv, bizExec, purged, aPost, dPost, stPost, chPost, chEvIDPre, len(httpPost), httpPost)

		if aPost != 1 || dPost != 1 || stPost != "NOTIFIED" || chPost != 0 || chUndelPost != 0 {
			t.Fatalf("S4 reconcile re-enqueued or altered state: alerts=%d del=%d(%s) ch=%d(undel=%d)", aPost, dPost, stPost, chPost, chUndelPost)
		}
		if len(httpPost) != 1 || httpPost[0] != chEvIDPre {
			t.Fatalf("S4 reconcile caused duplicate HTTP send! httpPost=%v", httpPost)
		}
		intents := in.allIntents()
		in.verifyEffects(intents)
		in.verifyLedger(intents)
		in.verifySlots(intents)
		for _, it := range intents {
			in.verifyChain(it)
		}
		auditCmd := exec.Command(program(t), "audit", "verify")
		auditCmd.Env = append(in.env[:len(in.env):len(in.env)], "ACTION_FIREWALL_MYSQL_DSN="+in.dsn)
		if auditOut, err := auditCmd.CombinedOutput(); err != nil {
			t.Fatalf("audit verify after purge+reconcile: %v\n%s", err, auditOut)
		}
	})
}
