package storetest

import (
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func runWatches(t *testing.T, open func(*testing.T) Harness) {
	for _, tc := range []struct {
		name string
		run  func(fixture)
	}{
		{"WatchMaterializationAndMultiChannelStatus", testWatchMaterializationAndMultiChannelStatus},
		{"WatchReadsAndCrossTenantIsolation", testWatchReadsAndCrossTenantIsolation},
		{"WatchReleaseGovernanceAndConcurrency", testWatchReleaseGovernanceAndConcurrency},
		{"WatchReplayHistoryWindow", testWatchReplayHistoryWindow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := open(t)
			tc.run(fixture{T: t, s: h.Store, putV03: h.PutV03, ctx: t.Context(), now: baseTime})
		})
	}
}

func testWatchMaterializationAndMultiChannelStatus(f fixture) {
	// Stage an initial APPROVED action together with a watch_materialize seed in outbox_events.
	seedID := "wm_test_seed_1"
	it := f.stage(f.allow(), func(in *ports.StageInput) {
		in.Effects = func(after staging.Intent) (ports.Effects, error) {
			fx, err := note(after)
			if err != nil {
				return fx, err
			}
			fx.Outbox = append(fx.Outbox, ports.OutboxMessage{
				ID:      seedID,
				Kind:    "watch_materialize",
				Payload: json.RawMessage(`{"v":1}`),
			})
			return fx, nil
		}
	})

	seeds := must(f.s.ClaimOutbox(f.ctx, "watch_materialize", f.now, time.Minute, 10))(f.T)
	if len(seeds) != 1 || seeds[0].ID != seedID {
		f.Fatalf("claimed seeds = %+v, want %s", seeds, seedID)
	}

	wcEng := "wc_test_eng"
	wcSec := "wc_test_sec"
	matIn := ports.MaterializeWatchInput{
		SeedOutboxID: seedID,
		Now:          f.now.Add(time.Second),
		Alerts: []ports.ActionAlert{
			{
				TenantID:        it.TenantID,
				AlertID:         "alt_1",
				ActionID:        it.ActionID,
				ToolName:        it.ToolName,
				ActorID:         it.ActorID,
				TargetType:      "database",
				TargetID:        "prod_db",
				WatchID:         "watch-delete",
				WatchName:       "Destructive SQL",
				WatchVersion:    "watch-v1",
				Severity:        "critical",
				Stage:           "submitted",
				MatchedFields:   []string{"arguments.sql"},
				DecisionAtAlert: "allow",
				StateAtAlert:    string(staging.Approved),
				NotifyStatus:    ports.AlertNotifyPending,
				CreatedAt:       f.now,
				Deliveries: []ports.AlertDelivery{
					{ChannelID: "eng", IncludeSummary: true, OutboxEventID: wcEng, Status: ports.DeliveryPending},
					{ChannelID: "sec", IncludeSummary: false, OutboxEventID: wcSec, Status: ports.DeliveryPending},
				},
			},
			{
				TenantID:        it.TenantID,
				AlertID:         "alt_2",
				ActionID:        it.ActionID,
				ToolName:        it.ToolName,
				ActorID:         it.ActorID,
				TargetType:      "database",
				TargetID:        "prod_db",
				WatchID:         "watch-prod",
				WatchName:       "Prod Touch",
				WatchVersion:    "watch-v1",
				Severity:        "warning",
				Stage:           "submitted",
				MatchedFields:   []string{"target.id"},
				DecisionAtAlert: "allow",
				StateAtAlert:    string(staging.Approved),
				NotifyStatus:    ports.AlertNotifyPending,
				CreatedAt:       f.now,
				Deliveries: []ports.AlertDelivery{
					// Coalesced onto the same watch_channel outbox event wcEng!
					{ChannelID: "eng", IncludeSummary: false, OutboxEventID: wcEng, Status: ports.DeliveryPending},
				},
			},
			{
				TenantID:        it.TenantID,
				AlertID:         "alt_3",
				ActionID:        it.ActionID,
				ToolName:        it.ToolName,
				ActorID:         it.ActorID,
				TargetType:      "database",
				TargetID:        "prod_db",
				WatchID:         "watch-silent",
				WatchName:       "Console Only",
				WatchVersion:    "watch-v1",
				Severity:        "info",
				Stage:           "submitted",
				MatchedFields:   []string{"intent_summary"},
				DecisionAtAlert: "allow",
				StateAtAlert:    string(staging.Approved),
				NotifyStatus:    ports.AlertNotifyNone,
				CreatedAt:       f.now,
			},
		},
		Outbox: []ports.OutboxMessage{
			{ID: wcEng, Kind: "watch_channel", Payload: json.RawMessage(`{"channel":"eng"}`)},
			{ID: wcSec, Kind: "watch_channel", Payload: json.RawMessage(`{"channel":"sec"}`)},
		},
	}
	if err := f.s.MaterializeWatchAlerts(f.ctx, matIn); err != nil {
		f.Fatalf("MaterializeWatchAlerts: %v", err)
	}
	// Seed must now be marked delivered (no longer claimable).
	if left := must(f.s.ClaimOutbox(f.ctx, "watch_materialize", f.now.Add(2*time.Minute), time.Minute, 10))(f.T); len(left) != 0 {
		f.Fatalf("seed still claimable after materialization: %+v", left)
	}

	// Claim and complete channel "eng" (which updates BOTH alt_1 and alt_2), with IncludeSummary stripped to false!
	due := must(f.s.ClaimOutbox(f.ctx, "watch_channel", f.now.Add(2*time.Second), time.Minute, 10))(f.T)
	if len(due) != 2 {
		f.Fatalf("watch_channel due = %d, want 2", len(due))
	}
	stripped := false
	if err := f.s.CompleteWatchChannelDelivery(f.ctx, ports.WatchDeliverySuccess{
		OutboxEventID:        wcEng,
		IncludeSummaryActual: &stripped,
		Attempts:             1,
		Now:                  f.now.Add(3 * time.Second),
	}); err != nil {
		f.Fatalf("CompleteWatchChannelDelivery: %v", err)
	}

	// Re-running MaterializeWatchAlerts (idempotent replay / compensation) MUST NOT
	// downgrade already-NOTIFIED deliveries back to PENDING!
	matReplay := matIn
	matReplay.SeedOutboxID = ""
	if err := f.s.MaterializeWatchAlerts(f.ctx, matReplay); err != nil {
		f.Fatalf("idempotent MaterializeWatchAlerts replay: %v", err)
	}

	// Record a retry on channel "sec", then permanently fail channel "sec" -> alt_1 becomes PARTIAL!
	failRef := ports.DeliveryFailure{EventID: wcSec, Attempts: 1, Error: "webhook_502"}
	if err := f.s.RecordWatchChannelRetry(f.ctx, failRef, f.now.Add(10*time.Second), f.now.Add(4*time.Second)); err != nil {
		f.Fatalf("RecordWatchChannelRetry: %v", err)
	}
	dueRetry := must(f.s.ClaimOutbox(f.ctx, "watch_channel", f.now.Add(11*time.Second), time.Minute, 10))(f.T)
	if len(dueRetry) != 1 || dueRetry[0].ID != wcSec || dueRetry[0].Attempts != 2 {
		f.Fatalf("retry claim = %+v", dueRetry)
	}
	if err := f.s.FailWatchChannelDelivery(f.ctx, ports.DeliveryFailure{
		EventID:  wcSec,
		Attempts: 2,
		Error:    "channel_unauthorized",
	}, f.now.Add(12*time.Second), audit.Event{
		TenantID:   it.TenantID,
		ActionID:   it.ActionID,
		EventType:  "watch.notification_failed",
		OccurredAt: f.now.Add(12 * time.Second),
	}); err != nil {
		f.Fatalf("FailWatchChannelDelivery: %v", err)
	}

	// Move the action to SUCCEEDED so we verify live CurrentState vs immutable StateAtAlert.
	claimed := must(f.s.ClaimIntent(f.ctx, ports.ClaimIntentInput{Ref: ports.RefOf(it), WorkerID: "w1", Lease: time.Minute, Now: f.now.Add(15 * time.Second), Effects: note}))(f.T)
	exec := must(f.s.BeginExecution(f.ctx, f.at(16*time.Second).beginInput(ports.RefOf(claimed), note)))(f.T)
	_ = must(f.s.SettleExecution(f.ctx, f.at(17*time.Second).settleInput(ports.RefOf(exec), exec.ExecutionAttemptID, staging.Succeeded, "", note)))(f.T)

	// Purge delivered outbox_events and verify alert_deliveries remain 100% intact (A14)!
	purged := must(f.s.PurgeOutbox(f.ctx, ports.PurgeOutboxInput{DeliveredBefore: f.now.Add(time.Hour), Limit: 100}))(f.T)
	if purged < 2 {
		f.Fatalf("PurgeOutbox deleted %d rows, want >= 2", purged)
	}
	if err := f.s.MaterializeWatchAlerts(f.ctx, matReplay); err != nil {
		f.Fatalf("reconcile after purge: %v", err)
	}
	if due := must(f.s.ClaimOutbox(f.ctx, "watch_channel", f.now.Add(time.Hour), time.Minute, 10))(f.T); len(due) != 0 {
		f.Fatalf("reconcile resurrected %d terminal notifications after retention cleanup", len(due))
	}

	alerts := must(f.s.AlertsForAction(f.ctx, it.TenantID, it.ActionID, "bob"))(f.T)
	if len(alerts) != 3 {
		f.Fatalf("AlertsForAction = %d, want 3", len(alerts))
	}
	// Ordered by severity descending: alt_1 (critical), alt_2 (warning), alt_3 (info).
	if alerts[0].AlertID != "alt_1" || alerts[0].NotifyStatus != ports.AlertNotifyPartial {
		f.Fatalf("alt_1 status = %+v, want PARTIAL", alerts[0])
	}
	if alerts[0].StateAtAlert != string(staging.Approved) || alerts[0].CurrentState != staging.Succeeded {
		f.Fatalf("alt_1 snapshot/live mismatch: state_at_alert=%s current=%s", alerts[0].StateAtAlert, alerts[0].CurrentState)
	}
	if len(alerts[0].Deliveries) != 2 || alerts[0].Deliveries[0].Status != ports.DeliveryNotified || alerts[0].Deliveries[0].IncludeSummary != false ||
		alerts[0].Deliveries[1].Status != ports.DeliveryFailed || alerts[0].Deliveries[1].LastError != "channel_unauthorized" {
		f.Fatalf("alt_1 deliveries after outbox purge = %+v", alerts[0].Deliveries)
	}
	if alerts[1].AlertID != "alt_2" || alerts[1].NotifyStatus != ports.AlertNotifyNotified {
		f.Fatalf("alt_2 status = %+v, want NOTIFIED", alerts[1])
	}
	if alerts[2].AlertID != "alt_3" || alerts[2].NotifyStatus != ports.AlertNotifyNone {
		f.Fatalf("alt_3 status = %+v, want NONE", alerts[2])
	}
}

func testWatchReadsAndCrossTenantIsolation(f fixture) {
	if err := f.s.MaterializeWatchAlerts(f.ctx, ports.MaterializeWatchInput{
		Now: f.now,
		Alerts: []ports.ActionAlert{
			{
				TenantID: "tenant_a", AlertID: "alt_a_crit", ActionID: "act_a1", ToolName: "execute_sql",
				ActorID: "alice", TargetType: "db", TargetID: "prod", WatchID: "w1", WatchName: "Crit SQL",
				WatchVersion: "wv1", Severity: "critical", Stage: "submitted", MatchedFields: []string{"arguments.sql"},
				DecisionAtAlert: "deny", StateAtAlert: "REJECTED", NotifyStatus: ports.AlertNotifyPreview,
				Deliveries: []ports.AlertDelivery{{ChannelID: "sec", Status: ports.DeliveryPreview}},
			},
			{
				TenantID: "tenant_a", AlertID: "alt_a_info", ActionID: "act_a2", ToolName: "execute_sql",
				ActorID: "alice", TargetType: "db", TargetID: "stg", WatchID: "w2", WatchName: "Info SQL",
				WatchVersion: "wv1", Severity: "info", Stage: "submitted", MatchedFields: []string{"target.id"},
				DecisionAtAlert: "allow", StateAtAlert: "APPROVED", NotifyStatus: ports.AlertNotifyNone,
			},
			{
				TenantID: "tenant_b", AlertID: "alt_b_high", ActionID: "act_b1", ToolName: "refund",
				ActorID: "eve", TargetType: "order", TargetID: "ord_9", WatchID: "w3", WatchName: "VIP Refund",
				WatchVersion: "wv2", Severity: "high", Stage: "submitted", MatchedFields: []string{"intent_summary"},
				DecisionAtAlert: "approve", StateAtAlert: "PENDING_APPROVAL", NotifyStatus: ports.AlertNotifySuppressed,
				ShadowMode: true,
				Deliveries: []ports.AlertDelivery{{ChannelID: "fin", Status: ports.DeliverySuppressed}},
			},
		},
	}); err != nil {
		f.Fatalf("MaterializeWatchAlerts: %v", err)
	}

	// Bob in tenant_a sees 2 alerts (1 unread high/critical); tenant_b is invisible.
	cBob := must(f.s.AlertCounts(f.ctx, "tenant_a", "bob"))(f.T)
	if cBob.Total != 2 || cBob.UnreadTotal != 2 || cBob.UnreadHighCritical != 1 {
		f.Fatalf("bob initial counts = %+v", cBob)
	}

	// Tenant B attempting to mark tenant A's alert read does nothing.
	nCross := must(f.s.MarkAlertsRead(f.ctx, ports.MarkAlertsReadInput{
		TenantID: "tenant_b", ApproverID: "mallory", AlertIDs: []string{"alt_a_crit"}, Now: f.now,
	}))(f.T)
	if nCross != 0 {
		f.Fatalf("cross-tenant mark read affected %d rows", nCross)
	}

	// Bob marks alt_a_crit read; Carol in the SAME tenant still sees it unread!
	nBob := must(f.s.MarkAlertsRead(f.ctx, ports.MarkAlertsReadInput{
		TenantID: "tenant_a", ApproverID: "bob", AlertIDs: []string{"alt_a_crit"}, Now: f.now.Add(time.Second),
	}))(f.T)
	if nBob != 1 {
		f.Fatalf("bob mark read = %d, want 1", nBob)
	}
	cBobAfter := must(f.s.AlertCounts(f.ctx, "tenant_a", "bob"))(f.T)
	if cBobAfter.UnreadTotal != 1 || cBobAfter.UnreadHighCritical != 0 {
		f.Fatalf("bob counts after read = %+v", cBobAfter)
	}
	cCarol := must(f.s.AlertCounts(f.ctx, "tenant_a", "carol"))(f.T)
	if cCarol.UnreadTotal != 2 || cCarol.UnreadHighCritical != 1 {
		f.Fatalf("carol counts = %+v, want untouched", cCarol)
	}

	// UnreadOnly filter & search filter.
	unreadBob := must(f.s.ListAlerts(f.ctx, ports.AlertQuery{TenantID: "tenant_a", ViewerID: "bob", UnreadOnly: true}))(f.T)
	if unreadBob.Total != 1 || unreadBob.Items[0].AlertID != "alt_a_info" || unreadBob.Items[0].Read {
		f.Fatalf("unreadBob = %+v", unreadBob)
	}
	searched := must(f.s.ListAlerts(f.ctx, ports.AlertQuery{TenantID: "tenant_a", ViewerID: "bob", Search: "Crit"}))(f.T)
	if searched.Total != 1 || searched.Items[0].AlertID != "alt_a_crit" || !searched.Items[0].Read {
		f.Fatalf("searched = %+v", searched)
	}
}

func testWatchReleaseGovernanceAndConcurrency(f fixture) {
	reportHash := strings.Repeat("a", 64)
	// Concurrent initial publishes at ExpectedSeq=0: exactly 1 wins, rest get ErrWatchHeadMoved.
	var wins, conflicts atomic.Int32
	parallel(8, func(i int) {
		_, _, err := f.s.PublishWatchRelease(f.ctx, ports.PublishWatchInput{
			TenantID:     "tenant_a",
			ToolName:     "execute_sql",
			ReleaseID:    "wrel_" + randomHex(f.T, 6),
			ExpectedSeq:  0,
			WatchesText:  "version: v1\ntool: execute_sql\nwatches: []\n",
			WatchVersion: "watch-v1",
			BaseVersion:  "watch-empty",
			Report:       `{"business_decisions_changed":0}`,
			ReportHash:   reportHash,
			Author:       "watch_lead",
			Reason:       "initial watch rules",
			AuditEvent:   audit.Event{EventType: "watch.published", ActorID: "watch_lead", Tool: "execute_sql", OccurredAt: f.now},
			Now:          f.now,
		})
		switch {
		case err == nil:
			wins.Add(1)
		case errors.Is(err, ports.ErrWatchHeadMoved):
			conflicts.Add(1)
		default:
			f.Errorf("PublishWatchRelease(%d): unexpected error %v", i, err)
		}
	})
	if wins.Load() != 1 || conflicts.Load() != 7 {
		f.Fatalf("concurrent PublishWatchRelease: wins=%d conflicts=%d", wins.Load(), conflicts.Load())
	}

	head1, found, err := f.s.WatchHead(f.ctx, "tenant_a", "execute_sql")
	if err != nil || !found || head1.Seq != 1 || head1.ReleaseID == "" {
		f.Fatalf("WatchHead after first publish = %+v, found=%v, err=%v", head1, found, err)
	}
	// Tenant B head is still completely untouched!
	if _, foundB, err := f.s.WatchHead(f.ctx, "tenant_b", "execute_sql"); err != nil || foundB {
		f.Fatalf("tenant_b WatchHead unexpectedly present: found=%v err=%v", foundB, err)
	}

	// Second publish at ExpectedSeq=1 retires the first release and activates the second.
	rel2, head2, err := f.s.PublishWatchRelease(f.ctx, ports.PublishWatchInput{
		TenantID:     "tenant_a",
		ToolName:     "execute_sql",
		ReleaseID:    "wrel_second",
		ExpectedSeq:  1,
		WatchesText:  "version: v1\ntool: execute_sql\nwatches: []\n",
		WatchVersion: "watch-v2",
		BaseVersion:  "watch-v1",
		Report:       `{"business_decisions_changed":0}`,
		ReportHash:   reportHash,
		Author:       "watch_lead",
		Reason:       "tighten prod watch",
		AuditEvent:   audit.Event{EventType: "watch.published", ActorID: "watch_lead", Tool: "execute_sql", OccurredAt: f.now.Add(time.Second)},
		Now:          f.now.Add(time.Second),
	})
	if err != nil || head2.Seq != 2 || rel2.State != "ACTIVE" {
		f.Fatalf("second PublishWatchRelease = %+v, %+v, %v", rel2, head2, err)
	}
	oldRel := must(f.s.GetWatchRelease(f.ctx, "tenant_a", "execute_sql", head1.ReleaseID))(f.T)
	if oldRel.State != "RETIRED" {
		f.Fatalf("previous release state = %s, want RETIRED", oldRel.State)
	}

	// Revert back to disk file (release_id == "").
	reverted, err := f.s.UseWatchFile(f.ctx, ports.UseWatchFileInput{
		TenantID:         "tenant_a",
		ToolName:         "execute_sql",
		ExpectedSeq:      2,
		FileWatchVersion: "watch-file-v0",
		ActivatedBy:      "watch_lead",
		Reason:           "revert to git bundle",
		AuditEvent:       audit.Event{EventType: "watch.reverted_to_file", ActorID: "watch_lead", Tool: "execute_sql", OccurredAt: f.now.Add(2 * time.Second)},
		Now:              f.now.Add(2 * time.Second),
	})
	if err != nil || reverted.Seq != 3 || reverted.ReleaseID != "" || reverted.WatchVersion != "watch-file-v0" {
		f.Fatalf("UseWatchFile = %+v, %v", reverted, err)
	}
	releases, acts := func() ([]ports.WatchRelease, []ports.WatchActivation) {
		r, a, err := f.s.ListWatchHistory(f.ctx, "tenant_a", "execute_sql", 10)
		if err != nil {
			f.Fatal(err)
		}
		return r, a
	}()
	if len(releases) != 2 || releases[0].State != "RETIRED" || releases[1].State != "RETIRED" {
		f.Fatalf("releases after file revert = %+v", releases)
	}
	if len(acts) != 3 || acts[0].Seq != 3 || acts[0].ReleaseID != "" {
		f.Fatalf("activations = %+v", acts)
	}
	// Verify hash-chained audit trail for watch:execute_sql!
	if chain := f.chain("tenant_a", "watch:execute_sql"); len(chain) != 3 {
		f.Fatalf("watch audit chain length = %d, want 3", len(chain))
	}
}

func testWatchReplayHistoryWindow(f fixture) {
	// Anchor "now" at f.now; cutoff = f.now - 7*24h.
	cutoff := f.now.Add(-7 * 24 * time.Hour)
	stageAt := func(tenant, tool, id string, at time.Time) staging.Intent {
		return f.stage(f.allow(), func(in *ports.StageInput) {
			in.Intent.TenantID = tenant
			in.Intent.ToolName = tool
			in.Intent.ActionID = id
			in.Intent.ExpiresAt = at.Add(time.Hour)
			in.Now = at
		})
	}

	inWindow := stageAt("tenant_a", "execute_sql", "act_6d23h", f.now.Add(-(6*24+23)*time.Hour))
	exactEdge := stageAt("tenant_a", "execute_sql", "act_7d0h", cutoff)
	_ = stageAt("tenant_a", "execute_sql", "act_7d1s_old", cutoff.Add(-time.Second))
	_ = stageAt("tenant_a", "execute_sql", "act_30d_old", f.now.Add(-30*24*time.Hour))
	_ = stageAt("tenant_b", "execute_sql", "act_other_tenant", f.now.Add(-time.Hour))
	_ = stageAt("tenant_a", "other_tool", "act_other_tool", f.now.Add(-time.Hour))

	rows, total, err := f.s.ListIntents(f.ctx, ports.ListIntentsFilter{
		TenantID: "tenant_a",
		ToolName: "execute_sql",
		Since:    &cutoff,
		Limit:    100,
	})
	if err != nil {
		f.Fatalf("ListIntents with Since: %v", err)
	}
	if total != 2 || len(rows) != 2 {
		f.Fatalf("7-day window rows = %d (total=%d), want 2 (6d23h + exact 7d boundary); got=%+v", len(rows), total, rows)
	}
	if rows[0].ActionID != inWindow.ActionID || rows[1].ActionID != exactEdge.ActionID {
		f.Fatalf("unexpected row IDs/order: got [%s, %s], want [%s, %s]", rows[0].ActionID, rows[1].ActionID, inWindow.ActionID, exactEdge.ActionID)
	}

	// Query a tenant/tool with zero intents in the last 7 days.
	futureCutoff := f.now.Add(time.Hour)
	empty, emptyTotal, err := f.s.ListIntents(f.ctx, ports.ListIntentsFilter{
		TenantID: "tenant_a",
		ToolName: "execute_sql",
		Since:    &futureCutoff,
		Limit:    100,
	})
	if err != nil || emptyTotal != 0 || len(empty) != 0 {
		f.Fatalf("empty 7-day window = %d (total=%d) err=%v, want 0", len(empty), emptyTotal, err)
	}
}
