package lifecycle

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

func checkAlert(a *ports.ActionAlert, now time.Time) error {
	switch {
	case !columns.ValidUTF8ID(a.TenantID):
		return invalid("invalid alert tenant_id")
	case !columns.ValidASCIIID(a.AlertID):
		return invalid("invalid alert_id")
	case !columns.ValidASCIIID(a.ActionID):
		return invalid("invalid alert action_id")
	case !columns.ValidASCIIID(a.ToolName):
		return invalid("invalid alert tool_name")
	case !columns.ValidPerson(a.ActorID):
		return invalid("invalid alert actor_id")
	case !columns.ValidASCIIID(a.TargetType) || !columns.ValidASCIIID(a.TargetID):
		return invalid("invalid alert target")
	case a.WatchID == "" || !columns.ValidASCII(a.WatchID, 64):
		return invalid("invalid alert watch_id")
	case !columns.ValidASCIIID(a.WatchVersion):
		return invalid("invalid alert watch_version")
	}
	switch a.Severity {
	case "info", "warning", "high", "critical":
	default:
		return invalid("invalid alert severity %q", a.Severity)
	}
	if a.Stage == "" {
		a.Stage = "submitted"
	}
	switch a.Stage {
	case "submitted", "review", "recheck", "execution", "resolution":
	default:
		return invalid("invalid alert stage %q", a.Stage)
	}
	switch a.NotifyStatus {
	case ports.AlertNotifyNone, ports.AlertNotifyPending, ports.AlertNotifyNotified,
		ports.AlertNotifyPartial, ports.AlertNotifyFailed, ports.AlertNotifySuppressed, ports.AlertNotifyPreview:
	default:
		return invalid("invalid alert notify_status %q", a.NotifyStatus)
	}
	if !columns.ValidASCII(a.DecisionAtAlert, 16) || a.DecisionAtAlert == "" {
		return invalid("invalid alert decision_at_alert")
	}
	if !columns.ValidASCII(a.StateAtAlert, 32) || a.StateAtAlert == "" {
		return invalid("invalid alert state_at_alert")
	}
	a.WatchName = columns.ReviewReason(strings.TrimSpace(a.WatchName))
	if a.WatchName == "" {
		a.WatchName = a.WatchID
	}
	if a.MatchedFields == nil {
		a.MatchedFields = []string{}
	}
	for _, f := range a.MatchedFields {
		if !columns.ValidASCII(f, 128) || f == "" {
			return invalid("invalid matched field %q", f)
		}
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	} else {
		a.CreatedAt = utc(a.CreatedAt)
	}
	a.UpdatedAt = now
	if a.NotifiedAt != nil {
		t := utc(*a.NotifiedAt)
		a.NotifiedAt = &t
	}
	for i := range a.Deliveries {
		d := &a.Deliveries[i]
		d.TenantID = a.TenantID
		d.AlertID = a.AlertID
		d.ActionID = a.ActionID
		if d.ChannelID == "" || !columns.ValidASCII(d.ChannelID, 64) {
			return invalid("invalid delivery channel_id")
		}
		if d.OutboxEventID != "" && !columns.ValidASCIIID(d.OutboxEventID) {
			return invalid("invalid delivery outbox_event_id")
		}
		switch d.Status {
		case ports.DeliveryPending, ports.DeliveryNotified, ports.DeliveryFailed, ports.DeliverySuppressed, ports.DeliveryPreview:
		default:
			return invalid("invalid delivery status %q", d.Status)
		}
		d.LastError = columns.LastError(d.LastError)
		if d.CreatedAt.IsZero() {
			d.CreatedAt = a.CreatedAt
		} else {
			d.CreatedAt = utc(d.CreatedAt)
		}
		d.UpdatedAt = now
	}
	return nil
}

// MaterializeWatchAlerts idempotently creates action_alerts, alert_deliveries and
// coalesced watch_channel outbox messages, and marks SeedOutboxID delivered in the
// same transaction. Retries after partial crashes or compensation replays never
// downgrade already-notified deliveries.
func (a Actions) MaterializeWatchAlerts(ctx context.Context, in ports.MaterializeWatchInput) error {
	if in.Now.IsZero() {
		return invalid("materialization requires Now")
	}
	if in.SeedOutboxID != "" && !columns.ValidASCIIID(in.SeedOutboxID) {
		return invalid("invalid seed outbox id")
	}
	now := utc(in.Now)
	alerts := make([]ports.ActionAlert, len(in.Alerts))
	for i := range in.Alerts {
		cp := in.Alerts[i]
		cp.MatchedFields = slices.Clone(in.Alerts[i].MatchedFields)
		cp.Deliveries = slices.Clone(in.Alerts[i].Deliveries)
		if err := checkAlert(&cp, now); err != nil {
			return err
		}
		alerts[i] = cp
	}
	slices.SortFunc(alerts, func(x, y ports.ActionAlert) int {
		return cmp.Or(cmp.Compare(x.TenantID, y.TenantID), cmp.Compare(x.AlertID, y.AlertID))
	})
	for _, m := range in.Outbox {
		if m.ID == "" || !columns.ValidASCIIID(m.ID) || !columns.ValidASCII(m.Kind, 64) || !utf8.Valid(m.Payload) {
			return invalid("malformed watch outbox message")
		}
	}

	return a.DB.InTx(ctx, func(tx Tx) error {
		// A terminal delivery outlives its outbox row. Recovery must not
		// recreate it after PurgeOutbox, even when several alerts share a card.
		terminal := make(map[string]bool)
		for _, alert := range alerts {
			canonicalID, inserted, err := tx.InsertAlertIfAbsent(ctx, alert)
			if err != nil {
				return err
			}
			var parent ports.ActionAlert
			if !inserted {
				parent, err = tx.LockAlert(ctx, alert.TenantID, canonicalID)
				if err != nil {
					return err
				}
			}
			for _, d := range alert.Deliveries {
				d.AlertID = canonicalID
				if err := tx.InsertAlertDeliveryIfAbsent(ctx, d); err != nil {
					return err
				}
			}
			if !inserted && len(alert.Deliveries) > 0 {
				current, err := tx.AlertDeliveriesByAlert(ctx, alert.TenantID, canonicalID)
				if err != nil {
					return err
				}
				for _, existing := range current {
					if existing.Status != ports.DeliveryPending {
						for _, d := range alert.Deliveries {
							if d.ChannelID == existing.ChannelID {
								terminal[d.OutboxEventID] = true
							}
						}
					}
				}
				status, notifiedAt := ports.AggregateAlertNotifyStatus(current)
				if status == parent.NotifyStatus && (notifiedAt == nil && parent.NotifiedAt == nil ||
					notifiedAt != nil && parent.NotifiedAt != nil && notifiedAt.Equal(*parent.NotifiedAt)) {
					continue // idempotent reconciliation, including updated_at
				}
				if err := tx.UpdateAlertStatus(ctx, alert.TenantID, canonicalID, status, notifiedAt, now); err != nil {
					return err
				}
			}
		}
		if len(alerts) > 0 {
			tenantID, actionID := alerts[0].TenantID, alerts[0].ActionID
			for _, m := range in.Outbox {
				if terminal[m.ID] {
					continue
				}
				at := now
				if !m.NotBefore.IsZero() {
					at = utc(m.NotBefore)
				}
				err := tx.InsertMessage(ctx, Message{OutboxEvent: ports.OutboxEvent{
					ID:        m.ID,
					TenantID:  tenantID,
					ActionID:  actionID,
					Kind:      m.Kind,
					Payload:   m.Payload,
					NextAt:    at,
					CreatedAt: now,
				}})
				if err != nil && !errors.Is(err, ErrTaken) {
					return err
				}
			}
		}
		if in.SeedOutboxID != "" {
			m, err := tx.Message(ctx, in.SeedOutboxID, true)
			switch {
			case err != nil:
				return err
			case m.DeadAt != nil:
				return fmt.Errorf("%w: seed message %s was given up", ports.ErrConflict, in.SeedOutboxID)
			case m.DeliveredAt == nil:
				m.DeliveredAt = &now
				if err := tx.UpdateMessage(ctx, m); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func sortedDeliveryTargets(deliveries []ports.AlertDelivery) []ports.AlertDelivery {
	cp := slices.Clone(deliveries)
	slices.SortFunc(cp, func(a, b ports.AlertDelivery) int {
		return cmp.Or(cmp.Compare(a.TenantID, b.TenantID), cmp.Compare(a.AlertID, b.AlertID), cmp.Compare(a.ChannelID, b.ChannelID))
	})
	return cp
}

func lockParentAlerts(ctx context.Context, tx Tx, deliveries []ports.AlertDelivery) ([][2]string, error) {
	var keys [][2]string
	for _, d := range deliveries {
		pair := [2]string{d.TenantID, d.AlertID}
		if len(keys) == 0 || keys[len(keys)-1] != pair {
			keys = append(keys, pair)
		}
	}
	for _, pair := range keys {
		if _, err := tx.LockAlert(ctx, pair[0], pair[1]); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

// CompleteWatchChannelDelivery finishes the outbox event. A preview or
// suppressed message is never counted as delivered to the recipient.
func (a Actions) CompleteWatchChannelDelivery(ctx context.Context, in ports.WatchDeliverySuccess) error {
	if !columns.ValidASCIIID(in.OutboxEventID) || in.Now.IsZero() {
		return invalid("an outbox_event_id and Now are required")
	}
	if in.Skipped != "" && in.Skipped != ports.DeliveryPreview && in.Skipped != ports.DeliverySuppressed {
		return invalid("invalid skipped notification status")
	}
	now := utc(in.Now)
	return a.DB.InTx(ctx, func(tx Tx) error {
		linked, err := tx.AlertDeliveriesByOutbox(ctx, in.OutboxEventID)
		if err != nil {
			return err
		}
		linked = sortedDeliveryTargets(linked)
		parents, err := lockParentAlerts(ctx, tx, linked)
		if err != nil {
			return err
		}
		for _, d := range linked {
			if d.Status != ports.DeliveryPending {
				continue
			}
			d.Status = ports.DeliveryNotified
			if in.Attempts > d.Attempts {
				d.Attempts = in.Attempts
			}
			if in.IncludeSummaryActual != nil {
				d.IncludeSummary = *in.IncludeSummaryActual
			}
			d.LastError = ""
			d.DeliveredAt = &now
			if in.Skipped != "" {
				d.Status, d.DeliveredAt, d.IncludeSummary = in.Skipped, nil, false
			}
			d.UpdatedAt = now
			if err := tx.UpdateAlertDelivery(ctx, d); err != nil {
				return err
			}
		}
		for _, p := range parents {
			deliveries, err := tx.AlertDeliveriesByAlert(ctx, p[0], p[1])
			if err != nil {
				return err
			}
			status, notifiedAt := ports.AggregateAlertNotifyStatus(deliveries)
			if err := tx.UpdateAlertStatus(ctx, p[0], p[1], status, notifiedAt, now); err != nil {
				return err
			}
		}
		m, err := tx.Message(ctx, in.OutboxEventID, true)
		switch {
		case err != nil:
			return err
		case m.DeadAt != nil:
			return fmt.Errorf("%w: message %s was given up", ports.ErrConflict, in.OutboxEventID)
		case m.DeliveredAt == nil:
			m.DeliveredAt = &now
			if err := tx.UpdateMessage(ctx, m); err != nil {
				return err
			}
		}
		return nil
	})
}

// RecordWatchChannelRetry reschedules a watch_channel outbox event and updates
// attempts and last_error on its linked alert_deliveries rows.
func (a Actions) RecordWatchChannelRetry(ctx context.Context, f ports.DeliveryFailure, nextAt, now time.Time) error {
	if f.EventID == "" || nextAt.IsZero() || now.IsZero() {
		return invalid("an event id, nextAt and Now are required")
	}
	now, nextAt = utc(now), utc(nextAt)
	return a.DB.InTx(ctx, func(tx Tx) error {
		if _, err := claimed(ctx, tx, f, false); err != nil {
			return err
		}
		linked, err := tx.AlertDeliveriesByOutbox(ctx, f.EventID)
		if err != nil {
			return err
		}
		linked = sortedDeliveryTargets(linked)
		if _, err := lockParentAlerts(ctx, tx, linked); err != nil {
			return err
		}
		cleanedErr := columns.LastError(f.Error)
		for _, d := range linked {
			if d.Status != ports.DeliveryPending {
				continue
			}
			d.Attempts = f.Attempts
			d.LastError = cleanedErr
			d.UpdatedAt = now
			if err := tx.UpdateAlertDelivery(ctx, d); err != nil {
				return err
			}
		}
		m, err := claimed(ctx, tx, f, true)
		if err != nil {
			return err
		}
		m.NextAt = nextAt
		return tx.UpdateMessage(ctx, m)
	})
}

// FailWatchChannelDelivery permanently fails a watch_channel outbox event, marks
// linked alert_deliveries FAILED, recomputes parent alerts (PARTIAL or FAILED),
// and seals an audit event in the lock order: Intent -> Alerts -> Audit -> Outbox.
func (a Actions) FailWatchChannelDelivery(ctx context.Context, f ports.DeliveryFailure, now time.Time, event audit.Event) error {
	if f.EventID == "" || now.IsZero() {
		return invalid("an event id and a time are required")
	}
	if err := checkEvent(event); err != nil {
		return fmt.Errorf("%w: %w", ports.ErrInvalidInput, err)
	}
	now = utc(now)
	return a.DB.InTx(ctx, func(tx Tx) error {
		m, err := claimed(ctx, tx, f, false)
		if err != nil {
			return err
		}
		if m.TenantID != event.TenantID || m.ActionID != event.ActionID {
			return invalid("the audit event belongs to another action than the message")
		}
		linked, err := tx.AlertDeliveriesByOutbox(ctx, f.EventID)
		if err != nil {
			return err
		}
		linked = sortedDeliveryTargets(linked)
		if err := lockAction(ctx, tx, m.TenantID, m.ActionID); err != nil {
			return err
		}
		parents, err := lockParentAlerts(ctx, tx, linked)
		if err != nil {
			return err
		}
		cleanedErr := columns.LastError(f.Error)
		for _, d := range linked {
			if d.Status == ports.DeliveryNotified {
				continue
			}
			d.Status = ports.DeliveryFailed
			d.Attempts = f.Attempts
			d.LastError = cleanedErr
			d.DeadAt = &now
			d.UpdatedAt = now
			if err := tx.UpdateAlertDelivery(ctx, d); err != nil {
				return err
			}
		}
		for _, p := range parents {
			deliveries, err := tx.AlertDeliveriesByAlert(ctx, p[0], p[1])
			if err != nil {
				return err
			}
			status, notifiedAt := ports.AggregateAlertNotifyStatus(deliveries)
			if err := tx.UpdateAlertStatus(ctx, p[0], p[1], status, notifiedAt, now); err != nil {
				return err
			}
		}
		if err := appendEvents(ctx, tx, []audit.Event{event}); err != nil {
			return takenInput(err)
		}
		if m, err = claimed(ctx, tx, f, true); err != nil {
			return err
		}
		m.DeadAt = &now
		return tx.UpdateMessage(ctx, m)
	})
}

func watchAuditAction(toolName string) string { return "watch:" + toolName }

// PublishWatchRelease atomically retires any previous active tenant Watch release,
// activates the new release, advances watch_heads.seq under optimistic concurrency,
// records watch_activations, and appends a hash-chained audit event.
func (a Actions) PublishWatchRelease(ctx context.Context, in ports.PublishWatchInput) (ports.WatchRelease, ports.WatchHead, error) {
	reason := columns.Reason(in.Reason)
	switch {
	case !columns.ValidUTF8ID(in.TenantID):
		return ports.WatchRelease{}, ports.WatchHead{}, invalid("invalid tenant_id")
	case checkTool(in.ToolName) != nil || !columns.ValidASCIIID(watchAuditAction(in.ToolName)):
		return ports.WatchRelease{}, ports.WatchHead{}, invalid("invalid tool_name")
	case !columns.ValidASCIIID(in.ReleaseID):
		return ports.WatchRelease{}, ports.WatchHead{}, invalid("invalid release_id")
	case !columns.ValidASCIIID(in.WatchVersion):
		return ports.WatchRelease{}, ports.WatchHead{}, invalid("invalid watch_version")
	case in.BaseVersion != "" && !columns.ValidASCIIID(in.BaseVersion):
		return ports.WatchRelease{}, ports.WatchHead{}, invalid("invalid base_version")
	case !columns.ValidHex64(in.ReportHash):
		return ports.WatchRelease{}, ports.WatchHead{}, invalid("report_hash must be 64 hex characters")
	case !columns.ValidPerson(in.Author):
		return ports.WatchRelease{}, ports.WatchHead{}, invalid("invalid author")
	case reason == "":
		return ports.WatchRelease{}, ports.WatchHead{}, invalid("publish reason is required")
	case in.WatchesText == "" || !utf8.ValidString(in.WatchesText):
		return ports.WatchRelease{}, ports.WatchHead{}, invalid("watches_text must be non-empty UTF-8")
	case in.Report == "" || !utf8.ValidString(in.Report):
		return ports.WatchRelease{}, ports.WatchHead{}, invalid("report must be non-empty UTF-8")
	case in.Now.IsZero():
		return ports.WatchRelease{}, ports.WatchHead{}, invalid("Now is required")
	}
	if in.AuditEvent.EventType != "" {
		if in.AuditEvent.TenantID == "" {
			in.AuditEvent.TenantID = in.TenantID
		}
		if in.AuditEvent.ActionID == "" {
			in.AuditEvent.ActionID = watchAuditAction(in.ToolName)
		}
		if err := checkEvent(in.AuditEvent); err != nil {
			return ports.WatchRelease{}, ports.WatchHead{}, fmt.Errorf("%w: %w", ports.ErrInvalidInput, err)
		}
	}

	now := utc(in.Now)
	base := in.BaseVersion
	if base == "" {
		base = "watch-empty"
	}
	var rel ports.WatchRelease
	var nextHead ports.WatchHead
	err := a.DB.InPolicyTx(ctx, func(tx Tx) error {
		cur, found, err := tx.WatchHead(ctx, in.TenantID, in.ToolName, true)
		if err != nil {
			return err
		}
		curSeq := uint64(0)
		if found {
			curSeq = cur.Seq
		}
		if curSeq != in.ExpectedSeq {
			return &ports.WatchHeadMovedError{CurrentSeq: curSeq}
		}
		if err := tx.RetireActiveWatchRelease(ctx, in.TenantID, in.ToolName, now); err != nil {
			return err
		}
		rel = ports.WatchRelease{
			TenantID:     in.TenantID,
			ToolName:     in.ToolName,
			ReleaseID:    in.ReleaseID,
			State:        "ACTIVE",
			WatchesText:  in.WatchesText,
			WatchVersion: in.WatchVersion,
			BaseVersion:  base,
			Report:       in.Report,
			ReportHash:   strings.ToLower(in.ReportHash),
			Author:       in.Author,
			Reason:       reason,
			CreatedAt:    now,
			ActivatedAt:  now,
			UpdatedAt:    now,
		}
		if err := tx.InsertWatchRelease(ctx, rel); err != nil {
			return err
		}
		nextHead = ports.WatchHead{
			TenantID:     in.TenantID,
			ToolName:     in.ToolName,
			Seq:          curSeq + 1,
			ReleaseID:    in.ReleaseID,
			WatchVersion: in.WatchVersion,
			UpdatedAt:    now,
		}
		if err := tx.UpsertWatchHead(ctx, nextHead); err != nil {
			return err
		}
		act := ports.WatchActivation{
			TenantID:     in.TenantID,
			ToolName:     in.ToolName,
			Seq:          nextHead.Seq,
			ReleaseID:    in.ReleaseID,
			WatchVersion: in.WatchVersion,
			ActivatedBy:  in.Author,
			Reason:       reason,
			ActivatedAt:  now,
		}
		if err := tx.InsertWatchActivation(ctx, act); err != nil {
			return err
		}
		if in.AuditEvent.EventType != "" {
			if err := appendEvents(ctx, tx, []audit.Event{in.AuditEvent}); err != nil {
				return takenInput(err)
			}
		}
		return nil
	})
	if err != nil {
		return ports.WatchRelease{}, ports.WatchHead{}, err
	}
	return rel, nextHead, nil
}

// UseWatchFile reverts a tenant tool's active Watch head back to the disk watches.yaml
// (release_id = NULL) while advancing watch_heads.seq and recording an activation.
func (a Actions) UseWatchFile(ctx context.Context, in ports.UseWatchFileInput) (ports.WatchHead, error) {
	reason := columns.Reason(in.Reason)
	fileVersion := in.FileWatchVersion
	if fileVersion == "" {
		fileVersion = "watch-empty"
	}
	switch {
	case !columns.ValidUTF8ID(in.TenantID):
		return ports.WatchHead{}, invalid("invalid tenant_id")
	case checkTool(in.ToolName) != nil || !columns.ValidASCIIID(watchAuditAction(in.ToolName)):
		return ports.WatchHead{}, invalid("invalid tool_name")
	case !columns.ValidASCIIID(fileVersion):
		return ports.WatchHead{}, invalid("invalid file_watch_version")
	case !columns.ValidPerson(in.ActivatedBy):
		return ports.WatchHead{}, invalid("invalid activated_by")
	case reason == "":
		return ports.WatchHead{}, invalid("revert reason is required")
	case in.Now.IsZero():
		return ports.WatchHead{}, invalid("Now is required")
	}
	if in.AuditEvent.EventType != "" {
		if in.AuditEvent.TenantID == "" {
			in.AuditEvent.TenantID = in.TenantID
		}
		if in.AuditEvent.ActionID == "" {
			in.AuditEvent.ActionID = watchAuditAction(in.ToolName)
		}
		if err := checkEvent(in.AuditEvent); err != nil {
			return ports.WatchHead{}, fmt.Errorf("%w: %w", ports.ErrInvalidInput, err)
		}
	}

	now := utc(in.Now)
	var nextHead ports.WatchHead
	err := a.DB.InPolicyTx(ctx, func(tx Tx) error {
		cur, found, err := tx.WatchHead(ctx, in.TenantID, in.ToolName, true)
		if err != nil {
			return err
		}
		curSeq := uint64(0)
		if found {
			curSeq = cur.Seq
		}
		if curSeq != in.ExpectedSeq {
			return &ports.WatchHeadMovedError{CurrentSeq: curSeq}
		}
		if !found || cur.ReleaseID == "" {
			return fmt.Errorf("%w: watch file is already active", ports.ErrConflict)
		}
		if err := tx.RetireActiveWatchRelease(ctx, in.TenantID, in.ToolName, now); err != nil {
			return err
		}
		nextHead = ports.WatchHead{
			TenantID:     in.TenantID,
			ToolName:     in.ToolName,
			Seq:          curSeq + 1,
			ReleaseID:    "",
			WatchVersion: fileVersion,
			UpdatedAt:    now,
		}
		if err := tx.UpsertWatchHead(ctx, nextHead); err != nil {
			return err
		}
		act := ports.WatchActivation{
			TenantID:     in.TenantID,
			ToolName:     in.ToolName,
			Seq:          nextHead.Seq,
			ReleaseID:    "",
			WatchVersion: fileVersion,
			ActivatedBy:  in.ActivatedBy,
			Reason:       reason,
			ActivatedAt:  now,
		}
		if err := tx.InsertWatchActivation(ctx, act); err != nil {
			return err
		}
		if in.AuditEvent.EventType != "" {
			if err := appendEvents(ctx, tx, []audit.Event{in.AuditEvent}); err != nil {
				return takenInput(err)
			}
		}
		return nil
	})
	if err != nil {
		return ports.WatchHead{}, err
	}
	return nextHead, nil
}

// ReadWatchIDs deliberately does not decode or retain the original inputs.
func ReadWatchIDs(raw []byte, seen map[string]bool) error {
	var e struct {
		Details struct {
			Hits []struct {
				ID string `json:"watch_id"`
			} `json:"watch_hits"`
		} `json:"details"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return err
	}
	for _, hit := range e.Details.Hits {
		seen[hit.ID] = true
	}
	return nil
}
