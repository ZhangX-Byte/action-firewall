package ports

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

var (
	// ErrWatchHeadMoved means another watch_admin changed the tenant's Watch head concurrently.
	ErrWatchHeadMoved = errors.New("the tenant watch head has moved")
	// ErrWatchReleaseNotFound means no watch release exists with that id for the tenant and tool.
	ErrWatchReleaseNotFound = errors.New("watch release not found")
)

type WatchHeadMovedError struct {
	CurrentSeq uint64
}

func (e *WatchHeadMovedError) Error() string {
	return fmt.Sprintf("%s (current seq %d)", ErrWatchHeadMoved, e.CurrentSeq)
}
func (e *WatchHeadMovedError) Is(target error) bool { return target == ErrWatchHeadMoved }

type AlertNotifyStatus string

const (
	AlertNotifyNone       AlertNotifyStatus = "NONE"
	AlertNotifyPending    AlertNotifyStatus = "PENDING"
	AlertNotifyNotified   AlertNotifyStatus = "NOTIFIED"
	AlertNotifyPartial    AlertNotifyStatus = "PARTIAL"
	AlertNotifyFailed     AlertNotifyStatus = "FAILED"
	AlertNotifySuppressed AlertNotifyStatus = "SUPPRESSED"
	AlertNotifyPreview    AlertNotifyStatus = "PREVIEW"
)

type AlertDeliveryStatus string

const (
	DeliveryPending    AlertDeliveryStatus = "PENDING"
	DeliveryNotified   AlertDeliveryStatus = "NOTIFIED"
	DeliveryFailed     AlertDeliveryStatus = "FAILED"
	DeliverySuppressed AlertDeliveryStatus = "SUPPRESSED"
	DeliveryPreview    AlertDeliveryStatus = "PREVIEW"
)

// AggregateAlertNotifyStatus computes the deterministic 7-state parent notify_status
// from a complete set of per-channel delivery rows.
func AggregateAlertNotifyStatus(deliveries []AlertDelivery) (AlertNotifyStatus, *time.Time) {
	if len(deliveries) == 0 {
		return AlertNotifyNone, nil
	}
	var (
		pending    int
		notified   int
		failed     int
		suppressed int
		preview    int
		latestSent time.Time
	)
	for _, d := range deliveries {
		switch d.Status {
		case DeliveryPending:
			pending++
		case DeliveryNotified:
			notified++
			if d.DeliveredAt != nil && d.DeliveredAt.After(latestSent) {
				latestSent = *d.DeliveredAt
			}
		case DeliveryFailed:
			failed++
		case DeliverySuppressed:
			suppressed++
		case DeliveryPreview:
			preview++
		}
	}
	var ts *time.Time
	if !latestSent.IsZero() {
		v := latestSent.UTC()
		ts = &v
	}
	switch {
	case preview == len(deliveries):
		return AlertNotifyPreview, nil
	case suppressed == len(deliveries):
		return AlertNotifySuppressed, nil
	case pending > 0:
		return AlertNotifyPending, nil
	case notified == len(deliveries):
		return AlertNotifyNotified, ts
	case failed == len(deliveries):
		return AlertNotifyFailed, nil
	case notified > 0 && failed > 0:
		return AlertNotifyPartial, ts
	case notified > 0:
		return AlertNotifyNotified, ts
	case failed > 0:
		return AlertNotifyFailed, nil
	default:
		return AlertNotifyNone, nil
	}
}

// AlertDelivery is one durable per-channel delivery record of an ActionAlert.
type AlertDelivery struct {
	TenantID       string              `json:"tenant_id"`
	AlertID        string              `json:"alert_id"`
	ActionID       string              `json:"action_id"`
	ChannelID      string              `json:"channel_id"`
	IncludeSummary bool                `json:"include_summary"`
	OutboxEventID  string              `json:"outbox_event_id,omitempty"`
	Status         AlertDeliveryStatus `json:"status"`
	Attempts       uint32              `json:"attempts"`
	LastError      string              `json:"last_error,omitempty"`
	CreatedAt      time.Time           `json:"created_at"`
	UpdatedAt      time.Time           `json:"updated_at"`
	DeliveredAt    *time.Time          `json:"delivered_at,omitempty"`
	DeadAt         *time.Time          `json:"dead_at,omitempty"`
}

// ActionAlert is one materialized Watch hit, optionally enriched with live intent
// status and the requesting approver's read timestamp.
type ActionAlert struct {
	TenantID        string            `json:"tenant_id"`
	AlertID         string            `json:"alert_id"`
	ActionID        string            `json:"action_id"`
	ToolName        string            `json:"tool_name"`
	ActorID         string            `json:"actor_id"`
	TargetType      string            `json:"target_type"`
	TargetID        string            `json:"target_id"`
	WatchID         string            `json:"watch_id"`
	WatchName       string            `json:"watch_name"`
	WatchVersion    string            `json:"watch_version"`
	Severity        string            `json:"severity"`
	Stage           string            `json:"stage"`
	MatchedFields   []string          `json:"matched_fields"`
	DecisionAtAlert string            `json:"decision_at_alert"`
	StateAtAlert    string            `json:"state_at_alert"`
	ShadowMode      bool              `json:"shadow_mode"`
	NotifyStatus    AlertNotifyStatus `json:"notify_status"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
	NotifiedAt      *time.Time        `json:"notified_at,omitempty"`

	// Enriched fields populated on read queries.
	CurrentState         staging.State   `json:"current_state,omitempty"`
	CurrentFailureReason string          `json:"current_failure_reason,omitempty"`
	Read                 bool            `json:"read"`
	ReadAt               *time.Time      `json:"read_at,omitempty"`
	Deliveries           []AlertDelivery `json:"deliveries,omitempty"`
}

type MaterializeWatchInput struct {
	SeedOutboxID string // optional outbox_events.event_id marked delivered in the same tx
	Alerts       []ActionAlert
	Outbox       []OutboxMessage
	Now          time.Time
}

type WatchDeliverySuccess struct {
	OutboxEventID        string
	Skipped              AlertDeliveryStatus // PREVIEW or SUPPRESSED if the worker did not send
	IncludeSummaryActual *bool               // if non-nil, updates alert_deliveries.include_summary (e.g. stripped on send)
	Attempts             uint32
	Now                  time.Time
}

type AlertQuery struct {
	TenantID     string
	ViewerID     string
	Severity     string
	NotifyStatus AlertNotifyStatus
	ToolName     string
	ActionID     string
	UnreadOnly   bool
	Search       string
	Since        *time.Time
	Limit        int
	Offset       int
}

type AlertCounts struct {
	Total              int            `json:"total"`
	UnreadTotal        int            `json:"unread_total"`
	UnreadHighCritical int            `json:"unread_high_critical"`
	BySeverity         map[string]int `json:"by_severity"`
	UnreadBySeverity   map[string]int `json:"unread_by_severity"`
}

func NewAlertCounts() AlertCounts {
	return AlertCounts{
		BySeverity:       map[string]int{"critical": 0, "high": 0, "warning": 0, "info": 0},
		UnreadBySeverity: map[string]int{"critical": 0, "high": 0, "warning": 0, "info": 0},
	}
}

type AlertPage struct {
	Total  int           `json:"total"`
	Counts AlertCounts   `json:"counts"`
	Items  []ActionAlert `json:"items"`
}

type MarkAlertsReadInput struct {
	TenantID    string
	ApproverID  string
	AlertIDs    []string
	AllFiltered bool
	Severity    string
	ToolName    string
	Before      *time.Time
	Now         time.Time
}

// WatchHead points to the active Watch configuration of one (tenant_id, tool_name).
type WatchHead struct {
	TenantID     string    `json:"tenant_id"`
	ToolName     string    `json:"tool_name"`
	Seq          uint64    `json:"seq"`
	ReleaseID    string    `json:"release_id,omitempty"` // empty means use disk watches.yaml
	WatchVersion string    `json:"watch_version"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type WatchRelease struct {
	TenantID     string    `json:"tenant_id"`
	ToolName     string    `json:"tool_name"`
	ReleaseID    string    `json:"release_id"`
	State        string    `json:"state"` // ACTIVE | RETIRED
	WatchesText  string    `json:"watches_text"`
	WatchVersion string    `json:"watch_version"`
	BaseVersion  string    `json:"base_version"`
	Report       string    `json:"report"`
	ReportHash   string    `json:"report_hash"`
	Author       string    `json:"author"`
	Reason       string    `json:"reason"`
	CreatedAt    time.Time `json:"created_at"`
	ActivatedAt  time.Time `json:"activated_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type WatchActivation struct {
	TenantID     string    `json:"tenant_id"`
	ToolName     string    `json:"tool_name"`
	Seq          uint64    `json:"seq"`
	ReleaseID    string    `json:"release_id,omitempty"`
	WatchVersion string    `json:"watch_version"`
	ActivatedBy  string    `json:"activated_by"`
	Reason       string    `json:"reason"`
	ActivatedAt  time.Time `json:"activated_at"`
}

type PublishWatchInput struct {
	TenantID     string
	ToolName     string
	ReleaseID    string
	ExpectedSeq  uint64
	WatchesText  string
	WatchVersion string
	BaseVersion  string
	Report       string
	ReportHash   string
	Author       string
	Reason       string
	AuditEvent   audit.Event
	Now          time.Time
}

type UseWatchFileInput struct {
	TenantID         string
	ToolName         string
	ExpectedSeq      uint64
	FileWatchVersion string
	ActivatedBy      string
	Reason           string
	AuditEvent       audit.Event
	Now              time.Time
}

// WatchStore owns Watch alert persistence, channel delivery tracking, personal
// read markers and tenant-scoped Watch release governance.
type WatchStore interface {
	MaterializeWatchAlerts(context.Context, MaterializeWatchInput) error
	CompleteWatchChannelDelivery(context.Context, WatchDeliverySuccess) error
	RecordWatchChannelRetry(ctx context.Context, f DeliveryFailure, nextAt, now time.Time) error
	FailWatchChannelDelivery(ctx context.Context, f DeliveryFailure, now time.Time, event audit.Event) error

	ListAlerts(context.Context, AlertQuery) (AlertPage, error)
	AlertCounts(ctx context.Context, tenantID, viewerID string) (AlertCounts, error)
	AlertsForAction(ctx context.Context, tenantID, actionID, viewerID string) ([]ActionAlert, error)
	MarkAlertsRead(context.Context, MarkAlertsReadInput) (int, error)

	WatchHead(ctx context.Context, tenantID, toolName string) (WatchHead, bool, error)
	ListWatchHeads(context.Context) ([]WatchHead, error)
	GetWatchRelease(ctx context.Context, tenantID, toolName, releaseID string) (WatchRelease, error)
	ListWatchHistory(ctx context.Context, tenantID, toolName string, limit int) ([]WatchRelease, []WatchActivation, error)
	PublishWatchRelease(context.Context, PublishWatchInput) (WatchRelease, WatchHead, error)
	UseWatchFile(context.Context, UseWatchFileInput) (WatchHead, error)
}
