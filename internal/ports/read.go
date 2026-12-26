package ports

import (
	"context"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// ListIntentsFilter filters paginated intent queries for the console API.
type ListIntentsFilter struct {
	TenantID string
	State    staging.State
	ToolName string
	ActorID  string
	// Since restricts results to intents with created_at >= Since (UTC).
	Since  *time.Time
	Limit  int
	Offset int
}

// Reader reads committed rows. It takes no locks, so a caller that acts on the
// answer must bind its change to the version it read.
type Reader interface {
	Queue(context.Context, QueueFilter) (QueuePage, error)
	// GetIntent returns ErrNotFound for an action that is not stored.
	GetIntent(ctx context.Context, tenantID, actionID string) (staging.Intent, error)
	// ListIntents returns one page, newest first, and the total number of matches.
	// The limit defaults to 50 and is capped at 200.
	ListIntents(context.Context, ListIntentsFilter) ([]staging.Intent, int64, error)
	CountByState(ctx context.Context, tenantID string) (map[staging.State]int64, error)
	// CountIntents evaluates time-window counters, not counting excludeActionID.
	CountIntents(ctx context.Context, specs []staging.CounterSpec, tenantID, actorID, subjectID, tool string,
		ts time.Time, excludeActionID string) (map[string]int64, error)
	// ListGrants returns the grants of every approval round. Only those selected by
	// Intent.CurrentGrants permit anything.
	ListGrants(ctx context.Context, tenantID, actionID string) ([]staging.ApprovalGrant, error)
	// SlotHolder returns the holder of an idempotency slot and whether it blocks an
	// action other than selfActionID.
	SlotHolder(ctx context.Context, tenantID, key, selfActionID string) (*staging.Intent, bool, error)
}
