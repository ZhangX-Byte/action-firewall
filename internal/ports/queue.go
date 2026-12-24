package ports

import "github.com/ZhangX-Byte/action-firewall/internal/staging"

const (
	Mine            = "actionable_by_me"
	Others          = "waiting_others"
	QuarantineQueue = "quarantined"
	UnknownQueue    = "unknown"
	AllQueue        = "all"
)

type QueueFilter struct {
	ListIntentsFilter
	View, Search string
	// CanApprove must not perform I/O or mutate its inputs. The caller uses
	// the same reviewer and route checks as the individual intent endpoint.
	CanApprove func(staging.Intent, []staging.ApprovalGrant, []staging.Reassignment) bool
	CountsOnly bool
}

// QueueReview contains only the data needed to render route decisions from
// the same snapshot as the queue. Never expose these records directly.
type QueueReview struct {
	Grants   []staging.ApprovalGrant
	Assigned []staging.Reassignment
}

type QueuePage struct {
	Reviews map[string]QueueReview
	Items   []staging.Intent
	Counts  map[string]int64
}

func NewQueuePage() QueuePage {
	return QueuePage{Reviews: make(map[string]QueueReview), Counts: map[string]int64{Mine: 0, Others: 0, QuarantineQueue: 0, UnknownQueue: 0, AllQueue: 0}}
}

func (p QueuePage) CountState(st staging.State, n int64) {
	p.Counts[AllQueue] += n
	switch st {
	case staging.Quarantined:
		p.Counts[QuarantineQueue] += n
	case staging.Unknown:
		p.Counts[UnknownQueue] += n
	}
}

func (p QueuePage) CountPending(mine bool) string {
	view := Others
	if mine {
		view = Mine
	}
	p.Counts[view]++
	return view
}
