package ports

import "github.com/ZhangX-Byte/action-firewall/internal/staging"

const (
	Mine            = "actionable_by_me"
	Others          = "waiting_others"
	QuarantineQueue = "quarantined"
	UnknownQueue    = "unknown"
	AllQueue        = "all"
	AttentionQueue  = "attention"
	ExceptionsQueue = "exceptions"
	RecentLimit     = 8
)

type QueueFilter struct {
	ListIntentsFilter
	View, Search string
	// nil means no scenario filter. An empty scenario must match nothing.
	ScenarioTools map[string]bool
	Overview      bool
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
	Reviews    map[string]QueueReview
	Items      []staging.Intent
	Counts     map[string]int64
	OpenByTool map[string]int64
	ByState    map[staging.State]int64
	Recent     []staging.Intent
}

func NewQueuePage() QueuePage {
	return QueuePage{
		Reviews:    make(map[string]QueueReview),
		Counts:     map[string]int64{Mine: 0, Others: 0, QuarantineQueue: 0, UnknownQueue: 0, AllQueue: 0},
		OpenByTool: make(map[string]int64),
		ByState:    make(map[staging.State]int64),
	}
}

// Combined views reuse the existing counters. The pending state count is
// available even before the MySQL reader splits pending rows by reviewer.
func (p QueuePage) Total(view string) (int64, bool) {
	switch view {
	case AttentionQueue:
		return p.ByState[staging.PendingApproval] + p.Counts[QuarantineQueue] + p.Counts[UnknownQueue], true
	case ExceptionsQueue:
		return p.Counts[QuarantineQueue] + p.Counts[UnknownQueue], true
	}
	n, ok := p.Counts[view]
	return n, ok
}

func (p QueuePage) CountState(tool string, st staging.State, n int64) {
	p.ByState[st] += n
	if tool != "" && (st == staging.PendingApproval || st == staging.Quarantined || st == staging.Unknown) {
		p.OpenByTool[tool] += n
	}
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
