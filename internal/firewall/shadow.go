package firewall

import (
	"context"
	"log/slog"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
)

// A release in SHADOW is asked the same as the active policy, after the answer was
// stored. Whatever goes wrong here costs statistics and nothing else.

// shadowQueue bounds the evaluations that wait. More of them are dropped.
const shadowQueue = 1000

// shadowRelease is the release of a tool that is in SHADOW.
type shadowRelease struct {
	id     string
	engine *policy.Engine // nil if it does not compile here
}

// shadowJob is one question to a release in SHADOW.
type shadowJob struct {
	tool   string
	shadow *shadowRelease
	in     policy.EvaluationInput
	hash   string
	// grants and waived are what the active policy was told.
	grants []policy.ApprovalGrant
	waived []string
	active policy.Decision
}

type shadows struct {
	jobs   chan shadowJob
	counts map[ports.ShadowCount]uint64 // belongs to the goroutine of RunPolicies
}

// offer never waits.
func (s *Service) offer(reg ActionRegistration, job shadowJob) {
	if reg.shadow == nil || reg.shadow.engine == nil || job.active == "" {
		return
	}
	job.shadow = reg.shadow
	select {
	case s.shadows.jobs <- job:
	default:
	}
}

func (q *shadows) evaluate(ctx context.Context, job shadowJob, now time.Time) {
	engine := job.shadow.engine
	grants := make([]policy.ApprovalGrant, 0, len(job.grants))
	for _, g := range job.grants {
		// The approval counted for the active policy. It is the same input here.
		grants = append(grants, policy.ApprovalGrant{RouteID: g.RouteID, ActionHash: g.ActionHash, PolicyVersion: engine.Version()})
	}
	res := engine.RecheckAfterQuarantineRelease(ctx, job.in, job.hash, engine.Version(), grants, job.waived)
	if ctx.Err() != nil || res.Reason == policy.ReasonTimeout {
		return
	}
	q.counts[ports.ShadowCount{ToolName: job.tool, ReleaseID: job.shadow.id, Hour: now.Truncate(time.Hour),
		Active: string(job.active), Shadow: string(res.Decision)}]++
}

// flush writes what was counted. It is not tried again: nobody knows whether a failed
// commit has counted it.
func (q *shadows) flush(ctx context.Context, s *Service) {
	if len(q.counts) == 0 {
		return
	}
	counts := make([]ports.ShadowCount, 0, len(q.counts))
	for c, n := range q.counts {
		c.Evaluations = n
		counts = append(counts, c)
	}
	clear(q.counts)
	ctx, cancel := context.WithTimeout(ctx, noteTimeout)
	defer cancel()
	if err := s.store.AddShadowCounts(ctx, counts); err != nil {
		slog.Warn("action-firewall lost shadow statistics", "error", redact.Text(err.Error()))
	}
}

// refreshShadows looks for releases in SHADOW, of which a tool has at most one.
func (s *Service) refreshShadows(ctx context.Context) error {
	list, _, err := s.store.ListReleases(ctx, ports.ReleaseFilter{State: release.Shadow, Limit: 200})
	if err != nil {
		return err
	}
	ids := map[string]string{}
	for _, r := range list {
		ids[r.ToolName] = r.ID
	}
	for _, name := range s.tools.names() {
		_, files, live, _ := s.tools.view(name)
		id := ids[name]
		switch {
		case id == "" && live.shadow == nil || live.shadow != nil && live.shadow.id == id:
			continue
		case id == "":
			s.tools.setShadow(name, nil)
			continue
		}
		r, err := s.store.GetRelease(ctx, name, id)
		if err != nil {
			return err
		}
		next := &shadowRelease{id: id}
		if next.engine, err = s.draft(files, r.Policy); err != nil {
			slog.Warn("action-firewall cannot evaluate a release in shadow", "tool", name, "release", id, "error", redact.Text(err.Error()))
			next.engine = nil
		}
		s.tools.setShadow(name, next)
	}
	return nil
}
