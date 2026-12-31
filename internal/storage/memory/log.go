package memory

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

// auditRow is one row of audit_events with its search columns.
type auditRow struct {
	audit.Record
	actorID, tool, state, decision string
}

// ListAttempts returns the attempts of an action, oldest first.
func (s *Store) ListAttempts(_ context.Context, tenantID, actionID string) ([]ports.Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ports.Attempt
	for _, a := range s.attempts {
		if a.TenantID == tenantID && a.ActionID == actionID {
			out = append(out, cloneAttempt(a))
		}
	}
	slices.SortFunc(out, func(a, b ports.Attempt) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.AttemptID, b.AttemptID))
	})
	return out, nil
}

func (s *Store) AuditChain(_ context.Context, tenantID, actionID string, afterSeq uint64, limit int) ([]audit.Record, error) {
	if err := columns.CheckPage(limit); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []audit.Record
	for _, row := range s.chains[pairKey(tenantID, actionID)] {
		if row.Seq > afterSeq && len(out) < limit {
			row.Payload = slices.Clone(row.Payload)
			out = append(out, row.Record)
		}
	}
	return out, nil
}

func (s *Store) AuditHeads(_ context.Context, after audit.ChainHead, limit int) ([]audit.ChainHead, error) {
	if err := columns.CheckPage(limit); err != nil {
		return nil, err
	}
	compare := func(a, b audit.ChainHead) int {
		return cmp.Or(cmp.Compare(a.TenantID, b.TenantID), cmp.Compare(a.ActionID, b.ActionID))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []audit.ChainHead
	for _, chain := range s.chains {
		if head := chain[len(chain)-1].Head(); compare(head, after) > 0 {
			out = append(out, head)
		}
	}
	slices.SortFunc(out, compare)
	return out[:min(limit, len(out))], nil
}

// matching returns the rows of a query, newest first. Payloads are never changed,
// so they may be shared.
func (s *Store) matching(q audit.Query) ([]auditRow, error) {
	if q.TenantID == "" {
		return nil, fmt.Errorf("%w: missing tenant_id", ports.ErrInvalidInput)
	}
	is := func(want, got string) bool { return want == "" || columns.SearchText(want) == got }
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []auditRow
	for _, chain := range s.chains {
		for _, row := range chain {
			if row.TenantID == q.TenantID && is(q.ActionID, row.ActionID) && is(q.EventType, row.EventType) && is(q.ActorID, row.actorID) &&
				is(q.Tool, row.tool) && is(q.State, row.state) && is(q.Decision, row.decision) {
				out = append(out, row)
			}
		}
	}
	slices.SortFunc(out, func(a, b auditRow) int {
		return cmp.Or(b.OccurredAt.Compare(a.OccurredAt), cmp.Compare(b.ActionID, a.ActionID), cmp.Compare(b.Seq, a.Seq))
	})
	return out, nil
}

func (s *Store) SearchAudit(_ context.Context, q audit.Query) ([]audit.Event, int, error) {
	rows, err := s.matching(q)
	if err != nil {
		return nil, 0, err
	}
	if !q.OldestSince.IsZero() {
		slices.Reverse(rows)
		for len(rows) > 0 && rows[0].OccurredAt.Before(q.OldestSince) {
			rows = rows[1:]
		}
	}
	from := min(max(q.Offset, 0), len(rows))
	out := []audit.Event{}
	for _, row := range rows[from:min(from+columns.SearchLimit(q.Limit), len(rows))] {
		ev, err := row.Event()
		if err != nil {
			return nil, 0, err
		}
		out = append(out, ev)
	}
	return out, len(rows), nil
}

func (s *Store) ExportAudit(ctx context.Context, q audit.Query, each func(audit.Event) error) error {
	rows, err := s.matching(q)
	if err != nil {
		return err
	}
	if q.Limit > 0 {
		rows = rows[:min(q.Limit, len(rows))]
	}
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		ev, err := row.Event()
		if err != nil {
			return err
		}
		if err := each(ev); err != nil {
			return err
		}
	}
	return nil
}

var _ ports.Store = (*Store)(nil)
