package memory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
)

// tx implements lifecycle.Tx. The caller holds the mutex, so locks are nothing to
// care about. Every write leaves an entry that undoes it.
type tx struct {
	*Store
	undo []func()
}

// database hides the methods of lifecycle.DB from the users of Store.
type database struct{ *Store }

func (d database) InTx(ctx context.Context, fn func(lifecycle.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	t := &tx{Store: d.Store}
	err, _ := t.Savepoint(ctx, func() error { return fn(t) })
	return err
}

// InPolicyTx has nobody to wait for.
func (d database) InPolicyTx(ctx context.Context, fn func(lifecycle.Tx) error) error {
	return d.InTx(ctx, fn)
}

func (t *tx) Savepoint(_ context.Context, fn func() error) (rowErr, err error) {
	mark, done := len(t.undo), false
	defer func() { // also when a callback panics
		if done {
			return
		}
		for _, undo := range slices.Backward(t.undo[mark:]) {
			undo()
		}
		t.undo = t.undo[:mark]
	}()
	rowErr = fn()
	done = rowErr == nil
	return rowErr, nil
}

// put stores a value that nobody else keeps a reference to.
func put[V any](t *tx, m map[string]V, key string, value V) {
	old, had := m[key]
	t.undo = append(t.undo, func() {
		if had {
			m[key] = old
		} else {
			delete(m, key)
		}
	})
	m[key] = value
}

func (t *tx) CreateSlot(_ context.Context, tenantID, key string, now time.Time) error {
	if _, ok := t.slots[pairKey(tenantID, key)]; !ok {
		put(t, t.slots, pairKey(tenantID, key), slotEntry{updatedAt: now})
	}
	return nil
}

func (t *tx) LockSlot(_ context.Context, tenantID, key string) (lifecycle.Slot, error) {
	slot := t.slots[pairKey(tenantID, key)]
	return lifecycle.Slot{ActionID: slot.actionID, KeyID: slot.keyID}, nil
}

func (t *tx) SetSlot(_ context.Context, tenantID, key string, to lifecycle.Slot, now time.Time) error {
	k := pairKey(tenantID, key)
	put(t, t.slots, k, slotEntry{actionID: to.ActionID, generation: t.slots[k].generation + 1, keyID: to.KeyID, updatedAt: now})
	return nil
}

func (t *tx) MarkSlot(_ context.Context, tenantID, key, keyID string) error {
	k := pairKey(tenantID, key)
	if slot, ok := t.slots[k]; ok {
		slot.keyID = keyID
		put(t, t.slots, k, slot)
	}
	return nil
}

func usageKey(k ports.UsageKey) string {
	return strings.Join([]string{k.TenantID, k.ToolName, k.LimitName, k.Spec, k.Principal, k.WindowStart.Format(time.RFC3339Nano)}, "\x00")
}

func (t *tx) LockUsage(_ context.Context, key ports.UsageKey) (ports.Usage, bool, error) {
	u, found := t.usage[usageKey(key)]
	return u, found, nil
}

func (t *tx) CreateUsage(ctx context.Context, key ports.UsageKey, now time.Time) error {
	if _, exists := t.usage[usageKey(key)]; exists {
		return nil
	}
	return t.UpdateUsage(ctx, ports.Usage{UsageKey: key, UpdatedAt: now})
}

func (t *tx) UpdateUsage(_ context.Context, u ports.Usage) error {
	put(t, t.usage, usageKey(u.UsageKey), u)
	return nil
}

func (t *tx) Intent(_ context.Context, tenantID, actionID string, _ bool) (staging.Intent, error) {
	it, ok := t.intents[pairKey(tenantID, actionID)]
	if !ok {
		return staging.Intent{}, ports.ErrNotFound
	}
	return cloneIntent(it), nil
}

// DueIntents returns rows in the order of the index that MySQL scans.
func (t *tx) DueIntents(_ context.Context, due lifecycle.Due, limit int) ([]staging.Intent, error) {
	passed := func(at *time.Time) bool { return at != nil && !at.After(due.Now) }
	match := map[lifecycle.DueKind]func(staging.Intent) bool{
		lifecycle.Claimable: func(it staging.Intent) bool {
			return it.State == staging.Approved && it.ExpiresAt.After(due.Now) && (it.NextRunAt == nil || passed(it.NextRunAt))
		},
		lifecycle.Overdue: func(it staging.Intent) bool {
			return (it.State == staging.PendingApproval || it.State == staging.Approved) && passed(&it.ExpiresAt) &&
				len(ports.UsageKeysOf(it)) > 0 == due.Reserved
		},
		lifecycle.LeaseExpired: func(it staging.Intent) bool {
			switch {
			case it.State != staging.Rechecking && it.State != staging.Executing:
				return false
			case it.LeaseUntil != nil:
				return passed(it.LeaseUntil)
			case it.State == staging.Executing:
				return !it.UpdatedAt.After(due.LegacyExecution)
			}
			return !it.UpdatedAt.After(due.LegacyRecheck)
		},
		lifecycle.Queryable: func(it staging.Intent) bool { return it.State == staging.Unknown && passed(it.NextRunAt) },
		lifecycle.Outdated: func(it staging.Intent) bool {
			return it.State == staging.PendingApproval && it.ToolName == due.ToolName && !slices.Contains(due.Accepted, it.PolicyVersion) &&
				it.ExpiresAt.After(due.Now) && (it.NextRunAt == nil || passed(it.NextRunAt))
		},
		lifecycle.Escalatable: func(it staging.Intent) bool {
			return it.State == staging.PendingApproval && it.ToolName == due.ToolName && it.EscalatedAt == nil && it.ExpiresAt.After(due.Now) &&
				!cmp.Or(it.RoundStartedAt, &it.CreatedAt).After(due.WaitingSince)
		},
	}[due.Kind]
	order := func(a, b staging.Intent) int { // NULL sorts first
		at := func(p *time.Time) time.Time {
			if p == nil {
				return time.Time{}
			}
			return *p
		}
		switch due.Kind {
		case lifecycle.Overdue:
			return cmp.Or(cmp.Compare(a.TenantID, b.TenantID), cmp.Compare(a.State, b.State), a.ExpiresAt.Compare(b.ExpiresAt))
		case lifecycle.LeaseExpired:
			return cmp.Or(cmp.Compare(a.State, b.State), at(a.LeaseUntil).Compare(at(b.LeaseUntil)))
		case lifecycle.Escalatable:
			return cmp.Or(at(a.RoundStartedAt).Compare(at(b.RoundStartedAt)), a.CreatedAt.Compare(b.CreatedAt))
		case lifecycle.Outdated:
			untried := func(it staging.Intent) int { // those come last
				if it.NextRunAt == nil {
					return 1
				}
				return 0
			}
			return cmp.Or(cmp.Compare(untried(a), untried(b)), cmp.Compare(a.PolicyVersion, b.PolicyVersion),
				at(a.NextRunAt).Compare(at(b.NextRunAt)), a.CreatedAt.Compare(b.CreatedAt))
		}
		return at(a.NextRunAt).Compare(at(b.NextRunAt))
	}
	var out []staging.Intent
	for _, it := range t.intents {
		if match(it) {
			out = append(out, it)
		}
	}
	slices.SortFunc(out, func(a, b staging.Intent) int {
		return cmp.Or(order(a, b), cmp.Compare(a.TenantID, b.TenantID), cmp.Compare(a.ActionID, b.ActionID))
	})
	out = out[:min(limit, len(out))]
	for i := range out {
		out[i] = cloneIntent(out[i])
	}
	return out, nil
}

func (t *tx) InsertIntent(_ context.Context, it staging.Intent) error {
	k, nonce := pairKey(it.TenantID, it.ActionID), pairKey(it.TenantID, it.NonceHash)
	if _, exists := t.intents[k]; exists {
		return fmt.Errorf("%w: action_id already exists", ports.ErrConflict)
	}
	if it.NonceHash != "" {
		if _, used := t.nonces[nonce]; used {
			return ports.ErrReplay
		}
		put(t, t.nonces, nonce, it.ActionID)
	}
	put(t, t.intents, k, cloneIntent(it))
	return nil
}

func (t *tx) UpdateIntent(_ context.Context, it staging.Intent) error {
	k := pairKey(it.TenantID, it.ActionID)
	if t.intents[k].Version != it.Version-1 {
		return errors.New("update of a row that is not locked")
	}
	put(t, t.intents, k, cloneIntent(it))
	return nil
}

func (t *tx) SetNextRun(_ context.Context, tenantID, actionID string, at time.Time) error {
	k := pairKey(tenantID, actionID)
	it := cloneIntent(t.intents[k])
	it.NextRunAt = &at
	put(t, t.intents, k, it)
	return nil
}

func (t *tx) CountIntents(_ context.Context, specs []staging.CounterSpec, tenantID, actorID, subjectID, tool string,
	ts time.Time, excludeActionID string) (map[string]int64, error) {
	return t.countIntentsLocked(specs, tenantID, actorID, subjectID, tool, ts, excludeActionID)
}

func (t *tx) Grants(_ context.Context, tenantID, actionID string) ([]staging.ApprovalGrant, error) {
	return slices.Clone(t.grants[pairKey(tenantID, actionID)]), nil
}

func (t *tx) InsertGrant(_ context.Context, g staging.ApprovalGrant) error {
	id, hash := pairKey(g.TenantID, g.TokenID), pairKey(g.TenantID, g.TokenHash)
	_, idUsed := t.tokenIDs[id]
	_, hashUsed := t.tokenHashes[hash]
	if g.TokenID != "" && idUsed || g.TokenHash != "" && hashUsed {
		return ports.ErrTokenReused
	}
	if g.TokenID != "" {
		put(t, t.tokenIDs, id, struct{}{})
	}
	if g.TokenHash != "" {
		put(t, t.tokenHashes, hash, struct{}{})
	}
	k := pairKey(g.TenantID, g.ActionID)
	put(t, t.grants, k, append(slices.Clip(t.grants[k]), g))
	return nil
}

func cloneTime(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	t := *p
	return &t
}

func cloneAttempt(a ports.Attempt) ports.Attempt {
	a.SentAt, a.FinishedAt, a.LastQueryAt = cloneTime(a.SentAt), cloneTime(a.FinishedAt), cloneTime(a.LastQueryAt)
	a.OutcomeDetail = slices.Clone(a.OutcomeDetail)
	return a
}

func (t *tx) Attempt(_ context.Context, tenantID, attemptID string) (*ports.Attempt, error) {
	a, ok := t.attempts[pairKey(tenantID, attemptID)]
	if !ok {
		return nil, nil
	}
	a = cloneAttempt(a)
	return &a, nil
}

func (t *tx) InsertAttempt(ctx context.Context, a ports.Attempt) error {
	if _, used := t.attempts[pairKey(a.TenantID, a.AttemptID)]; used {
		return lifecycle.ErrTaken
	}
	return t.UpdateAttempt(ctx, a)
}

func (t *tx) UpdateAttempt(_ context.Context, a ports.Attempt) error {
	put(t, t.attempts, pairKey(a.TenantID, a.AttemptID), cloneAttempt(a))
	return nil
}

func (t *tx) AuditHead(_ context.Context, tenantID, actionID string) (audit.ChainHead, error) {
	chain := t.chains[pairKey(tenantID, actionID)]
	if len(chain) == 0 {
		return audit.ChainHead{}, nil
	}
	return chain[len(chain)-1].Head(), nil
}

func (t *tx) InsertAudit(_ context.Context, r audit.Record, ev audit.Event) error {
	if _, used := t.eventIDs[r.EventID]; used {
		return fmt.Errorf("audit event %s: %w", r.EventID, lifecycle.ErrTaken)
	}
	put(t, t.eventIDs, r.EventID, struct{}{})
	k := pairKey(r.TenantID, r.ActionID)
	put(t, t.chains, k, append(slices.Clip(t.chains[k]), auditRow{Record: r, actorID: columns.SearchText(ev.ActorID),
		tool: columns.SearchText(ev.Tool), state: columns.SearchText(ev.State), decision: columns.SearchText(ev.Decision)}))
	return nil
}

func cloneMessage(m lifecycle.Message) lifecycle.Message {
	m.Payload = slices.Clone(m.Payload)
	m.DeliveredAt, m.DeadAt = cloneTime(m.DeliveredAt), cloneTime(m.DeadAt)
	return m
}

func (t *tx) Message(_ context.Context, eventID string, _ bool) (lifecycle.Message, error) {
	m, ok := t.messages[eventID]
	if !ok {
		return lifecycle.Message{}, fmt.Errorf("%w: outbox message %s", ports.ErrNotFound, eventID)
	}
	return cloneMessage(m), nil
}

func (t *tx) DueMessages(_ context.Context, kind string, now time.Time, limit int) ([]lifecycle.Message, error) {
	var out []lifecycle.Message
	for _, m := range t.messages {
		if m.Kind == kind && m.DeliveredAt == nil && m.DeadAt == nil && !m.NextAt.After(now) {
			out = append(out, m)
		}
	}
	slices.SortFunc(out, func(a, b lifecycle.Message) int {
		return cmp.Or(a.NextAt.Compare(b.NextAt), cmp.Compare(a.ID, b.ID))
	})
	out = out[:min(limit, len(out))]
	for i := range out {
		out[i] = cloneMessage(out[i])
	}
	return out, nil
}

func (t *tx) InsertMessage(ctx context.Context, m lifecycle.Message) error {
	if _, used := t.messages[m.ID]; used {
		return fmt.Errorf("outbox message %s: %w", m.ID, lifecycle.ErrTaken)
	}
	return t.UpdateMessage(ctx, m)
}

func (t *tx) UpdateMessage(_ context.Context, m lifecycle.Message) error {
	put(t, t.messages, m.ID, cloneMessage(m))
	return nil
}

func (t *tx) WatchHistory(_ context.Context, tenant, id string) (map[string]bool, error) {
	seen := map[string]bool{}
	for _, row := range t.chains[pairKey(tenant, id)] {
		if row.EventType == "action.evaluated" || row.EventType == "watch.matched" {
			if err := lifecycle.ReadWatchIDs(row.Payload, seen); err != nil {
				return nil, err
			}
		}
	}
	return seen, nil
}
