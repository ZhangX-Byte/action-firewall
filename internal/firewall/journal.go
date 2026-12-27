package firewall

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	watchpkg "github.com/ZhangX-Byte/action-firewall/internal/watch"
)

const noteTimeout = 5 * time.Second

// journal remembers what the callbacks of one store call wrote, so that it can
// be passed on once the call has committed. Callbacks run inside the transaction
// and may run again: the last run of a row is the one that counts. A try that was
// rolled back may also have changed rows that the last one did not, so a call that
// changes several rows has to say which ones: see committedRows.
type journal struct {
	s    *Service
	now  time.Time
	rows map[string]effect
}

// effect is what follows from one change of an action.
type effect struct {
	recheck     *recheck
	after       staging.Intent
	events      []audit.Event
	messages    []message
	attempt     *ports.AttemptChange
	watchErrors []watchpkg.EvalError
}

func (s *Service) journal(now time.Time) *journal {
	return &journal{s: s, now: now, rows: map[string]effect{}}
}

func rowKey(it staging.Intent) string { return it.TenantID + "\x00" + it.ActionID }

// effects adapts build for a store. Any call may find an action overdue and
// expire it instead, which is the same everywhere.
func (j *journal) effects(build func(after staging.Intent) effect) ports.EffectsFunc {
	return func(after staging.Intent) (ports.Effects, error) {
		var fx effect
		if after.State == staging.Expired {
			fx = j.s.expired(after, j.now)
		} else {
			fx = build(after)
		}
		fx.after = after
		base, err := j.pack(fx)
		if err != nil {
			return base, err
		}
		if finish := j.followWatches(fx); finish != nil {
			base.WithWatchHistory = func(seen map[string]bool) (ports.Effects, error) {
				next, ok := finish(seen)
				if !ok {
					return base, nil
				}
				return j.pack(next)
			}
		}
		return base, nil
	}
}

func (j *journal) pack(fx effect) (ports.Effects, error) {
	after := fx.after
	for i := range fx.events {
		fx.events[i].EventID = newEventID() // the copy gets the same id
	}
	out := ports.Effects{Audit: fx.events, Attempt: fx.attempt}
	if j.s.queued {
		for _, m := range fx.messages {
			payload, err := json.Marshal(m.payload())
			if err != nil {
				return ports.Effects{}, err
			}
			out.Outbox = append(out.Outbox, ports.OutboxMessage{ID: m.id, Kind: m.kind, Payload: payload})
		}
	}
	j.rows[rowKey(after)] = fx
	return out, nil
}

func (s *Service) expired(after staging.Intent, now time.Time) effect {
	return effect{events: []audit.Event{s.event(after, "action.expired", now, nil)}, messages: s.resultMessage(after, now, nil, nil)}
}

// committed passes on what a store call with this outcome has written. It
// returns a code if a copy of an event was lost; the store has the event.
func (s *Service) committed(ctx context.Context, j *journal, err error) string {
	if err != nil && !errors.Is(err, ports.ErrExpired) {
		return ""
	}
	warning := ""
	for _, fx := range j.rows {
		warning = cmp.Or(warning, s.passOn(ctx, fx))
	}
	return warning
}

// committedRows is committed for a call that returned the rows it has changed.
func (s *Service) committedRows(ctx context.Context, j *journal, rows []staging.Intent) string {
	warning := ""
	for _, it := range rows {
		warning = cmp.Or(warning, s.passOn(ctx, j.rows[rowKey(it)]))
	}
	return warning
}

func (s *Service) passOn(ctx context.Context, fx effect) string {
	s.measure(fx)
	warning := s.mirror(fx.events...)
	switch {
	case !s.queued:
		s.deliverNow(ctx, fx)
	case len(fx.messages) > 0:
		wake(s.messagesDue)
	}
	if fx.after.State == staging.Approved {
		wake(s.actionsDue)
	}
	return warning
}

// wake tells a worker of this process not to wait for its next poll.
func wake(due chan struct{}) {
	select {
	case due <- struct{}{}:
	default: // it is already awake
	}
}

// Due returns the signals for permitted actions and for new messages.
func (s *Service) Due() (actions, messages <-chan struct{}) { return s.actionsDue, s.messagesDue }

// mirror copies events to the optional sink. The code it returns ends up in API
// responses, so the error itself only goes to onAuditError.
func (s *Service) mirror(events ...audit.Event) string {
	warning := ""
	for _, ev := range events {
		if s.audit == nil {
			return ""
		}
		if err := s.audit.Append(ev); err != nil {
			s.onAuditError(ev, err)
			warning = "audit_append_failed"
		}
	}
	return warning
}

// note records an event that changes no action, such as a refused token. It
// cannot fail the request, which is refused anyway.
func (s *Service) note(ctx context.Context, ev audit.Event) {
	ev.EventID = newEventID()
	ctx, cancel := detached(ctx, noteTimeout)
	defer cancel()
	if err := s.store.AppendAudit(ctx, ev); err != nil {
		s.onAuditError(ev, err)
	}
	s.mirror(ev)
}

// event describes the state an action is in.
func (s *Service) event(it staging.Intent, eventType string, now time.Time, details map[string]any) audit.Event {
	var env envelope.ActionEnvelope
	_ = json.Unmarshal(it.ActionPayload, &env) // only adds the agent and trace ids
	return audit.Event{
		OccurredAt:    now,
		EventType:     eventType,
		TenantID:      it.TenantID,
		ActionID:      it.ActionID,
		ActorID:       it.ActorID,
		SubjectID:     it.SubjectID,
		AgentID:       principalID(env.TrustedContext.Agent),
		TraceID:       env.TrustedContext.TraceID,
		Tool:          it.ToolName,
		State:         string(it.State),
		Reason:        it.FailureReason,
		PolicyVersion: it.PolicyVersion,
		ActionHash:    it.ActionHash,
		FactHash:      it.FactSnapshotHash,
		Details:       details,
	}
}

// reviewed is event for something a person did.
func (s *Service) reviewed(it staging.Intent, eventType, person string, now time.Time, details map[string]any) audit.Event {
	ev := s.event(it, eventType, now, details)
	ev.ActorID, ev.SubjectID, ev.AgentID = person, "", ""
	return ev
}

func withEvaluation(ev audit.Event, eval policy.Result) audit.Event {
	ev.Decision, ev.Reason, ev.MatchedRules, ev.PolicyVersion = string(eval.Decision), eval.Reason, slices.Clone(eval.Matched), eval.PolicyVersion
	return ev
}

func newEventID() string { return "evt_" + strings.ToLower(rand.Text()) }
