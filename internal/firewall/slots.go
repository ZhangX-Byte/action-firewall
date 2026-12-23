package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// slotKeys returns the idempotency keys that the secrets of the process give for an
// action, that of the current secret first.
func (s *Service) slotKeys(env envelope.ActionEnvelope, def envelope.ActionDefinition) ([]ports.SlotKey, error) {
	return slotKeys(s.idempotency, env, def)
}

func slotKeys(ring *keys.Ring, env envelope.ActionEnvelope, def envelope.ActionDefinition) ([]ports.SlotKey, error) {
	var out []ports.SlotKey
	for _, k := range ring.Keys() {
		key, err := env.IdempotencyKey(k.Secret(), def)
		if err != nil {
			return nil, err
		}
		out = append(out, ports.SlotKey{Key: key, KeyID: k.ID()})
	}
	return out, nil
}

// slotsOf returns both slots of a stored action during a rotation. It returns none if
// the stored key is not among them, because the definition has changed: then nobody can
// tell which other slot belongs to the action.
func (s *Service) slotsOf(it staging.Intent, env envelope.ActionEnvelope, def envelope.ActionDefinition) ([]ports.SlotKey, error) {
	if _, rotating := s.idempotency.Previous(); !rotating {
		return nil, nil
	}
	slots, err := s.slotKeys(env, def)
	if err != nil || !slices.ContainsFunc(slots, func(k ports.SlotKey) bool { return k.Key == it.IdempotencyKey }) {
		return nil, nil
	}
	return slots, nil
}

// blockedByOther reports whether another action holds a slot of this one.
func (s *Service) blockedByOther(ctx context.Context, it staging.Intent, env envelope.ActionEnvelope, def envelope.ActionDefinition) (bool, error) {
	slots, err := s.slotsOf(it, env, def)
	if err != nil {
		return false, err
	}
	if len(slots) == 0 {
		slots = []ports.SlotKey{{Key: it.IdempotencyKey}}
	}
	for _, slot := range slots {
		if _, blocked, err := s.store.SlotHolder(ctx, it.TenantID, slot.Key, it.ActionID); err != nil || blocked {
			return blocked, err
		}
	}
	return false, nil
}

// ---------------------------------------------------------------------------
// The start of a process

// ErrOrphanedSlots means that the secrets of this process would miss actions that hold a
// slot, so that the same action could be executed twice.
var ErrOrphanedSlots = errors.New("idempotency slots of an unknown secret")

const slotSample = 20

// CheckSlots compares the slots with the secrets of this process. The secret of a slot
// from before v0.6 is not on record: the newest ones are tried, which can only warn.
func (s *Service) CheckSlots(ctx context.Context) error {
	ids, err := s.store.SlotKeyIDs(ctx)
	if err != nil {
		return err
	}
	var unknown []string
	for _, id := range ids {
		if _, ok := s.idempotency.Find(id); !ok {
			unknown = append(unknown, id)
		}
	}
	sample, err := s.store.ListSlots(ctx, ports.SlotFilter{Newest: true, Limit: slotSample})
	if err != nil {
		return err
	}
	tried, strange := 0, 0
	for _, slot := range sample {
		reg, known := ActionRegistration{}, false
		if slot.Holder != nil {
			reg, known = s.tools.get(slot.Holder.ToolName)
		}
		if !known {
			continue
		}
		tried++
		k := slotMaker(s.idempotency, slot, reg.Engine.Definition())
		found := k.from != ""
		for _, key := range []string{k.to, k.via} { // as in ports.SlotKeeper.RekeySlots
			if found || key == "" {
				continue
			}
			holder, _, err := s.store.SlotHolder(ctx, slot.TenantID, key, "")
			if err != nil {
				return err
			}
			found = holder != nil && holder.ActionID == slot.ActionID
		}
		if !found {
			strange++
		}
	}
	if strange > 0 {
		slog.Warn("action-firewall cannot derive the keys of some idempotency slots from before v0.6: either the idempotency secret or the key arguments of a definition have changed",
			"tried", tried, "not_derived", strange)
	}
	if len(unknown) > 0 {
		return fmt.Errorf("%w: key ids %s", ErrOrphanedSlots, strings.Join(unknown, ", "))
	}
	return nil
}

// makers says how the secrets of a process lead to the holder of a slot.
type makers struct {
	from string // the id of the secret that gives the key of the slot, if one does
	to   string // what the current secret gives, empty if the holder cannot be read
	via  string // what the previous one gives, if from is empty
}

// slotMaker derives the keys of the holder. If none of them is that of the slot, the slot
// is from before the last rotation or the definition has changed: only the slots of to and
// via can tell.
func slotMaker(ring *keys.Ring, slot ports.Slot, def envelope.ActionDefinition) makers {
	var env envelope.ActionEnvelope
	if slot.Holder == nil || json.Unmarshal(slot.Holder.ActionPayload, &env) != nil {
		return makers{}
	}
	derived, err := slotKeys(ring, env, def)
	if err != nil {
		return makers{}
	}
	k := makers{to: derived[0].Key}
	for _, d := range derived {
		if d.Key == slot.Key {
			k.from = d.KeyID
		}
	}
	if k.from == "" && len(derived) > 1 {
		k.via = derived[1].Key
	}
	return k
}

// ---------------------------------------------------------------------------
// The end of a rotation

// RekeyReport counts slots.
type RekeyReport struct {
	Converted int // the current secret finds their holders now
	Current   int // it did before: slots from before v0.6
	Moved     int // taken by another action meanwhile, which has marked them
	// NoKey could not be converted: the action still blocks, but neither secret leads to
	// it any more.
	NoKey int
	// Conflicts have an action that blocks under each secret.
	Conflicts int
	// Unknown lists key ids that belong to neither secret.
	Unknown []string
}

// Complete tells whether the previous secret may be dropped.
func (r RekeyReport) Complete() bool {
	return r.NoKey == 0 && r.Conflicts == 0 && len(r.Unknown) == 0
}

// ErrNoRotation means that there is no previous secret to convert slots from.
var ErrNoRotation = errors.New("the previous idempotency secret is not set")

const rekeyPage = 200

// RekeySlots makes every slot of the previous secret findable with the current one (ADR
// 0001 section 11). It may be interrupted, repeated and run next to live traffic.
// problem, which may be nil, is told about each slot that stays as it is.
func (s *Service) RekeySlots(ctx context.Context, problem func(tenantID, actionID string, outcome ports.RekeyOutcome)) (RekeyReport, error) {
	var r RekeyReport
	previous, ok := s.idempotency.Previous()
	if !ok {
		return r, ErrNoRotation
	}
	ids, err := s.store.SlotKeyIDs(ctx)
	if err != nil {
		return r, err
	}
	for _, id := range ids {
		if _, known := s.idempotency.Find(id); !known {
			r.Unknown = append(r.Unknown, id)
		}
	}
	for _, id := range []string{previous.ID(), ""} {
		var after *ports.Slot
		for {
			page, err := s.store.ListSlots(ctx, ports.SlotFilter{KeyID: id, After: after, Limit: rekeyPage})
			if err != nil {
				return r, err
			}
			if err := s.rekeyPage(ctx, page, &r, problem); err != nil {
				return r, err
			}
			if len(page) < rekeyPage {
				break
			}
			after = &page[len(page)-1]
		}
	}
	return r, nil
}

func (s *Service) rekeyPage(ctx context.Context, page []ports.Slot, r *RekeyReport, problem func(tenantID, actionID string, outcome ports.RekeyOutcome)) error {
	current := s.idempotency.Current().ID()
	in := ports.RekeyInput{KeyID: current, Now: s.clock().Truncate(time.Microsecond)}
	for _, slot := range page {
		next := ports.Rekey{TenantID: slot.TenantID, From: slot.Key, ActionID: slot.ActionID}
		if slot.Holder != nil {
			if reg, known := s.tools.get(slot.Holder.ToolName); known {
				k := slotMaker(s.idempotency, slot, reg.Engine.Definition())
				if k.from == current && slot.KeyID == "" {
					r.Current++
					continue
				}
				next.To, next.Via = k.to, k.via
			}
		}
		in.Slots = append(in.Slots, next)
	}
	if len(in.Slots) == 0 {
		return nil
	}
	outcomes, err := s.store.RekeySlots(ctx, in)
	for i, outcome := range outcomes {
		switch outcome {
		case ports.RekeyDone:
			r.Converted++
			continue
		case ports.RekeyMoved:
			r.Moved++
			continue
		case ports.RekeyConflict:
			r.Conflicts++
		default:
			r.NoKey++
		}
		if problem != nil {
			problem(in.Slots[i].TenantID, in.Slots[i].ActionID, outcome)
		}
	}
	return err
}
