package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/columns"
)

// lockedSlot is a slot that a change locks, with its content from then on.
type lockedSlot struct {
	key    string
	keyID  string // to write with the holder
	create bool   // if it is missing
	Slot
}

// checkSlotKeys accepts keys that are left out.
func checkSlotKeys(keys ...ports.SlotKey) error {
	for _, k := range keys {
		if k.Key != "" && !columns.ValidHex64(k.Key) {
			return invalid("an idempotency key must be 64 hex characters")
		}
	}
	return nil
}

// lockSlots locks the slots of one tenant in key order.
func lockSlots(ctx context.Context, tx Tx, tenantID string, slots []lockedSlot, now time.Time) error {
	inOrder := make([]*lockedSlot, len(slots))
	for i := range slots {
		inOrder[i] = &slots[i]
	}
	slices.SortFunc(inOrder, func(a, b *lockedSlot) int { return strings.Compare(a.key, b.key) })
	for _, s := range inOrder {
		if s.create {
			if err := tx.CreateSlot(ctx, tenantID, s.key, now); err != nil {
				return err
			}
		}
		var err error
		if s.Slot, err = tx.LockSlot(ctx, tenantID, s.key); err != nil {
			return err
		}
	}
	return nil
}

// blocks says whether the holder of a slot keeps others from it. A holder that is
// missing may have been executed. One that has released its slot never takes it back, so
// that answer holds without a lock on the intent.
func blocks(ctx context.Context, tx Tx, tenantID, holderID string) (yes, missing bool, err error) {
	holder, err := tx.Intent(ctx, tenantID, holderID, false)
	if errors.Is(err, ports.ErrNotFound) {
		return true, true, nil
	}
	return err == nil && !staging.ReleasesIdempotencySlot(holder.State, holder.FailureClass), false, err
}

// slotsToExecute returns the slots that an execution needs, that of the stored key
// first. keys are empty or the two that the process derives.
func slotsToExecute(it staging.Intent, keys []ports.SlotKey) ([]lockedSlot, error) {
	if len(keys) == 0 {
		return []lockedSlot{{key: it.IdempotencyKey}}, nil
	}
	own := slices.IndexFunc(keys, func(k ports.SlotKey) bool { return k.Key == it.IdempotencyKey })
	if own < 0 {
		return nil, invalid("neither slot is the one of the action")
	}
	return []lockedSlot{{key: it.IdempotencyKey, keyID: keys[0].KeyID}, {key: keys[1-own].Key, keyID: keys[0].KeyID, create: true}}, nil
}

// holdSlots makes sure that the action holds all of its slots. It takes the second one
// if it is free.
func (s step) holdSlots(ctx context.Context) error {
	tenantID, id := s.before.TenantID, s.before.ActionID
	if s.slots[0].ActionID != id {
		return ports.ErrSlotLost
	}
	for _, slot := range s.slots {
		if slot.ActionID != "" && slot.ActionID != id {
			taken, missing, err := blocks(ctx, s.tx, tenantID, slot.ActionID)
			switch {
			case err != nil:
				return err
			case missing:
				return fmt.Errorf("the action %s, which holds the second slot, is missing", slot.ActionID)
			case taken:
				return ports.ErrSlotLost
			}
		}
		var err error
		switch {
		case slot.ActionID != id:
			err = s.tx.SetSlot(ctx, tenantID, slot.key, Slot{ActionID: id, KeyID: slot.keyID}, s.now)
		case slot.keyID != "" && slot.KeyID != slot.keyID:
			err = s.tx.MarkSlot(ctx, tenantID, slot.key, slot.keyID)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// errKept undoes a rekeying that must not change anything.
var errKept = errors.New("the slot stays as it is")

func (a Actions) RekeySlots(ctx context.Context, in ports.RekeyInput) ([]ports.RekeyOutcome, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	for _, r := range in.Slots {
		if !columns.ValidUTF8ID(r.TenantID) || !columns.ValidASCIIID(r.ActionID) {
			return nil, invalid("malformed tenant or action id")
		}
		if err := checkSlotKeys(ports.SlotKey{Key: r.From}, ports.SlotKey{Key: r.To}, ports.SlotKey{Key: r.Via}); err != nil {
			return nil, err
		}
	}
	var done []ports.RekeyOutcome
	for _, r := range in.Slots {
		var outcome ports.RekeyOutcome
		err := a.DB.InTx(ctx, func(tx Tx) (err error) {
			if outcome, err = rekey(ctx, tx, r, in.KeyID, utc(in.Now)); err == nil && outcome != ports.RekeyDone {
				err = errKept
			}
			return err
		})
		if err != nil && !errors.Is(err, errKept) {
			return done, fmt.Errorf("rekey the slot of %s/%s: %w", r.TenantID, r.ActionID, err)
		}
		done = append(done, outcome)
	}
	return done, nil
}

func rekey(ctx context.Context, tx Tx, r ports.Rekey, keyID string, now time.Time) (ports.RekeyOutcome, error) {
	// To is locked only if it may be needed, because locking creates it.
	held, _, err := blocks(ctx, tx, r.TenantID, r.ActionID)
	if err != nil {
		return "", err
	}
	slots := []lockedSlot{{key: r.From}}
	// After a rotation back the current secret gives the key itself. Only the id is wrong.
	onlyMark := r.To == r.From
	if held && r.To != "" && !onlyMark {
		slots = append(slots, lockedSlot{key: r.To, create: true})
		if r.Via != "" {
			slots = append(slots, lockedSlot{key: r.Via})
		}
	}
	if err := lockSlots(ctx, tx, r.TenantID, slots, now); err != nil {
		return "", err
	}
	if slots[0].ActionID != r.ActionID {
		return ports.RekeyMoved, nil
	}
	// The holder may have released the slot meanwhile, and another action may have
	// taken To since.
	if held, _, err = blocks(ctx, tx, r.TenantID, r.ActionID); err != nil {
		return "", err
	}
	if onlyMark {
		return ports.RekeyDone, tx.MarkSlot(ctx, r.TenantID, r.From, keyID)
	}
	if held && (r.To == "" || r.Via != "" && slots[1].ActionID != r.ActionID && slots[2].ActionID != r.ActionID) {
		return ports.RekeyNoKey, nil
	}
	if held {
		to := slots[1]
		if to.ActionID != "" && to.ActionID != r.ActionID {
			if taken, _, err := blocks(ctx, tx, r.TenantID, to.ActionID); err != nil {
				return "", err
			} else if taken {
				return ports.RekeyConflict, nil
			}
		}
		if to.ActionID != r.ActionID {
			err = tx.SetSlot(ctx, r.TenantID, r.To, Slot{ActionID: r.ActionID, KeyID: keyID}, now)
		} else {
			err = tx.MarkSlot(ctx, r.TenantID, r.To, keyID)
		}
		if err == nil && r.Via != "" && slots[2].ActionID == r.ActionID {
			err = tx.MarkSlot(ctx, r.TenantID, r.Via, keyID)
		}
		if err != nil {
			return "", err
		}
	}
	return ports.RekeyDone, tx.MarkSlot(ctx, r.TenantID, r.From, keyID)
}
