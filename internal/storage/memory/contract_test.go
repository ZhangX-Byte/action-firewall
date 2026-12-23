package memory

import (
	"testing"

	"action-firewall/internal/staging"
	"action-firewall/internal/storage/storetest"
)

func TestStoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storetest.Harness {
		s := New()
		s.Actions.DB = storetest.LockOrder(t, s.Actions.DB)
		return storetest.Harness{Store: s, DropUsage: func(*testing.T) {
			s.mu.Lock()
			defer s.mu.Unlock()
			clear(s.usage)
		}, PutV03: func(_ *testing.T, it staging.Intent, holdsSlot bool) {
			s.mu.Lock()
			defer s.mu.Unlock()
			it = cloneIntent(it)
			it.ApprovalRound = 1 // the default of the column
			s.intents[pairKey(it.TenantID, it.ActionID)] = it
			if holdsSlot {
				s.slots[pairKey(it.TenantID, it.IdempotencyKey)] = slotEntry{actionID: it.ActionID, generation: 1}
			}
		}}
	})
}
