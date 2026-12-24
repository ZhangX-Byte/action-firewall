package memory

import (
	"cmp"
	"context"
	"errors"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/storetest"
)

func TestStoreContract(t *testing.T) { storetest.Run(t, openContract) }

func TestGovernanceContract(t *testing.T) { storetest.RunGovernance(t, openContract) }

// MySQL runs a transaction again after a deadlock. Whatever a first run has left in
// variables must not show in the result.
func TestContractWithRepeatedTransactions(t *testing.T) {
	open := func(t *testing.T) storetest.Harness {
		h := openContract(t)
		s := h.Store.(*Store)
		s.Actions.DB = repeatingDB{s.Actions.DB}
		return h
	}
	t.Run("Store", func(t *testing.T) { storetest.Run(t, open) })
	t.Run("Governance", func(t *testing.T) { storetest.RunGovernance(t, open) })
}

type repeatingDB struct{ lifecycle.DB }

func (r repeatingDB) InTx(ctx context.Context, fn func(lifecycle.Tx) error) error {
	deadlock := errors.New("deadlock")
	if err := r.DB.InTx(ctx, func(tx lifecycle.Tx) error { return cmp.Or(fn(tx), deadlock) }); err != deadlock {
		return err
	}
	return r.DB.InTx(ctx, fn)
}

func (r repeatingDB) InPolicyTx(ctx context.Context, fn func(lifecycle.Tx) error) error {
	deadlock := errors.New("deadlock")
	if err := r.DB.InPolicyTx(ctx, func(tx lifecycle.Tx) error { return cmp.Or(fn(tx), deadlock) }); err != deadlock {
		return err
	}
	return r.DB.InPolicyTx(ctx, fn)
}

func openContract(t *testing.T) storetest.Harness {
	s := New()
	s.Actions.DB = storetest.LockOrder(t, s.Actions.DB)
	return storetest.Harness{Store: s, DropUsage: func(*testing.T) {
		s.mu.Lock()
		defer s.mu.Unlock()
		clear(s.usage)
	}, DropIntent: func(_ *testing.T, it staging.Intent) {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.intents, pairKey(it.TenantID, it.ActionID))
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
}
