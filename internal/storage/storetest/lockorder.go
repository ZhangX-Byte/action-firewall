package storetest

import (
	"context"
	"testing"

	"action-firewall/internal/ports"
	"action-firewall/internal/staging"
	"action-firewall/internal/storage/lifecycle"
)

// LockOrder returns db with a check that every transaction locks its rows in the
// order of ports.Store. A wrong order would show only as repeated transactions.
func LockOrder(t *testing.T, db lifecycle.DB) lifecycle.DB { return orderedDB{db, t} }

type orderedDB struct {
	lifecycle.DB
	t *testing.T
}

func (o orderedDB) InTx(ctx context.Context, fn func(lifecycle.Tx) error) error {
	return o.DB.InTx(ctx, func(tx lifecycle.Tx) error { return fn(&orderedTx{Tx: tx, t: o.t}) })
}

type orderedTx struct {
	lifecycle.Tx
	t      *testing.T
	slot   string
	usage  []ports.Usage // locked, in this order
	intent bool
}

func (o *orderedTx) LockSlot(ctx context.Context, tenantID, key string) (string, error) {
	if o.intent || len(o.usage) > 0 || o.slot >= tenantID+"\x00"+key {
		o.t.Errorf("slot %s is locked after %q, %d usage rows and an intent (%v)", key, o.slot, len(o.usage), o.intent)
	}
	o.slot = tenantID + "\x00" + key
	return o.Tx.LockSlot(ctx, tenantID, key)
}

func (o *orderedTx) LockUsage(ctx context.Context, key ports.UsageKey) (ports.Usage, bool, error) {
	if o.intent {
		o.t.Errorf("usage row %v is locked after an intent", key)
	}
	if n := len(o.usage); n > 0 && o.usage[n-1].UsageKey.Compare(key) >= 0 {
		o.t.Errorf("usage row %v is locked after %v", key, o.usage[n-1].UsageKey)
	}
	u, found, err := o.Tx.LockUsage(ctx, key)
	if found {
		o.usage = append(o.usage, u)
	}
	return u, found, err
}

func (o *orderedTx) UpdateUsage(ctx context.Context, u ports.Usage) error {
	locked := false
	for _, row := range o.usage {
		locked = locked || row.UsageKey.Compare(u.UsageKey) == 0
	}
	if !locked {
		o.t.Errorf("usage row %v is changed without a lock", u.UsageKey)
	}
	return o.Tx.UpdateUsage(ctx, u)
}

func (o *orderedTx) Intent(ctx context.Context, tenantID, actionID string, lock bool) (staging.Intent, error) {
	if lock && o.intent {
		o.t.Errorf("intent %s is waited for while another one is locked", actionID)
	}
	o.intent = o.intent || lock
	return o.Tx.Intent(ctx, tenantID, actionID, lock)
}

func (o *orderedTx) DueIntents(ctx context.Context, due lifecycle.Due, limit int) ([]staging.Intent, error) {
	o.intent = true
	return o.Tx.DueIntents(ctx, due, limit)
}

func (o *orderedTx) UpdateIntent(ctx context.Context, it staging.Intent) error {
	if !o.intent {
		o.t.Errorf("intent %s is changed without a lock", it.ActionID)
	}
	return o.Tx.UpdateIntent(ctx, it)
}
