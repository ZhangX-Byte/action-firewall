package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/release"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
	"github.com/ZhangX-Byte/action-firewall/internal/storage/lifecycle"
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

func (o orderedDB) InPolicyTx(ctx context.Context, fn func(lifecycle.Tx) error) error {
	return o.DB.InPolicyTx(ctx, func(tx lifecycle.Tx) error { return fn(&orderedTx{Tx: tx, t: o.t, patient: true}) })
}

type orderedTx struct {
	lifecycle.Tx
	t    *testing.T
	head *lifecycle.HeadLock // nil until PolicyHead has locked a row
	// patient is set if the transaction waits for no lock for long.
	patient bool
	slot    string
	slots   int
	usage   []ports.Usage // locked, in this order
	intent  bool
	// waited are the intents that Intent has locked. Only a submission with two
	// idempotency keys has two, in the order of their ids.
	waited []string
	// granted is set once the grants are read or a delegation is locked, which come
	// after the intent.
	granted   bool
	job       bool
	watchHead bool
	lastAlert string
	outbox    bool
}

func (o *orderedTx) Reassignments(ctx context.Context, tenantID, actionID string) ([]staging.Reassignment, error) {
	if !o.intent || o.granted {
		o.t.Errorf("the reassignments of %s are read without a lock on the intent or after its delegations and grants", actionID)
	}
	return o.Tx.Reassignments(ctx, tenantID, actionID)
}

func (o *orderedTx) Delegation(ctx context.Context, tenantID, id string, lock lifecycle.RowLock) (staging.Delegation, error) {
	if o.granted || o.job || o.intent == (lock == lifecycle.WriteLock) {
		o.t.Errorf("delegation %s is locked (%d) out of order, intent: %v", id, lock, o.intent)
	}
	o.granted = true
	return o.Tx.Delegation(ctx, tenantID, id, lock)
}

func (o *orderedTx) Grants(ctx context.Context, tenantID, actionID string) ([]staging.ApprovalGrant, error) {
	o.granted = true
	return o.Tx.Grants(ctx, tenantID, actionID)
}

func (o *orderedTx) SetEscalated(ctx context.Context, tenantID, actionID string, at time.Time) error {
	if !o.intent {
		o.t.Errorf("intent %s is escalated without a lock", actionID)
	}
	return o.Tx.SetEscalated(ctx, tenantID, actionID, at)
}

func (o *orderedTx) LockJob(ctx context.Context, name string, wait bool) (lifecycle.Job, bool, error) {
	if o.job || o.intent || o.head != nil || o.slots > 0 || len(o.usage) > 0 {
		o.t.Errorf("job %s is locked after something else", name)
	}
	o.job = true
	return o.Tx.LockJob(ctx, name, wait)
}

func (o *orderedTx) PurgeUsage(ctx context.Context, before time.Time, limit int) (int, error) {
	if o.intent || o.head != nil || o.slots > 0 || len(o.usage) > 0 {
		o.t.Error("old usage is purged under other locks")
	}
	return o.Tx.PurgeUsage(ctx, before, limit)
}

func (o *orderedTx) PolicyHead(ctx context.Context, tool string, lock lifecycle.HeadLock) (release.Head, bool, error) {
	if o.head != nil || o.intent || len(o.usage) > 0 || o.slots > 0 {
		o.t.Errorf("the head of %s is locked after another head (%v), %d slots, %d usage rows or an intent (%v)", tool, o.head != nil, o.slots, len(o.usage), o.intent)
	}
	if lock == lifecycle.ForChange && !o.patient {
		o.t.Errorf("the head of %s is locked for a change without a limit", tool)
	}
	h, found, err := o.Tx.PolicyHead(ctx, tool, lock)
	if found {
		o.head = &lock
	}
	return h, found, err
}

// governed checks the lock under which the policy tables change.
func (o *orderedTx) governed(what string) {
	if o.head == nil || *o.head != lifecycle.ForChange {
		o.t.Errorf("%s without an exclusive lock on the head", what)
	}
}

func (o *orderedTx) UpdatePolicyHead(ctx context.Context, h release.Head) error {
	o.governed("a head changes")
	return o.Tx.UpdatePolicyHead(ctx, h)
}

func (o *orderedTx) SetCurrentVersion(ctx context.Context, tool, version string, since time.Time) error {
	o.governed("the current version changes")
	return o.Tx.SetCurrentVersion(ctx, tool, version, since)
}

func (o *orderedTx) CurrentVersion(ctx context.Context, tool string, lock bool) (lifecycle.Current, error) {
	if o.head == nil {
		o.t.Error("the current version is read without a lock on the head")
	}
	if lock {
		o.governed("the current version is locked")
	}
	return o.Tx.CurrentVersion(ctx, tool, lock)
}

func (o *orderedTx) RenewVersion(ctx context.Context, tool string, seen ports.SignOfLife) (bool, error) {
	if o.head != nil {
		o.governed("a sign of life is given")
	} else if o.intent || len(o.usage) > 0 || o.slots > 0 {
		o.t.Error("a sign of life is given under other locks")
	}
	return o.Tx.RenewVersion(ctx, tool, seen)
}

func (o *orderedTx) InsertRelease(ctx context.Context, r release.Release) error {
	o.governed("a release is created")
	return o.Tx.InsertRelease(ctx, r)
}

func (o *orderedTx) UpdateRelease(ctx context.Context, r release.Release) error {
	o.governed("a release changes")
	return o.Tx.UpdateRelease(ctx, r)
}

func (o *orderedTx) InsertIntent(ctx context.Context, it staging.Intent) error {
	if o.head == nil {
		o.t.Errorf("intent %s is stored without a lock on the head", it.ActionID)
	}
	return o.Tx.InsertIntent(ctx, it)
}

func (o *orderedTx) LockSlot(ctx context.Context, tenantID, key string) (lifecycle.Slot, error) {
	if o.intent || len(o.usage) > 0 || o.slot >= tenantID+"\x00"+key {
		o.t.Errorf("slot %s is locked after %q, %d usage rows and an intent (%v)", key, o.slot, len(o.usage), o.intent)
	}
	o.slot = tenantID + "\x00" + key
	o.slots++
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
	if lock {
		if o.intent && (len(o.waited) != 1 || o.waited[0] >= actionID || o.slots < 2) {
			o.t.Errorf("intent %s is waited for while others are locked: %v", actionID, o.waited)
		}
		o.intent, o.waited = true, append(o.waited, actionID)
	}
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
	if o.head == nil && it.State == staging.Executing {
		o.t.Errorf("intent %s is executed without a lock on the head", it.ActionID)
	}
	return o.Tx.UpdateIntent(ctx, it)
}

func (o *orderedTx) WatchHead(ctx context.Context, tenantID, toolName string, lock bool) (ports.WatchHead, bool, error) {
	if lock {
		if !o.patient {
			o.t.Errorf("watch head %s/%s is locked without InPolicyTx", tenantID, toolName)
		}
		if o.watchHead || o.head != nil || o.intent || o.slots > 0 || len(o.usage) > 0 || o.lastAlert != "" || o.outbox {
			o.t.Errorf("watch head %s/%s is locked after other resources", tenantID, toolName)
		}
		o.watchHead = true
	}
	return o.Tx.WatchHead(ctx, tenantID, toolName, lock)
}

func (o *orderedTx) LockAlert(ctx context.Context, tenantID, alertID string) (ports.ActionAlert, error) {
	key := tenantID + "\x00" + alertID
	if o.outbox {
		o.t.Errorf("alert %s is locked after an outbox message", alertID)
	}
	if o.lastAlert != "" && o.lastAlert >= key {
		o.t.Errorf("alert %s is locked out of ascending order after %q", key, o.lastAlert)
	}
	o.lastAlert = key
	return o.Tx.LockAlert(ctx, tenantID, alertID)
}

func (o *orderedTx) Message(ctx context.Context, eventID string, lock bool) (lifecycle.Message, error) {
	if lock {
		o.outbox = true
	}
	return o.Tx.Message(ctx, eventID, lock)
}
