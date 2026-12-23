package sdk

import (
	"context"
	"encoding/json"
	"sync"
	"time"
)

// RecordState is what became of an execution.
type RecordState string

const (
	// InProgress also stands for an execution whose end nobody has recorded.
	InProgress RecordState = "IN_PROGRESS"
	Applied    RecordState = "APPLIED"
	Refused    RecordState = "REFUSED" // nothing has happened and nothing will
)

// Record is what a service remembers about an execution. TenantID and IdempotencyKey
// identify it: the gateway gives the same action the same key, also if it is submitted
// again after a refusal, but every attempt has an id of its own.
type Record struct {
	TenantID       string // each id has at most 128 characters
	IdempotencyKey string
	AttemptID      string
	ActionID       string
	ActionHash     string
	ExpiresAt      time.Time // when the credential of this attempt expires
	State          RecordState
	Reason         string          // of a refusal, at most 200 bytes
	Detail         json.RawMessage // what Execute returned, at most 48 KiB
}

// Ledger is the memory that makes an execution happen at most once. It belongs into the
// database that has the effects of the service, and must not forget: a record is needed
// as long as the gateway keeps the action.
//
// If the effect is written to the same database, Executor.Execute should store Applied and
// the detail in the transaction of the effect, with the condition that the record is still
// InProgress. A crash then leaves either both or nothing.
type Ledger interface {
	// Begin stores r, which is InProgress, if its key is new or if the record there is
	// Refused, of another attempt and with an earlier ExpiresAt: a late copy of a former
	// attempt must not begin again. It returns true then. Otherwise it changes nothing
	// and returns the record that is there. Of several calls at the same time only one
	// gets true. What it stored must survive a crash.
	Begin(ctx context.Context, r Record) (current Record, begun bool, err error)
	// Finish stores State, Reason and Detail in the record of this key and attempt if it
	// is still InProgress. Otherwise it does nothing, which is no error.
	Finish(ctx context.Context, r Record) error
	// Find returns the record of a key, or false if there is none.
	Find(ctx context.Context, tenantID, idempotencyKey string) (Record, bool, error)
}

// MemoryLedger is a Ledger for tests. After a restart it would let every action happen
// again.
type MemoryLedger struct {
	mu      sync.Mutex
	records map[[2]string]Record
}

func NewMemoryLedger() *MemoryLedger {
	return &MemoryLedger{records: map[[2]string]Record{}}
}

func (l *MemoryLedger) Begin(_ context.Context, r Record) (Record, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	id := [2]string{r.TenantID, r.IdempotencyKey}
	if old, ok := l.records[id]; ok && (old.State != Refused || old.AttemptID == r.AttemptID || !old.ExpiresAt.Before(r.ExpiresAt)) {
		return old, false, nil
	}
	l.records[id] = r
	return r, true, nil
}

func (l *MemoryLedger) Finish(_ context.Context, r Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	id := [2]string{r.TenantID, r.IdempotencyKey}
	if old, ok := l.records[id]; ok && old.State == InProgress && old.AttemptID == r.AttemptID {
		old.State, old.Reason, old.Detail = r.State, r.Reason, r.Detail
		l.records[id] = old
	}
	return nil
}

func (l *MemoryLedger) Find(_ context.Context, tenantID, idempotencyKey string) (Record, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.records[[2]string{tenantID, idempotencyKey}]
	return r, ok, nil
}
