package audit

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

const (
	// ChainFormatVersion names the rules of Canonical and ChainHash. Other rules
	// need another number; records keep the one they were written with.
	ChainFormatVersion = 1
	// ZeroHash is the prev_hash of the first event of a chain.
	ZeroHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

// ErrBrokenChain means that stored audit records were changed, removed or
// reordered after they were written. See BreakError for the details.
var ErrBrokenChain = errors.New("audit chain is broken")

// BreakKind says what is wrong at the first break of a chain.
type BreakKind string

const (
	BreakGap     BreakKind = "gap"            // records before this one are missing
	BreakReorder BreakKind = "reorder"        // the record comes too late, too early or twice
	BreakLink    BreakKind = "wrong_link"     // prev_hash is not the hash of the previous record, or it is a record of another chain
	BreakEdited  BreakKind = "edited_payload" // payload, columns and event_hash do not agree
	BreakFormat  BreakKind = "unknown_format" // written by another version, so it cannot be judged
)

// BreakError is the first break that VerifyChain found. It wraps ErrBrokenChain.
type BreakError struct {
	TenantID, ActionID string
	Seq                uint64 // of the record where the chain breaks
	Kind               BreakKind
	Detail             string
}

func (e *BreakError) Error() string {
	return fmt.Sprintf("%v: %s/%s seq %d: %s: %s", ErrBrokenChain, e.TenantID, e.ActionID, e.Seq, e.Kind, e.Detail)
}

func (e *BreakError) Unwrap() error { return ErrBrokenChain }

// Canonical returns the bytes of an event that are hashed and stored. The format
// is part of ChainFormatVersion:
//
//   - One JSON object without whitespace. The keys of every object are sorted by
//     their bytes, those of the event and of structs in Details included.
//   - Empty optional fields are left out, and event_hash always is.
//   - occurred_at is RFC 3339 in UTC, cut to microseconds, without trailing zeros.
//   - Numbers keep every digit. A json.Number or raw JSON keeps its spelling.
//   - Strings are escaped like encoding/json does, <, >, & and U+2028/9 included.
//     Other characters stay UTF-8; invalid bytes become U+FFFD.
//
// Text is redacted first, and a sensitive key in Details is ErrSensitiveField.
func Canonical(ev Event) ([]byte, error) {
	ev.EventHash = ""
	ev.OccurredAt = ev.OccurredAt.UTC().Truncate(time.Microsecond)
	ev.Reason = redact.Text(ev.Reason)
	raw, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	var fields map[string]any
	if err := decodeExact(raw, &fields); err != nil {
		return nil, err
	}
	if details, ok := fields["details"]; ok {
		if err := inspectDetails(details); err != nil {
			return nil, err
		}
		fields["details"] = redactTextValues(details)
	}
	return json.Marshal(fields)
}

// ChainHash is the lower-case hex SHA-256 over the format version in decimal, the
// 64 hex digits of prevHash and the canonical bytes. It needs no separators: the
// previous hash has a fixed length and the payload starts with a brace.
func ChainHash(formatVersion int, prevHash string, canonical []byte) string {
	h := sha256.New()
	h.Write([]byte(strconv.Itoa(formatVersion) + prevHash))
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil))
}

// decodeExact keeps numbers as they are spelled: float64 would round them.
func decodeExact(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(v)
}

// Record is one stored row of audit_events. The events of one action form a
// chain (ADR 0001 section 7).
type Record struct {
	TenantID   string
	ActionID   string
	Seq        uint64 // starts at 1
	EventID    string
	EventType  string
	OccurredAt time.Time // UTC, microseconds
	// Payload is the canonical JSON of the event without its hash. The hash covers
	// these exact bytes, so stores must return them unchanged.
	Payload       []byte
	PrevHash      string // 64 zeros for the first event
	EventHash     string
	FormatVersion int
}

// ChainHead is the last record of a chain. The zero value is an empty chain.
type ChainHead struct {
	TenantID string
	ActionID string
	Seq      uint64
	Hash     string
}

func (r Record) Head() ChainHead {
	return ChainHead{TenantID: r.TenantID, ActionID: r.ActionID, Seq: r.Seq, Hash: r.EventHash}
}

// Event decodes the payload. Numbers in Details are json.Number. EventHash is the
// chain hash, which VerifyHash does not accept: that one checks lines of the JSONL
// file.
func (r Record) Event() (Event, error) {
	var ev Event
	if err := decodeExact(r.Payload, &ev); err != nil {
		return Event{}, fmt.Errorf("decode audit event %s: %w", r.EventID, err)
	}
	ev.EventHash = r.EventHash
	return ev, nil
}

// Seal redacts an event like Writer does and makes it the next record of the
// chain that ends in head. An event without an id gets a random one.
func Seal(head ChainHead, ev Event) (Record, error) {
	if ev.EventType == "" || ev.OccurredAt.IsZero() || ev.TenantID == "" || ev.ActionID == "" {
		return Record{}, errors.New("audit event needs a type, a time, a tenant and an action")
	}
	if head.Seq > 0 && (ev.TenantID != head.TenantID || ev.ActionID != head.ActionID) {
		return Record{}, errors.New("audit event belongs to another chain")
	}
	if ev.EventID == "" {
		ev.EventID = "evt_" + strings.ToLower(rand.Text())
	}
	ev.OccurredAt = ev.OccurredAt.UTC().Truncate(time.Microsecond)
	payload, err := Canonical(ev)
	if err != nil {
		return Record{}, err
	}
	r := Record{
		TenantID: ev.TenantID, ActionID: ev.ActionID, Seq: head.Seq + 1, EventID: ev.EventID, EventType: ev.EventType,
		OccurredAt: ev.OccurredAt, Payload: payload, PrevHash: head.link(), FormatVersion: ChainFormatVersion,
	}
	r.EventHash = ChainHash(r.FormatVersion, r.PrevHash, r.Payload)
	return r, nil
}

// VerifyChain checks that records, in the given order, continue the chain that
// ends in head, and returns the new end. Start with a zero head and go page by
// page. The first break is reported as a *BreakError next to the last good head.
// It cannot see records missing from the end, nor a whole chain written anew:
// compare the result with a known head.
func VerifyChain(head ChainHead, records []Record) (ChainHead, error) {
	for i, r := range records {
		broken := func(kind BreakKind, detail string) (ChainHead, error) {
			return head, &BreakError{TenantID: r.TenantID, ActionID: r.ActionID, Seq: r.Seq, Kind: kind, Detail: detail}
		}
		ev, err := r.Event()
		switch {
		case head.Seq > 0 && (r.TenantID != head.TenantID || r.ActionID != head.ActionID):
			return broken(BreakLink, "belongs to another chain")
		case r.Seq != head.Seq+1:
			kind := BreakGap
			if r.Seq <= head.Seq || slices.ContainsFunc(records[i+1:], func(later Record) bool { return later.Seq == head.Seq+1 }) {
				kind = BreakReorder
			}
			return broken(kind, fmt.Sprintf("follows seq %d", head.Seq))
		case r.PrevHash != head.link():
			return broken(BreakLink, "does not continue the previous event")
		case r.FormatVersion != ChainFormatVersion:
			return broken(BreakFormat, fmt.Sprintf("format version %d", r.FormatVersion))
		case r.EventHash != ChainHash(r.FormatVersion, r.PrevHash, r.Payload):
			return broken(BreakEdited, "hash does not match the payload")
		case err != nil:
			return broken(BreakEdited, "payload is not an event")
		case ev.TenantID != r.TenantID || ev.ActionID != r.ActionID || ev.EventID != r.EventID ||
			ev.EventType != r.EventType || !ev.OccurredAt.Equal(r.OccurredAt):
			return broken(BreakEdited, "columns do not match the payload")
		}
		head = r.Head()
	}
	return head, nil
}

func (h ChainHead) link() string {
	if h.Seq == 0 {
		return ZeroHash
	}
	return h.Hash
}
