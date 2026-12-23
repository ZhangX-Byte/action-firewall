package ports

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
)

const (
	// AnchorDelay is how long after its end an hour is closed. Transactions that began in
	// the hour have ended by then.
	AnchorDelay = 10 * time.Minute
	// AnchorLookback is how far before its hour an anchor looks for events that no
	// earlier one has seen. The first anchor has no limit.
	AnchorLookback = 48 * time.Hour
	// AnchorAudit is the action id, in release.AuditTenant, of the messages and events
	// that belong to anchors.
	AnchorAudit = "audit:anchors"
)

// Anchor is the end of a chain of hashes over all audit chains (ADR 0001 section 11). There
// is one for every hour since the first.
type Anchor struct {
	Hour         time.Time `json:"hour"`   // its start, UTC
	Chains       uint64    `json:"chains"` // with events that no earlier anchor has seen
	Events       uint64    `json:"events"` // how many of them
	Root         string    `json:"root"`
	PreviousRoot string    `json:"previous_root"` // audit.ZeroHash for the first
	ClosedAt     time.Time `json:"closed_at"`
}

// AnchoredChain is one line of an anchor: how far a chain had come.
type AnchoredChain struct {
	audit.ChainHead
	Hour   time.Time
	Events uint64 // that no earlier anchor has seen
	// Stored is the hash that audit_events has for this event now, empty if it has none.
	// Anything but Hash means that the chain was cut or written anew.
	Stored string
}

// AnchorHash computes the root of an anchor: the SHA-256 of
//
//	action-firewall/anchor/v1 LF <previous root> LF <hour in RFC 3339> LF
//
// and one line for each chain, sorted by the bytes of tenant and action:
//
//	<tenant> TAB <action> TAB <last seq in decimal> TAB <hash of that event> LF
//
// Neither id can contain a tab or a line feed.
type AnchorHash struct{ h hash.Hash }

func NewAnchorHash(previousRoot string, hour time.Time) *AnchorHash {
	a := &AnchorHash{sha256.New()}
	fmt.Fprintf(a.h, "action-firewall/anchor/v1\n%s\n%s\n", previousRoot, hour.UTC().Format(time.RFC3339))
	return a
}

// Add takes the chains in their order.
func (a *AnchorHash) Add(c audit.ChainHead) {
	fmt.Fprintf(a.h, "%s\t%s\t%d\t%s\n", c.TenantID, c.ActionID, c.Seq, c.Hash)
}

func (a *AnchorHash) Root() string { return hex.EncodeToString(a.h.Sum(nil)) }

// Anchors make it visible that the end of an audit chain, or a whole one, is gone.
type Anchors interface {
	// CloseAnchor closes the next hour, if it ended AnchorDelay before Now or earlier.
	// That is the one after the latest anchor, or, if there is none, the latest that can be
	// closed. closed is false if there is nothing to do or somebody else is at it. A caller
	// that is behind repeats the call until then.
	//
	// The anchor has a line for every chain with an event before the end of the hour that
	// no earlier anchor covers: one that comes after the last anchored seq of its chain.
	// So an event that was committed too late for its own hour is in the next anchor. The
	// line has the last such event; it stands for all before it.
	CloseAnchor(context.Context, CloseAnchorInput) (a Anchor, closed bool, err error)
	// LatestAnchor is false if there is none yet.
	LatestAnchor(context.Context) (Anchor, bool, error)
	// ListAnchors returns up to limit anchors after an hour, the oldest first.
	ListAnchors(ctx context.Context, after time.Time, limit int) ([]Anchor, error)
	// AnchoredChains returns the lines of the anchor of an hour in the order of its hash,
	// up to limit of those that come after the given chain. Only the tenant and action of
	// after are used.
	AnchoredChains(ctx context.Context, hour time.Time, after audit.ChainHead, limit int) ([]AnchoredChain, error)

	// LastVerification returns the last one that was finished, false if there is none.
	LastVerification(context.Context) (Verification, bool, error)
	// ClaimVerification is true for one caller if the last verification was finished Every
	// before Now or earlier and nobody else is at it. A claim ends after Lease.
	ClaimVerification(context.Context, VerificationClaim) (bool, error)
	// FinishVerification stores the result and ends the claim. If owner does not have it
	// any more it is ErrConflict.
	FinishVerification(ctx context.Context, owner string, v Verification) error
}

type CloseAnchorInput struct {
	Now time.Time
	// Outbox returns messages to commit with the anchor, for AnchorAudit. It may be nil.
	// Like an EffectsFunc it may run more than once and must not call the store.
	Outbox func(Anchor) ([]OutboxMessage, error)
}

func (in CloseAnchorInput) Validate() error { return firstOf(timed(in.Now)) }

// Verification is the result of a check of audit chains and anchors.
type Verification struct {
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	// Through is the hour of the latest anchor whose chains were checked. The next
	// verification can go on after it.
	Through time.Time `json:"through"`
	// Rechecked is how far a run that was interrupted got with the older anchors, and Reread
	// the last hour whose events were read once more. Zero means from the start.
	Rechecked time.Time `json:"rechecked,omitzero"`
	Reread    time.Time `json:"reread,omitzero"`

	Anchors  uint64 `json:"anchors"`
	Chains   uint64 `json:"chains"`
	Events   uint64 `json:"events"`
	Breaks   uint64 `json:"breaks"`
	Complete bool   `json:"complete"`         // false: it could not check everything
	Detail   string `json:"detail,omitempty"` // redacted, at most 512 characters
}

type VerificationClaim struct {
	Owner string // ASCII, another one for each process
	Every time.Duration
	Lease time.Duration
	Now   time.Time
}

func (in VerificationClaim) Validate() error {
	return firstOf(timed(in.Now), given("Owner", in.Owner), check(in.Every > 0, "Every is required"), lease(in.Lease))
}

func (v Verification) Validate() error {
	return firstOf(check(!v.StartedAt.IsZero() && !v.FinishedAt.Before(v.StartedAt), "a verification needs its times"))
}
