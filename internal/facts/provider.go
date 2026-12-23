// Package facts defines the generic L2 Fact Provider contract. The firewall
// never connects to a customer's business database; it asks a customer-owned
// endpoint for a whitelisted set of facts about one target.
package facts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"slices"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
)

const (
	ProtocolV1 = "facts/v1"
	// ProtocolV2 also says which action the facts are for, and the answer has to
	// repeat it (ADR 0001 section 10).
	ProtocolV2 = "facts/v2"
)

// Query asks for facts about one target. It is deliberately business-neutral. Its
// JSON form is the body of POST /facts in facts/v1 and must never change.
type Query struct {
	TenantID       string             `json:"tenant_id"`
	Target         envelope.TargetRef `json:"target"`
	RequestedFacts []string           `json:"requested_facts"`
	ActionID       string             `json:"action_id"`

	// The rest is sent only with facts/v2. A service that is asked with facts/v1
	// finds it empty. Arguments is a JSON object: the firewall gives a provider all
	// normalized arguments, and a service sees those it was configured to see.
	ActionHash string           `json:"-"`
	Tool       envelope.ToolRef `json:"-"`
	Arguments  json.RawMessage  `json:"-"`
}

// Snapshot is the validated Fact Provider response.
type Snapshot struct {
	TenantID      string             `json:"tenant_id"`
	Target        envelope.TargetRef `json:"target"`
	Facts         map[string]any     `json:"facts"`
	SourceVersion string             `json:"source_version"`
	SnapshotHash  string             `json:"snapshot_hash,omitempty"`
	ObservedAt    time.Time          `json:"observed_at"`
}

type Provider interface {
	Fetch(context.Context, Query) (Snapshot, error)
}

// Fetch asks p and turns a panic into an error, so that a broken provider fails
// one action and not the process. Callers should use it instead of p.Fetch.
func Fetch(ctx context.Context, p Provider, q Query) (s Snapshot, err error) {
	if p == nil {
		return Snapshot{}, errors.New("fact provider is not configured")
	}
	defer func() {
		if r := recover(); r != nil {
			slog.Error("action-firewall fact provider panicked", "tenant_id", q.TenantID, "action_id", q.ActionID,
				"panic", redact.Text(fmt.Sprint(r)), "stack", string(debug.Stack()))
			s, err = Snapshot{}, errors.New("fact provider panicked")
		}
	}()
	return p.Fetch(ctx, q)
}

var ErrBinding = errors.New("fact snapshot does not match the query")

// Rules bounds what a provider may return.
type Rules struct {
	MaxAge     time.Duration // maximum age of observed_at
	MaxSkew    time.Duration // tolerated clock skew into the future
	RequireAll bool          // every requested fact must be present
}

// Verify checks tenant/target binding, the requested-fact whitelist, the
// source version and freshness, then (re)computes the snapshot hash. A
// provider-supplied hash must match the canonical hash.
func Verify(q Query, s Snapshot, now time.Time, r Rules) (Snapshot, error) {
	if s.TenantID != q.TenantID || s.Target != q.Target {
		return Snapshot{}, ErrBinding
	}
	if s.SourceVersion == "" || len(s.SourceVersion) > 256 {
		return Snapshot{}, errors.New("fact snapshot has no valid source_version")
	}
	if s.Facts == nil {
		return Snapshot{}, errors.New("fact snapshot has no facts")
	}
	for name := range s.Facts {
		if !slices.Contains(q.RequestedFacts, name) {
			return Snapshot{}, fmt.Errorf("fact %q was not requested", name)
		}
	}
	if r.RequireAll {
		for _, name := range q.RequestedFacts {
			if _, ok := s.Facts[name]; !ok {
				return Snapshot{}, fmt.Errorf("requested fact %q is missing", name)
			}
		}
	}
	if s.ObservedAt.IsZero() {
		return Snapshot{}, errors.New("fact snapshot has no observed_at")
	}
	if r.MaxAge > 0 && now.Sub(s.ObservedAt) > r.MaxAge {
		return Snapshot{}, errors.New("fact snapshot is stale")
	}
	if s.ObservedAt.After(now.Add(r.MaxSkew)) {
		return Snapshot{}, errors.New("fact snapshot is from the future")
	}
	hash, err := Hash(s)
	if err != nil {
		return Snapshot{}, err
	}
	if s.SnapshotHash != "" && s.SnapshotHash != hash {
		return Snapshot{}, errors.New("fact snapshot hash mismatch")
	}
	s.SnapshotHash = hash
	return s, nil
}

// Hash is SHA-256 over the canonical JSON of tenant, target, facts and
// source_version (map keys are sorted by encoding/json).
func Hash(s Snapshot) (string, error) {
	b, err := json.Marshal(struct {
		TenantID      string             `json:"tenant_id"`
		Target        envelope.TargetRef `json:"target"`
		Facts         map[string]any     `json:"facts"`
		SourceVersion string             `json:"source_version"`
	}{s.TenantID, s.Target, s.Facts, s.SourceVersion})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Normalize converts JSON numbers inside facts into int64/float64 values so
// CEL sees stable types.
func Normalize(in map[string]any) (map[string]any, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	v, err := envelope.NormalizeJSON(b)
	if err != nil {
		return nil, err
	}
	out, _ := v.(map[string]any)
	return out, nil
}
