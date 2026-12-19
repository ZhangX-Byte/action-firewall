// Package identity binds transport-level authentication to the trusted part of
// an action envelope. Nothing here is ever read from model-supplied input.
package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"action-firewall/internal/envelope"
)

var ErrUnauthenticated = errors.New("unauthenticated request")

// Binding is the authenticated identity produced by the transport layer.
type Binding struct {
	TenantID string
	Actor    envelope.Principal
	Subject  *envelope.Principal
	Agent    *envelope.Principal
	TraceID  string
}

func (b Binding) Validate() error {
	if !envelope.ValidIdentifier(b.TenantID) || !envelope.ValidIdentifier(b.Actor.ID) || b.Actor.Type == "" {
		return ErrUnauthenticated
	}
	if b.Subject != nil && !envelope.ValidIdentifier(b.Subject.ID) {
		return ErrUnauthenticated
	}
	if b.Agent != nil && !envelope.ValidIdentifier(b.Agent.ID) {
		return ErrUnauthenticated
	}
	return nil
}

func (b Binding) Clone() Binding {
	cp := b
	if b.Subject != nil {
		s := *b.Subject
		cp.Subject = &s
	}
	if b.Agent != nil {
		a := *b.Agent
		cp.Agent = &a
	}
	return cp
}

type bindingKey struct{}

// WithBinding stores an authenticated binding on a context. Only transport
// middleware should call it.
func WithBinding(ctx context.Context, b Binding) context.Context {
	return context.WithValue(ctx, bindingKey{}, b)
}

// FromContext returns the binding injected by transport middleware.
func FromContext(ctx context.Context) (Binding, bool) {
	b, ok := ctx.Value(bindingKey{}).(Binding)
	return b, ok
}

// Authenticator maps a transport credential (API key, verified JWT subject,
// mTLS identity) to a Binding.
type Authenticator interface {
	Authenticate(ctx context.Context, credential string) (Binding, error)
}

// StaticAPIKeys maps SHA-256 fingerprints of API keys to bindings configured
// in the firewall. Raw keys are not retained.
type StaticAPIKeys struct {
	entries map[string]Binding
}

func NewStaticAPIKeys(keys map[string]Binding) (*StaticAPIKeys, error) {
	s := &StaticAPIKeys{entries: make(map[string]Binding, len(keys))}
	for key, binding := range keys {
		if len(key) < 16 {
			return nil, errors.New("API keys must have at least 16 characters")
		}
		if err := binding.Validate(); err != nil {
			return nil, err
		}
		s.entries[fingerprint(key)] = binding
	}
	return s, nil
}

func (s *StaticAPIKeys) Authenticate(_ context.Context, credential string) (Binding, error) {
	credential = strings.TrimSpace(strings.TrimPrefix(credential, "Bearer "))
	want := fingerprint(credential)
	for fp, binding := range s.entries {
		if subtle.ConstantTimeCompare([]byte(fp), []byte(want)) == 1 {
			return binding.Clone(), nil
		}
	}
	return Binding{}, ErrUnauthenticated
}

// ShortLivedToken maps a configured short-lived bearer token to an immutable
// identity binding and an explicit expiration timestamp.
type ShortLivedToken struct {
	Binding   Binding
	ExpiresAt time.Time
}

type ShortLivedTokens struct {
	entries map[string]ShortLivedToken
	now     func() time.Time
}

func NewShortLivedTokens(tokens map[string]ShortLivedToken, now func() time.Time) (*ShortLivedTokens, error) {
	if now == nil {
		now = time.Now
	}
	s := &ShortLivedTokens{entries: make(map[string]ShortLivedToken, len(tokens)), now: now}
	for tok, entry := range tokens {
		if len(tok) < 16 {
			return nil, errors.New("short-lived tokens must have at least 16 characters")
		}
		if err := entry.Binding.Validate(); err != nil {
			return nil, err
		}
		if entry.ExpiresAt.IsZero() {
			return nil, errors.New("short-lived tokens require an explicit ExpiresAt")
		}
		s.entries[fingerprint(tok)] = ShortLivedToken{
			Binding:   entry.Binding.Clone(),
			ExpiresAt: entry.ExpiresAt.UTC(),
		}
	}
	return s, nil
}

func (s *ShortLivedTokens) Authenticate(_ context.Context, credential string) (Binding, error) {
	credential = strings.TrimSpace(strings.TrimPrefix(credential, "Bearer "))
	if credential == "" {
		return Binding{}, ErrUnauthenticated
	}
	want := fingerprint(credential)
	var matched *ShortLivedToken
	for fp, entry := range s.entries {
		if subtle.ConstantTimeCompare([]byte(fp), []byte(want)) == 1 {
			cp := entry
			matched = &cp
		}
	}
	if matched == nil || !s.now().UTC().Before(matched.ExpiresAt) {
		return Binding{}, ErrUnauthenticated
	}
	return matched.Binding.Clone(), nil
}

func fingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// NewTrustedContext creates the trusted envelope section with a fresh nonce
// and a short request TTL. The idempotency key is derived later by the
// firewall after normalization.
func NewTrustedContext(b Binding, now time.Time, ttl time.Duration) (envelope.TrustedContext, error) {
	if err := b.Validate(); err != nil {
		return envelope.TrustedContext{}, err
	}
	if ttl <= 0 || ttl > 5*time.Minute {
		return envelope.TrustedContext{}, errors.New("request TTL must be between 0 and 5 minutes")
	}
	nonce, err := RandomID("nonce_")
	if err != nil {
		return envelope.TrustedContext{}, err
	}
	return envelope.TrustedContext{
		TenantID: b.TenantID, Actor: b.Actor, Subject: b.Subject, Agent: b.Agent,
		Nonce: nonce, ExpiresAt: now.Add(ttl).UTC(), TraceID: b.TraceID,
	}, nil
}

// RandomID returns prefix + 32 hex characters of cryptographic randomness.
func RandomID(prefix string) (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(value[:]), nil
}
