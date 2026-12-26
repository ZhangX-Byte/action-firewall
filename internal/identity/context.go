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
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
)

var ErrUnauthenticated = errors.New("unauthenticated request")

// Binding is the authenticated identity produced by the transport layer.
type Binding struct {
	TenantID string              `json:"tenant_id"`
	Actor    envelope.Principal  `json:"actor"`
	Subject  *envelope.Principal `json:"subject,omitempty"`
	Agent    *envelope.Principal `json:"agent,omitempty"`
	TraceID  string              `json:"trace_id,omitempty"`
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

// ApproverIdentity is the authenticated identity for approval and console
// management endpoints. AllowedRoutes restricts which approval routes this
// principal may approve ("*" grants all routes).
type ApproverIdentity struct {
	ApproverID    string   `json:"approver_id"`
	TenantID      string   `json:"tenant_id"`
	AllowedRoutes []string `json:"allowed_routes"`
	CanManage     bool     `json:"can_manage,omitempty"`
	// PolicyAdmin may publish policies, which are valid for all tenants. Neither a route
	// nor CanManage implies it.
	PolicyAdmin bool `json:"policy_admin,omitempty"`
	// WatchAdmin may view, validate, replay and publish tenant-scoped Watch rules.
	// Neither PolicyAdmin, CanManage nor AllowedRoutes implies it.
	WatchAdmin bool `json:"watch_admin,omitempty"`
	// Issuer is who vouched for the person at sign-in, empty for a static token. It gives
	// no right.
	Issuer string `json:"issuer,omitempty"`
}

func (a ApproverIdentity) Validate() error {
	if !envelope.ValidIdentifier(a.ApproverID) || !envelope.ValidIdentifier(a.TenantID) {
		return ErrUnauthenticated
	}
	return nil
}

func (a ApproverIdentity) CanApproveRoute(routeID string) bool {
	for _, r := range a.AllowedRoutes {
		if r == "*" || r == routeID {
			return true
		}
	}
	return false
}

func (a ApproverIdentity) Clone() ApproverIdentity {
	cp := a
	if a.AllowedRoutes != nil {
		cp.AllowedRoutes = append([]string(nil), a.AllowedRoutes...)
	}
	return cp
}

// ApproverAuthenticator maps a console/approval bearer token to an ApproverIdentity.
type ApproverAuthenticator interface {
	AuthenticateApprover(ctx context.Context, credential string) (ApproverIdentity, error)
}

// Directory tells what is known about the approvers of a tenant without their being
// signed in. An ApproverAuthenticator may implement it.
type Directory interface {
	// Approvers returns each person once, by id, with the routes of all their tokens.
	// complete is false if others can sign in too, for example with OIDC.
	Approvers(tenantID string) (known []ApproverIdentity, complete bool)
}

// StaticApproverTokens maps SHA-256 fingerprints of bearer tokens to
// ApproverIdentity bindings. Raw tokens are never retained.
type StaticApproverTokens struct {
	entries map[string]ApproverIdentity
}

func NewStaticApproverTokens(tokens map[string]ApproverIdentity) (*StaticApproverTokens, error) {
	s := &StaticApproverTokens{entries: make(map[string]ApproverIdentity, len(tokens))}
	for tok, id := range tokens {
		if len(tok) < 16 {
			return nil, errors.New("approver tokens must have at least 16 characters")
		}
		if err := id.Validate(); err != nil {
			return nil, err
		}
		s.entries[fingerprint(tok)] = id.Clone()
	}
	return s, nil
}

func (s *StaticApproverTokens) AuthenticateApprover(_ context.Context, credential string) (ApproverIdentity, error) {
	credential = strings.TrimSpace(strings.TrimPrefix(credential, "Bearer "))
	if credential == "" {
		return ApproverIdentity{}, ErrUnauthenticated
	}
	want := fingerprint(credential)
	for fp, id := range s.entries {
		if subtle.ConstantTimeCompare([]byte(fp), []byte(want)) == 1 {
			return id.Clone(), nil
		}
	}
	return ApproverIdentity{}, ErrUnauthenticated
}

// Approvers implements Directory.
func (s *StaticApproverTokens) Approvers(tenantID string) ([]ApproverIdentity, bool) {
	var out []ApproverIdentity
	for _, id := range s.entries {
		if id.TenantID != tenantID {
			continue
		}
		at, known := slices.BinarySearchFunc(out, id.ApproverID, func(a ApproverIdentity, id string) int { return strings.Compare(a.ApproverID, id) })
		if !known {
			out = slices.Insert(out, at, ApproverIdentity{ApproverID: id.ApproverID, TenantID: tenantID})
		}
		p := &out[at]
		p.AllowedRoutes = append(p.AllowedRoutes, id.AllowedRoutes...)
		p.CanManage, p.PolicyAdmin, p.WatchAdmin = p.CanManage || id.CanManage, p.PolicyAdmin || id.PolicyAdmin, p.WatchAdmin || id.WatchAdmin
	}
	for i := range out {
		slices.Sort(out[i].AllowedRoutes)
		out[i].AllowedRoutes = slices.Compact(out[i].AllowedRoutes)
	}
	return out, true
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
