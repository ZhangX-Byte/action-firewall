package oidc

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
)

const (
	maxTokenBytes   = 16 << 10
	maxKeyIDBytes   = 256
	maxApproverRune = 128 // the column of migration 008
	logPause        = time.Minute

	// otherIssuer stands in the log for one that only the token names.
	otherIssuer = "none of those configured"
)

// ErrKeysUnavailable is part of the error if an issuer has not given any keys for a day.
// It always comes together with identity.ErrUnauthenticated.
var ErrKeysUnavailable = errors.New("the keys of the issuer are not available")

// Options of New. The zero value is right for production.
type Options struct {
	Client *http.Client // for keys and discovery; its CheckRedirect is not used
	Now    func() time.Time
	Log    *slog.Logger
	Getenv func(string) string // for client secrets, default os.Getenv
}

// Provider checks tokens. It implements identity.Authenticator for callers and
// identity.ApproverAuthenticator for approvers. All errors are ErrUnauthenticated with a
// reason that contains nothing from the token.
type Provider struct {
	issuers map[string]*issuer
	signIns []*signIn
	signing chan struct{} // the sign-ins that wait for an issuer
	now     func() time.Time
	log     *slog.Logger

	mu     sync.Mutex
	logged map[string]time.Time
}

type issuer struct {
	keys      *keySet
	endpoints *endpointCache
	uses      []Issuer
}

// New does not talk to an issuer, so that a gateway starts while one is down.
func New(cfg Config, opts Options) (*Provider, error) {
	if err := cfg.Check(); err != nil {
		return nil, err
	}
	if opts.Client == nil {
		opts.Client = &http.Client{}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	if opts.Getenv == nil {
		opts.Getenv = os.Getenv
	}
	p := &Provider{issuers: map[string]*issuer{}, signing: make(chan struct{}, maxSignIns), now: opts.Now, log: opts.Log, logged: map[string]time.Time{}}
	for i, use := range cfg.Issuers {
		is := p.issuers[use.Issuer]
		if is == nil {
			is = &issuer{keys: &keySet{issuer: use.Issuer, url: use.JWKSURL, client: opts.Client, now: opts.Now, log: opts.Log}}
			is.endpoints = &endpointCache{keys: is.keys}
			p.issuers[use.Issuer] = is
		}
		is.uses = append(is.uses, use)
		if use.SignIn != nil {
			s := &signIn{SignIn: *use.SignIn, issuer: is, name: use.Issuer, endpoints: is.endpoints}
			if env := s.ClientSecretEnv; env != "" {
				if s.secret = opts.Getenv(env); s.secret == "" {
					return nil, fmt.Errorf("issuers[%d].sign_in.client_secret_env: %s is not set", i, env)
				}
			}
			p.signIns = append(p.signIns, s)
		}
	}
	return p, nil
}

// HasCallers and HasApprovers tell which uses are configured.
func (p *Provider) HasCallers() bool   { return p.has(isCallers) }
func (p *Provider) HasApprovers() bool { return p.has(isApprovers) }

func (p *Provider) has(use func(Issuer) bool) bool {
	for _, is := range p.issuers {
		if slices.ContainsFunc(is.uses, use) {
			return true
		}
	}
	return false
}

func isCallers(is Issuer) bool   { return is.Callers != nil }
func isApprovers(is Issuer) bool { return is.Approvers != nil }

func (p *Provider) Authenticate(ctx context.Context, credential string) (identity.Binding, error) {
	is, claims, err := p.verify(ctx, credential, isCallers)
	if err != nil {
		return identity.Binding{}, err
	}
	b, err := is.Callers.binding(claims)
	if err != nil {
		return identity.Binding{}, p.refuse(is.Issuer, err)
	}
	return b, nil
}

func (p *Provider) AuthenticateApprover(ctx context.Context, credential string) (identity.ApproverIdentity, error) {
	is, claims, err := p.verify(ctx, credential, isApprovers)
	if err != nil {
		return identity.ApproverIdentity{}, err
	}
	a, err := is.Approvers.identity(claims)
	if err != nil {
		return identity.ApproverIdentity{}, p.refuse(is.Issuer, err)
	}
	a.Issuer = is.Issuer
	return a, nil
}

// CallersNextTo asks the static tokens first and then the issuers.
func (p *Provider) CallersNextTo(static identity.Authenticator) identity.Authenticator {
	return callersNextTo{static, p}
}

// ApproversNextTo asks the static tokens first and then the issuers.
func (p *Provider) ApproversNextTo(static identity.ApproverAuthenticator) identity.ApproverAuthenticator {
	return approversNextTo{static, p}
}

type callersNextTo struct {
	static identity.Authenticator
	*Provider
}

func (c callersNextTo) Authenticate(ctx context.Context, credential string) (identity.Binding, error) {
	b, err := c.static.Authenticate(ctx, credential)
	if errors.Is(err, identity.ErrUnauthenticated) {
		return c.Provider.Authenticate(ctx, credential)
	}
	return b, err
}

type approversNextTo struct {
	static identity.ApproverAuthenticator
	*Provider
}

func (a approversNextTo) AuthenticateApprover(ctx context.Context, credential string) (identity.ApproverIdentity, error) {
	id, err := a.static.AuthenticateApprover(ctx, credential)
	if errors.Is(err, identity.ErrUnauthenticated) {
		return a.Provider.AuthenticateApprover(ctx, credential)
	}
	return id, err
}

// Approvers implements identity.Directory. An issuer names people only when they sign in.
func (p *Provider) Approvers(string) ([]identity.ApproverIdentity, bool) {
	return nil, !p.HasApprovers()
}

func (a approversNextTo) Approvers(tenantID string) ([]identity.ApproverIdentity, bool) {
	directory, ok := a.static.(identity.Directory)
	if !ok {
		return nil, false
	}
	known, complete := directory.Approvers(tenantID)
	return known, complete && !a.HasApprovers()
}

// refuse logs why, for a person who cannot sign in, but not more often than a flood of
// wrong tokens may cause. Neither the issuer nor the reason comes from the token. Without an
// issuer it was no JWT, for example a wrong static token, and is not logged.
func (p *Provider) refuse(issuer string, reason error) error {
	if issuer != "" {
		p.report(issuer, "action-firewall refused an OIDC token", reason.Error())
	}
	return fmt.Errorf("%w: %w", identity.ErrUnauthenticated, reason)
}

// report logs the same thing once a minute.
func (p *Provider) report(issuer, message, reason string) {
	id := issuer + " " + message + " " + reason
	p.mu.Lock()
	quiet := within(p.now(), p.logged[id], logPause)
	if !quiet {
		p.logged[id] = wall(p.now())
	}
	p.mu.Unlock()
	if !quiet {
		p.log.Warn(message, "issuer", issuer, "reason", reason)
	}
}

// verify checks everything about a token that does not depend on its use.
func (p *Provider) verify(ctx context.Context, credential string, use func(Issuer) bool) (Issuer, map[string]any, error) {
	none := func(issuer string, err error) (Issuer, map[string]any, error) {
		return Issuer{}, nil, p.refuse(issuer, err)
	}
	token := strings.TrimSpace(strings.TrimPrefix(credential, "Bearer "))
	if len(token) > maxTokenBytes || strings.Count(token, ".") != 2 {
		return none("", errors.New("is not a signed token of bounded size"))
	}
	signed := token[:strings.LastIndexByte(token, '.')]
	head, body, _ := strings.Cut(signed, ".")
	header, err := part(head)
	if err != nil {
		return none("", err)
	}
	claims, err := part(body)
	if err != nil {
		return none("", err)
	}
	signature, err := decode(token[len(signed)+1:])
	if err != nil {
		return none("", errors.New("the signature is unreadable"))
	}
	name, _ := claims["iss"].(string)
	is := p.issuers[name]
	if is == nil {
		return none(otherIssuer, errors.New("the issuer is not configured"))
	}
	i := -1
	// More than one audience is refused: the token counts for one use, and none of the
	// other receivers can use it here.
	if aud, ok := texts(claims["aud"]); ok && len(aud) == 1 {
		i = slices.IndexFunc(is.uses, func(is Issuer) bool { return use(is) && is.Audience == aud[0] })
	}
	if i < 0 {
		return none(name, errors.New("the audience is not the one for this use"))
	}
	cfg := is.uses[i]
	alg, _ := header["alg"].(string)
	if !slices.Contains(cfg.Algorithms, alg) {
		return none(name, errors.New("the algorithm is not permitted"))
	}
	id, err := checkHeader(header)
	if err != nil {
		return none(name, err)
	}
	if err := cfg.checkTimes(claims, p.now()); err != nil {
		return none(name, err)
	}
	k, known, err := is.keys.find(ctx, id)
	if err != nil {
		return none(name, err)
	}
	if !known {
		return none(name, errors.New("the issuer has no key with this id"))
	}
	if k.alg != alg || !k.verify(signed, signature) {
		return none(name, errors.New("the signature is wrong"))
	}
	if methods, _ := texts(claims["amr"]); slices.ContainsFunc(cfg.RequiredAMR, func(m string) bool { return !slices.Contains(methods, m) }) {
		return none(name, ErrMethodMissing)
	}
	return cfg, claims, nil
}

func part(s string) (map[string]any, error) {
	data, err := decode(s)
	if err != nil {
		return nil, errors.New("a part is not base64url")
	}
	return object(data)
}

func checkHeader(header map[string]any) (keyID string, err error) {
	// These bring or name a key, which only the configuration may do. crit demands
	// something that nobody here knows.
	for _, name := range []string{"jku", "x5u", "jwk", "x5c", "crit"} {
		if _, given := header[name]; given {
			return "", fmt.Errorf("the header has %s", name)
		}
	}
	if typ, given := header["typ"]; given {
		s, _ := typ.(string)
		s = strings.TrimPrefix(strings.ToLower(s), "application/")
		if s != "jwt" && s != "at+jwt" { // e.g. a logout token
			return "", errors.New("the header has another typ than JWT or at+jwt")
		}
	}
	keyID, _ = header["kid"].(string)
	if keyID == "" || len(keyID) > maxKeyIDBytes {
		return "", errors.New("the header has no kid")
	}
	return keyID, nil
}

func (is Issuer) checkTimes(claims map[string]any, now time.Time) error {
	skew := DefaultClockSkew
	if is.ClockSkew != nil {
		skew = *is.ClockSkew
	}
	exp, okExp := instant(claims["exp"])
	iat, okIat := instant(claims["iat"])
	nbf, okNbf := instant(claims["nbf"])
	if _, given := claims["nbf"]; !given {
		nbf, okNbf = iat, okIat
	}
	switch {
	case !okExp || !okIat || !okNbf:
		return errors.New("exp, iat or nbf is missing or not a time")
	case !now.Before(exp.Add(skew)):
		return errors.New("the token has expired")
	case now.Before(iat.Add(-skew)) || now.Before(nbf.Add(-skew)):
		return errors.New("the token is not valid yet")
	}
	return nil
}

func instant(v any) (time.Time, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return time.Time{}, false
	}
	f, err := n.Float64()
	if err != nil || f <= 0 || f > 253402300799 { // the year 9999
		return time.Time{}, false
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)), true
}

func (k key) verify(signed string, signature []byte) bool {
	digest := sha256.Sum256([]byte(signed))
	switch public := k.public.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature) == nil
	case *ecdsa.PublicKey:
		return len(signature) == 64 &&
			ecdsa.Verify(public, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
	}
	return false
}

func (c *Callers) binding(claims map[string]any) (identity.Binding, error) {
	tenant, err := tenant(claims, c.Tenant, c.TenantClaim)
	if err != nil {
		return identity.Binding{}, err
	}
	actor, err := claim(claims, c.PrincipalClaim, envelope.ValidIdentifier)
	if err != nil {
		return identity.Binding{}, err
	}
	b := identity.Binding{TenantID: tenant, Actor: envelope.Principal{Type: cmp.Or(c.PrincipalType, "user"), ID: actor}}
	// A token without a configured claim is refused: without its agent it would have
	// the rights of the actor, and without its subject nobody would see who it is for.
	if c.AgentClaim != "" {
		id, err := claim(claims, c.AgentClaim, envelope.ValidIdentifier)
		if err != nil {
			return identity.Binding{}, err
		}
		b.Agent = &envelope.Principal{Type: "agent", ID: id}
	}
	if c.SubjectClaim != "" {
		id, err := claim(claims, c.SubjectClaim, envelope.ValidIdentifier)
		if err != nil {
			return identity.Binding{}, err
		}
		b.Subject = &envelope.Principal{Type: cmp.Or(c.SubjectType, "subject"), ID: id}
	}
	return b, b.Validate()
}

func (a *Approvers) identity(claims map[string]any) (identity.ApproverIdentity, error) {
	tenant, err := tenant(claims, a.Tenant, a.TenantClaim)
	if err != nil {
		return identity.ApproverIdentity{}, err
	}
	id, err := claim(claims, a.PrincipalClaim, validApprover)
	if err != nil {
		return identity.ApproverIdentity{}, err
	}
	out := identity.ApproverIdentity{ApproverID: id, TenantID: tenant}
	names, ok := texts(claims[a.RolesClaim])
	if !ok {
		return identity.ApproverIdentity{}, fmt.Errorf("the claim %q is missing or not a list of names", a.RolesClaim)
	}
	known := false
	for _, name := range names {
		role, ok := a.Roles[name]
		if !ok {
			continue
		}
		known = true
		out.PolicyAdmin = out.PolicyAdmin || role.PolicyAdmin
		out.WatchAdmin = out.WatchAdmin || role.WatchAdmin
		out.AllowedRoutes = append(out.AllowedRoutes, role.Routes...)
	}
	if !known { // Whoever signs in can read all actions of the tenant.
		return identity.ApproverIdentity{}, fmt.Errorf("the claim %q has no configured role", a.RolesClaim)
	}
	slices.Sort(out.AllowedRoutes)
	out.AllowedRoutes = slices.Compact(out.AllowedRoutes)
	return out, nil
}

func tenant(claims map[string]any, fixed, name string) (string, error) {
	if fixed != "" {
		return fixed, nil
	}
	return claim(claims, name, envelope.ValidIdentifier)
}

func claim(claims map[string]any, name string, valid func(string) bool) (string, error) {
	s, ok := claims[name].(string)
	if !ok || !valid(s) {
		return "", fmt.Errorf("the claim %q is missing or cannot be an id", name)
	}
	// Some issuers let people enter any address.
	if name == "email" && claims["email_verified"] != true {
		return "", errors.New("the email is not verified")
	}
	return s, nil
}

// validApprover permits more than the ids of an envelope, which are signed and part of
// keys: whatever a person can read and the column can hold.
func validApprover(id string) bool {
	return id != "" && strings.TrimSpace(id) == id && utf8.RuneCountInString(id) <= maxApproverRune && printable(id)
}

// printable refuses control and format characters, and those that nobody sees.
func printable(s string) bool {
	for _, r := range s {
		if !unicode.IsPrint(r) || r == utf8.RuneError || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			return false
		}
	}
	return true
}
