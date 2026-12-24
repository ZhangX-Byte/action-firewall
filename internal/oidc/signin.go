package oidc

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	accessToken = "access_token"
	idToken     = "id_token"

	exchangeTimeout  = 10 * time.Second
	signInPause      = 5 * time.Second // after an issuer has not answered
	maxSignIns       = 16              // at the same time, because nobody is signed in yet
	maxTokenResponse = 128 << 10
	maxParameter     = 16 << 10

	signInPath = "/sign-in" // of the console
)

// What can go wrong with a sign-in, as far as a person can do something about it. The log
// has the rest.
var (
	ErrSignInUnavailable = errors.New("the issuer cannot be used for a sign-in at the moment")
	ErrSignInRefused     = errors.New("the sign-in was not accepted")
	ErrNoAccess          = errors.New("the account has no rights here")
	ErrMethodMissing     = errors.New("a required authentication method is missing in amr")
	ErrTooManySignIns    = errors.New("too many sign-ins at the same time")
)

// SignIn gets people the tokens of an entry for approvers, with the authorization code flow
// and PKCE. The gateway keeps nothing between the steps: state, verifier and refresh token
// stay in the tab of the browser.
type SignIn struct {
	Name            string   `yaml:"name"` // what people read on the button
	ClientID        string   `yaml:"client_id"`
	ClientSecretEnv string   `yaml:"client_secret_env"` // empty: a public client
	Scopes          []string `yaml:"scopes"`            // default "openid"
	Token           string   `yaml:"token"`             // which one the console uses, default access_token
}

var (
	variableName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)
	scopeName    = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]{1,256}$`) // RFC 6749, 3.3
)

func (is Issuer) checkSignIn(failf func(string, ...any)) {
	s := is.SignIn
	if s == nil {
		return
	}
	if is.Approvers == nil {
		failf("sign_in: belongs to an entry with approvers, only they use the console")
	}
	if !validName(s.Name) {
		failf("sign_in.name: is required, people read it on the button")
	}
	if !validName(s.ClientID) {
		failf("sign_in.client_id: is required")
	}
	switch env := s.ClientSecretEnv; {
	case env == "":
	case !variableName.MatchString(env):
		// It is not repeated, because it may be the secret itself.
		failf("sign_in.client_secret_env: must be the name of an environment variable in capital letters")
	case strings.HasPrefix(env, "ACTION_FIREWALL_"):
		failf("sign_in.client_secret_env: %s belongs to the gateway and must not go to an issuer", env)
	}
	if s.Scopes != nil && !slices.Contains(s.Scopes, "openid") {
		failf("sign_in.scopes: must contain openid")
	}
	for _, scope := range s.Scopes {
		if !scopeName.MatchString(scope) {
			failf("sign_in.scopes: %q is not a scope", scope)
		}
	}
	switch s.Token {
	case "", accessToken:
	case idToken:
		if is.Audience != s.ClientID {
			failf("audience: must be the client_id, which is the audience of every ID token")
		}
	default:
		failf("sign_in.token: must be %s or %s", accessToken, idToken)
	}
}

// signIn is a SignIn that can be used.
type signIn struct {
	SignIn
	issuer    *issuer
	name      string // of the issuer
	secret    string
	endpoints *endpointCache
}

// Session is what a tab of the console works with.
type Session struct {
	Token        string
	ExpiresIn    time.Duration
	RefreshToken string // empty if the issuer gives none: then people sign in again
}

// Departure is how a browser gets to the issuer. It has to bring State and Verifier back.
type Departure struct{ URL, State, Verifier string }

// SignIns names the sign-ins in the order of the file.
func (p *Provider) SignIns() []string {
	names := make([]string, len(p.signIns))
	for i, s := range p.signIns {
		names[i] = s.Name
	}
	return names
}

func (p *Provider) signIn(name string) (*signIn, error) {
	for _, s := range p.signIns {
		if s.Name == name {
			return s, nil
		}
	}
	return nil, ErrSignInRefused
}

// begin limits what people without a token can make the gateway do.
func (p *Provider) begin(ctx context.Context) (context.Context, func(), error) {
	select {
	case p.signing <- struct{}{}:
	default:
		return nil, nil, ErrTooManySignIns
	}
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	return ctx, func() { cancel(); <-p.signing }, nil
}

// StartSignIn returns the page of the issuer. With again it asks for the password even if
// the browser is still signed in there.
func (p *Provider) StartSignIn(ctx context.Context, name, redirectURI string, again bool) (Departure, error) {
	s, err := p.signIn(name)
	if err != nil {
		return Departure{}, err
	}
	if !ownPage(redirectURI) {
		return Departure{}, ErrSignInRefused
	}
	ctx, end, err := p.begin(ctx)
	if err != nil {
		return Departure{}, err
	}
	defer end()
	to, err := s.endpoints.find(ctx)
	if err != nil {
		return Departure{}, p.unavailable(s.name, err)
	}
	d := Departure{State: secretText(), Verifier: secretText()}
	challenge := sha256.Sum256([]byte(d.Verifier))
	u := *to.authorize
	q := u.Query()
	for key, value := range map[string]string{
		"response_type": "code", "client_id": s.ClientID, "redirect_uri": redirectURI,
		"scope": s.scope(), "state": d.State, "code_challenge_method": "S256",
		"code_challenge": base64.RawURLEncoding.EncodeToString(challenge[:]),
	} {
		q.Set(key, value)
	}
	if again {
		q.Set("prompt", "login")
	}
	u.RawQuery = q.Encode()
	d.URL = u.String()
	return d, nil
}

// FinishSignIn exchanges the code that the browser has brought back. from is the parameter
// iss of RFC 9207, if there was one.
func (p *Provider) FinishSignIn(ctx context.Context, name, code, verifier, redirectURI, from string) (Session, error) {
	s, err := p.signIn(name)
	if err != nil {
		return Session{}, err
	}
	if !bounded(code) || !bounded(verifier) || !ownPage(redirectURI) {
		return Session{}, ErrSignInRefused
	}
	ctx, end, err := p.begin(ctx)
	if err != nil {
		return Session{}, err
	}
	defer end()
	to, err := s.endpoints.find(ctx)
	if err != nil {
		return Session{}, p.unavailable(s.name, err)
	}
	// Otherwise another issuer could make the browser bring its code here.
	if from != s.name && (from != "" || to.namesItself) {
		p.report(s.name, "action-firewall refused a sign-in", "the answer comes from another issuer")
		return Session{}, ErrSignInRefused
	}
	return p.exchange(ctx, s, to, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirectURI}})
}

// RenewSignIn gets the next token without the person. The issuer refuses it when the account
// is closed or its session is over.
func (p *Provider) RenewSignIn(ctx context.Context, name, refresh string) (Session, error) {
	s, err := p.signIn(name)
	if err != nil {
		return Session{}, err
	}
	if !bounded(refresh) {
		return Session{}, ErrSignInRefused
	}
	ctx, end, err := p.begin(ctx)
	if err != nil {
		return Session{}, err
	}
	defer end()
	to, err := s.endpoints.find(ctx)
	if err != nil {
		return Session{}, p.unavailable(s.name, err)
	}
	next, err := p.exchange(ctx, s, to, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
	if err == nil {
		next.RefreshToken = cmp.Or(next.RefreshToken, refresh) // RFC 6749, 6: no new one, the old one stays
	}
	return next, err
}

// exchange asks for tokens and checks the one that the console will use as strictly as
// every request with it.
func (p *Provider) exchange(ctx context.Context, s *signIn, to endpoints, form url.Values) (Session, error) {
	answer, err := s.ask(ctx, to, form)
	if refusal := refusedGrant(""); errors.As(err, &refusal) {
		if form.Has("code") { // a refresh token that has ended is nothing to look at
			p.report(s.name, "action-firewall refused a sign-in", refusal.Error())
		}
		return Session{}, ErrSignInRefused
	} else if err != nil {
		return Session{}, p.unavailable(s.name, err)
	}
	kind := cmp.Or(s.Token, accessToken)
	token, _ := answer[kind].(string)
	if token == "" {
		return Session{}, p.unavailable(s.name, fmt.Errorf("its answer has no %s", kind))
	}
	if bearer, _ := answer["token_type"].(string); kind == accessToken && !strings.EqualFold(bearer, "Bearer") {
		return Session{}, p.unavailable(s.name, errors.New("its access token is not for everybody who has it (token_type)"))
	}
	if strings.Count(token, ".") != 2 { // verify would not say who has sent it
		return Session{}, p.unavailable(s.name, fmt.Errorf("its %s is not a signed token", kind))
	}
	is, claims, err := p.verify(ctx, token, func(use Issuer) bool { return use.SignIn != nil && use.SignIn.Name == s.Name })
	switch {
	case errors.Is(err, ErrMethodMissing):
		return Session{}, ErrMethodMissing
	case err != nil: // The log has the reason. People cannot do anything about it.
		return Session{}, ErrSignInUnavailable
	}
	if _, err := is.Approvers.identity(claims); err != nil {
		_ = p.refuse(is.Issuer, err)
		return Session{}, ErrNoAccess
	}
	until, _ := instant(claims["exp"])
	refresh, _ := answer["refresh_token"].(string)
	if len(refresh) > maxParameter {
		refresh = ""
	}
	return Session{Token: token, ExpiresIn: max(0, until.Sub(p.now())), RefreshToken: refresh}, nil
}

func (p *Provider) unavailable(issuer string, reason error) error {
	p.report(issuer, "action-firewall cannot use an OIDC issuer for the sign-in", reason.Error())
	return ErrSignInUnavailable
}

func (s *signIn) scope() string {
	if s.Scopes == nil {
		return "openid"
	}
	return strings.Join(s.Scopes, " ")
}

// refusedGrant means that the code or the refresh token does not count (any more).
type refusedGrant string

func (e refusedGrant) Error() string { return "the issuer has refused it: " + string(e) }

// ask sends a request to the token endpoint. No error has anything from the answer except
// known codes.
func (s *signIn) ask(ctx context.Context, to endpoints, form url.Values) (map[string]any, error) {
	if s.secret == "" || !to.basic {
		form.Set("client_id", s.ClientID)
	}
	if s.secret != "" && !to.basic {
		form.Set("client_secret", s.secret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to.token, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("the token endpoint is no URL")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if s.secret != "" && to.basic {
		req.SetBasicAuth(url.QueryEscape(s.ClientID), url.QueryEscape(s.secret)) // RFC 6749, 2.3.1
	}
	client := *s.issuer.keys.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // it would take the secret along
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errors.New("its token endpoint does not answer in time")
		}
		return nil, errors.New("its token endpoint cannot be reached")
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxTokenResponse+1))
	if err != nil || len(data) > maxTokenResponse {
		return nil, errors.New("the answer of its token endpoint broke off or is too large")
	}
	answer, err := object(data)
	switch {
	case res.StatusCode == http.StatusOK && err == nil:
		return answer, nil
	case res.StatusCode == http.StatusOK:
		return nil, errors.New("the answer of its token endpoint is no JSON object")
	}
	code, _ := answer["error"].(string)
	switch code {
	case "invalid_client", "unauthorized_client", "unsupported_grant_type", "invalid_request", "invalid_scope":
		return nil, fmt.Errorf("its token endpoint says %s: compare client_id, secret, scopes and the settings of the client", code)
	case "invalid_grant", "interaction_required", "login_required", "consent_required", "access_denied":
		return nil, refusedGrant(code)
	}
	return nil, fmt.Errorf("the answer of its token endpoint is HTTP %d", res.StatusCode)
}

type endpoints struct {
	authorize   *url.URL
	token       string
	basic       bool // how the client secret is sent
	namesItself bool // RFC 9207
}

// endpointCache holds what the discovery document says about sign-ins.
type endpointCache struct {
	keys *keySet

	mu     sync.Mutex // also during a request, so that all share it
	known  endpoints
	loaded time.Time
	tried  time.Time
	err    error
}

func (c *endpointCache) find(ctx context.Context) (endpoints, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := wall(c.keys.now())
	if !within(now, c.loaded, refreshAfter) && !within(now, c.tried, signInPause) {
		// Not with the deadline of ctx: the others get this answer, too.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		defer cancel()
		found, err := c.load(ctx)
		now = wall(c.keys.now())
		c.tried, c.err = now, err
		if err == nil {
			c.known, c.loaded = found, now
		}
	}
	if !within(now, c.loaded, keepAtMost) {
		return endpoints{}, cmp.Or(c.err, ErrSignInUnavailable)
	}
	return c.known, nil
}

func (c *endpointCache) load(ctx context.Context) (endpoints, error) {
	doc, err := c.keys.discover(ctx)
	if err != nil {
		return endpoints{}, err
	}
	var to endpoints
	text, _ := doc["authorization_endpoint"].(string)
	if to.authorize, err = safeURL(text); err != nil {
		return endpoints{}, fmt.Errorf("discovery document: authorization_endpoint %w", err)
	}
	to.token, _ = doc["token_endpoint"].(string)
	if _, err := safeURL(to.token); err != nil {
		return endpoints{}, fmt.Errorf("discovery document: token_endpoint %w", err)
	}
	// Without PKCE a stolen code could be used by anybody. Not every issuer says that it has it.
	if methods, given := doc["code_challenge_methods_supported"]; given {
		if list, _ := texts(methods); !slices.Contains(list, "S256") {
			return endpoints{}, errors.New("discovery document: PKCE with S256 is not supported")
		}
	}
	methods, _ := texts(doc["token_endpoint_auth_methods_supported"])
	to.basic = !slices.Contains(methods, "client_secret_post") || slices.Contains(methods, "client_secret_basic")
	to.namesItself = doc["authorization_response_iss_parameter_supported"] == true
	return to, nil
}

func secretText() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

func bounded(s string) bool { return s != "" && len(s) <= maxParameter }

// ownPage tells whether it can be the sign-in page of a console. The issuer knows the exact
// address and refuses every other one.
func ownPage(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && len(raw) <= 2048 && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" &&
		u.Path == signInPath && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}
