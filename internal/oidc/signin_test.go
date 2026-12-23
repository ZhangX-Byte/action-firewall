package oidc

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	page       = "https://firewall.example/sign-in"
	testSecret = "s3cr&t/+ of the client"
)

// flowIDP is an issuer that people sign in to. It accepts a code once, from the client that
// has asked for it, with the verifier of its challenge.
type flowIDP struct {
	*idp
	doc    obj // changes of the discovery document
	answer obj // changes of the answer with tokens
	claims obj // changes of the claims
	client func(*http.Request) bool
	broken http.HandlerFunc // instead of the token endpoint

	mu      sync.Mutex
	codes   map[string]url.Values
	refresh map[string]bool
	issued  int
	asked   int // discovery documents
}

func newFlowIDP(t *testing.T) *flowIDP {
	f := &flowIDP{idp: newIDP(t), codes: map[string]url.Values{}, refresh: map[string]bool{}, client: func(r *http.Request) bool {
		id, secret, ok := r.BasicAuth()
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
		return ok && id == "console" && secret == testSecret && !r.Form.Has("client_secret") && !r.Form.Has("client_id")
	}}
	keys := f.idp.Server.Config.Handler
	f.idp.Server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			f.mu.Lock()
			f.asked++
			doc := obj{"issuer": f.URL, "jwks_uri": f.URL + "/keys", "authorization_endpoint": f.URL + "/authorize?tenant=t1", "token_endpoint": f.URL + "/token",
				"code_challenge_methods_supported": []string{"plain", "S256"}}
			maps.Copy(doc, f.doc)
			f.mu.Unlock()
			maps.DeleteFunc(doc, func(_ string, v any) bool { return v == nil })
			fmt.Fprint(w, text(doc))
		case "/token":
			f.token(w, r)
		default:
			keys.ServeHTTP(w, r)
		}
	})
	return f
}

func (f *flowIDP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.broken != nil {
		f.broken(w, r)
		return
	}
	refuse := func(code string) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, text(obj{"error": code, "error_description": "about " + r.Form.Encode()}))
	}
	if r.Method != http.MethodPost || !f.client(r) {
		refuse("invalid_client")
		return
	}
	switch r.Form.Get("grant_type") {
	case "authorization_code":
		asked := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		challenge := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if asked == nil || asked.Get("code_challenge") != b64(challenge[:]) || asked.Get("redirect_uri") != r.Form.Get("redirect_uri") {
			refuse("invalid_grant")
			return
		}
	case "refresh_token":
		if !f.refresh[r.Form.Get("refresh_token")] {
			refuse("invalid_grant")
			return
		}
		delete(f.refresh, r.Form.Get("refresh_token"))
	default:
		refuse("unsupported_grant_type")
		return
	}
	f.issued++
	next := fmt.Sprintf("refresh-%d", f.issued)
	f.refresh[next] = true
	id := obj{"aud": "console"}
	maps.Copy(id, f.claims)
	out := obj{"access_token": f.approver(f.claims), "id_token": f.approver(id), "refresh_token": next, "token_type": "bearer", "expires_in": 9999}
	maps.Copy(out, f.answer)
	maps.DeleteFunc(out, func(_ string, v any) bool { return v == nil })
	fmt.Fprint(w, text(out))
}

// visit is what the browser and the person do at the issuer.
func (f *flowIDP) visit(t *testing.T, address string) (code string, q url.Values) {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	q = u.Query()
	if !strings.HasPrefix(address, f.URL+"/authorize?") || q.Get("response_type") != "code" || q.Get("client_id") != "console" ||
		q.Get("redirect_uri") != page || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || len(q.Get("state")) != 43 {
		t.Fatalf("address = %s", address)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	code = fmt.Sprintf("code-%d", len(f.codes)+f.issued)
	f.codes[code] = q
	return code, q
}

func (f *flowIDP) flow(change func(*SignIn, *Issuer)) *Provider {
	f.t.Helper()
	cfg := f.config()
	is := &cfg.Issuers[1]
	is.SignIn = &SignIn{Name: "Company", ClientID: "console", ClientSecretEnv: "CONSOLE_SECRET"}
	if change != nil {
		change(is.SignIn, is)
	}
	p, err := New(cfg, Options{Now: f.now, Client: f.Client(), Log: f.logger(), Getenv: func(name string) string {
		return map[string]string{"CONSOLE_SECRET": testSecret}[name]
	}})
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *flowIDP) logged() string {
	f.idp.mu.Lock()
	defer f.idp.mu.Unlock()
	return f.logs.String()
}

func (f *flowIDP) signIn(t *testing.T, p *Provider) (Session, error) {
	t.Helper()
	to, err := p.StartSignIn(ctx, "Company", page, false)
	if err != nil {
		return Session{}, err
	}
	code, _ := f.visit(t, to.URL)
	return p.FinishSignIn(ctx, "Company", code, to.Verifier, page, "")
}

func TestSignIn(t *testing.T) {
	f := newFlowIDP(t)
	p := f.flow(nil)
	if names := p.SignIns(); len(names) != 1 || names[0] != "Company" {
		t.Errorf("names = %v", names)
	}
	to, err := p.StartSignIn(ctx, "Company", page, false)
	if err != nil {
		t.Fatal(err)
	}
	code, q := f.visit(t, to.URL)
	if q.Get("tenant") != "t1" || q.Get("scope") != "openid" || q.Has("prompt") || q.Get("state") != to.State || strings.Contains(to.URL, to.Verifier) {
		t.Errorf("address = %s", to.URL)
	}
	s, err := p.FinishSignIn(ctx, "Company", code, to.Verifier, page, "")
	if err != nil || s.RefreshToken != "refresh-1" || s.ExpiresIn != 5*time.Minute { // that of the token, not what the answer claims
		t.Fatalf("session = %+v, %v", s, err)
	}
	if a, err := p.AuthenticateApprover(ctx, "Bearer "+s.Token); err != nil || a.ApproverID != "alice" {
		t.Errorf("approver = %+v, %v", a, err)
	}
	if _, err := p.Authenticate(ctx, "Bearer "+s.Token); err == nil {
		t.Error("the token of the console counts for a caller")
	}
	if _, err := p.FinishSignIn(ctx, "Company", code, to.Verifier, page, ""); !errors.Is(err, ErrSignInRefused) {
		t.Errorf("the same code again: %v", err)
	}
	f.advance(4 * time.Minute)
	next, err := p.RenewSignIn(ctx, "Company", s.RefreshToken)
	if err != nil || next.Token == s.Token || next.RefreshToken != "refresh-2" || next.ExpiresIn != 5*time.Minute {
		t.Errorf("renewed = %+v, %v", next, err)
	}
	before := f.logged()
	if _, err := p.RenewSignIn(ctx, "Company", s.RefreshToken); !errors.Is(err, ErrSignInRefused) {
		t.Errorf("the old refresh token: %v", err)
	}
	if f.logged() != before {
		t.Error("the end of a session is in the log")
	}
	f.answer = obj{"refresh_token": nil}
	if kept, err := p.RenewSignIn(ctx, "Company", next.RefreshToken); err != nil || kept.RefreshToken != next.RefreshToken {
		t.Errorf("without a new refresh token: %+v, %v", kept, err)
	}
	if again, err := p.StartSignIn(ctx, "Company", page, true); err != nil || !strings.Contains(again.URL, "prompt=login") || again.State == to.State || again.Verifier == to.Verifier {
		t.Errorf("again = %+v, %v", again, err)
	}
}

func TestSignInOfAnotherKindOfClient(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*SignIn, *Issuer)
		doc    obj
		client func(*http.Request) bool
		claims obj
	}{
		"public": {change: func(s *SignIn, _ *Issuer) { s.ClientSecretEnv = "" }, client: func(r *http.Request) bool {
			return r.Header.Get("Authorization") == "" && r.Form.Get("client_id") == "console" && !r.Form.Has("client_secret")
		}},
		"secret in the body": {doc: obj{"token_endpoint_auth_methods_supported": []string{"client_secret_post"}}, client: func(r *http.Request) bool {
			return r.Header.Get("Authorization") == "" && r.Form.Get("client_id") == "console" && r.Form.Get("client_secret") == testSecret
		}},
		"ID token": {change: func(s *SignIn, is *Issuer) {
			s.Token, is.Audience, s.Scopes = "id_token", "console", []string{"openid", "groups"}
		}, claims: obj{"aud": "graph"}},
		"no word about PKCE": {doc: obj{"code_challenge_methods_supported": nil}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFlowIDP(t)
			f.doc = tc.doc
			if tc.client != nil {
				f.client = tc.client
			}
			if name == "ID token" { // the access token is for somebody else, as with most issuers
				f.answer = obj{"access_token": "opaque"}
			}
			p := f.flow(tc.change)
			s, err := f.signIn(t, p)
			if err != nil {
				t.Fatalf("%v\n%s", err, f.logged())
			}
			if a, err := p.AuthenticateApprover(ctx, "Bearer "+s.Token); err != nil || a.ApproverID != "alice" {
				t.Errorf("approver = %+v, %v", a, err)
			}
		})
	}
}

func TestSignInThatIsRefused(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		t.Errorf("a redirect took the request along: %s %v", body, r.Header)
	}))
	defer elsewhere.Close()
	status := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code); _, _ = io.WriteString(w, body) }
	}
	for name, tc := range map[string]struct {
		set  func(*flowIDP)
		want error
		log  string
	}{
		"no role":                  {func(f *flowIDP) { f.claims = obj{"groups": []string{"guests"}} }, ErrNoAccess, "no configured role"},
		"no id":                    {func(f *flowIDP) { f.claims = obj{"sub": nil} }, ErrNoAccess, "cannot be an id"},
		"token of a caller":        {func(f *flowIDP) { f.claims = obj{"aud": "af-callers"} }, ErrSignInUnavailable, "audience"},
		"token of somebody else":   {func(f *flowIDP) { f.claims = obj{"iss": "https://other.example"} }, ErrSignInUnavailable, "not configured"},
		"expired token":            {func(f *flowIDP) { f.claims = obj{"exp": f.now().Add(-time.Hour).Unix()} }, ErrSignInUnavailable, "expired"},
		"opaque token":             {func(f *flowIDP) { f.answer = obj{"access_token": "opaque"} }, ErrSignInUnavailable, "not a signed token"},
		"no token":                 {func(f *flowIDP) { f.answer = obj{"access_token": nil} }, ErrSignInUnavailable, "no access_token"},
		"token bound to a key":     {func(f *flowIDP) { f.answer = obj{"token_type": "DPoP"} }, ErrSignInUnavailable, "token_type"},
		"wrong secret":             {func(f *flowIDP) { f.client = func(*http.Request) bool { return false } }, ErrSignInUnavailable, "invalid_client"},
		"server error":             {func(f *flowIDP) { f.broken = status(500, "oops") }, ErrSignInUnavailable, "HTTP 500"},
		"refused with other words": {func(f *flowIDP) { f.broken = status(400, `{"error":"<b>geheim</b>"}`) }, ErrSignInUnavailable, "HTTP 400"},
		"no JSON":                  {func(f *flowIDP) { f.broken = status(200, "<html>") }, ErrSignInUnavailable, "no JSON"},
		"repeated key":             {func(f *flowIDP) { f.broken = status(200, `{"access_token":"a","access_token":"b"}`) }, ErrSignInUnavailable, "no JSON"},
		"endless answer":           {func(f *flowIDP) { f.broken = status(200, strings.Repeat(" ", maxTokenResponse+2)) }, ErrSignInUnavailable, "too large"},
		"redirect": {func(f *flowIDP) {
			f.broken = func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
			}
		}, ErrSignInUnavailable, "HTTP 307"},
		"only plain PKCE":          {func(f *flowIDP) { f.doc = obj{"code_challenge_methods_supported": []string{"plain"}} }, ErrSignInUnavailable, "S256"},
		"token endpoint in clear":  {func(f *flowIDP) { f.doc = obj{"token_endpoint": "http://login.example/token"} }, ErrSignInUnavailable, "token_endpoint"},
		"page that is a script":    {func(f *flowIDP) { f.doc = obj{"authorization_endpoint": "javascript:alert(1)"} }, ErrSignInUnavailable, "authorization_endpoint"},
		"document of another":      {func(f *flowIDP) { f.doc = obj{"issuer": "https://other.example"} }, ErrSignInUnavailable, "another issuer"},
		"issuer that names itself": {func(f *flowIDP) { f.doc = obj{"authorization_response_iss_parameter_supported": true} }, ErrSignInRefused, "another issuer"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFlowIDP(t)
			tc.set(f)
			s, err := f.signIn(t, f.flow(nil))
			if !errors.Is(err, tc.want) || s != (Session{}) {
				t.Errorf("session %+v, error %v, want %v", s, err, tc.want)
			}
			log := f.logged()
			if !strings.Contains(log, tc.log) {
				t.Errorf("the log does not say %q: %s", tc.log, log)
			}
			for _, secret := range []string{testSecret, url.QueryEscape(testSecret), "code-", "geheim", "refresh-"} {
				if strings.Contains(log, secret) {
					t.Errorf("the log has %q: %s", secret, log)
				}
			}
		})
	}
}

func TestSignInThatSomebodyElseHasStarted(t *testing.T) {
	f := newFlowIDP(t)
	p := f.flow(func(_ *SignIn, is *Issuer) { is.RequiredAMR = []string{"mfa"} })
	if _, err := f.signIn(t, p); !errors.Is(err, ErrMethodMissing) {
		t.Errorf("without the second factor: %v", err)
	}
	f.claims = obj{"amr": []string{"pwd", "mfa"}}
	finish := func(name, verifier, redirect, from string) error {
		to, err := p.StartSignIn(ctx, "Company", page, false)
		if err != nil {
			t.Fatal(err)
		}
		code, _ := f.visit(t, to.URL)
		if verifier == "" {
			verifier = to.Verifier
		}
		_, err = p.FinishSignIn(ctx, name, code, verifier, redirect, from)
		return err
	}
	if err := finish("Company", "", page, f.URL); err != nil {
		t.Errorf("an issuer may name itself: %v", err)
	}
	for name, err := range map[string]error{
		"verifier of another browser": finish("Company", strings.Repeat("a", 43), page, ""),
		"answer of another issuer":    finish("Company", "", page, "https://other.example"),
		"another page":                finish("Company", "", "https://evil.example/sign-in", ""),
		"another path":                finish("Company", "", "https://firewall.example/other", ""),
		"unknown name":                finish("Nobody", "", page, ""),
		"huge verifier":               finish("Company", strings.Repeat("a", maxParameter+1), page, ""),
	} {
		if !errors.Is(err, ErrSignInRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, redirect := range []string{"", "/sign-in", "javascript:alert(1)", "https://u:p@firewall.example/sign-in", page + "?x=1", page + "#x", "https:///sign-in", "https://firewall.example/other"} {
		if _, err := p.StartSignIn(ctx, "Company", redirect, false); !errors.Is(err, ErrSignInRefused) {
			t.Errorf("redirect to %q: %v", redirect, err)
		}
	}
	if _, err := p.RenewSignIn(ctx, "Company", ""); !errors.Is(err, ErrSignInRefused) {
		t.Errorf("no refresh token: %v", err)
	}
	if _, err := p.RenewSignIn(ctx, "Nobody", "refresh-1"); !errors.Is(err, ErrSignInRefused) {
		t.Errorf("unknown name: %v", err)
	}
}

func TestSignInWhileTheIssuerIsDown(t *testing.T) {
	f := newFlowIDP(t)
	f.doc = obj{"issuer": "broken"}
	p := f.flow(nil)
	start := func() error { _, err := p.StartSignIn(ctx, "Company", page, false); return err }
	set := func(doc obj) { f.mu.Lock(); defer f.mu.Unlock(); f.doc = doc }
	for range 5 {
		if err := start(); !errors.Is(err, ErrSignInUnavailable) {
			t.Errorf("while it is down: %v", err)
		}
	}
	if f.asked != 1 {
		t.Errorf("%d requests to an issuer that is down", f.asked)
	}
	set(nil)
	f.advance(signInPause)
	if err := start(); err != nil {
		t.Errorf("it is back: %v", err)
	}
	set(obj{"issuer": "broken"})
	f.advance(keepAtMost - time.Minute)
	if err := start(); err != nil || f.asked != 3 {
		t.Errorf("the known addresses count for a day: %v, %d requests", err, f.asked)
	}
	f.advance(time.Minute)
	if err := start(); !errors.Is(err, ErrSignInUnavailable) {
		t.Errorf("after a day: %v", err)
	}
}

func TestManySignInsDoNotPileUp(t *testing.T) {
	f := newFlowIDP(t)
	arrived, release := make(chan struct{}, maxSignIns), make(chan struct{})
	f.idp.Server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			arrived <- struct{}{}
			<-release
			http.Error(w, "busy", 500)
			return
		}
		fmt.Fprint(w, text(obj{"issuer": f.URL, "jwks_uri": f.URL + "/keys", "authorization_endpoint": f.URL + "/authorize", "token_endpoint": f.URL + "/token"}))
	})
	p := f.flow(nil)
	var wg sync.WaitGroup
	for range maxSignIns {
		wg.Go(func() { _, _ = p.RenewSignIn(ctx, "Company", "x") })
	}
	for range maxSignIns {
		<-arrived
	}
	if _, err := p.RenewSignIn(ctx, "Company", "x"); !errors.Is(err, ErrTooManySignIns) {
		t.Errorf("one more: %v", err)
	}
	close(release)
	wg.Wait()
	if _, err := p.StartSignIn(ctx, "Company", page, false); err != nil {
		t.Errorf("afterwards: %v", err)
	}
}

func TestSignInConfig(t *testing.T) {
	const block = "\n    sign_in: {name: Company, client_id: console, client_secret_env: CONSOLE_SECRET, scopes: [openid, groups]}\n"
	good := strings.TrimRight(goodConfig, "\n") + block
	cfg, err := Load([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg, Options{Getenv: func(string) string { return "" }}); err == nil || !strings.Contains(err.Error(), "CONSOLE_SECRET is not set") {
		t.Errorf("without the secret: %v", err)
	}
	for _, tc := range []struct{ name, old, new, want string }{
		{"no name", "name: Company, ", "", "sign_in.name"},
		{"no client", "client_id: console, ", "", "client_id"},
		{"the secret itself", "CONSOLE_SECRET", "geheim-1", "capital letters"},
		{"a secret of the gateway", "CONSOLE_SECRET", "ACTION_FIREWALL_CREDENTIAL_SECRET", "belongs to the gateway"},
		{"no openid", "[openid, groups]", "[groups]", "openid"},
		{"two scopes in one", "[openid, groups]", "[openid, 'a b']", "not a scope"},
		{"another token", "client_id: console,", "client_id: console, token: refresh_token,", "sign_in.token"},
		{"ID token for another audience", "client_id: console,", "client_id: console, token: id_token,", "audience"},
		{"callers", "\n    callers: ", block + "    callers: ", "approvers"},
		{"unknown key", "client_id: console,", "client_id: console, client_secret: geheim,", "client_secret"},
	} {
		changed := strings.Replace(good, tc.old, tc.new, 1)
		if _, err := Load([]byte(changed)); changed == good || err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "geheim") {
			t.Errorf("%s: error = %v, want one about %q", tc.name, err, tc.want)
		}
	}
	other := strings.ReplaceAll(strings.TrimPrefix(good, "\nissuers:"), "https://login.example.com/", "https://two.example")
	if _, err := Load([]byte(good + strings.TrimPrefix(other, "\n"))); err == nil || !strings.Contains(err.Error(), "sign_in.name") {
		t.Errorf("two buttons with one name: %v", err)
	}
}
