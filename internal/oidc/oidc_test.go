package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
)

var (
	rsaKey   = sync.OnceValue(func() *rsa.PrivateKey { return must(rsa.GenerateKey(rand.Reader, 2048)) })
	weakKey  = sync.OnceValue(func() *rsa.PrivateKey { return must(rsa.GenerateKey(rand.Reader, 1024)) })
	ecKey    = sync.OnceValue(func() *ecdsa.PrivateKey { return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)) })
	otherKey = sync.OnceValue(func() *rsa.PrivateKey { return must(rsa.GenerateKey(rand.Reader, 2048)) })
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type obj = map[string]any

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func rsaJWK(id string, k *rsa.PrivateKey) obj {
	return obj{"kty": "RSA", "kid": id, "use": "sig", "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
}

func ecJWK(id string, k *ecdsa.PrivateKey) obj {
	p := must(k.PublicKey.Bytes())
	return obj{"kty": "EC", "crv": "P-256", "kid": id, "alg": "ES256", "x": b64(p[1:33]), "y": b64(p[33:])}
}

// sign signs texts, so that a test can send what no JSON encoder writes.
func sign(header, claims string, k any) string {
	text := b64([]byte(header)) + "." + b64([]byte(claims))
	digest := sha256.Sum256([]byte(text))
	var sig []byte
	switch k := k.(type) {
	case *rsa.PrivateKey:
		sig = must(rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:]))
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
		if err != nil {
			panic(err)
		}
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case []byte:
		mac := hmac.New(sha256.New, k)
		mac.Write([]byte(text))
		sig = mac.Sum(nil)
	}
	return text + "." + b64(sig)
}

func text(v any) string { return string(must(json.Marshal(v))) }

// idp is an issuer with a clock that the provider shares.
type idp struct {
	*httptest.Server
	t       *testing.T
	fetches atomic.Int32
	mu      sync.Mutex
	at      time.Time
	keys    []any
	answer  http.HandlerFunc // instead of the keys
	logs    bytes.Buffer
}

func newIDP(t *testing.T) *idp {
	i := &idp{t: t, at: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC),
		keys: []any{rsaJWK("rsa", rsaKey()), ecJWK("ec", ecKey())}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, text(obj{"issuer": i.URL, "jwks_uri": i.URL + "/keys"}))
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		i.fetches.Add(1)
		i.mu.Lock()
		answer, keys := i.answer, text(obj{"keys": i.keys})
		i.mu.Unlock()
		if answer != nil {
			answer(w, r)
			return
		}
		fmt.Fprint(w, keys)
	})
	i.Server = httptest.NewServer(mux)
	t.Cleanup(i.Close)
	return i
}

func (i *idp) now() time.Time { i.mu.Lock(); defer i.mu.Unlock(); return i.at }

func (i *idp) advance(d time.Duration) { i.mu.Lock(); defer i.mu.Unlock(); i.at = i.at.Add(d) }

func (i *idp) serve(h http.HandlerFunc, keys ...any) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.answer = h
	if keys != nil {
		i.keys = keys
	}
}

func (i *idp) config() Config {
	return Config{Issuers: []Issuer{
		{Issuer: i.URL, Audience: "af-callers", Algorithms: []string{"RS256", "ES256"},
			Callers: &Callers{TenantClaim: "org", PrincipalClaim: "sub"}},
		{Issuer: i.URL, Audience: "af-approvers", Algorithms: []string{"RS256"},
			Approvers: &Approvers{Tenant: "prod", PrincipalClaim: "sub", RolesClaim: "groups", Roles: map[string]Role{
				"finance": {Routes: []string{"finance", "quarantine"}}, "lead": {Routes: []string{"finance", "tech"}}, "admins": {PolicyAdmin: true}}}},
	}}
}

func (i *idp) provider(cfg Config) *Provider {
	i.t.Helper()
	p, err := New(cfg, Options{Now: i.now, Client: i.Client(), Log: i.logger()})
	if err != nil {
		i.t.Fatal(err)
	}
	return p
}

func (i *idp) logger() *slog.Logger { return slog.New(slog.NewTextHandler(lockedWriter{i}, nil)) }

type lockedWriter struct{ i *idp }

func (w lockedWriter) Write(b []byte) (int, error) {
	w.i.mu.Lock()
	defer w.i.mu.Unlock()
	return w.i.logs.Write(b)
}

func (i *idp) claims(changes obj) obj {
	c := obj{"iss": i.URL, "aud": "af-callers", "sub": "alice", "org": "tenant_a",
		"iat": i.now().Unix(), "exp": i.now().Add(5 * time.Minute).Unix()}
	maps.Copy(c, changes)
	maps.DeleteFunc(c, func(_ string, v any) bool { return v == nil })
	return c
}

func (i *idp) token(changes obj) string {
	return sign(`{"alg":"RS256","kid":"rsa"}`, text(i.claims(changes)), rsaKey())
}

func (i *idp) approver(changes obj) string {
	c := obj{"aud": "af-approvers", "groups": []string{"finance"}}
	maps.Copy(c, changes)
	return i.token(c)
}

var ctx = context.Background()

func TestIdentities(t *testing.T) {
	i := newIDP(t)
	cfg := i.config()
	p := i.provider(cfg)
	if !p.HasCallers() || !p.HasApprovers() {
		t.Error("a use is missing")
	}
	want := identity.Binding{TenantID: "tenant_a", Actor: envelope.Principal{Type: "user", ID: "alice"}}
	for name, tok := range map[string]string{
		"RS256": i.token(nil),
		"typ":   sign(`{"alg":"RS256","kid":"rsa","typ":"application/AT+JWT"}`, text(i.claims(nil)), rsaKey()),
		"ES256": sign(`{"alg":"ES256","kid":"ec","typ":"at+jwt"}`, text(i.claims(obj{"aud": []string{"af-callers"}})), ecKey()),
	} {
		if got, err := p.Authenticate(ctx, "Bearer "+tok); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	got, err := p.AuthenticateApprover(ctx, i.approver(obj{"sub": "zoë@例え.jp", "groups": []string{"lead", "finance", "admins", "unknown"}}))
	if wantA := (identity.ApproverIdentity{ApproverID: "zoë@例え.jp", TenantID: "prod", AllowedRoutes: []string{"finance", "quarantine", "tech"}, PolicyAdmin: true, Issuer: got.Issuer}); err != nil || got.Issuer == "" || !reflect.DeepEqual(got, wantA) {
		t.Errorf("approver = %+v, %v", got, err)
	}
	if got, err := p.AuthenticateApprover(ctx, i.approver(nil)); err != nil || got.PolicyAdmin || slices.Contains(got.AllowedRoutes, "tech") {
		t.Errorf("one role = %+v, %v", got, err)
	}

	cfg.Issuers = cfg.Issuers[:1]
	c := cfg.Issuers[0].Callers
	c.PrincipalType, c.AgentClaim, c.SubjectClaim, c.SubjectType = "service", "azp", "customer", "account"
	p = i.provider(cfg)
	b, err := p.Authenticate(ctx, i.token(obj{"azp": "bot", "customer": "c7"}))
	if err != nil || b.Actor.Type != "service" || *b.Agent != (envelope.Principal{Type: "agent", ID: "bot"}) || *b.Subject != (envelope.Principal{Type: "account", ID: "c7"}) {
		t.Errorf("binding = %+v, %v", b, err)
	}
	if _, err := p.Authenticate(ctx, i.token(obj{"customer": "c7"})); err == nil {
		t.Error("a token without its agent has the rights of the actor")
	}
	if _, err := p.Authenticate(ctx, i.token(obj{"azp": "bot"})); err == nil {
		t.Error("a token without its subject hides who it is for")
	}
	if _, err := p.AuthenticateApprover(ctx, i.approver(nil)); err == nil {
		t.Error("an approver without a configuration")
	}
}

func TestAttacks(t *testing.T) {
	i := newIDP(t)
	long := strings.Repeat("k", maxKeyIDBytes+1)
	i.keys = append(i.keys, rsaJWK("twice", rsaKey()), rsaJWK("twice", rsaKey()), rsaJWK("weak", weakKey()), rsaJWK(long, rsaKey()))
	p := i.provider(i.config())
	good := text(i.claims(nil))
	const head = `{"alg":"RS256","kid":"rsa"}`
	header := func(h string) string { return sign(h, good, rsaKey()) }
	claims := func(changes obj) string { return i.token(changes) }
	spki := must(x509.MarshalPKIXPublicKey(&rsaKey().PublicKey))
	now := i.now().Unix()
	valid := i.token(nil)
	parts := strings.Split(valid, ".")
	secret := "s3cret-value"
	es := sign(`{"alg":"ES256","kid":"ec"}`, good, ecKey())
	esText, esSignature := es[:strings.LastIndexByte(es, '.')+1], must(decode(es[strings.LastIndexByte(es, '.')+1:]))
	if _, err := p.Authenticate(ctx, es); err != nil {
		t.Fatal(err)
	}
	// Of the last character of 256 bytes only two bits count.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	other := valid[:len(valid)-1] + string(alphabet[strings.IndexByte(alphabet, valid[len(valid)-1])^1])

	for name, tok := range map[string]string{
		"empty": "", "two dots": "..", "not signed": parts[0] + "." + parts[1] + ".", "two parts": parts[0] + "." + parts[1],
		"four parts": valid + ".x", "padding": parts[0] + "=." + parts[1] + "." + parts[2], "line break": parts[0] + "." + parts[1] + "\n." + parts[2],
		"alg none":                      b64([]byte(`{"alg":"none"}`)) + "." + parts[1] + ".",
		"alg None with kid":             b64([]byte(`{"alg":"None","kid":"rsa"}`)) + "." + parts[1] + "." + parts[2],
		"no alg":                        header(`{"kid":"rsa"}`),
		"alg of a wrong type":           header(`{"alg":["RS256"],"kid":"rsa"}`),
		"HS256 with the public key":     sign(`{"alg":"HS256","kid":"rsa"}`, good, spki),
		"HS256 with the modulus":        sign(`{"alg":"HS256","kid":"rsa"}`, good, rsaKey().N.Bytes()),
		"RS256 naming the EC key":       header(`{"alg":"RS256","kid":"ec"}`),
		"ES256 naming the RSA key":      sign(`{"alg":"ES256","kid":"rsa"}`, good, ecKey()),
		"PS256":                         header(`{"alg":"PS256","kid":"rsa"}`),
		"RS256 naming and with EC":      sign(`{"alg":"RS256","kid":"ec"}`, good, ecKey()),
		"signature with a line break":   valid[:len(valid)-8] + "\n" + valid[len(valid)-8:],
		"signature in another spelling": other,
		"longer signature":              esText + b64(slices.Concat(esSignature[:32], []byte{0}, esSignature[32:])),
		"long kid":                      header(`{"alg":"RS256","kid":"` + long + `"}`),
		"no kid":                        header(`{"alg":"RS256"}`),
		"empty kid":                     header(`{"alg":"RS256","kid":""}`),
		"kid that is a number":          header(`{"alg":"RS256","kid":1}`),
		"kid twice in the header":       header(`{"alg":"RS256","kid":"x","kid":"rsa"}`),
		"kid twice in the key set":      header(`{"alg":"RS256","kid":"twice"}`),
		"unknown kid":                   header(`{"alg":"RS256","kid":"nobody"}`),
		"weak key":                      sign(`{"alg":"RS256","kid":"weak"}`, good, weakKey()),
		"jku":                           header(`{"alg":"RS256","kid":"rsa","jku":"https://evil.example"}`),
		"x5u":                           header(`{"alg":"RS256","kid":"rsa","x5u":"https://evil.example"}`),
		"jwk":                           sign(`{"alg":"RS256","kid":"rsa","jwk":`+text(rsaJWK("rsa", otherKey()))+`}`, good, otherKey()),
		"jwk that is not used":          header(`{"alg":"RS256","kid":"rsa","jwk":{}}`),
		"x5c":                           header(`{"alg":"RS256","kid":"rsa","x5c":["AA=="]}`),
		"crit":                          header(`{"alg":"RS256","kid":"rsa","crit":["b64"],"b64":false}`),
		"logout token":                  header(`{"alg":"RS256","kid":"rsa","typ":"logout+jwt"}`),
		"key of somebody else":          sign(head, good, otherKey()),
		"claims changed":                parts[0] + "." + b64([]byte(text(i.claims(obj{"sub": "bob"})))) + "." + parts[2],
		"zero signature":                b64([]byte(`{"alg":"ES256","kid":"ec"}`)) + "." + parts[1] + "." + b64(make([]byte, 64)),
		"other issuer":                  claims(obj{"iss": "https://evil.example"}),
		"issuer with a slash":           claims(obj{"iss": i.URL + "/"}),
		"no issuer":                     claims(obj{"iss": nil}),
		"wrong audience":                claims(obj{"aud": "other"}),
		"audience of approvers":         claims(obj{"aud": "af-approvers"}),
		"two audiences":                 claims(obj{"aud": []string{"af-callers", "other"}}),
		"audiences of both uses":        claims(obj{"aud": []string{"af-callers", "af-approvers"}}),
		"no audience":                   claims(obj{"aud": nil}),
		"audience list with a number":   claims(obj{"aud": []any{"af-callers", 1}}),
		"no exp":                        claims(obj{"exp": nil}),
		"exp as text":                   claims(obj{"exp": fmt.Sprint(now + 60)}),
		"exp negative":                  claims(obj{"exp": -1}),
		"exp huge":                      sign(head, strings.Replace(good, `"exp":`, `"exp":1e400,"x":`, 1), rsaKey()),
		"no iat":                        claims(obj{"iat": nil}),
		"nbf of a wrong type":           claims(obj{"nbf": true}),
		"repeated claim":                sign(head, strings.Replace(good, `{`, `{"sub":"bob",`, 1), rsaKey()),
		"repeated claim, deep":          sign(head, strings.Replace(good, `{`, `{"x":{"a":1,"a":2},`, 1), rsaKey()),
		"claims in capitals":            sign(head, strings.Replace(good, `"sub"`, `"SUB"`, 1), rsaKey()),
		"claims are a list":             sign(head, `[]`, rsaKey()),
		"two objects":                   sign(head, good+`{}`, rsaKey()),
		"nested too deep":               sign(head, strings.Replace(good, `{`, `{"x":`+strings.Repeat("[", 100)+strings.Repeat("]", 100)+`,`, 1), rsaKey()),
		"invalid UTF-8":                 sign(head, strings.Replace(good, "alice", "alice\xff", 1), rsaKey()),
		"1 MB":                          claims(obj{"x": strings.Repeat("a", 1<<20)}),
		"no sub":                        claims(obj{"sub": nil}),
		"sub that is a number":          claims(obj{"sub": 7}),
		"sub that is a list":            claims(obj{"sub": []string{"alice"}}),
		"sub with a line break":         claims(obj{"sub": "alice\n" + secret}),
		"sub with a zero byte":          claims(obj{"sub": "alice\x00"}),
		"sub that no envelope can hold": claims(obj{"sub": strings.Repeat("a", 129)}),
		"tenant with a wildcard":        claims(obj{"org": "*"}),
		"no tenant":                     claims(obj{"org": nil}),
	} {
		b, err := p.Authenticate(ctx, "Bearer "+tok)
		if !errors.Is(err, identity.ErrUnauthenticated) || !reflect.DeepEqual(b, identity.Binding{}) {
			t.Errorf("%s: %+v, %v", name, b, err)
		} else if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "evil") || strings.Contains(err.Error(), "alice") {
			t.Errorf("%s: the error repeats the token: %v", name, err)
		}
	}
	if _, err := p.AuthenticateApprover(ctx, i.token(obj{"groups": []string{"finance"}})); err == nil {
		t.Error("a caller approves with the own token")
	}
	for name, changes := range map[string]obj{
		"no roles": {"groups": nil}, "unknown role": {"groups": []string{"Finance"}}, "roles of a wrong type": {"groups": []any{"finance", 1}},
		"129 characters": {"sub": strings.Repeat("é", 129)}, "space at the end": {"sub": "alice "}, "escape": {"sub": "a\x1b[31m"},
		"right to left": {"sub": "a\u202eb"}, "zero width": {"sub": "al\u200bice"}, "filler": {"sub": "alice\u3164"}, "replacement": {"sub": "a\ufffd"},
	} {
		if a, err := p.AuthenticateApprover(ctx, i.approver(changes)); !errors.Is(err, identity.ErrUnauthenticated) {
			t.Errorf("approver, %s: %+v, %v", name, a, err)
		}
	}
	// ES256 is for callers only here, although the issuer has a key for it.
	if _, err := p.AuthenticateApprover(ctx, sign(`{"alg":"ES256","kid":"ec"}`, text(i.claims(obj{"aud": "af-approvers", "groups": []string{"finance"}})), ecKey())); err == nil {
		t.Error("an algorithm that is not listed")
	}
	if _, err := p.AuthenticateApprover(ctx, i.approver(obj{"sub": strings.Repeat("é", 128)})); err != nil {
		t.Errorf("128 characters: %v", err)
	}
	if _, err := p.Authenticate(ctx, valid); err != nil {
		t.Errorf("the good token: %v", err)
	}
	i.mu.Lock()
	logs := i.logs.String()
	i.mu.Unlock()
	for _, leak := range []string{secret, "alice", "evil", "tenant_a", parts[2][:20]} {
		if strings.Contains(logs, leak) {
			t.Errorf("the log contains %q", leak)
		}
	}
	// The second one is what a slash too much in the configuration looks like.
	for _, reason := range []string{"the audience is not", "the issuer is not configured"} {
		if n := strings.Count(logs, reason); n != 1 {
			t.Errorf("%q was logged %d times in a minute", reason, n)
		}
	}
}

func TestTimesAtTheEdge(t *testing.T) {
	i := newIDP(t)
	cfg := i.config()
	p := i.provider(cfg)
	now := i.now().Unix()
	for _, tc := range []struct {
		name    string
		changes obj
		ok      bool
	}{
		{"exp, last second", obj{"exp": now - 29}, true}, {"exp, over", obj{"exp": now - 30}, false},
		{"iat, first second", obj{"iat": now + 30}, true}, {"iat, too early", obj{"iat": now + 31}, false},
		{"nbf, first second", obj{"nbf": now + 30}, true}, {"nbf, too early", obj{"nbf": now + 31}, false},
		{"iat, too early next to nbf", obj{"iat": now + 31, "nbf": now}, false},
		{"nbf without iat", obj{"iat": nil, "nbf": now}, false}, {"iat before 1970", obj{"iat": -5, "nbf": now}, false},
		{"exp in the year 10000", obj{"exp": 253402300800}, false},
		{"fractions", obj{"exp": float64(now) - 29.5}, true},
	} {
		if _, err := p.Authenticate(ctx, i.token(tc.changes)); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	zero := time.Duration(0)
	cfg.Issuers[0].ClockSkew = &zero
	if _, err := i.provider(cfg).Authenticate(ctx, i.token(obj{"exp": now})); err == nil {
		t.Error("a skew of 0 is the default one")
	}
}

func TestRequiredAMRAndEmail(t *testing.T) {
	i := newIDP(t)
	cfg := i.config()
	cfg.Issuers = cfg.Issuers[1:]
	cfg.Issuers[0].RequiredAMR = []string{"mfa", "hwk"}
	cfg.Issuers[0].Approvers.PrincipalClaim = "email"
	p := i.provider(cfg)
	for _, tc := range []struct {
		amr, verified any
		ok            bool
	}{{[]string{"hwk", "pwd", "mfa"}, true, true}, {[]string{"mfa"}, true, false}, {nil, true, false},
		{[]string{"hwk", "mfa"}, false, false}, {[]string{"hwk", "mfa"}, "true", false}, {[]string{"hwk", "mfa"}, nil, false}} {
		_, err := p.AuthenticateApprover(ctx, i.approver(obj{"amr": tc.amr, "email": "a@example.com", "email_verified": tc.verified}))
		if (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestStaticTokensNextToIt(t *testing.T) {
	i := newIDP(t)
	p := i.provider(i.config())
	const callerToken, approverToken = "static.caller.token-123", "static-approver-token"
	callers := p.CallersNextTo(must(identity.NewStaticAPIKeys(map[string]identity.Binding{callerToken: {TenantID: "t", Actor: envelope.Principal{Type: "user", ID: "static"}}})))
	approvers := p.ApproversNextTo(must(identity.NewStaticApproverTokens(map[string]identity.ApproverIdentity{approverToken: {TenantID: "t", ApproverID: "static"}})))
	for tok, want := range map[string]string{callerToken: "static", i.token(nil): "alice", "static.caller.token-124": ""} {
		if b, err := callers.Authenticate(ctx, "Bearer "+tok); b.Actor.ID != want || (err == nil) != (want != "") {
			t.Errorf("caller %q: %+v, %v", want, b, err)
		}
	}
	for tok, want := range map[string]string{approverToken: "static", i.approver(nil): "alice", callerToken: ""} {
		if a, err := approvers.AuthenticateApprover(ctx, "Bearer "+tok); a.ApproverID != want || (err == nil) != (want != "") {
			t.Errorf("approver %q: %+v, %v", want, a, err)
		}
	}
	// Names that a token brings are not known before.
	if known, complete := approvers.(identity.Directory).Approvers("t"); complete || len(known) != 1 || known[0].ApproverID != "static" {
		t.Errorf("directory = %+v, complete %v", known, complete)
	}
}

func TestManyUnknownKeyIDsCauseOneFetch(t *testing.T) {
	i := newIDP(t)
	p := i.provider(i.config())
	if _, err := p.Authenticate(ctx, i.token(nil)); err != nil || i.fetches.Load() != 1 {
		t.Fatalf("%v, %d fetches", err, i.fetches.Load())
	}
	var toks []string
	for n := range 50 {
		toks = append(toks, sign(fmt.Sprintf(`{"alg":"RS256","kid":"k%d"}`, n), text(i.claims(nil)), otherKey()))
	}
	flood := func() {
		var wg sync.WaitGroup
		for _, tok := range toks {
			wg.Go(func() {
				if _, err := p.Authenticate(ctx, tok); err == nil {
					t.Error("an unknown key was accepted")
				}
			})
		}
		wg.Wait()
	}
	flood()
	if n := i.fetches.Load(); n != 1 {
		t.Errorf("%d fetches within 30s", n)
	}
	i.advance(fetchPause)
	flood()
	if n := i.fetches.Load(); n != 2 {
		t.Errorf("%d fetches after 30s, want 2", n)
	}
	// A new key counts at the next fetch, a withdrawn one no longer.
	i.serve(nil, rsaJWK("new", otherKey()))
	i.advance(fetchPause)
	if _, err := p.Authenticate(ctx, sign(`{"alg":"RS256","kid":"new"}`, text(i.claims(nil)), otherKey())); err != nil {
		t.Errorf("the new key: %v", err)
	}
	if _, err := p.Authenticate(ctx, i.token(nil)); err == nil {
		t.Error("a withdrawn key still counts")
	}
}

func TestAWithdrawnKeyIsNoticedWithoutAnUnknownOne(t *testing.T) {
	i := newIDP(t)
	p := i.provider(i.config())
	p.Authenticate(ctx, i.token(nil))
	i.serve(nil, ecJWK("ec", ecKey()))
	i.advance(refreshAfter - time.Second)
	if _, err := p.Authenticate(ctx, i.token(nil)); err != nil || i.fetches.Load() != 1 {
		t.Errorf("within 10m: %v, %d fetches", err, i.fetches.Load())
	}
	i.advance(time.Second)
	if _, err := p.Authenticate(ctx, i.token(nil)); err == nil {
		t.Error("a withdrawn key counts after 10m")
	}
}

func TestAnIssuerThatIsDownForADay(t *testing.T) {
	i := newIDP(t)
	p := i.provider(i.config())
	if _, err := p.Authenticate(ctx, i.token(nil)); err != nil {
		t.Fatal(err)
	}
	i.serve(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	for range 23 {
		i.advance(time.Hour)
		if _, err := p.Authenticate(ctx, i.token(nil)); err != nil {
			t.Fatalf("the keys are gone at %s: %v", i.now(), err)
		}
	}
	i.advance(time.Hour)
	if _, err := p.Authenticate(ctx, i.token(nil)); !errors.Is(err, ErrKeysUnavailable) || !errors.Is(err, identity.ErrUnauthenticated) {
		t.Errorf("after 24h: %v", err)
	}
	i.serve(nil)
	i.advance(fetchPause)
	if _, err := p.Authenticate(ctx, i.token(nil)); err != nil {
		t.Errorf("the issuer is back: %v", err)
	}
}

// A known key works at once while its issuer is down, and nobody asks a second time while a
// request is on its way.
func TestAnIssuerThatHangs(t *testing.T) {
	i := newIDP(t)
	p := i.provider(i.config())
	if _, err := p.Authenticate(ctx, i.token(nil)); err != nil {
		t.Fatal(err)
	}
	i.serve(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	i.advance(refreshAfter)
	if _, err := p.Authenticate(ctx, i.token(nil)); err != nil { // the first failure
		t.Fatal(err)
	}
	i.serve(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	i.advance(fetchPause)
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := p.Authenticate(short, i.token(nil)); err != nil {
		t.Errorf("a known key waits for the issuer: %v", err)
	}
	i.advance(fetchPause)
	unknown := sign(`{"alg":"RS256","kid":"nobody"}`, text(i.claims(nil)), rsaKey())
	brief, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if _, err := p.Authenticate(brief, unknown); err == nil {
		t.Error("an unknown key was accepted")
	}
	if n := i.fetches.Load(); n != 3 {
		t.Errorf("%d fetches, want 3", n)
	}
}

func TestBadAnswersOfTheIssuer(t *testing.T) {
	var evilAsked atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		evilAsked.Add(1)
		fmt.Fprint(w, text(obj{"keys": []any{rsaJWK("rsa", rsaKey())}}))
	}))
	defer evil.Close()
	keys := text(obj{"keys": []any{rsaJWK("rsa", rsaKey())}})
	private, use, alg := rsaJWK("rsa", rsaKey()), rsaJWK("rsa", rsaKey()), rsaJWK("rsa", rsaKey())
	private["d"], use["use"], alg["alg"] = "AQ", "enc", "RS512"
	many := []any{rsaJWK("rsa", rsaKey())}
	for n := range maxKeys {
		many = append(many, obj{"kid": fmt.Sprint(n)})
	}
	for _, tc := range []struct {
		name   string
		answer http.HandlerFunc
		ok     bool
	}{
		{"redirect to another host", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, evil.URL, http.StatusFound) }, false},
		{"redirect on the same host", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Has("again") {
				fmt.Fprint(w, keys)
				return
			}
			http.Redirect(w, r, "/keys?again", http.StatusFound)
		}, true},
		{"redirect for ever", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/keys", http.StatusFound) }, false},
		{"huge", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, strings.Replace(keys, "{", `{"x":"`+strings.Repeat("a", maxJWKSBytes)+`",`, 1))
		}, false},
		{"huge, but only spaces", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, keys, strings.Repeat(" ", maxJWKSBytes)) }, false},
		{"keys with an error", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, keys)
		}, false},
		{"too many keys", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, text(obj{"keys": many})) }, false},
		{"not JSON", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>") }, false},
		{"no list", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{}`) }, false},
		{"private key", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, text(obj{"keys": []any{private}})) }, false},
		{"key for encryption", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, text(obj{"keys": []any{use}})) }, false},
		{"key of another algorithm", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, text(obj{"keys": []any{alg}})) }, false},
		{"garbage between keys", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, text(obj{"keys": []any{1, nil, obj{}, obj{"kty": "RSA", "kid": "x", "n": 1}, obj{"kty": "EC", "kid": "y", "crv": "P-256", "x": b64(make([]byte, 32)), "y": b64(make([]byte, 32))}, rsaJWK("rsa", rsaKey())}}))
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := newIDP(t)
			i.serve(tc.answer)
			if _, err := i.provider(i.config()).Authenticate(ctx, i.token(nil)); (err == nil) != tc.ok {
				t.Errorf("error = %v", err)
			}
			if n := i.fetches.Load(); n > maxRedirects+1 {
				t.Errorf("the issuer was asked %d times", n)
			}
		})
	}
	if n := evilAsked.Load(); n != 0 {
		t.Errorf("another host was asked %d times", n)
	}
}

// The host is the same, but whoever is in between could write the keys.
func TestARedirectToClearText(t *testing.T) {
	i := newIDP(t)
	cfg := i.config()
	cfg.Issuers = cfg.Issuers[:1]
	cfg.Issuers[0].Issuer = "https://login.example.com"
	cfg.Issuers[0].JWKSURL = "https://login.example.com/keys"
	clear := false
	p, err := New(cfg, Options{Now: i.now, Log: slog.New(slog.DiscardHandler), Client: &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		if r.URL.Scheme == "https" {
			http.Redirect(rec, r, "http://login.example.com/keys", http.StatusFound)
		} else {
			clear = true
			fmt.Fprint(rec, text(obj{"keys": i.keys}))
		}
		res := rec.Result()
		res.Request = r
		return res, nil
	})}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Authenticate(ctx, i.token(obj{"iss": "https://login.example.com"})); !errors.Is(err, ErrKeysUnavailable) || clear {
		t.Errorf("%v, asked in clear text: %v", err, clear)
	}
}

// parseKeys is asked directly, because most of these keys cannot sign anything.
func TestKeysThatDoNotCount(t *testing.T) {
	number := func(set func(n *big.Int)) string { n := new(big.Int).Set(rsaKey().N); set(n); return b64(n.Bytes()) }
	p := must(ecKey().PublicKey.Bytes())
	for name, changes := range map[string]obj{
		"without an id": {"kid": nil}, "only for signing": {"key_ops": []string{"sign"}}, "key_ops of a wrong type": {"key_ops": 1},
		"even modulus": {"n": number(func(n *big.Int) { n.SetBit(n, 0, 0) })}, "8193 bits": {"n": number(func(n *big.Int) { n.SetBit(n, maxRSABits, 1) })},
		"exponent 1": {"e": "AQ"}, "even exponent": {"e": b64([]byte{1, 0, 0})}, "exponent of 33 bits": {"e": b64([]byte{1, 0, 0, 0, 1})}, "no exponent": {"e": nil},
		"another type": {"kty": "oct", "k": "AQ"},
	} {
		if keys, skipped := parseKeys([]any{jwk(rsaJWK("rsa", rsaKey()), changes)}); len(keys) != 0 || skipped != 1 {
			t.Errorf("RSA, %s: %v", name, keys)
		}
	}
	for name, changes := range map[string]obj{
		"no curve": {"crv": nil}, "another curve": {"crv": "P-384"}, "coordinates of other lengths": {"x": b64(p[1:32]), "y": b64(p[32:])},
		"not on the curve": {"y": b64(p[1:33])}, "for RS256": {"alg": "RS256"},
	} {
		if keys, skipped := parseKeys([]any{jwk(ecJWK("ec", ecKey()), changes)}); len(keys) != 0 || skipped != 1 {
			t.Errorf("EC, %s: %v", name, keys)
		}
	}
	if keys, skipped := parseKeys([]any{jwk(rsaJWK("rsa", rsaKey()), obj{"key_ops": []any{"verify"}, "alg": "RS256"}), ecJWK("ec", ecKey())}); len(keys) != 2 || skipped != 0 {
		t.Errorf("good keys: %v, %d skipped", keys, skipped)
	}
}

// jwk is a key as it comes out of object.
func jwk(k, changes obj) obj {
	maps.Copy(k, changes)
	maps.DeleteFunc(k, func(_ string, v any) bool { return v == nil })
	return must(object([]byte(text(k))))
}

func TestWhatIsNoObject(t *testing.T) {
	for _, s := range []string{`{"a":1,}`, `{"a" 1}`, `{"a":[1,]}`, `{,}`, `{"a":01}`, `{"a":1}x`, `{"a":1}{}`, "\ufeff{}", `{"a":"\x"}`, `{"a":nul}`, `{1:1}`, `null`, `"a"`, ``, "{\"a\":\"\xff\"}", "{\"\xff\":1}"} {
		if v, err := object([]byte(s)); err == nil {
			t.Errorf("%q = %v", s, v)
		}
	}
}

func TestASlowIssuer(t *testing.T) {
	i := newIDP(t)
	release := make(chan struct{})
	i.serve(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	p := i.provider(i.config())
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	begin := time.Now()
	if _, err := p.Authenticate(short, i.token(nil)); !errors.Is(err, identity.ErrUnauthenticated) || time.Since(begin) > 4*time.Second {
		t.Errorf("a request that gave up: %v after %s", err, time.Since(begin))
	}
	if _, err := p.Authenticate(ctx, i.token(nil)); !errors.Is(err, ErrKeysUnavailable) || time.Since(begin) > 4*fetchTimeout {
		t.Errorf("an issuer that never answers: %v after %s", err, time.Since(begin))
	}
	close(release)
	if n := i.fetches.Load(); n != 1 {
		t.Errorf("%d fetches", n)
	}
}

func TestDiscoveryOfAnotherIssuer(t *testing.T) {
	for name, doc := range map[string]obj{
		"issuer": {"issuer": "https://evil.example", "jwks_uri": "http://127.0.0.1:1/keys"},
		"http":   {"jwks_uri": "http://evil.example/keys"}, "nothing": {},
	} {
		var self string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if doc["issuer"] == nil {
				doc["issuer"] = self
			}
			fmt.Fprint(w, text(doc))
		}))
		self = srv.URL
		i := newIDP(t)
		cfg := i.config()
		cfg.Issuers = cfg.Issuers[:1]
		cfg.Issuers[0].Issuer = srv.URL
		p := i.provider(cfg)
		asked := false
		p.issuers[srv.URL].keys.client = &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
			asked = asked || r.URL.Host != must(url.Parse(srv.URL)).Host
			return http.DefaultTransport.RoundTrip(r)
		})}
		if _, err := p.Authenticate(ctx, i.token(obj{"iss": srv.URL})); !errors.Is(err, ErrKeysUnavailable) || asked {
			t.Errorf("%s: %v, another host was asked: %v", name, err, asked)
		}
		srv.Close()
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
