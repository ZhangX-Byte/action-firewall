package oidc

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"go.yaml.in/yaml/v3"
)

var fuzzNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

const (
	fuzzIssuer = "https://login.example.com"
	fuzzHeader = `{"alg":"RS256","kid":"rsa"}`
	fuzzClaims = `{"iss":"https://login.example.com","aud":"af-callers","sub":"alice","org":"tenant_a","iat":1798027200,"exp":1798027500}`
)

// FuzzAuthenticate signs whatever header and claims there are with the key of the issuer. So
// everything behind the signature is reached, and what gets through has to be all right in the
// eyes of encoding/json, too. With garbage nothing is signed.
func FuzzAuthenticate(f *testing.F) {
	for _, seed := range [][2]string{
		{fuzzHeader, fuzzClaims}, {`{"alg":"ES256","kid":"ec","typ":"at+jwt"}`, fuzzClaims}, {`{"alg":"none"}`, `[]`},
		{`{"alg":"RS256","kid":"rsa","crit":["b64"]}`, strings.Replace(fuzzClaims, `"af-callers"`, `["af-callers","x"]`, 1)},
		{`{"alg":"RS256","KID":"x","kid":"rsa"}`, strings.Replace(fuzzClaims, `{`, `{"sub":"bob",`, 1)},
		{fuzzHeader, strings.Replace(fuzzClaims, `"iat":1798027200`, `"iat":1.7980272e9,"nbf":1798027200.5`, 1)},
		{fuzzHeader, strings.Replace(fuzzClaims, `"alice"`, `"al\u0069ce"`, 1)},
	} {
		f.Add(seed[0], seed[1], "")
	}
	f.Add("", "", "a.b.c")
	f.Add("", "", "Bearer "+sign(fuzzHeader, fuzzClaims, otherKey()))
	keys := text(obj{"keys": []any{rsaJWK("rsa", rsaKey()), ecJWK("ec", ecKey())}})
	p, err := New(Config{Issuers: []Issuer{{Issuer: fuzzIssuer, JWKSURL: fuzzIssuer + "/keys", Audience: "af-callers", Algorithms: []string{"RS256", "ES256"},
		Callers: &Callers{TenantClaim: "org", PrincipalClaim: "sub"}}}}, Options{
		Now: func() time.Time { return fuzzNow }, Log: slog.New(slog.DiscardHandler),
		Client: &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(keys)), Request: r}, nil
		})},
	})
	if err != nil {
		f.Fatal(err)
	}
	if b, err := p.Authenticate(ctx, sign(fuzzHeader, fuzzClaims, rsaKey())); err != nil || b.Actor.ID != "alice" {
		f.Fatalf("the good token: %+v, %v", b, err)
	}
	f.Fuzz(func(t *testing.T, header, claims, garbage string) {
		token := garbage
		if garbage == "" {
			var k any = rsaKey()
			if strings.Contains(header, "ES256") {
				k = ecKey()
			}
			token = sign(header, claims, k)
		}
		b, err := p.Authenticate(ctx, token)
		if err != nil {
			if !errors.Is(err, identity.ErrUnauthenticated) || !reflect.DeepEqual(b, identity.Binding{}) {
				t.Fatalf("%+v, %v", b, err)
			}
			return
		}
		if garbage != "" {
			t.Fatalf("accepted %q, which nobody has signed", garbage)
		}
		var h, c map[string]any
		if err := json.Unmarshal([]byte(header), &h); err != nil {
			t.Fatalf("accepted the header %q: %v", header, err)
		}
		if err := json.Unmarshal([]byte(claims), &c); err != nil {
			t.Fatalf("accepted the claims %q: %v", claims, err)
		}
		for _, name := range []string{"jku", "x5u", "jwk", "x5c", "crit"} {
			if _, given := h[name]; given {
				t.Errorf("accepted a header with %s", name)
			}
		}
		aud := c["aud"]
		if list, ok := aud.([]any); ok && len(list) == 1 {
			aud = list[0]
		}
		exp, _ := c["exp"].(float64)
		iat, _ := c["iat"].(float64)
		now := float64(fuzzNow.Unix())
		if h["alg"] == "ES256" != (h["kid"] == "ec") || h["alg"] == "RS256" != (h["kid"] == "rsa") || c["iss"] != fuzzIssuer || aud != "af-callers" ||
			exp <= now-30 || iat <= 0 || iat > now+30 {
			t.Errorf("accepted %s with %s", header, claims)
		}
		if b.Actor.ID != c["sub"] || b.TenantID != c["org"] || !envelope.ValidIdentifier(b.Actor.ID) || !envelope.ValidIdentifier(b.TenantID) {
			t.Errorf("%s became %+v", claims, b)
		}
	})
}

// FuzzObject also compares with encoding/json, which has to see the same in what is accepted.
func FuzzObject(f *testing.F) {
	for _, seed := range []string{fuzzHeader, fuzzClaims, `{"a":{"b":[1,2.5e3,null,true,"x\u0000"]}}`, `{"a":1,"a":2}`, `{"a":1}{}`, `{"\ud800":1}`, `[{}]`, `{"a":` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := object(data)
		if err != nil {
			return
		}
		var want map[string]any
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&want); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%q is %v, and %v for encoding/json, %v", data, got, want, err)
		}
		again, err := object(must(json.Marshal(got)))
		if err != nil || !reflect.DeepEqual(got, again) {
			t.Fatalf("%q is %v, written again %v, %v", data, got, again, err)
		}
	})
}

// FuzzParseKeys looks at every key that would count.
func FuzzParseKeys(f *testing.F) {
	good, ec := rsaJWK("rsa", rsaKey()), ecJWK("ec", ecKey())
	private := ecJWK("ec", ecKey())
	private["d"] = "AQ"
	f.Add([]byte(text(obj{"keys": []any{good, ec}})))
	f.Add([]byte(text(obj{"keys": []any{good, good, ec, private, rsaJWK("weak", weakKey())}})))
	f.Add([]byte(text(obj{"keys": []any{1, nil, obj{}, obj{"kty": "RSA", "kid": "x", "n": 1}, obj{"kty": "EC", "kid": "y", "crv": "P-256", "x": b64(make([]byte, 32)), "y": b64(make([]byte, 32))}}})))
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := object(data)
		if err != nil {
			return
		}
		list, _ := doc["keys"].([]any)
		keys, skipped := parseKeys(list)
		if len(keys)+skipped > len(list) || len(keys) == len(list) != (skipped == 0) {
			t.Fatalf("%d keys, %d skipped of %d", len(keys), skipped, len(list))
		}
		for id, k := range keys {
			var named []map[string]any
			for _, v := range list {
				if jwk, _ := v.(map[string]any); jwk["kid"] == id {
					named = append(named, jwk)
				}
			}
			if id == "" || len(named) != 1 {
				t.Fatalf("%d keys are called %q, and one counts", len(named), id)
			}
			if _, secret := named[0]["d"]; secret || k.alg != map[any]string{"RSA": "RS256", "EC": "ES256"}[named[0]["kty"]] {
				t.Fatalf("%v counts as a key for %s", named[0], k.alg)
			}
			if k.verify("text", make([]byte, 64)) || k.verify("text", nil) {
				t.Fatalf("%v accepts an empty signature", named[0])
			}
		}
	})
}

// FuzzLoad writes what was accepted and reads it again: a setting that got lost or that Check
// does not see would show.
func FuzzLoad(f *testing.F) {
	f.Add([]byte(goodConfig))
	f.Add([]byte(strings.Replace(goodConfig, "tenant: prod", "tenant_claim: *a", 1)))
	f.Add([]byte("issuers: &a [{issuer: http://localhost, audience: x, algorithms: [ES256], callers: {tenant: t, principal_claim: sub}}]"))
	f.Add([]byte("issuers:\n- &a {issuer: https://a, audience: x, algorithms: [ES256], callers: {tenant: t, principal_claim: sub}}\n- <<: *a\n  audience: y"))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Load(data)
		if err != nil {
			return
		}
		for i, is := range cfg.Issuers {
			if (is.Callers == nil) == (is.Approvers == nil) || is.Audience == "" || len(is.Algorithms) == 0 ||
				slices.ContainsFunc(is.Algorithms, func(alg string) bool { return alg != "RS256" && alg != "ES256" }) ||
				!strings.HasPrefix(strings.ToLower(is.Issuer), "https://") && !strings.HasPrefix(strings.ToLower(is.Issuer), "http://") {
				t.Fatalf("accepted %+v", is)
			}
			for _, other := range cfg.Issuers[:i] {
				if other.Issuer == is.Issuer && other.Audience == is.Audience {
					t.Fatalf("two uses have the audience %q", is.Audience)
				}
			}
		}
		if _, err := New(cfg, Options{}); err != nil {
			t.Fatal(err)
		}
		written := must(yaml.Marshal(plain(cfg)))
		again, err := Load(written)
		if err != nil || !bytes.Equal(written, must(yaml.Marshal(plain(again)))) {
			t.Fatalf("%q became\n%s, then %+v, %v", data, written, again, err)
		}
	})
}

// plain leaves out what is not set, because a key without a value is refused.
func plain(cfg Config) any {
	var root yaml.Node
	if err := root.Encode(cfg); err != nil {
		panic(err)
	}
	var clean func(n *yaml.Node)
	clean = func(n *yaml.Node) {
		if n.Kind == yaml.MappingNode {
			var kept []*yaml.Node
			for i := 0; i < len(n.Content); i += 2 {
				v := n.Content[i+1]
				if v.Kind == yaml.ScalarNode && (v.ShortTag() == "!!null" || v.Value == "") || v.Kind == yaml.SequenceNode && len(v.Content) == 0 {
					continue
				}
				kept = append(kept, n.Content[i], v)
			}
			n.Content = kept
		}
		for _, child := range n.Content {
			clean(child)
		}
	}
	clean(&root)
	return &root
}
