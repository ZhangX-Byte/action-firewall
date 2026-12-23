package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/oidc"
)

// signInIssuer gives everybody with the code "good" a token with the given groups.
func signInIssuer(t *testing.T, groups *[]string, status *int) *httptest.Server {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		switch r.URL.Path {
		case "/keys":
			p, _ := key.PublicKey.Bytes()
			answer(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "k1", "x": b64(p[1:33]), "y": b64(p[33:])}}})
		case "/token":
			if *status != http.StatusOK {
				w.WriteHeader(*status)
				return
			}
			if r.FormValue("code") != "good" && r.FormValue("refresh_token") != "r1" {
				w.WriteHeader(http.StatusBadRequest)
				answer(map[string]any{"error": "invalid_grant"})
				return
			}
			claims, _ := json.Marshal(map[string]any{"iss": srv.URL, "aud": "console", "sub": "mia", "groups": *groups, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()})
			text := b64([]byte(`{"alg":"ES256","kid":"k1"}`)) + "." + b64(claims)
			sum := sha256.Sum256([]byte(text))
			r, s, _ := ecdsa.Sign(rand.Reader, key, sum[:])
			answer(map[string]any{"access_token": text + "." + b64(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)), "token_type": "Bearer", "refresh_token": "r1"})
		default:
			answer(map[string]any{"issuer": srv.URL, "jwks_uri": srv.URL + "/keys", "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token"})
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSignInEndpoints(t *testing.T) {
	groups, status := []string{"finance"}, http.StatusOK
	issuer := signInIssuer(t, &groups, &status)
	provider, err := oidc.New(oidc.Config{Issuers: []oidc.Issuer{{Issuer: issuer.URL, Audience: "console", Algorithms: []string{"ES256"},
		Approvers: &oidc.Approvers{Tenant: "t1", PrincipalClaim: "sub", RolesClaim: "groups", Roles: map[string]oidc.Role{"finance": {Routes: []string{"finance"}}}},
		SignIn:    &oidc.SignIn{Name: "Company", ClientID: "console"}}}}, oidc.Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	static, _ := identity.NewStaticApproverTokens(nil)
	svc := newErrorRig(t, nil).svc
	server := func(signIn *oidc.Provider) http.Handler {
		s, err := New(Options{Service: svc, CallerAuth: &identity.StaticAPIKeys{}, ApproverAuth: provider.ApproversNextTo(static), SignIn: signIn})
		if err != nil {
			t.Fatal(err)
		}
		return s.Handler()
	}
	h := server(provider)
	call := func(h http.Handler, method, path, token string, body any) (*httptest.ResponseRecorder, map[string]any) {
		data, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, strings.NewReader(string(data)))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w, out
	}

	if w, _ := call(server(nil), "GET", "/api/v1/sign-in", "", nil); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"providers":[]}` {
		t.Errorf("without OIDC: %d %s", w.Code, w.Body)
	}
	if w, _ := call(server(nil), "POST", "/api/v1/sign-in/start", "", obj{"provider": "Company"}); w.Code != 404 && w.Code != 405 {
		t.Errorf("start without OIDC: %d", w.Code)
	}
	if w, _ := call(h, "GET", "/api/v1/sign-in", "", nil); strings.TrimSpace(w.Body.String()) != `{"providers":["Company"]}` {
		t.Errorf("providers: %s", w.Body)
	}

	const page = "https://firewall.example/sign-in"
	w, to := call(h, "POST", "/api/v1/sign-in/start", "", obj{"provider": "Company", "redirect_uri": page, "again": true})
	address, _ := to["url"].(string)
	if u, err := url.Parse(address); w.Code != 200 || err != nil || u.Query().Get("state") != to["state"] || u.Query().Get("prompt") != "login" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	finish := obj{"provider": "Company", "code": "good", "verifier": to["verifier"], "redirect_uri": page, "iss": ""}
	w, session := call(h, "POST", "/api/v1/sign-in/finish", "", finish)
	token, _ := session["token"].(string)
	if left, _ := session["expires_in"].(float64); w.Code != 200 || left < 50 || left > 60 || session["refresh_token"] != "r1" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("finish: %d %s", w.Code, w.Body)
	}
	if w, meta := call(h, "GET", "/api/v1/meta", token, nil); w.Code != 200 || meta["approver"].(map[string]any)["issuer"] != issuer.URL {
		t.Errorf("meta: %d %s", w.Code, w.Body)
	}
	if w, next := call(h, "POST", "/api/v1/sign-in/renew", "", obj{"provider": "Company", "refresh_token": "r1"}); w.Code != 200 || next["token"] == token || next["token"] == nil {
		t.Errorf("renew: %d %s", w.Code, w.Body)
	}

	for _, tc := range []struct {
		name, path string
		body       any
		set        func()
		status     int
		code       string
	}{
		{"wrong code", "finish", obj{"provider": "Company", "code": "bad", "verifier": "v", "redirect_uri": page, "iss": ""}, nil, 401, "sign_in_failed"},
		{"ended session", "renew", obj{"provider": "Company", "refresh_token": "old"}, nil, 401, "sign_in_failed"},
		{"unknown name", "start", obj{"provider": "Nobody", "redirect_uri": page}, nil, 401, "sign_in_failed"},
		{"unknown field", "start", obj{"provider": "Company", "redirect_uri": page, "url": "x"}, nil, 400, "invalid_request"},
		{"too large", "renew", obj{"provider": "Company", "refresh_token": strings.Repeat("x", 70<<10)}, nil, 400, "invalid_request"},
		{"no role", "finish", finish, func() { groups = []string{"guests"} }, 403, "no_access"},
		{"issuer with an error", "finish", finish, func() { status = 503 }, 502, "sign_in_unavailable"},
	} {
		if tc.set != nil {
			tc.set()
		}
		w, out := call(h, "POST", "/api/v1/sign-in/"+tc.path, "", tc.body)
		if w.Code != tc.status || out["error"] != tc.code || len(out) != 1 {
			t.Errorf("%s: %d %s, want %d %s", tc.name, w.Code, w.Body, tc.status, tc.code)
		}
	}
}

type obj = map[string]any
