package oidc

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestWatchAdminOIDCRoleSeparation(t *testing.T) {
	const cfgYAML = `
issuers:
  - issuer: https://login.example.com
    jwks_url: https://login.example.com/keys
    audience: af-approvers
    algorithms: [RS256]
    approvers:
      tenant_claim: org
      principal_claim: sub
      roles_claim: groups
      roles:
        watch_only:
          watch_admin: true
        policy_only:
          policy_admin: true
        route_only:
          routes: ["*"]
        dual_admin:
          policy_admin: true
          watch_admin: true
`
	cfg, err := Load([]byte(cfgYAML))
	if err != nil {
		t.Fatalf("Load watch_admin OIDC config: %v", err)
	}
	keys := text(obj{"keys": []any{rsaJWK("rsa", rsaKey())}})
	p, err := New(cfg, Options{
		Now: func() time.Time { return fuzzNow },
		Log: slog.New(slog.DiscardHandler),
		Client: &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(keys)), Request: r}, nil
		})},
	})
	if err != nil {
		t.Fatalf("New provider: %v", err)
	}

	authRole := func(group string) (bool, bool, []string) {
		t.Helper()
		claims := text(obj{
			"iss":    "https://login.example.com",
			"aud":    "af-approvers",
			"sub":    "sec_lead",
			"org":    "tenant_a",
			"groups": []string{group},
			"iat":    fuzzNow.Unix(),
			"exp":    fuzzNow.Add(5 * time.Minute).Unix(),
		})
		id, err := p.AuthenticateApprover(context.Background(), "Bearer "+sign(fuzzHeader, claims, rsaKey()))
		if err != nil {
			t.Fatalf("AuthenticateApprover(%s): %v", group, err)
		}
		return id.PolicyAdmin, id.WatchAdmin, id.AllowedRoutes
	}

	// 1. Watch-only role grants WatchAdmin without PolicyAdmin or approval routes.
	if pol, wat, routes := authRole("watch_only"); pol || !wat || len(routes) != 0 {
		t.Fatalf("watch_only = policy:%v watch:%v routes:%v", pol, wat, routes)
	}
	// 2. PolicyAdmin does NOT automatically grant WatchAdmin.
	if pol, wat, routes := authRole("policy_only"); !pol || wat || len(routes) != 0 {
		t.Fatalf("policy_only = policy:%v watch:%v routes:%v", pol, wat, routes)
	}
	// 3. Wildcard routes (*) do NOT automatically grant WatchAdmin or PolicyAdmin.
	if pol, wat, routes := authRole("route_only"); pol || wat || len(routes) != 1 || routes[0] != "*" {
		t.Fatalf("route_only = policy:%v watch:%v routes:%v", pol, wat, routes)
	}
	// 4. Dual configuration grants both explicitly.
	if pol, wat, _ := authRole("dual_admin"); !pol || !wat {
		t.Fatalf("dual_admin = policy:%v watch:%v", pol, wat)
	}
}
