package oidc

import (
	"strings"
	"testing"
	"time"
)

const goodConfig = `
issuers:
  - issuer: https://login.example.com/
    audience: af-callers
    algorithms: [RS256, ES256]
    clock_skew: 10s
    callers: {tenant_claim: org, principal_claim: sub, agent_claim: azp, subject_claim: customer, subject_type: account}
  - issuer: https://login.example.com/
    audience: af-approvers
    algorithms: [RS256]
    required_amr: [mfa]
    approvers:
      tenant: prod
      principal_claim: sub
      roles_claim: groups
      roles:
        finance: {routes: [finance, quarantine]}
        admins: {policy_admin: true}
`

func TestLoad(t *testing.T) {
	cfg, err := Load([]byte(goodConfig))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Issuers) != 2 || *cfg.Issuers[0].ClockSkew != 10*time.Second || !cfg.Issuers[1].Approvers.Roles["admins"].PolicyAdmin {
		t.Errorf("config = %+v", cfg)
	}
}

func TestLoadRefuses(t *testing.T) {
	for _, tc := range []struct{ name, old, new, want string }{
		{"unknown key", "clock_skew: 10s", "clockskew: 10s", "clockskew"},
		{"repeated key", "clock_skew: 10s", "audience: x", "audience"},
		{"key without a value", "[mfa]", "", "no value"},
		{"HMAC", "[RS256]", "[HS256]", "algorithms"},
		{"none", "[RS256]", "[none]", "algorithms"},
		{"no algorithm", "[RS256]", "[]", "algorithms"},
		{"skew", "10s", "61s", "clock_skew"},
		{"skew without a unit", "10s", "10", ""},
		{"same audience", "af-approvers", "af-callers", "audience"},
		{"other principal_claim", "principal_claim: sub\n", "principal_claim: email\n", "own action"},
		{"http", "issuer: https://login.example.com/\n    audience: af-callers", "issuer: http://login.example.com/\n    audience: af-callers", "https"},
		{"password in the URL", "[RS256]\n", "[RS256]\n    jwks_url: https://u:geheim@login.example.com/k\n", "jwks_url"},
		{"no tenant", "tenant: prod", "", "tenant"},
		{"two tenants", "tenant: prod", "tenant: prod\n      tenant_claim: org", "tenant"},
		{"tenant that is no id", "tenant: prod", "tenant: '*'", "tenant"},
		{"no roles claim", "roles_claim: groups", "", "roles_claim"},
		{"role without a right", "{policy_admin: true}", "{routes: []}", "no right"},
		{"both uses in one entry", "    required_amr: [mfa]\n", "    callers: {tenant: prod, principal_claim: sub}\n", "either callers or approvers"},
		{"two documents", "issuers:", "---\nissuers: []\n---\nissuers:", "single"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := strings.Replace(goodConfig, tc.old, tc.new, 1)
			if text == goodConfig {
				t.Fatal("nothing was replaced")
			}
			_, err := Load([]byte(text))
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "geheim") {
				t.Errorf("error = %v, want one about %q", err, tc.want)
			}
		})
	}
	for _, text := range []string{"", "issuers: []", "issuers:"} {
		if _, err := Load([]byte(text)); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
	// Whose tokens they are must be clear across issuers, too.
	other := strings.Replace(goodConfig, "issuer: https://login.example.com/\n    audience: af-approvers", "issuer: https://other.example.com\n    audience: af-callers", 1)
	if _, err := Load([]byte(other)); err == nil || !strings.Contains(err.Error(), "audience") {
		t.Errorf("one audience for both uses: %v", err)
	}
}
