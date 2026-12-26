// Package oidc turns signed tokens of OpenID Connect issuers into the identities of
// ADR 0001 section 11, "Sign-in with OIDC". Neither a token nor a claim is ever part
// of an error or a log line.
package oidc

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"go.yaml.in/yaml/v3"
)

const (
	DefaultClockSkew = 30 * time.Second
	MaxClockSkew     = 60 * time.Second

	maxConfigBytes = 1 << 20
	maxNameBytes   = 256
)

// Config is the file named by ACTION_FIREWALL_OIDC_CONFIG.
type Config struct {
	Issuers []Issuer `yaml:"issuers"`
}

// Issuer is one use of one issuer: an audience whose tokens are either those of callers
// or those of approvers. An issuer that serves both is listed twice.
type Issuer struct {
	Issuer      string         `yaml:"issuer"`
	Audience    string         `yaml:"audience"`
	Algorithms  []string       `yaml:"algorithms"`
	JWKSURL     string         `yaml:"jwks_url"` // empty: from the discovery document
	ClockSkew   *time.Duration `yaml:"clock_skew"`
	RequiredAMR []string       `yaml:"required_amr"` // a token needs all of them
	Callers     *Callers       `yaml:"callers"`
	Approvers   *Approvers     `yaml:"approvers"`
	SignIn      *SignIn        `yaml:"sign_in"`
}

type Callers struct {
	Tenant         string `yaml:"tenant"`
	TenantClaim    string `yaml:"tenant_claim"`
	PrincipalClaim string `yaml:"principal_claim"`
	PrincipalType  string `yaml:"principal_type"` // default "user"
	AgentClaim     string `yaml:"agent_claim"`
	SubjectClaim   string `yaml:"subject_claim"`
	SubjectType    string `yaml:"subject_type"` // default "subject"; part of the key of a usage limit
}

type Approvers struct {
	Tenant         string          `yaml:"tenant"`
	TenantClaim    string          `yaml:"tenant_claim"`
	PrincipalClaim string          `yaml:"principal_claim"`
	RolesClaim     string          `yaml:"roles_claim"`
	Roles          map[string]Role `yaml:"roles"`
}

type Role struct {
	Routes      []string `yaml:"routes"`
	PolicyAdmin bool     `yaml:"policy_admin"`
	WatchAdmin  bool     `yaml:"watch_admin"`
}

// LoadFile reads and checks a configuration.
func LoadFile(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return Config{}, err
	}
	cfg, err := Load(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Load checks the text of a configuration. Its error names every mistake.
func Load(data []byte) (Config, error) {
	if len(data) > maxConfigBytes {
		return Config{}, fmt.Errorf("is larger than %d bytes", maxConfigBytes)
	}
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); errors.Is(err, io.EOF) {
		return Config{}, errors.New("is empty")
	} else if err != nil {
		return Config{}, err
	}
	if dec.Decode(new(yaml.Node)) != io.EOF {
		return Config{}, errors.New("must be a single YAML document")
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return Config{}, err
	}
	if err := noNulls(&root); err != nil {
		return Config{}, err
	}
	return cfg, cfg.Check()
}

// A key without a value looks like a setting and would count as none.
func noNulls(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null" {
		return fmt.Errorf("line %d: a key has no value", n.Line)
	}
	for _, child := range n.Content {
		if err := noNulls(child); err != nil {
			return err
		}
	}
	return nil
}

func (c Config) Check() error {
	if len(c.Issuers) == 0 {
		return errors.New("issuers: must name an issuer")
	}
	var errs []error
	for i, is := range c.Issuers {
		failf := func(format string, args ...any) {
			errs = append(errs, fmt.Errorf("issuers[%d].%w", i, fmt.Errorf(format, args...)))
		}
		is.check(failf)
		for j, other := range c.Issuers[:i] {
			if is.Audience == other.Audience && (is.Issuer == other.Issuer || (is.Callers == nil) != (other.Callers == nil)) {
				// Otherwise a caller could approve with the own token.
				failf("audience: is that of issuers[%d], too; callers and approvers, and every use of one issuer, need their own", j)
			}
			if is.SignIn != nil && other.SignIn != nil && is.SignIn.Name == other.SignIn.Name {
				failf("sign_in.name: is that of issuers[%d], too; nobody could tell the buttons apart", j)
			}
			if is.Issuer != other.Issuer {
				continue
			}
			if is.principalClaim() != other.principalClaim() {
				failf("principal_claim: must be that of issuers[%d], which has the same issuer; otherwise nobody could tell that a requester approves the own action", j)
			}
			if is.JWKSURL != other.JWKSURL {
				failf("jwks_url: must be that of issuers[%d], which has the same issuer", j)
			}
		}
	}
	return errors.Join(errs...)
}

func (is Issuer) principalClaim() string {
	switch {
	case is.Callers != nil:
		return is.Callers.PrincipalClaim
	case is.Approvers != nil:
		return is.Approvers.PrincipalClaim
	}
	return ""
}

func (is Issuer) check(failf func(string, ...any)) {
	if u, err := safeURL(is.Issuer); err != nil {
		failf("issuer: %w", err)
	} else if u.RawQuery != "" || u.ForceQuery {
		failf("issuer: must not have a query")
	}
	if is.JWKSURL != "" {
		if _, err := safeURL(is.JWKSURL); err != nil {
			failf("jwks_url: %w", err)
		}
	}
	if !validName(is.Audience) {
		failf("audience: is required, with at most %d bytes", maxNameBytes)
	}
	if len(is.Algorithms) == 0 {
		failf("algorithms: must name %s or %s", algRS256, algES256)
	}
	for i, alg := range is.Algorithms {
		if alg != algRS256 && alg != algES256 {
			failf("algorithms: %q is not supported, only %s and %s", alg, algRS256, algES256)
		} else if slices.Contains(is.Algorithms[:i], alg) {
			failf("algorithms: %s is named twice", alg)
		}
	}
	if s := is.ClockSkew; s != nil && *s != 0 && (*s < time.Second || *s > MaxClockSkew) {
		failf("clock_skew: must be 0s or from 1s to %s, not %s", MaxClockSkew, *s)
	}
	if is.RequiredAMR != nil && len(is.RequiredAMR) == 0 {
		failf("required_amr: must name a method or be left out")
	}
	for _, method := range is.RequiredAMR {
		if !validName(method) {
			failf("required_amr: %q is not the name of a method", method)
		}
	}
	is.checkSignIn(failf)
	switch {
	case (is.Callers == nil) == (is.Approvers == nil):
		failf("callers: an entry has either callers or approvers; list the issuer twice, with two audiences, for both")
	case is.Callers != nil:
		c := is.Callers
		checkTenant(failf, "callers", c.Tenant, c.TenantClaim)
		checkClaim(failf, "callers.principal_claim", c.PrincipalClaim, true)
		checkClaim(failf, "callers.agent_claim", c.AgentClaim, false)
		checkClaim(failf, "callers.subject_claim", c.SubjectClaim, false)
		if c.PrincipalType != "" && !envelope.ValidIdentifier(c.PrincipalType) {
			failf("callers.principal_type: %q is not an identifier", c.PrincipalType)
		}
		if c.SubjectType != "" && (!envelope.ValidIdentifier(c.SubjectType) || c.SubjectClaim == "") {
			failf("callers.subject_type: must be an identifier next to a subject_claim")
		}
	default:
		a := is.Approvers
		checkTenant(failf, "approvers", a.Tenant, a.TenantClaim)
		checkClaim(failf, "approvers.principal_claim", a.PrincipalClaim, true)
		checkClaim(failf, "approvers.roles_claim", a.RolesClaim, true)
		if len(a.Roles) == 0 {
			failf("approvers.roles: must name a role")
		}
		for name, role := range a.Roles {
			if !validName(name) {
				failf("approvers.roles: %q is not the name of a role", name)
			}
			if len(role.Routes) == 0 && !role.PolicyAdmin && !role.WatchAdmin {
				failf("approvers.roles.%s: gives no right", name)
			}
			for _, route := range role.Routes {
				if route != "*" && !envelope.ValidIdentifier(route) {
					failf("approvers.roles.%s.routes: %q is not a route", name, route)
				}
			}
		}
	}
}

func checkTenant(failf func(string, ...any), use, tenant, claim string) {
	switch {
	case (tenant == "") == (claim == ""):
		failf("%s: needs either tenant or tenant_claim", use)
	case tenant != "" && !envelope.ValidIdentifier(tenant):
		failf("%s.tenant: %q is not an identifier", use, tenant)
	case claim != "":
		checkClaim(failf, use+".tenant_claim", claim, true)
	}
}

func checkClaim(failf func(string, ...any), key, claim string, required bool) {
	if claim == "" && !required {
		return
	}
	if !validName(claim) {
		failf("%s: must be the name of a claim", key)
	}
}

func validName(s string) bool {
	return s != "" && len(s) <= maxNameBytes && strings.TrimSpace(s) == s && printable(s)
}

// safeURL refuses what could send a request in clear text over a network.
func safeURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" ||
		u.Scheme != "https" && !(u.Scheme == "http" && loopback(u.Hostname())) {
		// It is not repeated, because it may contain a password.
		return nil, errors.New("must be an https URL without credentials and fragment (http only for loopback)")
	}
	return u, nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}
