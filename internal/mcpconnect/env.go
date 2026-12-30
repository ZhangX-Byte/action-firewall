//go:build !js

// Package mcpconnect implements safe discovery, contract pinning, reversible
// client-config attachment, coverage diagnostics, and the local MCP proxy for
// connecting existing stdio and Streamable HTTP MCP Servers to Action Firewall.
package mcpconnect

import (
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/ZhangX-Byte/action-firewall/internal/local"
)

// dangerousEnvPrefixes and dangerousEnvNames are NEVER inherited by spawned
// upstream stdio MCP servers or allowed in upstream env allowlists (M6).
var dangerousEnvPrefixes = []string{
	"LD_",
	"DYLD_",
	"AF_",
	"_AF_INTERNAL_",
	"_AF_REAPER_",
	"ACTION_FIREWALL_",
	"PYTHON",
	"PERL5",
	"RUBY",
	"BASH_FUNC_",
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"ALL_PROXY",
	"http_proxy",
	"https_proxy",
	"all_proxy",
}

var dangerousEnvExact = map[string]bool{
	"BASH_ENV":            true,
	"ENV":                 true,
	"CDPATH":              true,
	"IFS":                 true,
	"NODE_OPTIONS":        true,
	"NODE_EXTRA_CA_CERTS": true,
	"GCONV_PATH":          true,
	"GETCONF_DIR":         true,
	"HOSTALIASES":         true,
	"LOCALDOMAIN":         true,
	"LOCPATH":             true,
	"MALLOC_TRACE":        true,
	"NIS_PATH":            true,
	"NLSPATH":             true,
	"RESOLV_HOST_CONF":    true,
	"RES_OPTIONS":         true,
	"TMPDIR_UNSAFE":       true,
	"ZDOTDIR":             true,
	"SSLKEYLOGFILE":       true,
}

var safeBaselineEnvNames = []string{
	"PATH",
	"HOME",
	"USER",
	"LOGNAME",
	"TMPDIR",
	"TEMP",
	"TMP",
	"LANG",
	"LC_ALL",
	"LC_CTYPE",
	"TERM",
	"TZ",
	"SYSTEMROOT",
	"SystemRoot",
	"COMSPEC",
	"ComSpec",
	"PATHEXT",
	"USERPROFILE",
}

// IsDangerousEnvName reports whether an environment variable name is blocked
// from being passed to upstream stdio MCP servers or used as a downstream token.
func IsDangerousEnvName(name string) bool {
	n := strings.TrimSpace(name)
	if n == "" {
		return true
	}
	upper := strings.ToUpper(n)
	if dangerousEnvExact[n] || dangerousEnvExact[upper] {
		return true
	}
	for _, p := range dangerousEnvPrefixes {
		if strings.HasPrefix(upper, strings.ToUpper(p)) {
			return true
		}
	}
	return false
}

// SanitizedUpstreamEnv builds a minimal, hardened environment slice for a
// spawned upstream stdio MCP server. It starts only from safe OS baseline
// variables and explicitly allowlisted non-dangerous env names, stripping
// dynamic-linker overrides, shell startup hooks, and all Action Firewall
// gateway/caller/console secrets.
func SanitizedUpstreamEnv(allowNames []string) []string {
	allowed := map[string]bool{}
	for _, k := range safeBaselineEnvNames {
		allowed[k] = true
	}
	for _, k := range allowNames {
		k = strings.TrimSpace(k)
		if k != "" && !IsDangerousEnvName(k) {
			allowed[k] = true
		}
	}
	out := make([]string, 0, len(allowed))
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if IsDangerousEnvName(k) {
			continue
		}
		if allowed[k] {
			out = append(out, kv)
		}
	}
	return out
}

// RedactArgsForDisplay masks argument values that look like secret flags so
// previews, status outputs, and logs never expose command-line secrets.
func RedactArgsForDisplay(args []string) []string {
	out := make([]string, len(args))
	maskNext := false
	for i, a := range args {
		if maskNext {
			out[i] = "[REDACTED]"
			maskNext = false
			continue
		}
		lower := strings.ToLower(a)
		if k, _, hasEq := strings.Cut(a, "="); hasEq {
			kl := strings.ToLower(k)
			if looksSecretKey(kl) {
				out[i] = k + "=[REDACTED]"
				continue
			}
		}
		if strings.HasPrefix(a, "-") && looksSecretKey(lower) {
			out[i] = a
			maskNext = true
			continue
		}
		out[i] = a
	}
	return out
}

// HasSecretArgs reports whether args contain secret-like flag values that
// would require redaction (P1-6).
func HasSecretArgs(args []string) bool {
	return !slices.Equal(args, RedactArgsForDisplay(args))
}

// RedactURLForDisplay removes embedded credentials, query strings, and
// fragments from a URL before printing, logging, or exposing in API responses.
func RedactURLForDisplay(raw string) (redacted string, hadSensitive bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "[INVALID_URL]", true
	}
	if u.User != nil {
		hadSensitive = true
		u.User = nil
	}
	if u.RawQuery != "" || strings.Contains(raw, "?") {
		hadSensitive = true
		u.RawQuery = ""
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		hadSensitive = true
		u.Fragment = ""
	}
	return u.String(), hadSensitive
}

// SanitizeBindingForDisplay returns a copy of an MCPBinding with all
// potentially sensitive command arguments and URL query/credential fragments
// redacted before serialization to CLI JSON, status, or local HTTP APIs (P1-6).
func SanitizeBindingForDisplay(b local.MCPBinding) local.MCPBinding {
	b.UpstreamArgs = RedactArgsForDisplay(b.UpstreamArgs)
	if b.UpstreamURL != "" {
		b.UpstreamURL, _ = RedactURLForDisplay(b.UpstreamURL)
	}
	if b.GatewayURL != "" {
		b.GatewayURL, _ = RedactURLForDisplay(b.GatewayURL)
	}
	b.OriginalNonSecretRaw = ""
	b.GatewayVerified = false
	b.GatewayVerifiedAt = nil
	b.GatewayCheckFingerprint = ""
	return b
}

func looksSecretKey(s string) bool {
	clean := strings.TrimLeft(strings.ToLower(strings.TrimSpace(s)), "-")
	if clean == "key" || clean == "auth" {
		return true
	}
	for _, kw := range []string{
		"token", "secret", "password", "passwd",
		"api-key", "apikey", "api_key",
		"access-key", "access_key", "accesskey",
		"private-key", "private_key", "privatekey",
		"signing-key", "signing_key",
		"auth-key", "auth_key", "authorization",
		"bearer", "credential",
	} {
		if strings.Contains(clean, kw) {
			return true
		}
	}
	return false
}
