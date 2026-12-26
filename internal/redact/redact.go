// Package redact provides uniform defense-in-depth scrubbing of sensitive
// values (bearer tokens, DSNs, credentials, passwords, secret assignments)
// across audit logs, execution results, CSV exports, and API error responses.
package redact

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

const Marker = "[REDACTED]"

var (
	tokenIDRe     = regexp.MustCompile(`^apr_[0-9a-f]{32}$`)
	tokenHashRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	bearerRe      = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._~+/=-]{4,}`)
	signedTokenRe = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]{10,})?\b`)
	dsnRe         = regexp.MustCompile(`(?i)[a-z0-9_.-]+:[^@\s"']+@(?:tcp|unix)\([^)]+\)/[^\s"']*`)
	// Matches key=val, key: val, and JSON "key":"val" for sensitive keys including
	// approval_token, *_token (token_id / token_hash preserved only when format-valid),
	// *_secret, etc.
	kvSecretRe   = regexp.MustCompile(`(?i)(["']?)(token_id|token_hash|[a-z0-9_.-]*(?:password|passwd|secret|api[_-]?key|apikey|credential|authorization|dsn|token))(["']?)(\s*[:=]\s*)(?:"([^"]*)"|'([^']*)'|([^\s,;&"'}]+))`)
	keyPrefixRe  = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{8,}|af_live_[A-Za-z0-9_-]{8,}|af_syn_[A-Za-z0-9_-]{4,}|apr_[A-Za-z0-9._-]{16,})\b`)
	urlCredRe    = regexp.MustCompile(`(?i)(https?|mysql|postgres|redis)://[^/\s:@]+:[^/\s@]+@`)
	sensitiveKey = []string{"token", "secret", "authorization", "dsn", "password", "passwd", "credential", "api_key", "apikey"}
)

// IsValidTokenRef reports whether key is token_id or token_hash and val
// strictly matches its non-sensitive reference format:
//   - token_id:   ^apr_[0-9a-f]{32}$
//   - token_hash: ^[0-9a-f]{64}$
func IsValidTokenRef(key, val string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "token_id":
		return tokenIDRe.MatchString(val)
	case "token_hash":
		return tokenHashRe.MatchString(val)
	default:
		return false
	}
}

// Text scrubs sensitive substrings from free text (comments, reasons, errors).
func Text(s string) string {
	if s == "" {
		return ""
	}
	s = bearerRe.ReplaceAllString(s, "Bearer "+Marker)
	// DSNs and URLs require a literal colon. Secret assignments require
	// either ':' or '='. Keep the standalone credential checks unconditional.
	if strings.Contains(s, ":") {
		s = dsnRe.ReplaceAllString(s, Marker)
		s = urlCredRe.ReplaceAllString(s, "${1}://"+Marker+"@")
	}
	if strings.ContainsAny(s, ":=") {
		s = redactAssignments(s)
	}
	s = signedTokenRe.ReplaceAllString(s, Marker)
	s = keyPrefixRe.ReplaceAllStringFunc(s, func(match string) string {
		if tokenIDRe.MatchString(match) {
			return match
		}
		return Marker
	})
	return s
}

func redactAssignments(s string) string {
	return kvSecretRe.ReplaceAllStringFunc(s, func(match string) string {
		parts := kvSecretRe.FindStringSubmatch(match)
		if len(parts) < 5 {
			return match
		}
		key := parts[2]
		rawVal := parts[5]
		if rawVal == "" {
			rawVal = parts[6]
		}
		if rawVal == "" {
			rawVal = parts[7]
		}
		// Whitelisted token_id / token_hash are preserved ONLY when they
		// strictly match their non-sensitive reference format.
		if !IsSensitiveKey(key) && IsValidTokenRef(key, rawVal) {
			return match
		}
		openQ, closeQ, sep := parts[1], parts[3], parts[4]
		// Preserve JSON quoting when the match used quoted key and quoted value.
		if parts[5] != "" {
			return openQ + key + closeQ + sep + `"` + Marker + `"`
		}
		if parts[6] != "" {
			return openQ + key + closeQ + sep + `'` + Marker + `'`
		}
		return openQ + key + closeQ + sep + Marker
	})
}

// IsSensitiveKey reports whether a JSON object key names a sensitive value.
// token_id and token_hash are explicitly whitelisted as safe references.
func IsSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "token_id" || lower == "token_hash" {
		return false
	}
	for _, pat := range sensitiveKey {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// Value recursively scrubs sensitive object keys and text patterns inside
// decoded JSON values.
func Value(v any) any {
	switch cur := v.(type) {
	case string:
		return Text(cur)
	case map[string]any:
		out := make(map[string]any, len(cur))
		for k, nested := range cur {
			lower := strings.ToLower(strings.TrimSpace(k))
			if lower == "token_id" || lower == "token_hash" {
				if s, ok := nested.(string); ok && IsValidTokenRef(lower, s) {
					out[k] = s
				} else {
					out[k] = Marker
				}
				continue
			}
			if IsSensitiveKey(k) {
				out[k] = Marker
				continue
			}
			out[k] = Value(nested)
		}
		return out
	case []any:
		out := make([]any, len(cur))
		for i, nested := range cur {
			out[i] = Value(nested)
		}
		return out
	default:
		return v
	}
}

// JSON scrubs raw JSON bytes, returning valid redacted JSON. Non-JSON payloads
// are replaced with a redacted string object. Numbers keep every digit: a reviewer
// must see exactly the amount that will be executed.
func JSON(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return nil
	}
	var decoded any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if !json.Valid(raw) || dec.Decode(&decoded) != nil {
		b, _ := json.Marshal(Text(string(raw)))
		return b
	}
	cleaned, err := json.Marshal(Value(decoded))
	if err != nil {
		return json.RawMessage(`"` + Marker + `"`)
	}
	return cleaned
}
