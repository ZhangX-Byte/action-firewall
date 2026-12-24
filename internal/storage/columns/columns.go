// Package columns shapes and checks values for the columns of the migrations, so
// that every store keeps, and refuses, exactly the same.
package columns

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/redact"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// VARCHAR lengths count characters, not bytes.
const (
	maxFailureReason = 128
	maxReviewReason  = 256
	maxEvidenceRef   = 256
	maxLastError     = 512
	maxReason        = 512
	maxSearchText    = 128

	maxFactSnapshotBytes = 16 << 10
	// MySQL refuses JSON that is nested deeper.
	maxJSONDepth = 100
)

// FailureReason returns text as stored in action_intents.failure_reason.
func FailureReason(text string) string { return clean(text, maxFailureReason) }

// ReviewReason returns text as stored in action_intents.quarantine_review_reason.
func ReviewReason(text string) string { return clean(text, maxReviewReason) }

// EvidenceRef returns text as stored in action_intents.manual_resolve_evidence_ref.
func EvidenceRef(text string) string { return clean(text, maxEvidenceRef) }

// Reason returns text as stored with a reassignment, a delegation or a verification.
func Reason(text string) string { return clean(strings.TrimSpace(text), maxReason) }

// LastError returns text as stored in outbox_events.last_error.
func LastError(text string) string { return clean(text, maxLastError) }

// SearchText returns text as stored in the search columns of audit_events. A
// filter has to pass through it too.
func SearchText(text string) string {
	return truncate(strings.ToValidUTF8(text, "\uFFFD"), maxSearchText)
}

// clean redacts before it truncates: a secret cut in half would no longer be
// recognized. MySQL refuses invalid UTF-8, and a state change must not fail
// because of its explanation.
func clean(text string, maxChars int) string {
	return truncate(strings.ToValidUTF8(redact.Text(text), "\uFFFD"), maxChars)
}

func truncate(s string, maxChars int) string {
	n := 0
	for i := range s {
		if n == maxChars {
			return s[:i]
		}
		n++
	}
	return s
}

// JSON returns redacted JSON that every store can keep, nil for nothing. The
// downstream chooses the shape of its answers, and an odd one must not prevent
// that the result is stored.
func JSON(raw json.RawMessage) json.RawMessage {
	cleaned := redact.JSON(raw)
	if len(cleaned) == 0 || StorableJSON(cleaned) {
		return cleaned
	}
	return omitted(cleaned)
}

// FactSnapshot is JSON with a size limit.
func FactSnapshot(raw json.RawMessage) json.RawMessage {
	cleaned := JSON(raw)
	if len(cleaned) > maxFactSnapshotBytes {
		return omitted(cleaned)
	}
	return cleaned
}

func omitted(raw json.RawMessage) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"_truncated": true, "bytes": len(raw)})
	return b
}

// Escapes that stand for a character: a backslash, or a surrogate pair.
var pairedEscape = regexp.MustCompile(`\\\\|\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}`)
var surrogateEscape = regexp.MustCompile(`\\u[dD][89a-fA-F]`)

// StorableJSON reports whether a JSON column accepts raw: UTF-8 without half
// surrogate pairs, nested at most 100 levels deep, and without numbers that a
// double cannot hold.
func StorableJSON(raw json.RawMessage) bool {
	if !json.Valid(raw) || !utf8.Valid(raw) || surrogateEscape.Match(pairedEscape.ReplaceAll(raw, []byte("x"))) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	depth := 0
	for {
		token, err := dec.Token()
		if err != nil {
			return err == io.EOF
		}
		switch v := token.(type) {
		case json.Delim:
			if v == ']' || v == '}' {
				depth--
			} else if depth++; depth > maxJSONDepth {
				return false
			}
		case json.Number:
			if _, err := strconv.ParseFloat(v.String(), 64); err != nil {
				return false
			}
		}
	}
}

var (
	asciiIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,128}$`)
	hex64Pattern   = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

func ValidASCIIID(v string) bool { return asciiIDPattern.MatchString(v) }
func ValidHex64(v string) bool   { return hex64Pattern.MatchString(v) }

func ValidUTF8ID(v string) bool {
	if v == "" || len(v) > 128 || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// ValidPerson reports whether an utf8mb4 column of 128 characters keeps the name of a
// person, such as an approver, as it is. MySQL would replace invalid UTF-8.
func ValidPerson(v string) bool {
	return v != "" && utf8.ValidString(v) && utf8.RuneCountInString(v) <= 128 && !strings.ContainsFunc(v, unicode.IsControl)
}

// ValidASCII reports whether an ascii column of the given length accepts v.
func ValidASCII(v string, maxLen int) bool {
	return len(v) <= maxLen && !strings.ContainsFunc(v, func(r rune) bool { return r > unicode.MaxASCII })
}

// CheckPage checks the limit of a read that has no default.
func CheckPage(limit int) error {
	if limit <= 0 || limit > ports.MaxBatch {
		return fmt.Errorf("%w: limit must be between 1 and %d", ports.ErrInvalidInput, ports.MaxBatch)
	}
	return nil
}

// ListLimit is the page size of a list for the console.
func ListLimit(limit int) int {
	if limit <= 0 {
		return 50
	}
	return min(limit, 200)
}

// SearchLimit is the page size of an audit search.
func SearchLimit(limit int) int {
	if limit <= 0 {
		return 100
	}
	return min(limit, 1000)
}

// CheckIntent checks what the submitter of a new action provides.
func CheckIntent(it staging.Intent) error {
	for _, c := range []struct {
		ok      bool
		problem string
	}{
		{ValidUTF8ID(it.TenantID), "invalid tenant_id"},
		{ValidASCIIID(it.ActionID), "invalid action_id"},
		{ValidUTF8ID(it.ActorID), "invalid actor_id"},
		{it.SubjectID == "" || ValidUTF8ID(it.SubjectID), "invalid subject_id"},
		{ValidASCIIID(it.ToolName), "invalid tool_name"},
		{ValidHex64(it.IdempotencyKey), "idempotency_key must be 64 hex characters"},
		{it.NonceHash == "" || ValidHex64(it.NonceHash), "nonce_hash must be 64 hex characters"},
		{ValidHex64(it.ActionHash), "action_hash must be 64 hex characters"},
		{ValidASCIIID(it.PolicyVersion), "invalid policy_version"},
		{StorableJSON(it.ActionPayload) && !it.ExpiresAt.IsZero(), "missing or unusable action_payload or expires_at"},
	} {
		if !c.ok {
			return fmt.Errorf("%w: %s", ports.ErrInvalidInput, c.problem)
		}
	}
	return nil
}
