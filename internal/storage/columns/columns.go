// Package columns shapes free text for the VARCHAR columns of action_intents,
// so that every store keeps exactly the same value.
package columns

import (
	"strings"

	"action-firewall/internal/redact"
)

// VARCHAR lengths count characters, not bytes.
const (
	maxFailureReason = 128
	maxReviewReason  = 256
)

// FailureReason returns text as stored in action_intents.failure_reason.
func FailureReason(text string) string { return clean(text, maxFailureReason) }

// ReviewReason returns text as stored in action_intents.quarantine_review_reason.
func ReviewReason(text string) string { return clean(text, maxReviewReason) }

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
