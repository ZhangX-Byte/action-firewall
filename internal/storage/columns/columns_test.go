package columns

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestReasonsAreTruncatedByCharacter(t *testing.T) {
	for _, char := range []string{"a", "é", "审", "🏥"} {
		for _, tc := range []struct {
			name  string
			clean func(string) string
			limit int
		}{
			{"FailureReason", FailureReason, 128},
			{"ReviewReason", ReviewReason, 256},
		} {
			exact := strings.Repeat(char, tc.limit)
			for _, in := range []string{exact, exact + char, strings.Repeat(char, 5*tc.limit)} {
				if got := tc.clean(in); got != exact {
					t.Errorf("%s(%d x %q) kept %d characters, want %d", tc.name, utf8.RuneCountInString(in), char,
						utf8.RuneCountInString(got), tc.limit)
				}
			}
			short := strings.Repeat(char, tc.limit-1)
			if got := tc.clean(short); got != short {
				t.Errorf("%s changed a text below the limit to %q", tc.name, got)
			}
		}
	}
	if got := FailureReason(""); got != "" {
		t.Errorf("FailureReason(\"\") = %q", got)
	}
}

func TestReasonsAreRedactedBeforeTruncation(t *testing.T) {
	const secret = "af_syn_reason_secret_123456"
	got := FailureReason(strings.Repeat("x", 100) + " approval_token=" + secret)
	if strings.Contains(got, "af_syn") {
		t.Fatalf("a truncated secret survived redaction: %q", got)
	}
}

func TestReasonsAreValidUTF8(t *testing.T) {
	if got := FailureReason("bank said \xe5\xae no"); got != "bank said \uFFFD no" {
		t.Fatalf("invalid bytes were kept: %q", got)
	}
}
