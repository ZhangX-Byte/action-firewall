package columns

import (
	"encoding/json"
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

func TestJSONIsAlwaysStorable(t *testing.T) {
	arrays := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	for _, tc := range []struct {
		name, in string
		kept     bool
	}{
		{"object", `{"a":[1,2.5,"x",null]}`, true},
		{"deepest", arrays(100), true},
		{"too deep", arrays(101), false},
		{"largest number", `1e308`, true},
		{"too large a number", `1e309`, false},
		{"many digits", `123456789012345678901234567890`, true},
		{"surrogate pair", `"\ud83d\ude00"`, true},
		{"half a pair", `"\ud800"`, false},
		{"escaped backslash", `"\\ud800"`, true},
	} {
		if got := StorableJSON(json.RawMessage(tc.in)); got != tc.kept {
			t.Errorf("StorableJSON(%s) = %v, want %v", tc.name, got, tc.kept)
		}
		if got := JSON(json.RawMessage(tc.in)); !StorableJSON(got) {
			t.Errorf("JSON(%s) = %.80s, which cannot be stored", tc.name, got)
		}
	}
	if got := JSON(nil); len(got) != 0 {
		t.Errorf("JSON(nil) = %s", got)
	}
	if got := JSON(json.RawMessage(`{"password":"af_syn_secret_123456"}`)); strings.Contains(string(got), "af_syn") {
		t.Errorf("a secret was kept: %s", got)
	}
	big := json.RawMessage(`{"a":"` + strings.Repeat("x", 17<<10) + `"}`)
	if got := FactSnapshot(big); !strings.Contains(string(got), `"_truncated":true`) {
		t.Errorf("a snapshot of 17 KiB was stored as %.80s", got)
	}
}

func TestSearchTextIsPlain(t *testing.T) {
	if got := SearchText(strings.Repeat("审", 200)); got != strings.Repeat("审", 128) {
		t.Errorf("kept %d characters, want 128", utf8.RuneCountInString(got))
	}
	// It must find what the payload says, so it does not redact.
	if in := "approval_token=af_syn_x"; SearchText(in) != in {
		t.Errorf("SearchText changed %q to %q", in, SearchText(in))
	}
}
