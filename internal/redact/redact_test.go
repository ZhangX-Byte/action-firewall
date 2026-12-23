package redact

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func TestTextAndJSONRedaction(t *testing.T) {
	realID, err := identity.RandomID("apr_")
	if err != nil {
		t.Fatal(err)
	}
	signedTok, err := staging.IssueApprovalToken([]byte("0123456789abcdef0123456789abcdef"), staging.ApprovalClaims{
		TokenID: realID, TenantID: "t1", ActionID: "a1", RouteID: "finance",
		ActionHash: strings.Repeat("a", 64), PolicyVersion: "v1", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	realHash := staging.TokenHash(signedTok)

	in := `Bearer sk-supersecret123456 root:pw123@tcp(mysql:3306)/action_firewall password=mysecretpass`
	got := Text(in)
	for _, leak := range []string{"sk-supersecret123456", "pw123", "mysecretpass"} {
		if strings.Contains(got, leak) {
			t.Fatalf("redacted text leaked %q: %s", leak, got)
		}
	}

	raw := json.RawMessage(`{"ok":true,"token_id":"` + realID + `","token_hash":"` + realHash + `","api_key":"secret-val","note":"Bearer xyz123456789"}`)
	out := string(JSON(raw))
	if strings.Contains(out, "secret-val") || strings.Contains(out, "xyz123456789") {
		t.Fatalf("redacted JSON leaked secret: %s", out)
	}
	if !strings.Contains(out, `"token_id":"`+realID+`"`) || !strings.Contains(out, `"token_hash":"`+realHash+`"`) {
		t.Fatalf("valid real token references were unexpectedly stripped: %s", out)
	}

	// Forged / non-conforming values stuffed into token_id or token_hash MUST be redacted.
	forged := json.RawMessage(`{"token_id":"` + signedTok + `","token_hash":"not-a-sha256","nested":{"token_id":"Bearer sk-evil12345678","token_hash":"` + realID + `"}}`)
	forgedOut := string(JSON(forged))
	for _, leak := range []string{signedTok, "not-a-sha256", "sk-evil12345678", realID} {
		if strings.Contains(forgedOut, leak) {
			t.Fatalf("malformed token_id/token_hash leaked %q: %s", leak, forgedOut)
		}
	}
	if strings.Count(forgedOut, `"[REDACTED]"`) != 4 {
		t.Fatalf("expected all 4 malformed token refs redacted, got: %s", forgedOut)
	}
}

func TestFreeTextTokenPatternsAndWhitelist(t *testing.T) {
	realID, err := identity.RandomID("apr_")
	if err != nil {
		t.Fatal(err)
	}
	signedTok, err := staging.IssueApprovalToken([]byte("0123456789abcdef0123456789abcdef"), staging.ApprovalClaims{
		TokenID: realID, TenantID: "t1", ActionID: "a1", RouteID: "finance",
		ActionHash: strings.Repeat("a", 64), PolicyVersion: "v1", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	realHash := staging.TokenHash(signedTok)

	cases := []struct {
		name string
		in   string
		want string
	}{
		{"approval_token eq", "bad approval_token=af_syn_approval_secret_999!", "bad approval_token=[REDACTED]"},
		{"approval_token colon", "approval_token: af_syn_approval_secret_999", "approval_token: [REDACTED]"},
		{"approval_token json", `{"approval_token":"af_syn_approval_secret_999"}`, `{"approval_token":"[REDACTED]"}`},
		{"approval_token real id value still redacted", "approval_token=" + realID, "approval_token=[REDACTED]"},
		{"real signed token bare", "leaked " + signedTok + " inline", "leaked [REDACTED] inline"},
		{"real signed token in token_id field", `{"token_id":"` + signedTok + `"}`, `{"token_id":"[REDACTED]"}`},
		{"non-hex apr token bare", "apr_live_secret_1234567890", "[REDACTED]"},
		{"real apr id with suffix redacted", realID + ".extra", "[REDACTED]"},
		{"access_token eq", "access_token=abc_live_tok_123", "access_token=[REDACTED]"},
		{"refresh_token colon", "refresh_token: rft_987654321", "refresh_token: [REDACTED]"},
		{"id_token json", `{"id_token":"eyJhbGciOi.fake.sig"}`, `{"id_token":"[REDACTED]"}`},
		{"session_token eq", "session_token=sess_xyz_456", "session_token=[REDACTED]"},
		{"api_token eq", "api_token=tok_abc_789", "api_token=[REDACTED]"},
		{"client_secret json", `{"client_secret":"cs_super_secret"}`, `{"client_secret":"[REDACTED]"}`},
		{"single quoted", `approval_token='my_tok_val'`, `approval_token='[REDACTED]'`},
		{"bare synthetic marker", "leaked af_syn_approval_secret_999 inline", "leaked [REDACTED] inline"},
		{"real token_id bare", "ref " + realID + " denied", "ref " + realID + " denied"},
		{"whitelist real eq", "token_id=" + realID + " token_hash=" + realHash, "token_id=" + realID + " token_hash=" + realHash},
		{"whitelist real json", `{"token_id":"` + realID + `","token_hash":"` + realHash + `"}`, `{"token_id":"` + realID + `","token_hash":"` + realHash + `"}`},
		{"mixed json keeps real whitelist", `{"token_id":"` + realID + `","token_hash":"` + realHash + `","approval_token":"` + signedTok + `"}`, `{"token_id":"` + realID + `","token_hash":"` + realHash + `","approval_token":"[REDACTED]"}`},
		{"malformed short token_id redacted", `{"token_id":"apr_safe","token_hash":"hash_safe"}`, `{"token_id":"[REDACTED]","token_hash":"[REDACTED]"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Text(tc.in)
			if got != tc.want {
				t.Fatalf("Text(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestJSONKeepsNumbers(t *testing.T) {
	const amounts = `{"amount":9007199254740993,"rate":0.10,"rows":[18446744073709551615,1e2]}`
	if got := string(JSON(json.RawMessage(amounts))); got != amounts {
		t.Fatalf("got %s", got)
	}
	if got := string(JSON(json.RawMessage(`{"a":1} trailing`))); got[0] != '"' {
		t.Fatalf("invalid JSON passed as %s", got)
	}
}
