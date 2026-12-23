package staging

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/keys"
)

var (
	oldSecret = []byte("01234567890123456789012345678901")
	newSecret = []byte("abcdefghijabcdefghijabcdefghijab")
	tokenTime = time.Date(2026, 1, 2, 3, 4, 4, 0, time.UTC)
)

// Issued by v0.5 with oldSecret.
const tokenV05 = "eyJqdGkiOiJhcHJfMSIsInRlbmFudF9pZCI6InRlbmFudF9hIiwiYWN0aW9uX2lkIjoiYWN0XzEiLCJyb3V0ZV9pZCI6ImZpbmFuY2UiLCJhY3Rpb25faGFzaCI6Imhhc2hfMSIs" +
	"InBvbGljeV92ZXJzaW9uIjoidjItMSIsInJvdW5kIjoyLCJleHAiOiIyMDI2LTAxLTAyVDAzOjA0OjA1WiJ9.9wrgMYiv0qwuBVFZHpzxK0pzJQ42jGfC8330G76pSRQ"

func claimsV05() ApprovalClaims {
	return ApprovalClaims{TokenID: "apr_1", TenantID: "tenant_a", ActionID: "act_1", RouteID: "finance", ActionHash: "hash_1",
		PolicyVersion: "v2-1", Round: 2, ExpiresAt: tokenTime.Add(time.Second)}
}

func ringOf(t *testing.T, current, previous []byte) *keys.Ring {
	t.Helper()
	ring, err := keys.NewRing(current, previous)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

func issue(t *testing.T, ring *keys.Ring) string {
	t.Helper()
	token, err := IssueApprovalTokenWith(ring, claimsV05())
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestApprovalTokenNamesItsKey(t *testing.T) {
	token := issue(t, ringOf(t, newSecret, oldSecret))
	want := claimsV05()
	want.KeyID = keys.ID(newSecret)
	if got, err := VerifyApprovalTokenWith(ringOf(t, newSecret, nil), token, tokenTime); err != nil || got != want {
		t.Fatalf("claims = %+v, %v", got, err)
	}
	// Without a ring the token is that of v0.5, whatever the claims say.
	if got, err := IssueApprovalToken(oldSecret, want); err != nil || got != tokenV05 {
		t.Errorf("token = %s, %v", got, err)
	}
	if _, err := IssueApprovalTokenWith(nil, want); err == nil {
		t.Error("a token was issued without a secret")
	}
}

func TestApprovalTokenRefusals(t *testing.T) {
	both := ringOf(t, newSecret, oldSecret)
	// signed makes a token that names any key and is signed with any secret.
	signed := func(kid any, secret []byte) string {
		raw, _ := json.Marshal(claimsV05())
		fields := map[string]any{}
		_ = json.Unmarshal(raw, &fields)
		fields["kid"] = kid
		raw, _ = json.Marshal(fields)
		payload := base64.RawURLEncoding.EncodeToString(raw)
		return payload + "." + sign(secret, payload)
	}
	if _, err := VerifyApprovalTokenWith(both, signed(keys.ID(oldSecret), oldSecret), tokenTime); err != nil {
		t.Fatalf("the helper of this test is wrong: %v", err)
	}
	payload, signature, _ := strings.Cut(tokenV05, ".")
	for name, token := range map[string]string{
		"id of the other secret":  signed(keys.ID(newSecret), oldSecret),
		"unknown id":              signed(keys.ID([]byte(strings.Repeat("x", 32))), newSecret),
		"id in capital letters":   signed(strings.ToUpper(keys.ID(newSecret)), newSecret),
		"id that is no text":      signed(7, newSecret),
		"list of ids":             signed([]string{keys.ID(newSecret)}, newSecret),
		"line break in signature": payload + "." + signature[:9] + "\n" + signature[9:],
		"no signature":            payload + ".",
		"no payload":              "." + signature,
		"empty":                   "",
	} {
		got, err := VerifyApprovalTokenWith(both, token, tokenTime)
		if !errors.Is(err, ErrInvalidToken) || got != (ApprovalClaims{}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if unknown := name == "unknown id" || name == "id in capital letters"; errors.Is(err, ErrUnknownKey) != unknown {
			t.Errorf("%s: %v does not say whether the key is known", name, err)
		}
	}
	if _, err := VerifyApprovalTokenWith(both, tokenV05, tokenTime.Add(time.Second)); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("an expired token was accepted: %v", err)
	}
	if _, err := VerifyApprovalTokenWith(nil, tokenV05, tokenTime); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("a token was accepted without a secret: %v", err)
	}
}

// Gateway processes issue tokens for each other, so each of them is a receiver too.
func TestRotationOfTheApprovalSecret(t *testing.T) {
	before, learned, switched, after := ringOf(t, oldSecret, nil), ringOf(t, oldSecret, newSecret), ringOf(t, newSecret, oldSecret), ringOf(t, newSecret, nil)
	accepts := func(ring *keys.Ring, token string) bool {
		_, err := VerifyApprovalTokenWith(ring, token, tokenTime)
		return err == nil
	}
	// In the right order any two processes that run side by side understand each other.
	for step, pair := range [][2]*keys.Ring{{before, learned}, {learned, switched}, {switched, after}} {
		for i := range pair {
			if !accepts(pair[1-i], issue(t, pair[i])) {
				t.Errorf("step %d: process %d refuses the token of the other", step+1, 1-i)
			}
		}
	}
	// v0.5 does not know kid, but it knows the secret.
	if _, err := VerifyApprovalToken(oldSecret, issue(t, learned), tokenTime); err != nil {
		t.Errorf("v0.5: %v", err)
	}
	for name, ring := range map[string]*keys.Ring{"before": before, "learned": learned, "switched": switched} {
		if !accepts(ring, tokenV05) {
			t.Errorf("%s: a token of v0.5 is refused although its secret is known", name)
		}
	}
	// A skipped step costs an approval link and never permits anything.
	if accepts(before, issue(t, switched)) {
		t.Error("a process without the new secret accepted it")
	}
	if accepts(after, tokenV05) || accepts(after, issue(t, learned)) {
		t.Error("a dropped secret still counts")
	}
}
