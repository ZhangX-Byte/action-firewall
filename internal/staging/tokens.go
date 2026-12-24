package staging

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/keys"
)

var (
	ErrInvalidToken = errors.New("invalid approval token")
	// ErrUnknownKey is an ErrInvalidToken that names a secret which is not known here.
	ErrUnknownKey = fmt.Errorf("%w: unknown key id", ErrInvalidToken)
)

// ApprovalClaims are signed into a single-use approval token. The token binds
// tenant, action, route, action hash, policy version and TTL. Single use is
// enforced by the unique token_id / token_hash columns of approval_grants.
type ApprovalClaims struct {
	TokenID       string `json:"jti"`
	TenantID      string `json:"tenant_id"`
	ActionID      string `json:"action_id"`
	RouteID       string `json:"route_id"`
	ActionHash    string `json:"action_hash"`
	PolicyVersion string `json:"policy_version"`
	// Round is the approval round the token was issued for. Tokens issued before
	// v0.4 have none, which means round 1.
	Round     uint32    `json:"round,omitempty"`
	ExpiresAt time.Time `json:"exp"`
	// KeyID names the secret of the signature. The functions that issue tokens set it.
	// Tokens issued before v0.6 have none.
	KeyID string `json:"kid,omitempty"`
}

// IssueApprovalTokenWith returns base64url(claims) + "." + base64url(HMAC), signed
// with the current secret and with its key id in the claims.
func IssueApprovalTokenWith(ring *keys.Ring, c ApprovalClaims) (string, error) {
	if ring == nil {
		return "", errors.New("approval tokens need a secret")
	}
	c.KeyID = ring.Current().ID()
	return signClaims(ring.Current().Secret(), c)
}

// IssueApprovalToken issues a token as before v0.6, without a key id.
func IssueApprovalToken(secret []byte, c ApprovalClaims) (string, error) {
	if len(secret) < keys.MinSecretBytes {
		return "", errors.New("approval HMAC key must have at least 32 bytes")
	}
	c.KeyID = ""
	return signClaims(secret, c)
}

func signClaims(secret []byte, c ApprovalClaims) (string, error) {
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(body)
	return payload + "." + sign(secret, payload), nil
}

// VerifyApprovalTokenWith checks the signature and TTL and returns the claims. A token
// that names a key counts only with that key.
func VerifyApprovalTokenWith(ring *keys.Ring, token string, now time.Time) (ApprovalClaims, error) {
	payload, signature, _ := strings.Cut(token, ".")
	body, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return ApprovalClaims{}, ErrInvalidToken
	}
	var c ApprovalClaims
	if err := json.Unmarshal(body, &c); err != nil {
		return ApprovalClaims{}, ErrInvalidToken
	}
	// Nothing but the key id counts before the signature is checked.
	candidates := ring.For(c.KeyID)
	if len(candidates) == 0 {
		return ApprovalClaims{}, fmt.Errorf("%w %.32q", ErrUnknownKey, c.KeyID)
	}
	signed := false
	for _, k := range candidates {
		// The text is compared, because base64 has several spellings of the same bytes.
		signed = signed || hmac.Equal([]byte(signature), []byte(sign(k.Secret(), payload)))
	}
	if !signed || c.TokenID == "" || !now.Before(c.ExpiresAt) {
		return ApprovalClaims{}, ErrInvalidToken
	}
	return c, nil
}

// VerifyApprovalToken is VerifyApprovalTokenWith for a single secret.
func VerifyApprovalToken(secret []byte, token string, now time.Time) (ApprovalClaims, error) {
	ring, err := keys.NewRing(secret, nil)
	if err != nil {
		return ApprovalClaims{}, ErrInvalidToken
	}
	return VerifyApprovalTokenWith(ring, token, now)
}

const approvalTokenHashDomain = "action-firewall/approval-token/v1\x00"

// TokenHash is the domain-separated stored fingerprint of an approval token;
// raw tokens are never persisted.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(approvalTokenHashDomain + token))
	return hex.EncodeToString(sum[:])
}

func sign(secret []byte, payload string) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
