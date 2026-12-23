package staging

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// ApprovalGrant mirrors one row of approval_grants.
type ApprovalGrant struct {
	TenantID      string
	ActionID      string
	RouteID       string
	Round         uint32 // 0 means 1
	ActionHash    string
	PolicyVersion string
	ApprovedBy    string
	TokenID       string
	TokenHash     string
	ApprovedAt    time.Time
	ExpiresAt     time.Time
}

var ErrInvalidToken = errors.New("invalid approval token")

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
}

// IssueApprovalToken returns base64url(claims) + "." + base64url(HMAC).
func IssueApprovalToken(secret []byte, c ApprovalClaims) (string, error) {
	if len(secret) < 32 {
		return "", errors.New("approval HMAC key must have at least 32 bytes")
	}
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(body)
	return payload + "." + sign(secret, payload), nil
}

// VerifyApprovalToken checks the signature and TTL and returns the claims.
func VerifyApprovalToken(secret []byte, token string, now time.Time) (ApprovalClaims, error) {
	payload, signature, ok := strings.Cut(token, ".")
	if !ok || len(secret) < 32 || !hmac.Equal([]byte(signature), []byte(sign(secret, payload))) {
		return ApprovalClaims{}, ErrInvalidToken
	}
	body, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return ApprovalClaims{}, ErrInvalidToken
	}
	var c ApprovalClaims
	if err := json.Unmarshal(body, &c); err != nil || c.TokenID == "" {
		return ApprovalClaims{}, ErrInvalidToken
	}
	if !now.Before(c.ExpiresAt) {
		return ApprovalClaims{}, ErrInvalidToken
	}
	return c, nil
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
