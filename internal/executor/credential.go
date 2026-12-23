package executor

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
)

// Purposes of a credential.
const (
	PurposeExecute = "" // as in every credential before v0.4
	PurposeQuery   = "query"
)

// CredentialScope binds a credential to exactly one action attempt.
type CredentialScope struct {
	TenantID   string             `json:"tenant_id"`
	ActionID   string             `json:"action_id"`
	AttemptID  string             `json:"attempt_id"`
	Tool       string             `json:"tool"`
	Target     envelope.TargetRef `json:"target"`
	ActionHash string             `json:"action_hash"`
	ExpiresAt  time.Time          `json:"exp"`
	Purpose    string             `json:"purpose,omitempty"`
}

var (
	ErrInvalidCredential = errors.New("invalid execution credential")
	// ErrUnknownKey wraps ErrInvalidCredential when the request names a key that the
	// verifier does not have: during a rotation one side is ahead of the other.
	ErrUnknownKey = fmt.Errorf("%w: unknown key id", ErrInvalidCredential)
)

// IssueCredentialWith signs with the current secret. The key id goes into
// Request.CredentialKeyID or QueryRequest.CredentialKeyID: it is sent next to the
// credential, whose bytes are part of the protocol.
func IssueCredentialWith(ring *keys.Ring, scope CredentialScope) (credential, keyID string, err error) {
	if ring == nil {
		return "", "", errors.New("credentials need a secret")
	}
	credential, err = IssueCredential(ring.Current().Secret(), scope)
	if err != nil {
		return "", "", err
	}
	return credential, ring.Current().ID(), nil
}

func IssueCredential(secret []byte, scope CredentialScope) (string, error) {
	if len(secret) < keys.MinSecretBytes {
		return "", errors.New("credential HMAC key must have at least 32 bytes")
	}
	if scope.Purpose != PurposeExecute && scope.Purpose != PurposeQuery {
		return "", fmt.Errorf("unknown credential purpose %q", scope.Purpose)
	}
	body, err := json.Marshal(scope)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(body)
	return payload + "." + credentialMAC(secret, scope.Purpose, payload), nil
}

// credentialMAC signs a query credential differently, so that downstreams which
// do not know about purposes refuse it too.
func credentialMAC(secret []byte, purpose, payload string) string {
	mac := hmac.New(sha256.New, secret)
	if purpose != PurposeExecute {
		_, _ = mac.Write([]byte("action-firewall/credential/" + purpose + "\x00"))
	}
	_, _ = mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyCredentialWith is used by downstream services to check the credential of a
// request, its scope and TTL, before they act. It never accepts a query credential.
//
// To rotate a secret, give the downstream a ring with the new and the old one before
// the gateway gets the new one, and take the old one away last. It does not matter
// which of the two is the current one of the ring.
func VerifyCredentialWith(ring *keys.Ring, header http.Header, now time.Time) (CredentialScope, error) {
	return verifyRequest(ring, header, PurposeExecute, now)
}

// VerifyQueryCredentialWith is the counterpart for the query endpoint. It never
// accepts a credential that authorizes an execution.
func VerifyQueryCredentialWith(ring *keys.Ring, header http.Header, now time.Time) (CredentialScope, error) {
	return verifyRequest(ring, header, PurposeQuery, now)
}

// VerifyCredential is VerifyCredentialWith for a downstream that has a single secret
// and does not look at the key id.
func VerifyCredential(secret []byte, credential string, now time.Time) (CredentialScope, error) {
	return verifySingle(secret, credential, PurposeExecute, now)
}

// VerifyQueryCredential is VerifyQueryCredentialWith for such a downstream.
func VerifyQueryCredential(secret []byte, credential string, now time.Time) (CredentialScope, error) {
	return verifySingle(secret, credential, PurposeQuery, now)
}

func verifyRequest(ring *keys.Ring, header http.Header, purpose string, now time.Time) (CredentialScope, error) {
	candidates := ring.ForHeader(header)
	if len(candidates) == 0 {
		return CredentialScope{}, ErrUnknownKey
	}
	return verifyCredential(candidates, header.Get("Authorization"), purpose, now)
}

func verifySingle(secret []byte, credential, purpose string, now time.Time) (CredentialScope, error) {
	ring, err := keys.NewRing(secret, nil)
	if err != nil {
		return CredentialScope{}, ErrInvalidCredential
	}
	return verifyCredential(ring.Keys(), credential, purpose, now)
}

func verifyCredential(candidates []keys.Key, credential, purpose string, now time.Time) (CredentialScope, error) {
	payload, signature, _ := strings.Cut(strings.TrimPrefix(credential, "Bearer "), ".")
	signed := false
	for _, k := range candidates {
		// The text is compared, because base64 has several spellings of the same bytes.
		signed = signed || hmac.Equal([]byte(signature), []byte(credentialMAC(k.Secret(), purpose, payload)))
	}
	if !signed {
		return CredentialScope{}, ErrInvalidCredential
	}
	body, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return CredentialScope{}, ErrInvalidCredential
	}
	var scope CredentialScope
	// Without an attempt it is an approval token, signed with the same secret because
	// somebody set one secret for both.
	if err := json.Unmarshal(body, &scope); err != nil || scope.AttemptID == "" || scope.Purpose != purpose || !now.Before(scope.ExpiresAt) {
		return CredentialScope{}, ErrInvalidCredential
	}
	return scope, nil
}

func setCredential(h http.Header, credential, keyID string) {
	h.Set("Authorization", "Bearer "+credential)
	if keyID != "" {
		h.Set(keys.Header, keyID)
	}
}

// warnRefused makes a rotation in the wrong order visible: the stored reason is that of
// every other refusal.
func warnRefused(tenantID, actionID, keyID string) {
	if keyID != "" {
		slog.Warn("action-firewall: a downstream answered HTTP 401; check that it knows the secret with this key id",
			"tenant_id", tenantID, "action_id", actionID, "key_id", keyID)
	}
}
