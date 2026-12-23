package sdk

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

var (
	// ErrInvalidCredential means that no gateway with a known secret has signed this for
	// this purpose.
	ErrInvalidCredential = errors.New("invalid credential")
	// ErrCredentialExpired means that the credential was valid once. Nothing may be
	// applied with it any more.
	ErrCredentialExpired = errors.New("the credential has expired")
)

// Tool is one version of a tool.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Target is what an action is done to.
type Target struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Credential is what the gateway has signed: the permit for one attempt of one action.
// The arguments are not in it, only the hash that the gateway made of them.
type Credential struct {
	TenantID   string    `json:"tenant_id"`
	ActionID   string    `json:"action_id"`
	AttemptID  string    `json:"attempt_id"`
	Tool       string    `json:"tool"`
	Target     Target    `json:"target"`
	ActionHash string    `json:"action_hash"`
	ExpiresAt  time.Time `json:"exp"`
}

const queryPurpose = "query"

// VerifyExecution checks the credential of an execution request, for a service that does
// not use [Executor]. Such a service has to compare every field with the body of the
// request, and ExpiresAt with its clock again in the moment it applies the action.
func (k *Keys) VerifyExecution(h http.Header, now time.Time) (Credential, error) {
	return k.verify(h, "", now)
}

// VerifyQuery checks the credential of a query. It never authorizes an execution, nor does
// the credential of an execution authorize a query.
func (k *Keys) VerifyQuery(h http.Header, now time.Time) (Credential, error) {
	return k.verify(h, queryPurpose, now)
}

// verify returns the credential with ErrCredentialExpired too.
func (k *Keys) verify(h http.Header, purpose string, now time.Time) (Credential, error) {
	payload, signature, _ := strings.Cut(strings.TrimPrefix(h.Get("Authorization"), "Bearer "), ".")
	var prefix string
	if purpose != "" {
		prefix = "action-firewall/credential/" + purpose + "\x00"
	}
	signed := false
	for _, secret := range k.secrets(h) {
		// The text is compared, because base64 has several spellings of the same bytes.
		want := base64.RawURLEncoding.EncodeToString(hmacSHA256(secret, prefix, payload))
		signed = signed || hmac.Equal([]byte(signature), []byte(want))
	}
	if !signed {
		return Credential{}, ErrInvalidCredential
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return Credential{}, ErrInvalidCredential
	}
	var c struct {
		Credential
		Purpose string `json:"purpose"`
	}
	// Without an attempt it is an approval token of a gateway that has one secret for both.
	if json.Unmarshal(raw, &c) != nil || c.AttemptID == "" || c.Purpose != purpose {
		return Credential{}, ErrInvalidCredential
	}
	if !now.Before(c.ExpiresAt) {
		return c.Credential, ErrCredentialExpired
	}
	return c.Credential, nil
}
