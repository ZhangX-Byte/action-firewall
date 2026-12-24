package sdk

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

const (
	minSecretBytes = 32
	headerKeyID    = "X-AF-Key-Id"
)

// Keys are the secret that a service shares with the gateway and, while it is replaced,
// the one before it. They never change and may be shared between goroutines.
type Keys struct {
	keys []key
}

type key struct {
	id     string
	secret []byte
}

// NewKeys takes the values of the two environment variables as they are. previous is
// empty outside of a rotation. A secret has at least 32 bytes.
//
// To replace a secret, start the service with the new and the old one, then change the
// gateway, then take the old one away.
func NewKeys(current, previous string) (*Keys, error) {
	switch {
	case len(current) < minSecretBytes:
		return nil, fmt.Errorf("the secret needs at least %d bytes", minSecretBytes)
	case previous != "" && len(previous) < minSecretBytes:
		return nil, fmt.Errorf("the previous secret needs at least %d bytes", minSecretBytes)
	case previous == current:
		return nil, errors.New("the previous secret is the same as the current one")
	}
	k := &Keys{}
	for _, secret := range []string{current, previous} {
		if secret != "" {
			id := hex.EncodeToString(hmacSHA256([]byte(secret), "action-firewall/key-id/v1"))[:16]
			k.keys = append(k.keys, key{id: id, secret: []byte(secret)})
		}
	}
	return k, nil
}

// IDs names the secrets without telling anything about them, the current one first. The
// gateway logs the ids of its own at the start, so both sides can be compared.
func (k *Keys) IDs() []string {
	var ids []string
	for _, key := range k.keys {
		ids = append(ids, key.id)
	}
	return ids
}

// Format prints the ids, so that no log can contain a secret.
func (k *Keys) Format(f fmt.State, _ rune) {
	if k == nil {
		_, _ = fmt.Fprint(f, "keys()")
		return
	}
	_, _ = fmt.Fprintf(f, "keys(%s)", strings.Join(k.IDs(), " "))
}

// secrets returns those that may have signed a request. Only gateways before v0.6 send no
// key id; one that is unknown, empty or given twice matches none.
func (k *Keys) secrets(h http.Header) [][]byte {
	if k == nil {
		return nil
	}
	ids := h.Values(headerKeyID)
	var out [][]byte
	for _, key := range k.keys {
		if len(ids) == 0 || len(ids) == 1 && ids[0] == key.id {
			out = append(out, key.secret)
		}
	}
	return out
}

func hmacSHA256(secret []byte, parts ...string) []byte {
	mac := hmac.New(sha256.New, secret)
	for _, p := range parts {
		_, _ = mac.Write([]byte(p))
	}
	return mac.Sum(nil)
}
