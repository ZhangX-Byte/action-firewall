// Package keys holds the HMAC secrets of the gateway during and outside of a
// rotation (ADR 0001 section 11, "Rotation of secrets").
package keys

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
)

// MinSecretBytes is the shortest secret that a ring accepts.
const MinSecretBytes = 32

// Header names the key of a signature that stands next to the signed text, as with
// credentials and webhooks. Approval tokens have the id inside.
const Header = "X-AF-Key-Id"

const idLabel = "action-firewall/key-id/v1"

var (
	ErrTooShort = fmt.Errorf("an HMAC secret needs at least %d bytes", MinSecretBytes)
	ErrEqual    = errors.New("the previous secret is the same as the current one")
	// ErrTwoRotations means that a ring would need three secrets.
	ErrTwoRotations = errors.New("a derived secret cannot have a previous one of its own while its master is rotated")
)

// ID names a secret without telling anything about it.
func ID(secret []byte) string { return hex.EncodeToString(mac(secret, []byte(idLabel)))[:16] }

func mac(secret, data []byte) []byte {
	h := hmac.New(sha256.New, secret)
	_, _ = h.Write(data)
	return h.Sum(nil)
}

// Key is one secret with its id. The secret is behind a function, so that package fmt
// cannot print it, whatever struct the key is in.
type Key struct {
	id     string
	secret func() []byte
}

func newKey(secret []byte) Key {
	secret = bytes.Clone(secret)
	return Key{id: ID(secret), secret: func() []byte { return secret }}
}

func (k Key) ID() string { return k.id }

// Secret returns a copy for code that computes the HMAC itself.
func (k Key) Secret() []byte { return bytes.Clone(k.secret()) }

func (k Key) MAC(data []byte) []byte { return mac(k.secret(), data) }

func (k Key) Format(f fmt.State, _ rune) { _, _ = fmt.Fprintf(f, "key(%s)", k.id) }

// Ring is the current secret and, during a rotation, the previous one. It never
// changes and may be shared.
type Ring struct {
	keys []Key // the current one first
}

// NewRing needs a current secret. An empty previous one means that there is none.
func NewRing(current, previous []byte) (*Ring, error) {
	if len(current) < MinSecretBytes {
		return nil, ErrTooShort
	}
	r := &Ring{keys: []Key{newKey(current)}}
	if len(previous) == 0 {
		return r, nil
	}
	if len(previous) < MinSecretBytes {
		return nil, fmt.Errorf("previous secret: %w", ErrTooShort)
	}
	if bytes.Equal(current, previous) {
		return nil, ErrEqual
	}
	r.keys = append(r.keys, newKey(previous))
	return r, nil
}

// Resolve returns the ring of a secret that is derived from master unless it is
// set. If it was set until now and is derived from now on, only previous is given.
func Resolve(current, previous []byte, master *Ring, label string) (*Ring, error) {
	if len(current) > 0 {
		return NewRing(current, previous)
	}
	derived := master.Derive(label)
	if len(previous) == 0 {
		return derived, nil
	}
	if len(derived.keys) > 1 {
		return nil, ErrTwoRotations
	}
	return NewRing(derived.keys[0].secret(), previous)
}

// Current signs everything new.
func (r *Ring) Current() Key { return r.keys[0] }

// Previous is false outside of a rotation.
func (r *Ring) Previous() (Key, bool) {
	if len(r.keys) < 2 {
		return Key{}, false
	}
	return r.keys[1], true
}

// Keys returns every key, the current one first.
func (r *Ring) Keys() []Key { return append([]Key(nil), r.keys...) }

// Find returns the key with this id.
func (r *Ring) Find(id string) (Key, bool) {
	for _, k := range r.keys {
		if k.id == id {
			return k, true
		}
	}
	return Key{}, false
}

// Sign returns the id of the current key and its HMAC-SHA-256 of data.
func (r *Ring) Sign(data []byte) (id string, sum []byte) {
	return r.keys[0].id, r.keys[0].MAC(data)
}

// Verify checks sum with the key of this id. An empty id is that of something
// signed before v0.6, for which every key is tried.
func (r *Ring) Verify(id string, data, sum []byte) bool {
	for _, k := range r.For(id) {
		if hmac.Equal(sum, k.MAC(data)) {
			return true
		}
	}
	return false
}

// For returns the keys that may have made a signature with this id, for code that
// compares an encoded one. As in Verify, these are all of them for an empty id. An id
// that is not known, however it is wrong, gives none, and so does a nil ring.
func (r *Ring) For(id string) []Key {
	switch {
	case r == nil:
		return nil
	case id == "":
		return r.Keys()
	}
	if k, ok := r.Find(id); ok {
		return []Key{k}
	}
	return nil
}

// ForHeader is For with the id of a request. Only a request without the header comes
// from before v0.6: one that has it, but not exactly one id, gives no key.
func (r *Ring) ForHeader(h http.Header) []Key {
	ids := h.Values(Header)
	if len(ids) == 0 {
		return r.For("")
	}
	if len(ids) > 1 || ids[0] == "" {
		return nil
	}
	return r.For(ids[0])
}

// Shares reports whether both rings have a secret in common, so that a signature of
// one could count for the other.
func (r *Ring) Shares(other *Ring) bool {
	for _, k := range r.For("") {
		if len(other.For(k.id)) > 0 {
			return true
		}
	}
	return false
}

// Derive returns the ring of the secrets that belong to a label, so that they
// rotate together with those of r.
func (r *Ring) Derive(label string) *Ring {
	out := &Ring{}
	for _, k := range r.keys {
		out.keys = append(out.keys, newKey(k.MAC([]byte(label))))
	}
	return out
}
