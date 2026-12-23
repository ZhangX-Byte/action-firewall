package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	algRS256 = "RS256"
	algES256 = "ES256"

	fetchTimeout = 5 * time.Second  // for discovery and keys together
	fetchPause   = 30 * time.Second // at least, between two attempts
	refreshAfter = 10 * time.Minute // so that a withdrawn key does not count for long
	keepAtMost   = 24 * time.Hour   // while the issuer does not answer
	maxJWKSBytes = 512 << 10
	maxKeys      = 200
	minRSABits   = 2048
	maxRSABits   = 8192
	maxRedirects = 3
)

type key struct {
	alg    string
	public crypto.PublicKey
}

// keySet caches the keys of one issuer. All that need them share one request.
type keySet struct {
	issuer string
	url    string // empty: from the discovery document
	client *http.Client
	now    func() time.Time
	log    *slog.Logger

	mu     sync.Mutex
	keys   map[string]key
	loaded time.Time // the last answer
	tried  time.Time // the last request
	failed bool
	flight chan struct{} // closed when the current request is over
}

// find returns the key with the id. An error says that there are no keys at all.
func (s *keySet) find(ctx context.Context, id string) (key, bool, error) {
	s.mu.Lock()
	k, known, usable := s.lookup(id)
	if known && within(s.now(), s.loaded, refreshAfter) {
		s.mu.Unlock()
		return k, true, nil
	}
	if s.flight == nil && !within(s.now(), s.tried, fetchPause) {
		s.flight, s.tried = make(chan struct{}), wall(s.now())
		// Not with ctx: others may wait for it when this request is gone.
		go s.fetch(s.flight)
	}
	flight := s.flight
	// An issuer that is down does not delay those whose key is known.
	wait := flight != nil && !(known && s.failed)
	s.mu.Unlock()
	if wait {
		select {
		case <-flight:
		case <-ctx.Done():
			return key{}, false, ctx.Err()
		}
		s.mu.Lock()
		k, known, usable = s.lookup(id)
		s.mu.Unlock()
	}
	if !usable {
		return key{}, false, ErrKeysUnavailable
	}
	return k, known, nil
}

func (s *keySet) lookup(id string) (k key, known, usable bool) {
	if !within(s.now(), s.loaded, keepAtMost) {
		s.keys = nil
		return key{}, false, false
	}
	k, known = s.keys[id]
	return k, known, true
}

func (s *keySet) fetch(done chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	keys, skipped, err := s.load(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case err != nil && !s.failed:
		s.log.Warn("action-firewall cannot read the keys of an OIDC issuer; known ones count for at most 24h", "issuer", s.issuer, "error", err)
	case err == nil && s.failed:
		s.log.Info("action-firewall reads the keys of an OIDC issuer again", "issuer", s.issuer)
	}
	if err == nil {
		if len(keys) == 0 {
			s.log.Warn("action-firewall got no usable key from an OIDC issuer", "issuer", s.issuer, "refused", skipped)
		}
		s.keys, s.loaded = keys, wall(s.now())
	}
	s.failed, s.flight = err != nil, nil
	close(done)
}

// wall drops the monotonic clock, which may stand still while a computer sleeps.
func wall(t time.Time) time.Time { return t.Round(0) }

func within(now, since time.Time, d time.Duration) bool {
	age := wall(now).Sub(since)
	return !since.IsZero() && age >= 0 && age < d
}

func (s *keySet) load(ctx context.Context) (map[string]key, int, error) {
	url := s.url
	if url == "" {
		doc, err := s.discover(ctx)
		if err != nil {
			return nil, 0, err
		}
		url, _ = doc["jwks_uri"].(string)
		if _, err := safeURL(url); err != nil {
			return nil, 0, fmt.Errorf("discovery document: jwks_uri %w", err)
		}
	}
	doc, err := s.get(ctx, url)
	if err != nil {
		return nil, 0, fmt.Errorf("keys: %w", err)
	}
	list, ok := doc["keys"].([]any)
	if !ok || len(list) > maxKeys {
		return nil, 0, fmt.Errorf("keys: there is no list of at most %d keys", maxKeys)
	}
	keys, skipped := parseKeys(list)
	return keys, skipped, nil
}

func (s *keySet) discover(ctx context.Context) (map[string]any, error) {
	doc, err := s.get(ctx, strings.TrimSuffix(s.issuer, "/")+"/.well-known/openid-configuration")
	if err != nil {
		return nil, fmt.Errorf("discovery document: %w", err)
	}
	if doc["issuer"] != s.issuer {
		return nil, errors.New("discovery document: is that of another issuer")
	}
	return doc, nil
}

func (s *keySet) get(ctx context.Context, url string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, errors.New("the URL is invalid")
	}
	req.Header.Set("Accept", "application/json, application/jwk-set+json")
	client := *s.client
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		first := via[0].URL
		if len(via) > maxRedirects || next.URL.Scheme != first.Scheme || !strings.EqualFold(next.URL.Host, first.Host) || next.URL.User != nil {
			return http.ErrUseLastResponse
		}
		return nil
	}
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errors.New("no answer in time")
		}
		return nil, errors.New("the issuer cannot be reached")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the answer is HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, errors.New("the answer broke off")
	}
	if len(data) > maxJWKSBytes {
		return nil, fmt.Errorf("the answer is larger than %d bytes", maxJWKSBytes)
	}
	return object(data)
}

// parseKeys leaves out what cannot check a signature. Two keys with one id are both
// left out, because it does not say which one is meant.
func parseKeys(list []any) (map[string]key, int) {
	keys, seen, skipped := map[string]key{}, map[string]bool{}, 0
	for _, v := range list {
		jwk, _ := v.(map[string]any)
		id, _ := jwk["kid"].(string)
		k, ok := parseKey(jwk)
		if id == "" || seen[id] || !ok {
			skipped++
			if seen[id] {
				delete(keys, id)
			}
		} else {
			keys[id] = k
		}
		seen[id] = true
	}
	return keys, skipped
}

func parseKey(jwk map[string]any) (key, bool) {
	if use, given := jwk["use"]; given && use != "sig" {
		return key{}, false
	}
	if ops, given := jwk["key_ops"]; given {
		if list, ok := texts(ops); !ok || !slices.Contains(list, "verify") {
			return key{}, false
		}
	}
	if _, private := jwk["d"]; private { // everybody can sign with it
		return key{}, false
	}
	var k key
	switch jwk["kty"] {
	case "RSA":
		n, e := number(jwk["n"]), number(jwk["e"])
		if n == nil || e == nil || n.Bit(0) == 0 || n.BitLen() < minRSABits || n.BitLen() > maxRSABits ||
			e.BitLen() > 31 || e.Int64() < 3 || e.Bit(0) == 0 {
			return key{}, false
		}
		k = key{algRS256, &rsa.PublicKey{N: n, E: int(e.Int64())}}
	case "EC":
		x, y := octets(jwk["x"]), octets(jwk["y"])
		if jwk["crv"] != "P-256" || len(x) != 32 || len(y) != 32 {
			return key{}, false
		}
		public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
		if err != nil {
			return key{}, false
		}
		k = key{algES256, public}
	default:
		return key{}, false
	}
	if alg, given := jwk["alg"]; given && alg != k.alg {
		return key{}, false
	}
	return k, true
}

func number(v any) *big.Int {
	if b := octets(v); len(b) > 0 {
		return new(big.Int).SetBytes(b)
	}
	return nil
}

func octets(v any) []byte {
	s, _ := v.(string)
	b, err := decode(s)
	if err != nil {
		return nil
	}
	return b
}

// decode reads base64url as RFC 7515 writes it: one text for one value.
func decode(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") { // which encoding/base64 skips
		return nil, base64.CorruptInputError(0)
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}
