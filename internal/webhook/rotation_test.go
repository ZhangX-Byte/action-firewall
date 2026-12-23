package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/keys"
)

var newSecret = []byte("abcdefghijabcdefghijabcdefghijab")

func ringOf(t *testing.T, current, previous []byte) *keys.Ring {
	t.Helper()
	ring, err := keys.NewRing(current, previous)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

func TestVerifyWithTheKeyID(t *testing.T) {
	ring := ringOf(t, newSecret, secret)
	for name, tc := range map[string]struct {
		ids  []string
		want error
	}{
		"no id, as from v0.5":    {nil, nil},
		"its id":                 {[]string{keys.ID(secret)}, nil},
		"id of the other secret": {[]string{keys.ID(newSecret)}, ErrSignature},
		"unknown id":             {[]string{keys.ID([]byte(strings.Repeat("x", 32)))}, ErrSignature},
		"empty id":               {[]string{""}, ErrSignature},
		"two ids":                {[]string{keys.ID(secret), keys.ID(newSecret)}, ErrSignature},
	} {
		h := http.Header{}
		h.Set(HeaderEventID, "evt_1")
		h.Set(HeaderTimestamp, "1767323045")
		h.Set(HeaderSignature, wantSignature)
		for _, id := range tc.ids {
			h.Add("X-AF-Key-Id", id)
		}
		if id, err := VerifyWith(ring, h, payload, sentAt, 0); !errors.Is(err, tc.want) || (err == nil) != (id == "evt_1") {
			t.Errorf("%s: %q, %v, want %v", name, id, err, tc.want)
		}
		if _, err := VerifyWith(nil, h, payload, sentAt, 0); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: accepted without a secret: %v", name, err)
		}
		h.Set(HeaderSignature, strings.ToUpper(wantSignature[3:]))
		if _, err := VerifyWith(ring, h, payload, sentAt, 0); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: another spelling of the signature was accepted: %v", name, err)
		}
	}
}

func TestNewNeedsOneSecret(t *testing.T) {
	ring := ringOf(t, newSecret, nil)
	for name, cfg := range map[string]Config{"none": {}, "short": {Secret: secret[:31]}, "both": {Secret: secret, Keys: ring}} {
		cfg.URL = "http://receiver.test"
		if s, err := New(cfg); err == nil || s != nil || strings.Contains(err.Error(), string(secret[:31])) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// receiverV05 is what somebody wrote for v0.5 from section 8 of the ADR.
func receiverV05(secret []byte, h http.Header, body []byte) bool {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(h.Get("X-AF-Timestamp") + "."))
	mac.Write(body)
	return hmac.Equal([]byte(h.Get("X-AF-Signature")), []byte("v1="+hex.EncodeToString(mac.Sum(nil))))
}

func TestRotationOfTheWebhookSecret(t *testing.T) {
	var receiver atomic.Pointer[func(http.Header, []byte) bool]
	var keyID atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		keyID.Store(r.Header.Get("X-AF-Key-Id"))
		if !(*receiver.Load())(r.Header, body) {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	knows := func(current, previous []byte) func(http.Header, []byte) bool {
		ring := ringOf(t, current, previous)
		return func(h http.Header, body []byte) bool {
			_, err := VerifyWith(ring, h, body, sentAt, 0)
			return err == nil
		}
	}
	v05 := func(h http.Header, body []byte) bool { return receiverV05(secret, h, body) }
	gateway := func(current, previous []byte) *Sender {
		s, err := New(Config{URL: srv.URL, Keys: ringOf(t, current, previous), Now: func() time.Time { return sentAt }})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, step := range []struct {
		name     string
		gateway  *Sender
		receiver func(http.Header, []byte) bool
		ok       bool
	}{
		{"before", gateway(secret, nil), knows(secret, nil), true},
		{"v0.5 receiver", gateway(secret, nil), v05, true},
		{"1. the receiver learns the new secret", gateway(secret, nil), knows(newSecret, secret), true},
		{"2. the gateway switches", gateway(newSecret, secret), knows(newSecret, secret), true},
		{"3. the gateway drops the old secret", gateway(newSecret, nil), knows(newSecret, secret), true},
		{"4. the receiver drops it too", gateway(newSecret, nil), knows(newSecret, nil), true},

		{"the gateway first", gateway(newSecret, secret), knows(secret, nil), false},
		{"the gateway first, v0.5 receiver", gateway(newSecret, secret), v05, false},
		{"the receiver drops the old secret too early", gateway(secret, nil), knows(newSecret, nil), false},
	} {
		receiver.Store(&step.receiver)
		err := step.gateway.Send(context.Background(), "evt_1", payload)
		if keyID.Load() != step.gateway.cfg.Keys.Current().ID() {
			t.Errorf("%s: key id = %q", step.name, keyID.Load())
		}
		var failed *Error
		switch {
		case step.ok && err != nil:
			t.Errorf("%s: %v", step.name, err)
		// Loud: the message is dead at once, which the outbox audits.
		case !step.ok && (!errors.As(err, &failed) || failed.Status != http.StatusUnauthorized || !failed.Permanent):
			t.Errorf("%s: %v", step.name, err)
		}
	}
}
