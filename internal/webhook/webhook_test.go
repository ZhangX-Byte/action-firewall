package webhook

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var (
	secret  = []byte("01234567890123456789012345678901")
	sentAt  = time.Unix(1767323045, 999)
	payload = []byte(`{"event_id":"evt_1","text":"审批"}`)
)

// Computed with openssl, not with this package.
const wantSignature = "v1=43df9f22d15a73487daf16e62c08fe623d96ae4da4a6954d6e051cd23b0964f1"

func sender(t *testing.T, url string, client *http.Client) *Sender {
	t.Helper()
	s, err := New(Config{URL: url, Secret: secret, Client: client, Now: func() time.Time { return sentAt }})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSendSignsTheRequest(t *testing.T) {
	var header http.Header
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header
		body, _ = io.ReadAll(r.Body)
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	if err := sender(t, srv.URL, nil).Send(context.Background(), "evt_1", payload); err != nil {
		t.Fatal(err)
	}
	if string(body) != string(payload) || header.Get("X-AF-Event-Id") != "evt_1" || header.Get("X-AF-Timestamp") != "1767323045" ||
		header.Get("X-AF-Signature") != wantSignature || !strings.HasPrefix(header.Get("Content-Type"), "application/json") {
		t.Fatalf("header = %v\nbody = %s", header, body)
	}
	if id, err := Verify(secret, header, body, sentAt.Add(time.Minute), 0); err != nil || id != "evt_1" {
		t.Fatalf("Verify = %q, %v", id, err)
	}
}

func TestVerify(t *testing.T) {
	valid := func() http.Header {
		h := http.Header{}
		h.Set(HeaderEventID, "evt_1")
		h.Set(HeaderTimestamp, "1767323045")
		h.Set(HeaderSignature, wantSignature)
		return h
	}
	with := func(name, value string) http.Header { h := valid(); h.Set(name, value); return h }
	const window = 2 * time.Minute
	short := secret[:MinSecretBytes-1]
	for _, tc := range []struct {
		name   string
		secret []byte
		header http.Header
		body   string
		after  time.Duration
		want   error
	}{
		{"valid", secret, valid(), string(payload), 0, nil},
		{"end of the window", secret, valid(), string(payload), window, nil},
		{"too old", secret, valid(), string(payload), window + time.Second, ErrTimestamp},
		{"from the future", secret, valid(), string(payload), -window - time.Second, ErrTimestamp},
		{"other secret", []byte(strings.Repeat("x", 32)), valid(), string(payload), 0, ErrSignature},
		{"no secret", nil, valid(), string(payload), 0, ErrSignature},
		{"short secret", short, with(HeaderSignature, "v1="+sign(short, "1767323045", payload)), string(payload), 0, ErrSignature},
		{"changed body", secret, valid(), string(payload) + " ", 0, ErrSignature},
		{"changed timestamp", secret, with(HeaderTimestamp, "1767323046"), string(payload), 0, ErrSignature},
		{"respelled timestamp", secret, with(HeaderTimestamp, "+1767323045"), string(payload), 0, ErrSignature},
		{"no signature", secret, with(HeaderSignature, ""), string(payload), 0, ErrSignature},
		{"no version", secret, with(HeaderSignature, strings.TrimPrefix(wantSignature, "v1=")), string(payload), 0, ErrSignature},
		{"other version", secret, with(HeaderSignature, "v2="+strings.TrimPrefix(wantSignature, "v1=")), string(payload), 0, ErrSignature},
		// The header is not signed. A replay under a new id must not get past the
		// receiver's duplicate check.
		{"changed event id", secret, with(HeaderEventID, "evt_2"), string(payload), 0, ErrEventID},
		{"no event id", secret, with(HeaderEventID, ""), string(payload), 0, ErrEventID},
	} {
		id, err := Verify(tc.secret, tc.header, []byte(tc.body), time.Unix(1767323045, 0).Add(tc.after), window)
		if !errors.Is(err, tc.want) || (err == nil) != (id == "evt_1") {
			t.Errorf("%s: %q, %v, want %v", tc.name, id, err, tc.want)
		}
	}
}

func TestSendClassifiesAnswers(t *testing.T) {
	for _, tc := range []struct {
		status    int
		reason    string
		permanent bool
	}{
		{200, "", false}, {201, "", false}, {202, "", false}, {204, "", false},
		{302, "redirect_blocked", false}, {307, "redirect_blocked", false},
		{400, "http_status_400", true}, {401, "http_status_401", true}, {403, "http_status_403", true}, {404, "http_status_404", true},
		{410, "http_status_410", true}, {422, "http_status_422", true},
		{408, "http_status_408", false}, {425, "http_status_425", false}, {429, "http_status_429", false},
		{500, "http_status_500", false}, {502, "http_status_502", false}, {503, "http_status_503", false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status) }))
		err := sender(t, srv.URL+"/hook/secret-path", nil).Send(context.Background(), "evt_1", payload)
		srv.Close()
		if tc.reason == "" {
			if err != nil {
				t.Errorf("HTTP %d: %v", tc.status, err)
			}
			continue
		}
		var failed *Error
		if !errors.As(err, &failed) || failed.Reason != tc.reason || failed.Status != tc.status || failed.Permanent != tc.permanent ||
			IsPermanent(err) != tc.permanent || strings.Contains(err.Error(), "secret-path") {
			t.Errorf("HTTP %d: %v (%+v), want %s permanent=%t", tc.status, err, failed, tc.reason, tc.permanent)
		}
	}
}

func TestSendNeverFollowsRedirects(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusPermanentRedirect))
	defer srv.Close()
	client := &http.Client{}
	if err := sender(t, srv.URL, client).Send(context.Background(), "evt_1", payload); err == nil || reached.Load() != 0 {
		t.Fatalf("err = %v, redirect target reached %d times", err, reached.Load())
	}
	if client.CheckRedirect != nil {
		t.Fatal("the caller's client was changed")
	}
}

func TestSendIsBounded(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	s, err := New(Config{URL: srv.URL, Secret: secret, Timeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	var failed *Error
	if err := s.Send(context.Background(), "evt_1", payload); !errors.As(err, &failed) || failed.Reason != "timeout" || failed.Permanent {
		t.Errorf("silent receiver: %v", err)
	}

	calls := 0
	body := &endlessBody{}
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: body}, nil
	})}
	if err := sender(t, "https://hooks.test", client).Send(context.Background(), "evt_1", payload); err != nil || body.read > 1<<20 || !body.closed {
		t.Errorf("endless answer: %v after %d bytes, closed = %t", err, body.read, body.closed)
	}
	for name, bad := range map[string]struct{ id, body string }{
		"too large":        {"evt_1", `{"event_id":"evt_1","x":"` + strings.Repeat("x", MaxBodyBytes) + `"}`},
		"no event id":      {"", `{"event_id":""}`},
		"id not in body":   {"evt_1", `{}`},
		"other id in body": {"evt_1", `{"event_id":"evt_2"}`},
		"not JSON":         {"evt_1", `x`},
	} {
		calls = 0
		err := sender(t, "https://hooks.test", client).Send(context.Background(), bad.id, []byte(bad.body))
		if !IsPermanent(err) || calls != 0 {
			t.Errorf("%s: %v after %d calls, want a permanent error and no call", name, err, calls)
		}
	}
}

func TestErrorsNeverContainTheURL(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("refused") })}
	err := sender(t, "https://hooks.test/T0/secret-path", client).Send(context.Background(), "evt_1", payload)
	if err == nil || IsPermanent(err) || strings.Contains(err.Error(), "hooks.test") || strings.Contains(err.Error(), "secret-path") {
		t.Fatalf("err = %v", err)
	}
}

func TestNewRefusesUnusableConfiguration(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no url":       {Secret: secret},
		"other scheme": {URL: "ftp://hooks.test", Secret: secret},
		"no host":      {URL: "https:///x", Secret: secret},
		"short secret": {URL: "https://hooks.test", Secret: secret[:31]},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := New(Config{URL: "https://user:hunter2@hooks.test:x/", Secret: secret}); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("err = %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type endlessBody struct {
	read   int
	closed bool
}

func (b *endlessBody) Read(p []byte) (int, error) { b.read += len(p); return len(p), nil }
func (b *endlessBody) Close() error               { b.closed = true; return nil }
