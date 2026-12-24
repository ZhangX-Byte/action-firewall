package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/webhook"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func answer(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

func newDispatcher(t *testing.T, cfg DispatcherConfig, transport roundTripFunc) *Dispatcher {
	t.Helper()
	channels := map[string]ChannelConfig{}
	for _, typ := range []string{"generic", "feishu", "slack", "dingtalk", "wecom"} {
		channels[typ] = ChannelConfig{Type: typ, URL: "https://hooks.test/secret-path", Secret: "channel-secret"}
	}
	reg, err := NewRegistry(channels)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Registry, cfg.Transport = reg, transport
	d := NewDispatcher(cfg)
	t.Cleanup(func() { _ = d.Close(context.Background()) })
	return d
}

func message() Message {
	return Message{TenantID: "acme", ActionID: "act_1", Decision: "deny", State: "REJECTED", Tool: "refund_order",
		Summary: "token=hunter2", OccurredAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func TestSendReportsItsResult(t *testing.T) {
	for _, tc := range []struct {
		channel   string
		status    int
		body      string
		reason    string
		permanent bool
	}{
		{"generic", 200, ``, "", false},
		{"generic", 200, `{"code":7}`, "", false}, // a customer's own endpoint: only the status counts
		{"slack", 200, `ok`, "", false},
		{"feishu", 200, `{"code":0,"msg":"success"}`, "", false},
		{"feishu", 200, `{"StatusCode":0,"StatusMessage":"success"}`, "", false},
		{"dingtalk", 200, `{"errcode":0,"errmsg":"ok"}`, "", false},
		{"wecom", 200, `not json`, "", false},
		// These platforms report failures, also exceeded limits, with HTTP 200.
		{"feishu", 200, `{"code":19021,"msg":"sign match fail"}`, "platform_code_19021", false},
		{"dingtalk", 200, `{"errcode":130101,"errmsg":"send too fast"}`, "platform_code_130101", false},
		{"wecom", 200, `{"errcode":45009,"errmsg":"api freq out of limit"}`, "platform_code_45009", false},
		{"slack", 404, `no_service`, "http_status_404", true},
		{"slack", 429, ``, "http_status_429", false},
		{"generic", 503, ``, "http_status_503", false},
		{"generic", 302, ``, "redirect_blocked", false},
		{"missing", 200, ``, "unknown_channel", true},
	} {
		var sent string
		d := newDispatcher(t, DispatcherConfig{}, func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			sent = string(b)
			if got := r.Header.Get(webhook.HeaderEventID); got != "evt_1" {
				t.Errorf("%s: event id = %q", tc.channel, got)
			}
			return answer(tc.status, tc.body), nil
		})
		err := d.Send(context.Background(), "evt_1", tc.channel, message())
		var failed *webhook.Error
		switch {
		case tc.reason == "" && err != nil:
			t.Errorf("%s, HTTP %d %s: %v", tc.channel, tc.status, tc.body, err)
		case tc.reason != "" && (!errors.As(err, &failed) || failed.Reason != tc.reason || failed.Permanent != tc.permanent):
			t.Errorf("%s, HTTP %d %s: %v, want %s permanent=%t", tc.channel, tc.status, tc.body, err, tc.reason, tc.permanent)
		}
		if strings.Contains(sent, "hunter2") {
			t.Errorf("%s: secret sent: %s", tc.channel, sent)
		}
	}
}

func TestSendInShadowAndPreviewMode(t *testing.T) {
	calls := 0
	transport := func(*http.Request) (*http.Response, error) { calls++; return answer(200, ""), nil }
	shadow := message()
	shadow.ShadowMode = true
	err := newDispatcher(t, DispatcherConfig{}, transport).Send(context.Background(), "evt_1", "generic", shadow)
	if !webhook.IsPermanent(err) || calls != 0 {
		t.Errorf("suppressed shadow notification: %v after %d calls", err, calls)
	}
	if err := newDispatcher(t, DispatcherConfig{ShadowNotify: true}, transport).Send(context.Background(), "evt_1", "generic", shadow); err != nil || calls != 1 {
		t.Errorf("wanted shadow notification: %v after %d calls", err, calls)
	}
	preview, err := NewPreviewDispatcher([]string{"team"})
	if err != nil {
		t.Fatal(err)
	}
	if err := preview.Send(context.Background(), "evt_1", "team", message()); err != nil {
		t.Errorf("preview: %v", err)
	}
	if err := (*Dispatcher)(nil).Send(context.Background(), "evt_1", "team", message()); !webhook.IsPermanent(err) {
		t.Errorf("no dispatcher: %v", err)
	}
}

// Feishu refuses signatures older than an hour, and a retry may be that late.
func TestSendSignsWithTheTimeOfDelivery(t *testing.T) {
	now := time.Date(2026, 1, 2, 9, 0, 0, 0, time.UTC)
	var body struct{ Timestamp, Sign string }
	d := newDispatcher(t, DispatcherConfig{Now: func() time.Time { return now }}, func(r *http.Request) (*http.Response, error) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		return answer(200, `{"code":0}`), nil
	})
	if err := d.Send(context.Background(), "evt_1", "feishu", message()); err != nil {
		t.Fatal(err)
	}
	if body.Timestamp != "1767344400" || body.Sign != feishuSign("1767344400", "channel-secret") {
		t.Fatalf("timestamp = %s, sign = %s", body.Timestamp, body.Sign)
	}
}

func TestPanicsDoNotEndTheProcess(t *testing.T) {
	calls := 0
	transport := func(*http.Request) (*http.Response, error) {
		calls++
		if calls <= 2 {
			panic("boom")
		}
		return answer(200, ""), nil
	}
	sink := &panickingSink{}
	d := newDispatcher(t, DispatcherConfig{Audit: sink}, transport)
	if err := d.Send(context.Background(), "evt_1", "generic", message()); err == nil || webhook.IsPermanent(err) {
		t.Errorf("Send = %v, want an error worth another try", err)
	}
	// The queue worker survives a panic of the transport and one of the audit sink.
	d.Dispatch([]string{"generic", "generic", "generic"}, message())
	if err := d.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 4 || len(sink.Events()) != 2 {
		t.Fatalf("%d calls, events = %+v", calls, sink.Events())
	}
	if first := sink.Events()[0]; first.EventType != "notification.failed" || first.Reason != "panic" {
		t.Errorf("first event = %+v", first)
	}
}

// panickingSink panics on its second event.
type panickingSink struct {
	audit.Memory
	n int
}

func (s *panickingSink) Append(ev audit.Event) error {
	if s.n++; s.n == 2 {
		panic("disk on fire")
	}
	return s.Memory.Append(ev)
}

func TestSendIsBounded(t *testing.T) {
	var hits atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1); <-release }))
	defer srv.Close()
	defer close(release)
	reg, err := NewRegistry(map[string]ChannelConfig{"team": {Type: "generic", URL: srv.URL}})
	if err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(DispatcherConfig{Registry: reg, Timeout: 20 * time.Millisecond})
	defer d.Close(context.Background())
	var failed *webhook.Error
	if err := d.Send(context.Background(), "evt_1", "team", message()); !errors.As(err, &failed) || failed.Reason != "timeout" || failed.Permanent {
		t.Fatalf("err = %v", err)
	}
}

// The preview shown in the demo must not depend on the time of rendering.
func TestFormatPayloadSignsWithTheTimeOfTheEvent(t *testing.T) {
	body, _, err := FormatPayload(ChannelConfig{Type: "feishu", Secret: "s"}, message())
	if err != nil || !bytes.Contains(body, []byte(`"timestamp":"1767323045"`)) {
		t.Fatalf("payload = %s, %v", body, err)
	}
}
