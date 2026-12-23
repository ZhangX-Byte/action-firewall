package notify

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
)

func TestRegistryValidatesChannelsAndRejectsUnknown(t *testing.T) {
	reg, err := NewRegistry(map[string]ChannelConfig{
		"team-db-alerts": {Type: "slack", URL: "https://hooks.example.test/services/T0/B0/X"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.ValidateChannels([]string{"team-db-alerts"}); err != nil {
		t.Fatalf("expected valid channel, got %v", err)
	}
	if err := reg.ValidateChannels([]string{"unknown-channel"}); err == nil {
		t.Fatal("expected unknown channel error, got nil")
	}
	if _, err := NewRegistry(map[string]ChannelConfig{
		"bad-url": {Type: "generic", URL: "ftp://example.test/hook"},
	}); err == nil {
		t.Fatal("expected non-http(s) url to be rejected")
	}
}

func TestFormattersAllFivePlatformsAndRedaction(t *testing.T) {
	secret := "syn_signing_secret_xyz"
	msg := Message{
		TenantID:               "acme",
		ActionID:               "act_123456",
		ChannelID:              "team-db-alerts",
		Decision:               "approve",
		State:                  "PENDING_APPROVAL",
		Reason:                 "PROD_OR_LARGE_SQL_WRITE",
		ActorID:                "alice_dev",
		Tool:                   "execute_sql",
		TargetType:             "database",
		TargetID:               "prod_main",
		Summary:                "Fix row with approval_token=af_syn_secret_999 and Bearer syn_bearer_888",
		MatchedRules:           []string{"approve-prod-write-or-large-impact"},
		ApprovalRoutes:         []string{"tech_lead"},
		SelfApprovalDisallowed: map[string]bool{"tech_lead": true},
		AuditRef:               "hash_0123456789abcdef",
		ConsoleURL:             "https://console.example.test/inbox?action_id=act_123456",
		OccurredAt:             time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC),
	}
	sanitized := sanitizeMessage(msg, "")

	for _, typ := range []string{"generic", "feishu", "slack", "dingtalk", "wecom"} {
		t.Run(typ, func(t *testing.T) {
			cfg := ChannelConfig{Type: typ, URL: "https://hooks.example.test/hook", Secret: secret}
			body, headers, err := FormatPayload(cfg, sanitized)
			if err != nil {
				t.Fatalf("format %s failed: %v", typ, err)
			}
			if !json.Valid(body) {
				t.Fatalf("format %s produced invalid JSON: %s", typ, string(body))
			}
			s := string(body)
			if strings.Contains(s, "af_syn_secret_999") || strings.Contains(s, "syn_bearer_888") {
				t.Fatalf("format %s leaked secret into payload: %s", typ, s)
			}
			if marker := map[string]string{"generic": "[REDACTED]", "slack": "[REDACTED]"}[typ]; !strings.Contains(s, cmp.Or(marker, "［REDACTED］")) {
				t.Fatalf("format %s did not redact sensitive summary: %s", typ, s)
			}
			if typ == "generic" {
				mac := hmac.New(sha256.New, []byte(secret))
				_, _ = mac.Write(body)
				wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
				if headers["X-ActionFirewall-Signature"] != wantSig {
					t.Fatalf("generic HMAC signature mismatch: got %q want %q", headers["X-ActionFirewall-Signature"], wantSig)
				}
			}
		})
	}
}

func TestDispatcherBlocksRedirectsAndNeverLogsWebhookURLOrSecret(t *testing.T) {
	var redirectTargetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	// Webhook server attempts SSRF redirect to targetSrv.
	secretPath := "/hook/super-secret-webhook-path-999"
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/internal", http.StatusFound)
	}))
	defer webhookSrv.Close()

	webhookURL := webhookSrv.URL + secretPath
	webhookSecret := "super-secret-hmac-key-999"

	reg, err := NewRegistry(map[string]ChannelConfig{
		"team-ci-alerts": {Type: "generic", URL: webhookURL, Secret: webhookSecret},
	})
	if err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	sink, closeAudit, err := audit.NewFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAudit()

	d := NewDispatcher(DispatcherConfig{
		Registry:    reg,
		Audit:       sink,
		ConsoleBase: "https://console.example.test",
	})
	d.Dispatch([]string{"team-ci-alerts"}, Message{
		TenantID:   "acme",
		ActionID:   "act_redirect_1",
		Decision:   "deny",
		State:      "REJECTED",
		Reason:     "CI_FAILED",
		ActorID:    "dev_alice",
		Tool:       "merge_pull_request",
		TargetType: "pull_request",
		TargetID:   "pr_9",
		OccurredAt: time.Now().UTC(),
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := d.Close(ctx); err != nil {
		t.Fatal(err)
	}

	if redirectTargetHits.Load() != 0 {
		t.Fatalf("redirect target was hit %d times; redirects MUST be blocked", redirectTargetHits.Load())
	}

	events := auditFile(t, auditPath, "act_redirect_1")
	if len(events) != 1 {
		t.Fatalf("expected 1 audit event, got %d", len(events))
	}
	if events[0].EventType != "notification.failed" || events[0].Reason != "redirect_blocked" {
		t.Fatalf("unexpected audit event: %+v", events[0])
	}
	raw, _ := json.Marshal(events[0])
	if strings.Contains(string(raw), secretPath) || strings.Contains(string(raw), webhookURL) || strings.Contains(string(raw), webhookSecret) {
		t.Fatalf("audit leaked webhook URL or secret: %s", string(raw))
	}
}

func TestDispatcherShadowModeSuppressesByDefaultAndPrefixesWhenOptedIn(t *testing.T) {
	var receivedBody atomic.Value
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		receivedBody.Store(string(b))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	reg, err := NewRegistry(map[string]ChannelConfig{
		"team-db-alerts": {Type: "generic", URL: srv.URL + "/hook"},
	})
	if err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	sink, closeAudit, err := audit.NewFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAudit()

	// 1. Default shadowNotify=false -> suppressed, 0 HTTP calls, shadow_notify_suppressed audited.
	d1 := NewDispatcher(DispatcherConfig{Registry: reg, Audit: sink, ShadowNotify: false})
	d1.Dispatch([]string{"team-db-alerts"}, Message{
		TenantID: "acme", ActionID: "act_sh_1", Decision: "allow", State: "REJECTED",
		ActorID: "dev_alice", Tool: "execute_sql", ShadowMode: true,
	})
	_ = d1.Close(t.Context())
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls in default shadow mode, got %d", hits.Load())
	}
	evs := auditFile(t, auditPath, "act_sh_1")
	if len(evs) != 1 || evs[0].EventType != "shadow_notify_suppressed" {
		t.Fatalf("expected shadow_notify_suppressed audit event, got %+v", evs)
	}

	// 2. Explicit shadowNotify=true -> sends with [SHADOW MODE] prefix.
	d2 := NewDispatcher(DispatcherConfig{Registry: reg, Audit: sink, ShadowNotify: true})
	d2.Dispatch([]string{"team-db-alerts"}, Message{
		TenantID: "acme", ActionID: "act_sh_2", Decision: "allow", State: "REJECTED",
		ActorID: "dev_alice", Tool: "execute_sql", ShadowMode: true,
	})
	_ = d2.Close(t.Context())
	if hits.Load() != 1 {
		t.Fatalf("expected 1 HTTP call when ShadowNotify=true, got %d", hits.Load())
	}
	body, _ := receivedBody.Load().(string)
	if !strings.Contains(body, "[SHADOW MODE]") {
		t.Fatalf("expected [SHADOW MODE] prefix in shadow notification, got: %s", body)
	}
}

// A cut in the middle of a character would show garbage in the chat.
func TestLongTextsAreCutBetweenCharacters(t *testing.T) {
	for pad := range 3 {
		got := truncate(strings.Repeat("a", pad)+strings.Repeat("退款", 60), 240)
		if !utf8.ValidString(got) || !strings.HasSuffix(got, "款...") && !strings.HasSuffix(got, "退...") || len(got) > 243 || len(got) < 240 {
			t.Errorf("pad %d: %q", pad, got)
		}
	}
	if got := truncate("short", 5); got != "short" {
		t.Errorf("got %q", got)
	}
}

// A reminder has to look like one everywhere, and other messages stay as they were.
func TestReminders(t *testing.T) {
	since, ends := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC), time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)
	msg := Message{TenantID: "acme", ActionID: "act_1", Decision: "approve", State: "PENDING_APPROVAL", Tool: "execute_sql", OccurredAt: since}
	for _, typ := range []string{"generic", "feishu", "slack", "dingtalk", "wecom"} {
		plain, _, err := FormatPayload(ChannelConfig{Type: typ, URL: "https://hooks.example.test/hook"}, msg)
		if err != nil {
			t.Fatal(err)
		}
		late := msg
		late.WaitingSince, late.ExpiresAt = &since, &ends
		reminder, _, err := FormatPayload(ChannelConfig{Type: typ, URL: "https://hooks.example.test/hook"}, late)
		if err != nil {
			t.Fatal(err)
		}
		mark := "Still waiting"
		if typ == "generic" {
			mark = `"reminder":true`
		}
		if s := string(reminder); !strings.Contains(s, mark) || !strings.Contains(s, "2026-12-22T13:00:00Z") {
			t.Errorf("%s: reminder = %s", typ, s)
		}
		if s := string(plain); strings.Contains(s, mark) || strings.Contains(s, "waiting_since") {
			t.Errorf("%s: other message = %s", typ, s)
		}
	}
}

// auditFile reads the events of one action from an audit file, oldest first.
func auditFile(t *testing.T, path, actionID string) (events []audit.Event) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for line := range bytes.Lines(raw) {
		var ev audit.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.ActionID == actionID {
			events = append(events, ev)
		}
	}
	return events
}
