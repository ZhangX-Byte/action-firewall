package notify_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/notify"
)

func TestWatchSummaryPrivacyAcrossAllFivePlatforms(t *testing.T) {
	secretSummary := "Customer VIP-9981 dispute phone 13800138000 compensation"
	platforms := []string{"generic", "feishu", "slack", "dingtalk", "wecom"}

	makeWatchMsg := func(summary string) notify.Message {
		return notify.Message{
			TenantID:   "tenant_a",
			ActionID:   "act_watch_privacy_1",
			ChannelID:  "sec-channel",
			Decision:   "allow",
			State:      "APPROVED",
			Reason:     "SMALL_SQL_WRITE",
			ActorID:    "user_alice",
			Tool:       "execute_sql",
			TargetType: "database",
			TargetID:   "prod_orders_db",
			Summary:    summary,
			AuditRef:   "hash_0123456789abcdef",
			ConsoleURL: "https://af.example.com/inbox?action_id=act_watch_privacy_1",
			OccurredAt: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC),
			Watch: &notify.WatchNotice{
				Stage:    "submitted",
				Severity: "high",
				Executed: false,
				Rules: []notify.WatchRuleHit{
					{
						ID:            "cred-touch",
						Name:          "Credential [injection](https://evil.invalid) <@channel> `tick`",
						Severity:      "high",
						MatchedFields: []string{"action.arguments.sql"},
					},
				},
			},
		}
	}

	// 1. When summary is omitted (include_summary=false), NONE of the 5 platforms may contain secretSummary or SUCCEEDED.
	noSummaryMsg := makeWatchMsg("")
	for _, p := range platforms {
		body, _, err := notify.FormatPayload(notify.ChannelConfig{Type: p, URL: "https://hooks.example.com/x"}, noSummaryMsg)
		if err != nil {
			t.Fatalf("format %s: %v", p, err)
		}
		if bytes.Contains(body, []byte(secretSummary)) || bytes.Contains(body, []byte("VIP-9981")) {
			t.Fatalf("%s leaked summary when include_summary=false: %s", p, string(body))
		}
		if p == "generic" && bytes.Contains(body, []byte(`"summary"`)) {
			t.Fatalf("generic payload must omit summary field completely when empty: %s", string(body))
		}
		if bytes.Contains(body, []byte("SUCCEEDED")) {
			t.Fatalf("%s falsely claimed SUCCEEDED on submitted ALLOW/APPROVED watch: %s", p, string(body))
		}
		// Verify chat markup injection in WatchName was neutralized on chat platforms.
		if p != "generic" && p != "slack" && bytes.Contains(body, []byte("[injection](https://evil.invalid)")) {
			t.Fatalf("%s failed to neutralize markdown link in WatchName: %s", p, string(body))
		}
		if p == "slack" && (bytes.Contains(body, []byte("<@channel>")) || bytes.Contains(body, []byte("`tick`"))) {
			t.Fatalf("slack failed to escape <@channel> or backticks in WatchName: %s", string(body))
		}
	}

	// 2. BuildPreviews also omits summary when empty, and redacts credentials when summary is included.
	previewsNoSum := notify.BuildPreviews(noSummaryMsg, "https://af.example.com")
	if len(previewsNoSum) != 5 {
		t.Fatalf("expected 5 previews, got %d", len(previewsNoSum))
	}
	for _, pv := range previewsNoSum {
		if strings.Contains(pv.Markdown, "VIP-9981") || bytes.Contains(pv.Payload, []byte("VIP-9981")) {
			t.Fatalf("preview %s leaked summary: %s", pv.Platform, string(pv.Payload))
		}
	}

	withCredSummary := makeWatchMsg("VIP-9981Bearer syn_secret_token_99999")
	previewsWithSum := notify.BuildPreviews(withCredSummary, "https://af.example.com")
	for _, pv := range previewsWithSum {
		if !bytes.Contains(pv.Payload, []byte("VIP-9981")) {
			t.Fatalf("preview %s missing opted-in summary: %s", pv.Platform, string(pv.Payload))
		}
		if bytes.Contains(pv.Payload, []byte("syn_secret_token_99999")) {
			t.Fatalf("preview %s leaked raw bearer credential inside opted-in summary: %s", pv.Platform, string(pv.Payload))
		}
	}
}

func TestChannelConfigTenantAndPrivacyCeilings(t *testing.T) {
	allowTrue := true
	allowFalse := false
	reg, err := notify.NewRegistry(map[string]notify.ChannelConfig{
		"legacy": {Type: "generic", URL: "https://hooks.example.com/1"},
		"strict": {Type: "slack", URL: "https://hooks.example.com/2", Tenants: []string{"tenant_a"}, AllowSummary: &allowFalse},
		"shared": {Type: "feishu", URL: "https://hooks.example.com/3", Tenants: []string{"*"}, AllowSummary: &allowTrue},
	})
	if err != nil {
		t.Fatalf("new registry: %v", err)
	}

	pLegacy, _ := reg.Policy("legacy")
	if !pLegacy.AllowPolicySummary || pLegacy.AllowWatchSummary {
		t.Fatalf("legacy channel must allow policy summary for v1.2 compat, but deny watch summary by default: %+v", pLegacy)
	}
	if len(reg.PoliciesForTenant("tenant_a", true)) != 2 { // strict + shared (legacy excluded from online tenant release!)
		t.Fatalf("expected 2 online-eligible channels for tenant_a, got %+v", reg.PoliciesForTenant("tenant_a", true))
	}
	if len(reg.PoliciesForTenant("tenant_b", true)) != 1 { // only shared
		t.Fatalf("expected 1 online-eligible channel for tenant_b, got %+v", reg.PoliciesForTenant("tenant_b", true))
	}
}
