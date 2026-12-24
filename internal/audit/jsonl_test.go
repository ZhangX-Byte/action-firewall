package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAuditStoresTokenFingerprintAndVerifiableEventHash(t *testing.T) {
	const token = "approval-secret-token"
	type nestedStruct struct {
		ZField string `json:"z_field"`
		AField int    `json:"a_field"`
	}
	var out bytes.Buffer
	writer := New(&out)
	event := WithTokenFingerprint(Event{
		EventID: "event-1", EventType: "approval.granted", TenantID: "tenant_a", ActionID: "act_1",
		Details: map[string]any{"nested": nestedStruct{ZField: "z", AField: 1}},
	}, "", token)
	if err := writer.Append(event); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(out.String())
	if strings.Contains(line, token) || !strings.Contains(line, TokenHash(token)) {
		t.Fatalf("audit line leaked or omitted token fingerprint: %s", line)
	}
	var decoded Event
	if err := json.Unmarshal([]byte(line), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.TokenID != "" || decoded.TokenHash != TokenHash(token) || !VerifyHash(decoded) {
		t.Fatalf("unexpected decoded event: %#v", decoded)
	}
}

func TestTokenIDTakesPrecedence(t *testing.T) {
	event := WithTokenFingerprint(Event{}, "provider-token-123", "secret")
	if event.TokenID != "provider-token-123" || event.TokenHash != "" {
		t.Fatalf("unexpected token fingerprint: %#v", event)
	}
}

func TestDomainSeparatedTokenHashAndSensitiveDetailsRejection(t *testing.T) {
	raw := sha256.Sum256([]byte("tok-1"))
	if TokenHash("tok-1") == hex.EncodeToString(raw[:]) {
		t.Fatal("TokenHash must use domain separation rather than bare SHA-256")
	}
	want := sha256.Sum256([]byte("action-firewall/approval-token/v1\x00tok-1"))
	if TokenHash("tok-1") != hex.EncodeToString(want[:]) {
		t.Fatalf("unexpected domain-separated TokenHash: %s", TokenHash("tok-1"))
	}

	var out bytes.Buffer
	w := New(&out)
	// Whitelisted token_id / token_hash inside Details are permitted.
	if err := w.Append(Event{
		EventType: "approval.granted", TenantID: "t1", ActionID: "a1",
		Details: map[string]any{"meta": map[string]any{"token_id": "id1", "token_hash": TokenHash("tok-1")}},
	}); err != nil {
		t.Fatalf("whitelisted fields rejected: %v", err)
	}
	// Any sensitive key at any nesting depth is rejected before writing.
	for _, key := range []string{"token", "raw_secret", "Authorization", "mysql_dsn", "password", "credential"} {
		err := w.Append(Event{
			EventType: "bad", TenantID: "t1", ActionID: "a1",
			Details: map[string]any{"nested": []any{map[string]any{key: "leaked-value"}}},
		})
		if !errors.Is(err, ErrSensitiveField) {
			t.Fatalf("expected ErrSensitiveField for key %q, got %v", key, err)
		}
	}
	if strings.Contains(out.String(), "leaked-value") {
		t.Fatal("sensitive value was written to audit output")
	}
}

// The JSONL mirror is read by tools of v0.3: its lines must not change.
func TestJSONLFormatIsUnchanged(t *testing.T) {
	var out bytes.Buffer
	if err := New(&out).Append(Event{
		EventID: "evt_1", EventType: "action.executed", TenantID: "tenant_a", ActionID: "act_1", ActorID: "user_1",
		OccurredAt: time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC), MatchedRules: []string{"b", "a"},
		Details: map[string]any{"z": 1, "a": "<b>"},
	}); err != nil {
		t.Fatal(err)
	}
	const want = `{"event_id":"evt_1","occurred_at":"2026-01-02T03:04:05.123456789Z","event_type":"action.executed","tenant_id":"tenant_a",` +
		`"action_id":"act_1","actor_id":"user_1","matched_rules":["b","a"],"details":{"a":"\u003cb\u003e","z":1},"event_hash":"25b720f403a03b61c2de7320f11cc865ce1431fe9c15aa5ff5f6eeb3d3737672"}` + "\n"
	if out.String() != want {
		t.Fatalf("line = %s\nwant %s", out.String(), want)
	}
}
