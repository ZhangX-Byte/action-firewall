package identity

import (
	"context"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
)

func TestStaticAPIKeysAndTrustedContextInjection(t *testing.T) {
	auth, err := NewStaticAPIKeys(map[string]Binding{
		"af_live_0123456789abcdef": {
			TenantID: "tenant_a",
			Actor:    envelope.Principal{Type: "user", ID: "user_1"},
			Subject:  &envelope.Principal{Type: "org", ID: "org_1"},
			Agent:    &envelope.Principal{Type: "agent", ID: "assistant_1"},
			TraceID:  "trace_1",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := auth.Authenticate(context.Background(), "Bearer af_live_0123456789abcdef")
	if err != nil || b.TenantID != "tenant_a" || b.Actor.ID != "user_1" {
		t.Fatalf("Authenticate = %+v, err = %v", b, err)
	}
	if _, err := auth.Authenticate(context.Background(), "Bearer wrong_key_1234567890"); err != ErrUnauthenticated {
		t.Fatalf("expected ErrUnauthenticated, got %v", err)
	}
	now := time.Now().UTC()
	tc, err := NewTrustedContext(b, now, 30*time.Second)
	if err != nil || tc.Nonce == "" || !tc.ExpiresAt.Equal(now.Add(30*time.Second)) {
		t.Fatalf("NewTrustedContext = %+v, err = %v", tc, err)
	}
}
