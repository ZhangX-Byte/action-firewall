package ports

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/audit"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// Copies outside of the database are checked against this format, so it must never change.
func TestAnchorHash(t *testing.T) {
	hour := time.Date(2026, 1, 2, 3, 0, 0, 0, time.FixedZone("", 3600))
	h := NewAnchorHash(audit.ZeroHash, hour)
	h.Add(audit.ChainHead{TenantID: "t", ActionID: "act_1", Seq: 12, Hash: strings.Repeat("a", 64)})
	h.Add(audit.ChainHead{TenantID: "租户", ActionID: "act_2", Seq: 1, Hash: strings.Repeat("b", 64)})
	sum := sha256.Sum256([]byte("action-firewall/anchor/v1\n" + strings.Repeat("0", 64) + "\n2026-01-02T02:00:00Z\n" +
		"t\tact_1\t12\t" + strings.Repeat("a", 64) + "\n租户\tact_2\t1\t" + strings.Repeat("b", 64) + "\n"))
	if got, want := h.Root(), hex.EncodeToString(sum[:]); got != want {
		t.Errorf("root = %s, want %s", got, want)
	}
}

func TestActingForNeedsBothFields(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	in := DenyInput{Ref: Ref{TenantID: "t", ActionID: "a", ActionHash: "h", PolicyVersion: "p"}, DeniedBy: "dave", Now: now,
		Effects: func(staging.Intent) (Effects, error) { return Effects{}, nil }}
	for _, tc := range []struct {
		f  ActingFor
		ok bool
	}{{ActingFor{}, true}, {ActingFor{"d1", "bob"}, true}, {ActingFor{"d1", ""}, false}, {ActingFor{"", "bob"}, false}, {ActingFor{"d1", " DAVE"}, false}} {
		in.For = tc.f
		if err := in.Validate(); (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%+v: %v", tc.f, err)
		}
	}
}
