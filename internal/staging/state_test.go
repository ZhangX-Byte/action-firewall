package staging

import (
	"testing"
	"time"
)

func TestUnknownIsTerminalAndRequiresManualResolution(t *testing.T) {
	if !IsTerminal(Unknown) || IsRetryable(Unknown) {
		t.Fatal("UNKNOWN must be terminal and non-retryable")
	}
	if err := ValidateTransition(Unknown, Executing); err != ErrUnknownExecution {
		t.Fatalf("expected UNKNOWN retry rejection, got %v", err)
	}
	if err := ValidateManualResolution(Unknown, Succeeded); err != nil {
		t.Fatalf("manual resolution to SUCCEEDED failed: %v", err)
	}
	if err := ValidateManualResolution(Unknown, Executing); err != ErrInvalidTransition {
		t.Fatalf("manual resolution to EXECUTING must fail, got %v", err)
	}
	if ReleasesIdempotencySlot(Unknown, FailureDownstreamTimeout) {
		t.Fatal("UNKNOWN must never release the idempotency slot")
	}
}

func TestValidExecutionPathAndSlotRelease(t *testing.T) {
	path := []State{Created, PendingApproval, Approved, Rechecking, Executing, Succeeded}
	for i := 1; i < len(path); i++ {
		if err := ValidateTransition(path[i-1], path[i]); err != nil {
			t.Fatalf("%s -> %s: %v", path[i-1], path[i], err)
		}
	}
	if !ReleasesIdempotencySlot(Rejected, "") || !ReleasesIdempotencySlot(Expired, "") {
		t.Fatal("REJECTED and EXPIRED should release the idempotency slot")
	}
	if ReleasesIdempotencySlot(Succeeded, "") || ReleasesIdempotencySlot(Quarantined, "") {
		t.Fatal("SUCCEEDED and QUARANTINED must hold the idempotency slot")
	}
}

func TestApprovalTokenBindsClaimsAndExpiry(t *testing.T) {
	secret := []byte("01234567890123456789012345678901")
	now := time.Now().UTC()
	claims := ApprovalClaims{
		TokenID:       "apr_1",
		TenantID:      "tenant_a",
		ActionID:      "act_1",
		RouteID:       "finance",
		ActionHash:    "hash_1",
		PolicyVersion: "pol_1",
		ExpiresAt:     now.Add(10 * time.Minute),
	}
	tok, err := IssueApprovalToken(secret, claims)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyApprovalToken(secret, tok, now)
	if err != nil || got.ActionHash != "hash_1" || got.RouteID != "finance" {
		t.Fatalf("verify token = %+v, err = %v", got, err)
	}
	if _, err := VerifyApprovalToken(secret, tok, now.Add(11*time.Minute)); err != ErrInvalidToken {
		t.Fatalf("expired token accepted: %v", err)
	}
}
