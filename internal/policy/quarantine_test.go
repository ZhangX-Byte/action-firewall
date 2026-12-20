package policy

import (
	"context"
	"testing"
)

func TestQuarantineReleaseNeverOverridesDeny(t *testing.T) {
	engine, err := Compile([]byte(genericPolicy), genericDef())
	if err != nil {
		t.Fatal(err)
	}
	// Case 1: Only quarantine + allow match -> release allows execution.
	qOnly := sampleInput("actor_1", "actor_1", true, 100, 6, false)
	initial := engine.Evaluate(context.Background(), qOnly)
	if initial.Decision != Quarantine || initial.Reason != "FREQUENCY_LIMIT" {
		t.Fatalf("expected quarantine initially, got %+v", initial)
	}
	hash, err := qOnly.Envelope.ActionHash()
	if err != nil {
		t.Fatal(err)
	}
	released := engine.RecheckAfterQuarantineRelease(context.Background(), qOnly, hash, engine.Version(), nil, []string{"frequency-guard"})
	if released.Decision != Allow {
		t.Fatalf("expected quarantine release to allow when reviewed quarantine rule is waived, got %+v", released)
	}

	// Case 1b: A different quarantine rule NOT in waivedRuleIDs MUST STILL BLOCK.
	notWaived := engine.RecheckAfterQuarantineRelease(context.Background(), qOnly, hash, engine.Version(), nil, []string{"other-quarantine"})
	if notWaived.Decision != Quarantine || notWaived.Reason != "FREQUENCY_LIMIT" {
		t.Fatalf("unreviewed quarantine rule MUST NOT be waived, got %+v", notWaived)
	}

	// Case 2: Deny + quarantine match -> deny MUST STILL WIN.
	withDeny := sampleInput("actor_1", "actor_2", true, 100, 6, false)
	denyHash, err := withDeny.Envelope.ActionHash()
	if err != nil {
		t.Fatal(err)
	}
	stillDenied := engine.RecheckAfterQuarantineRelease(context.Background(), withDeny, denyHash, engine.Version(), nil, []string{"frequency-guard"})
	if stillDenied.Decision != Deny || stillDenied.Reason != "OWNER_MISMATCH" {
		t.Fatalf("quarantine release MUST NOT override deny rule, got %+v", stillDenied)
	}

	// Case 3: Mismatched action hash or policy version fails closed.
	invalid := engine.RecheckAfterQuarantineRelease(context.Background(), qOnly, "bad-hash", engine.Version(), nil, []string{"frequency-guard"})
	if invalid.Decision != Deny || invalid.Reason != "QUARANTINE_RELEASE_INVALIDATED" {
		t.Fatalf("expected QUARANTINE_RELEASE_INVALIDATED, got %+v", invalid)
	}
}
