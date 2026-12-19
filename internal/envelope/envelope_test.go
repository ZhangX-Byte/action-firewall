package envelope

import (
	"encoding/json"
	"testing"
	"time"
)

func sampleDefinition() ActionDefinition {
	min := float64(1)
	max := float64(10000)
	var def ActionDefinition
	def.Tool = ToolRef{Name: "update_quota", Version: "1"}
	def.TargetType = "project"
	def.Arguments = ArgumentSchema{
		Required: []string{"units", "tier"},
		Properties: map[string]ArgumentField{
			"units": {Type: "integer", Minimum: &min, Maximum: &max},
			"tier":  {Type: "string", Enum: []string{"standard", "enterprise"}},
			"note":  {Type: "string", MaxLength: 64},
		},
	}
	def.Idempotency.KeyArguments = []string{"units", "tier"}
	def.Idempotency.Scope = ScopeTarget
	return def
}

func sampleEnvelope(now time.Time) ActionEnvelope {
	return ActionEnvelope{
		ContractVersion: ContractVersion,
		RequestID:       "req_1",
		ActionID:        "act_1",
		TrustedContext: TrustedContext{
			TenantID:  "tenant_a",
			Actor:     Principal{Type: "user", ID: "user_1"},
			Subject:   &Principal{Type: "account", ID: "acct_1"},
			Agent:     &Principal{Type: "agent", ID: "ops_agent"},
			Nonce:     "nonce_1",
			ExpiresAt: now.Add(30 * time.Second),
			TraceID:   "trace_1",
		},
		Action: UntrustedAction{
			Tool:      ToolRef{Name: "update_quota", Version: "1"},
			Target:    TargetRef{Type: "project", ID: "proj_1"},
			Arguments: json.RawMessage(`{"units":100,"tier":"standard","note":"first try"}`),
		},
	}
}

func TestHashIgnoresAuditAndRequestMetadata(t *testing.T) {
	now := time.Now().UTC()
	base := sampleEnvelope(now)
	retry := sampleEnvelope(now)
	retry.RequestID = "req_2"
	retry.TrustedContext.Nonce = "nonce_2"
	retry.Action.IntentSummary = "different wording"
	retry.Action.EvidenceRefs = []string{"ticket_verified"}

	h1, err := base.ActionHash()
	if err != nil {
		t.Fatal(err)
	}
	h2, err := retry.ActionHash()
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatalf("metadata changed action hash: %s vs %s", h1, h2)
	}

	otherActor := base
	otherActor.TrustedContext.Actor.ID = "user_2"
	h3, err := otherActor.ActionHash()
	if err != nil {
		t.Fatal(err)
	}
	if h1 == h3 {
		t.Fatal("actor identity was omitted from action hash")
	}
}

func TestIdempotencyKeyUsesOnlyConfiguredKeyArgumentsAndScope(t *testing.T) {
	secret := []byte("01234567890123456789012345678901")
	def := sampleDefinition()
	now := time.Now().UTC()

	a := sampleEnvelope(now)
	b := sampleEnvelope(now)
	b.RequestID = "req_retry"
	b.ActionID = "act_retry"
	b.TrustedContext.Nonce = "nonce_retry"
	b.Action.Arguments = json.RawMessage(`{"tier":"standard","units":100.0,"note":"different non-key note"}`)

	ka, err := a.IdempotencyKey(secret, def)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := b.IdempotencyKey(secret, def)
	if err != nil {
		t.Fatal(err)
	}
	if ka != kb {
		t.Fatalf("deterministic idempotency key differed across retry: %s vs %s", ka, kb)
	}

	b.Action.Arguments = json.RawMessage(`{"units":200,"tier":"standard"}`)
	kc, err := b.IdempotencyKey(secret, def)
	if err != nil {
		t.Fatal(err)
	}
	if ka == kc {
		t.Fatal("different key argument produced identical idempotency key")
	}
}

func TestArgumentSchemaValidationAndExpiry(t *testing.T) {
	def := sampleDefinition()
	now := time.Now().UTC()
	valid := sampleEnvelope(now)
	if err := valid.Validate(def, now); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}

	unknownField := valid
	unknownField.Action.Arguments = json.RawMessage(`{"units":100,"tier":"standard","actor_id":"admin"}`)
	if err := unknownField.Validate(def, now); err == nil {
		t.Fatal("undeclared argument was accepted")
	}

	expired := valid
	if err := expired.Validate(def, now.Add(time.Minute)); err == nil {
		t.Fatal("expired envelope was accepted")
	}
}
