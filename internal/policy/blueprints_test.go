package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"action-firewall/internal/envelope"
	"action-firewall/internal/staging"
)

func TestBlueprintPoliciesCompileWithCurrentEngine(t *testing.T) {
	blueprintDir := filepath.Join("..", "..", "blueprints")
	entries, err := os.ReadDir(blueprintDir)
	if err != nil {
		t.Fatal(err)
	}

	definitions := map[string]envelope.ActionDefinition{
		"cross-system-settlement.yaml": blueprintDefinition(
			"settle_payee", "payee_settlement",
			[]string{"settlement_mode", "calculated_amount_minor", "amount_minor", "legacy_clear_minor", "new_clear_minor", "settlement_item_id", "bank_receipt_no"},
			[]string{"payee", "in_monthly_payee_list", "authoritative_settlement_mode", "authoritative_amount_minor", "legacy_available_minor", "new_available_minor", "receipt_paid_minor", "approved_payout_minor", "receipt_exists", "receipt_used", "receipt_status", "receipt_payee_id", "receipt_settlement_item_id", "receipt_no", "unsettled_duplicate_split", "returned_transfer", "account_frozen"},
		),
		"customer-refund.yaml": blueprintDefinition(
			"customer_refund", "customer_account",
			[]string{"amount_minor"},
			[]string{"owner_id", "refunded_amount_minor", "paid_amount_minor"},
		),
		"reconciliation-writeback.yaml": blueprintDefinition(
			"mark_reconciled", "reconciliation_item",
			[]string{"amount_minor", "provided_version"},
			[]string{"accounting_period_closed", "already_reconciled", "current_version", "amount_difference_minor", "cross_period_adjustment", "has_chargeback_or_refund", "tax_sensitive"},
		),
		"ops-data-fix.yaml": blueprintDefinition(
			"data_fix", "dataset",
			[]string{"work_order_id", "affected_rows", "environment", "operation"},
			[]string{"valid_work_order", "max_affected_rows", "environment_write_allowed"},
		),
	}

	seen := 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yaml" {
			continue
		}
		seen++
		def, ok := definitions[entry.Name()]
		if !ok {
			t.Fatalf("blueprint %q has no compile-test definition", entry.Name())
		}
		if err := def.Check(staging.IsKnownCounter); err != nil {
			t.Fatalf("definition for %s rejected: %v", entry.Name(), err)
		}
		data, err := os.ReadFile(filepath.Join(blueprintDir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		engine, err := Compile(data, def)
		if err != nil {
			t.Fatalf("blueprint %s failed to compile: %v", entry.Name(), err)
		}
		if engine.Count() == 0 {
			t.Fatalf("blueprint %s compiled without rules", entry.Name())
		}
	}
	if seen != len(definitions) {
		t.Fatalf("expected %d blueprint policies, found %d", len(definitions), seen)
	}
}

func blueprintDefinition(toolName, targetType string, argumentNames, factNames []string) envelope.ActionDefinition {
	properties := make(map[string]envelope.ArgumentField, len(argumentNames))
	for _, name := range argumentNames {
		fieldType := "integer"
		if name == "bank_receipt_no" || name == "settlement_item_id" || name == "work_order_id" || name == "environment" || name == "operation" || name == "settlement_mode" {
			fieldType = "string"
		}
		properties[name] = envelope.ArgumentField{Type: fieldType}
	}
	def := envelope.ActionDefinition{
		Tool:       envelope.ToolRef{Name: toolName, Version: "1"},
		TargetType: targetType,
		Arguments:  envelope.ArgumentSchema{Required: argumentNames, Properties: properties},
	}
	def.Idempotency.KeyArguments = []string{argumentNames[0]}
	def.Idempotency.Scope = envelope.ScopeTarget
	def.Facts.Requested = factNames
	def.Counters = []string{"actor_tool_10m"}
	return def
}

func TestCrossSystemSettlementEvaluatesAccountingAndReceiptGuards(t *testing.T) {
	definition := blueprintDefinition(
		"settle_payee", "payee_settlement",
		[]string{"settlement_mode", "calculated_amount_minor", "amount_minor", "legacy_clear_minor", "new_clear_minor", "settlement_item_id", "bank_receipt_no"},
		[]string{"payee", "in_monthly_payee_list", "authoritative_settlement_mode", "authoritative_amount_minor", "legacy_available_minor", "new_available_minor", "receipt_paid_minor", "approved_payout_minor", "receipt_exists", "receipt_used", "receipt_status", "receipt_payee_id", "receipt_settlement_item_id", "receipt_no", "unsettled_duplicate_split", "returned_transfer", "account_frozen"},
	)
	data, err := os.ReadFile(filepath.Join("..", "..", "blueprints", "cross-system-settlement.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := Compile(data, definition)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		args     map[string]any
		facts    map[string]any
		decision Decision
		reason   string
	}{
		{
			name:     "partial settlement leaves available balance",
			decision: Allow,
			reason:   "SETTLEMENT_READY",
		},
		{
			name:     "clear exceeds one available balance",
			facts:    map[string]any{"new_available_minor": int64(20000)},
			decision: Deny,
			reason:   "CLEAR_EXCEEDS_AVAILABLE",
		},
		{
			name:     "clear sum differs from receipt",
			args:     map[string]any{"legacy_clear_minor": int64(16000)},
			decision: Deny,
			reason:   "CLEAR_AMOUNT_MISMATCH",
		},
		{
			name:     "negative clear amount denied",
			args:     map[string]any{"legacy_clear_minor": int64(-5000), "new_clear_minor": int64(50000)},
			decision: Deny,
			reason:   "CLEAR_AMOUNT_MISMATCH",
		},
		{
			name:     "receipt does not exist",
			facts:    map[string]any{"receipt_exists": false},
			decision: Deny,
			reason:   "RECEIPT_AUTHENTICITY_MISMATCH",
		},
		{
			name:     "receipt status not succeeded",
			facts:    map[string]any{"receipt_status": "PROCESSING"},
			decision: Deny,
			reason:   "RECEIPT_AUTHENTICITY_MISMATCH",
		},
		{
			name:     "receipt number does not match bank_receipt_no argument",
			facts:    map[string]any{"receipt_no": "receipt_other"},
			decision: Deny,
			reason:   "RECEIPT_AUTHENTICITY_MISMATCH",
		},
		{
			name:     "receipt was already used",
			facts:    map[string]any{"receipt_used": true},
			decision: Deny,
			reason:   "RECEIPT_AUTHENTICITY_MISMATCH",
		},
		{
			name:     "receipt payee does not match target",
			facts:    map[string]any{"receipt_payee_id": "payee_2"},
			decision: Deny,
			reason:   "RECEIPT_AUTHENTICITY_MISMATCH",
		},
		{
			name:     "receipt settlement item does not match action",
			facts:    map[string]any{"receipt_settlement_item_id": "item_2"},
			decision: Deny,
			reason:   "RECEIPT_AUTHENTICITY_MISMATCH",
		},
		{
			name:     "receipt differs from approved payout",
			facts:    map[string]any{"approved_payout_minor": int64(44000)},
			decision: Quarantine,
			reason:   "RECEIPT_APPROVAL_MISMATCH",
		},
		{
			name:     "settlement exception frozen or duplicate split quarantined",
			facts:    map[string]any{"account_frozen": true},
			decision: Quarantine,
			reason:   "SETTLEMENT_EXCEPTION",
		},
		{
			name: "large valid partial settlement requires approval",
			args: map[string]any{
				"amount_minor":            int64(6000000),
				"calculated_amount_minor": int64(6000000),
				"legacy_clear_minor":      int64(1500000),
				"new_clear_minor":         int64(4500000),
			},
			facts: map[string]any{
				"authoritative_amount_minor": int64(6000000),
				"legacy_available_minor":     int64(3000000),
				"new_available_minor":        int64(7000000),
				"receipt_paid_minor":         int64(6000000),
				"approved_payout_minor":      int64(6000000),
			},
			decision: Approve,
			reason:   "LARGE_SETTLEMENT_REVIEW",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{
				"settlement_mode":         "periodic",
				"calculated_amount_minor": int64(45000),
				"amount_minor":            int64(45000),
				"legacy_clear_minor":      int64(15000),
				"new_clear_minor":         int64(30000),
				"settlement_item_id":      "item_1",
				"bank_receipt_no":         "receipt_1",
			}
			for name, value := range tc.args {
				args[name] = value
			}
			facts := map[string]any{
				"payee":                         "payee_1",
				"in_monthly_payee_list":         true,
				"authoritative_settlement_mode": "periodic",
				"authoritative_amount_minor":    int64(45000),
				"legacy_available_minor":        int64(30000),
				"new_available_minor":           int64(70000),
				"receipt_paid_minor":            int64(45000),
				"approved_payout_minor":         int64(45000),
				"receipt_exists":                true,
				"receipt_used":                  false,
				"receipt_status":                "SUCCEEDED",
				"receipt_payee_id":              "payee_1",
				"receipt_settlement_item_id":    "item_1",
				"receipt_no":                    "receipt_1",
				"unsettled_duplicate_split":     false,
				"returned_transfer":             false,
				"account_frozen":                false,
			}
			for name, value := range tc.facts {
				facts[name] = value
			}
			input := settlementEvaluationInput(t, args, definition)
			input.Facts = facts
			result := engine.Evaluate(t.Context(), input)
			if result.Decision != tc.decision || result.Reason != tc.reason {
				t.Fatalf("got decision=%s reason=%s, want decision=%s reason=%s", result.Decision, result.Reason, tc.decision, tc.reason)
			}
		})
	}
}

func settlementEvaluationInput(t *testing.T, args map[string]any, definition envelope.ActionDefinition) EvaluationInput {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	return EvaluationInput{
		Envelope: envelope.ActionEnvelope{
			ContractVersion: envelope.ContractVersion,
			RequestID:       "request_1",
			ActionID:        "action_1",
			TrustedContext: envelope.TrustedContext{
				TenantID:  "tenant_1",
				Actor:     envelope.Principal{Type: "user", ID: "actor_1"},
				Nonce:     "nonce_1",
				ExpiresAt: time.Now().Add(time.Minute),
			},
			Action: envelope.UntrustedAction{
				Tool:      definition.Tool,
				Target:    envelope.TargetRef{Type: definition.TargetType, ID: "payee_1"},
				Arguments: raw,
			},
		},
		Counters:           map[string]int64{"actor_tool_10m": 0},
		IdempotencyKeySeen: &seen,
	}
}
