package policy

import (
	"os"
	"path/filepath"
	"testing"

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
			[]string{"settlement_mode", "calculated_amount_minor", "amount_minor", "bank_receipt_no"},
			[]string{"payee", "in_monthly_payee_list", "authoritative_settlement_mode", "authoritative_amount_minor", "new_balance_minor", "legacy_balance_minor", "bank_receipt_amount_minor", "receipt_reconciled", "settled_amount_minor", "payable_amount_minor", "approved_amount_minor"},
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
		if name == "bank_receipt_no" || name == "work_order_id" || name == "environment" || name == "operation" || name == "settlement_mode" {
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
