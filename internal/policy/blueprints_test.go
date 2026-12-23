package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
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
		"team-sql-write.yaml": blueprintDefinition(
			"execute_sql", "database",
			[]string{"sql"},
			[]string{"environment", "database_write_allowed", "row_estimate_available", "estimated_rows"},
		),
		"ci-merge-gate.yaml": blueprintDefinition(
			"merge_pull_request", "pull_request",
			[]string{"base_branch", "head_sha"},
			[]string{"ci_passed", "security_scan_passed", "touches_sensitive_path", "ai_authored", "changed_lines", "recent_merges_1h"},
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
		if name == "bank_receipt_no" || name == "settlement_item_id" || name == "work_order_id" || name == "environment" || name == "operation" || name == "settlement_mode" || name == "sql" || name == "base_branch" || name == "head_sha" {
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

func TestTeamSQLWriteBlueprintEvaluation(t *testing.T) {
	// Deliberately include an untrusted caller argument `estimated_rows` in the
	// schema so adversarial tests can verify the policy completely ignores it and
	// relies exclusively on authoritative server-side facts.
	def := blueprintDefinition(
		"execute_sql", "database",
		[]string{"sql", "estimated_rows"},
		[]string{"environment", "database_write_allowed", "row_estimate_available", "estimated_rows"},
	)
	data, err := os.ReadFile(filepath.Join("..", "..", "blueprints", "team-sql-write.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := Compile(data, def)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name           string
		sql            string
		argRows        int64 // untrusted caller claim (must be ignored)
		factRows       int64 // authoritative Fact Provider estimate
		estimateAvail  bool
		env            string
		writeAllowed   bool
		wantDecision   Decision
		wantReason     string
		wantNotify     bool
		wantDisallowSA bool
	}{
		{
			name:          "readonly select allowed silently",
			sql:           "SELECT id, status FROM orders WHERE id = 1",
			argRows:       0,
			factRows:      0,
			estimateAvail: true,
			env:           "prod",
			writeAllowed:  true,
			wantDecision:  Allow,
			wantReason:    "READONLY_SELECT_ALLOWED",
			wantNotify:    false,
		},
		{
			name:          "staging small write allowed with notify",
			sql:           "UPDATE orders SET status = 'archived' WHERE id = 42",
			argRows:       10,
			factRows:      10,
			estimateAvail: true,
			env:           "staging",
			writeAllowed:  true,
			wantDecision:  Allow,
			wantReason:    "STAGING_SMALL_WRITE_ALLOWED",
			wantNotify:    true,
		},
		{
			name:           "prod write requires non-self tech_lead approval",
			sql:            "UPDATE orders SET status = 'archived' WHERE id = 42",
			argRows:        1,
			factRows:       1,
			estimateAvail:  true,
			env:            "prod",
			writeAllowed:   true,
			wantDecision:   Approve,
			wantReason:     "PROD_OR_LARGE_SQL_WRITE",
			wantNotify:     true,
			wantDisallowSA: true,
		},
		{
			name:           "adversarial spoofed arguments.estimated_rows=1 vs facts.estimated_rows=500 forces approve",
			sql:            "UPDATE orders SET status = 'archived' WHERE status = 'old'",
			argRows:        1,
			factRows:       500,
			estimateAvail:  true,
			env:            "staging",
			writeAllowed:   true,
			wantDecision:   Approve,
			wantReason:     "PROD_OR_LARGE_SQL_WRITE",
			wantNotify:     true,
			wantDisallowSA: true,
		},
		{
			name:           "adversarial spoofed arguments.estimated_rows=1 with row_estimate_available=false forces approve",
			sql:            "UPDATE orders SET status = 'archived' WHERE status = 'old'",
			argRows:        1,
			factRows:       1,
			estimateAvail:  false,
			env:            "staging",
			writeAllowed:   true,
			wantDecision:   Approve,
			wantReason:     "PROD_OR_LARGE_SQL_WRITE",
			wantNotify:     true,
			wantDisallowSA: true,
		},
		{
			name:          "update without top-level where denied (subquery where ignored)",
			sql:           "UPDATE orders SET status = (SELECT s FROM states WHERE id = 1)",
			argRows:       5,
			factRows:      5,
			estimateAvail: true,
			env:           "staging",
			writeAllowed:  true,
			wantDecision:  Deny,
			wantReason:    "SQL_MISSING_WHERE",
			wantNotify:    true,
		},
		{
			name:          "drop table denied",
			sql:           "DROP TABLE orders",
			argRows:       0,
			factRows:      0,
			estimateAvail: true,
			env:           "staging",
			writeAllowed:  true,
			wantDecision:  Deny,
			wantReason:    "SQL_DESTRUCTIVE_OP",
			wantNotify:    true,
		},
		{
			name:          "multi-statement denied",
			sql:           "SELECT 1; DELETE FROM orders WHERE id = 1",
			argRows:       1,
			factRows:      1,
			estimateAvail: true,
			env:           "staging",
			writeAllowed:  true,
			wantDecision:  Deny,
			wantReason:    "SQL_MULTI_STATEMENT",
			wantNotify:    true,
		},
		{
			name:          "select for update denied as UNKNOWN",
			sql:           "SELECT * FROM accounts WHERE id = 1 FOR UPDATE",
			argRows:       0,
			factRows:      0,
			estimateAvail: true,
			env:           "prod",
			writeAllowed:  true,
			wantDecision:  Deny,
			wantReason:    "SQL_UNKNOWN_OR_UNSAFE",
			wantNotify:    true,
		},
		{
			name:          "writable CTE denied as UNKNOWN",
			sql:           "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d",
			argRows:       1,
			factRows:      1,
			estimateAvail: true,
			env:           "staging",
			writeAllowed:  true,
			wantDecision:  Deny,
			wantReason:    "SQL_UNKNOWN_OR_UNSAFE",
			wantNotify:    true,
		},
		{
			name:          "select into outfile denied as UNKNOWN",
			sql:           "SELECT * FROM users INTO OUTFILE '/tmp/x.csv'",
			argRows:       0,
			factRows:      0,
			estimateAvail: true,
			env:           "prod",
			writeAllowed:  true,
			wantDecision:  Deny,
			wantReason:    "SQL_UNKNOWN_OR_UNSAFE",
			wantNotify:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := settlementEvaluationInput(t, map[string]any{
				"sql":            tc.sql,
				"estimated_rows": tc.argRows,
			}, def)
			in.Envelope.Action.Target.ID = "main_db"
			in.Facts = map[string]any{
				"environment":            tc.env,
				"database_write_allowed": tc.writeAllowed,
				"row_estimate_available": tc.estimateAvail,
				"estimated_rows":         tc.factRows,
			}
			res := engine.Evaluate(t.Context(), in)
			if res.Decision != tc.wantDecision || res.Reason != tc.wantReason {
				t.Fatalf("got decision=%s reason=%s, want decision=%s reason=%s", res.Decision, res.Reason, tc.wantDecision, tc.wantReason)
			}
			if tc.wantNotify && len(res.NotifyChannels) == 0 {
				t.Fatalf("expected notify channels, got none")
			}
			if !tc.wantNotify && len(res.NotifyChannels) != 0 {
				t.Fatalf("expected silent allow (no notify), got %v", res.NotifyChannels)
			}
			if tc.wantDisallowSA && !res.SelfApprovalDisallowed["tech_lead"] {
				t.Fatalf("expected tech_lead disallow_self_approval=true, got %#v", res.SelfApprovalDisallowed)
			}
		})
	}
}

func TestCIMergeGateBlueprintEvaluation(t *testing.T) {
	def := blueprintDefinition(
		"merge_pull_request", "pull_request",
		[]string{"base_branch", "head_sha"},
		[]string{"ci_passed", "security_scan_passed", "touches_sensitive_path", "ai_authored", "changed_lines", "recent_merges_1h"},
	)
	data, err := os.ReadFile(filepath.Join("..", "..", "blueprints", "ci-merge-gate.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := Compile(data, def)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name         string
		facts        map[string]any
		wantDecision Decision
		wantReason   string
		wantRoutes   int
	}{
		{
			name: "small green PR allowed with notify",
			facts: map[string]any{
				"ci_passed": true, "security_scan_passed": true, "touches_sensitive_path": false,
				"ai_authored": false, "changed_lines": int64(48), "recent_merges_1h": int64(1),
			},
			wantDecision: Allow,
			wantReason:   "CI_MERGE_READY",
		},
		{
			name: "CI failed denied",
			facts: map[string]any{
				"ci_passed": false, "security_scan_passed": true, "touches_sensitive_path": false,
				"ai_authored": false, "changed_lines": int64(10), "recent_merges_1h": int64(0),
			},
			wantDecision: Deny,
			wantReason:   "CI_OR_SECURITY_CHECK_FAILED",
		},
		{
			name: "security scan failed denied even on sensitive path",
			facts: map[string]any{
				"ci_passed": true, "security_scan_passed": false, "touches_sensitive_path": true,
				"ai_authored": true, "changed_lines": int64(500), "recent_merges_1h": int64(0),
			},
			wantDecision: Deny,
			wantReason:   "CI_OR_SECURITY_CHECK_FAILED",
		},
		{
			name: "sensitive path requires code_owner approval",
			facts: map[string]any{
				"ci_passed": true, "security_scan_passed": true, "touches_sensitive_path": true,
				"ai_authored": false, "changed_lines": int64(30), "recent_merges_1h": int64(1),
			},
			wantDecision: Approve,
			wantReason:   "SENSITIVE_PATH_CHANGE",
			wantRoutes:   1,
		},
		{
			name: "large AI-authored change requires tech_lead approval",
			facts: map[string]any{
				"ci_passed": true, "security_scan_passed": true, "touches_sensitive_path": false,
				"ai_authored": true, "changed_lines": int64(420), "recent_merges_1h": int64(1),
			},
			wantDecision: Approve,
			wantReason:   "LARGE_AI_AUTHORED_CHANGE",
			wantRoutes:   1,
		},
		{
			name: "sensitive + large AI requires dual approval",
			facts: map[string]any{
				"ci_passed": true, "security_scan_passed": true, "touches_sensitive_path": true,
				"ai_authored": true, "changed_lines": int64(420), "recent_merges_1h": int64(1),
			},
			wantDecision: Approve,
			wantReason:   "SENSITIVE_PATH_CHANGE",
			wantRoutes:   2,
		},
		{
			name: "high frequency auto-merges quarantined",
			facts: map[string]any{
				"ci_passed": true, "security_scan_passed": true, "touches_sensitive_path": false,
				"ai_authored": true, "changed_lines": int64(50), "recent_merges_1h": int64(12),
			},
			wantDecision: Quarantine,
			wantReason:   "HIGH_FREQUENCY_AUTO_MERGE",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := settlementEvaluationInput(t, map[string]any{
				"base_branch": "main",
				"head_sha":    "abc1234def5678901234567890abcdef12345678",
			}, def)
			in.Envelope.Action.Target.ID = "pr_128"
			in.Facts = tc.facts
			res := engine.Evaluate(t.Context(), in)
			if res.Decision != tc.wantDecision || res.Reason != tc.wantReason {
				t.Fatalf("got decision=%s reason=%s, want decision=%s reason=%s", res.Decision, res.Reason, tc.wantDecision, tc.wantReason)
			}
			if tc.wantRoutes > 0 {
				if len(res.ApprovalRoutes) != tc.wantRoutes {
					t.Fatalf("got %d routes (%v), want %d", len(res.ApprovalRoutes), res.ApprovalRoutes, tc.wantRoutes)
				}
				for _, rt := range res.ApprovalRoutes {
					if !res.SelfApprovalDisallowed[rt] {
						t.Fatalf("expected disallow_self_approval=true for route %q", rt)
					}
				}
			}
		})
	}
}
